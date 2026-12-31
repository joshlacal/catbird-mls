//! Host-transport-backed Atmosphere Group (`org.atgrp.*`) & Space I/O engine (`catbird-mls` Phase 1).
//!
//! Built on `petrel-groups` (`#![forbid(unsafe_code)]`, wasm32-compatible), delegating ONLY raw
//! proxied HTTP / `com.atproto.server.getServiceAuth` / `com.atproto.space.getDelegationToken`
//! calls across [`PlatformTransport`] so iOS/macOS, Android, GPUI desktop, CLI/TUI, and Web WASM
//! share one audited Space I/O & policy engine with zero `nest` coupling.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use petrel_core::{Did, Handle, RecordKey, SpaceRef, ToValue};
use petrel_groups::generated::org::atgrp::internal::create_group;
use petrel_groups::generated::org::atgrp::internal::defs::{
    AccountRef, JoinPolicy, MemberView, SpaceView,
};
use petrel_groups::generated::org::atgrp::internal::get_group_auth;
use petrel_groups::generated::org::atgrp::{declaration, membership, role};
use petrel_groups::policy::{decode_policy, encode_tagged_policy};
use petrel_groups::{
    GetGroupAuthResponse, GetGroupResponse, ListMembersResponse, ListSpaceRecordsResponse,
    OrgAtgrpPolicy, OrgAtgrpPolicyBuilder, OrgAtgrpRoleGrant, RedeemAdmissionResponse,
    SpaceRecordEntry, GET_GROUP_AUTH_NSID, GET_GROUP_NSID, GROUP_SERVICE_FRAGMENT,
    LIST_MEMBERS_NSID, LIST_SPACE_RECORDS_NSID, REDEEM_ADMISSION_NSID,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use web_time::{SystemTime, UNIX_EPOCH};

use crate::client::did_url::{bare_did, did_document_url, public_https_endpoint};
use crate::client::traits::{
    PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse, PlatformTransport,
};
use crate::error::MLSError;
use crate::groups::lifecycle::MemberRole;
use crate::metadata::{ChannelHistoryPolicy, ChannelPostPolicy, WORKSPACE_CHANNELS_SPACE_TYPE};
use crate::orchestrator::canonical_transport::encode_query;

/// Space type NSID for the workspace directory Space (`at:space/<groupDid>/blue.catbird.chat.workspace/self`).
pub const WORKSPACE_SPACE_TYPE: &str = "blue.catbird.chat.workspace";
/// Record collection NSID for workspace config (`rkey = "self"`).
pub const WORKSPACE_CONFIG_COLLECTION: &str = "blue.catbird.chat.workspaceConfig";
/// Record collection NSID for sidebar categories (`rkey = tid`).
pub const CATEGORY_COLLECTION: &str = "blue.catbird.chat.category";
/// Record collection NSID for workspace channel directory entries (`rkey = tid`).
pub const CHANNEL_COLLECTION: &str = "blue.catbird.chat.channel";
/// Default channel Space skey for member-visible channels.
pub const DEFAULT_CHANNELS_SKEY: &str = "default";
/// Space type NSID for Atmosphere Group membership Spaces (`org.atgrp.members/self`).
pub const ATGRP_MEMBERS_SPACE_TYPE: &str = "org.atgrp.members";
/// Record collection NSID for group roles inside `org.atgrp.members/self`.
pub const ATGRP_ROLE_COLLECTION: &str = role::NSID;
/// Record collection NSID for group memberships inside `org.atgrp.members/self`.
pub const ATGRP_MEMBERSHIP_COLLECTION: &str = membership::NSID;
/// Record collection NSID for Space policies published in every group Space.
pub const SPACE_POLICY_COLLECTION: &str = "com.atproto.space.policy";
/// Public group declaration collection (`rkey = "self"`).
pub const ATGRP_DECLARATION_COLLECTION: &str = declaration::NSID;

const GET_SERVICE_AUTH_NSID: &str = "com.atproto.server.getServiceAuth";
const GET_DELEGATION_TOKEN_NSID: &str = "com.atproto.space.getDelegationToken";
const LIST_SPACES_NSID: &str = "com.atproto.space.listSpaces";
const CREATE_SPACE_NSID: &str = "com.atproto.space.createSpace";
const UPDATE_SPACE_NSID: &str = "com.atproto.space.updateSpace";
const PUT_SPACE_RECORD_NSID: &str = "com.atproto.space.putRecord";
const DELETE_SPACE_RECORD_NSID: &str = "com.atproto.space.deleteRecord";
const GET_REPO_RECORD_NSID: &str = "com.atproto.repo.getRecord";

const MAX_COMPACT_JWT_BYTES: usize = 16 * 1024;
const MAX_PAGINATION_PAGES: usize = 100;

/// Canonical Space URI for a group's `blue.catbird.chat.workspace/self` Space.
pub fn workspace_space_uri(group_did: &str) -> String {
    format!("at:space/{group_did}/{WORKSPACE_SPACE_TYPE}/self")
}

/// Canonical Space URI for a group's `blue.catbird.chat.channels/<skey>` Space.
pub fn channels_space_uri(group_did: &str, skey: &str) -> String {
    format!("at:space/{group_did}/{WORKSPACE_CHANNELS_SPACE_TYPE}/{skey}")
}

/// Canonical Space URI for a group's `org.atgrp.members/self` Space.
pub fn members_space_uri(group_did: &str) -> String {
    format!("at:space/{group_did}/{ATGRP_MEMBERS_SPACE_TYPE}/self")
}

// ═══════════════════════════════════════════════════════════════════════════
// Typed Wave 0 Lexicon Record Codecs (`blue.catbird.chat.{workspaceConfig,category,channel}`)
// ═══════════════════════════════════════════════════════════════════════════

/// Record stored at `at:space/<groupDid>/blue.catbird.chat.workspace/self`,
/// collection `blue.catbird.chat.workspaceConfig`, `rkey = "self"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceConfigRecord {
    #[serde(rename = "$type", default = "default_workspace_config_type")]
    pub record_type: String,
    pub default_sequencer_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_indexer_did: Option<String>,
    pub default_channel_space: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_history_visibility: Option<String>,
    pub created_at: String,
}

fn default_workspace_config_type() -> String {
    WORKSPACE_CONFIG_COLLECTION.to_owned()
}

/// Record stored in `blue.catbird.chat.workspace/self`, collection `blue.catbird.chat.category`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CategoryRecord {
    #[serde(rename = "$type", default = "default_category_type")]
    pub record_type: String,
    pub name: String,
    pub order: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collapsed_by_default: Option<bool>,
    pub created_at: String,
}

fn default_category_type() -> String {
    CATEGORY_COLLECTION.to_owned()
}

/// Closed union for `blue.catbird.chat.channel#historyVisibility`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "$type")]
pub enum ChannelHistoryVisibilityRecord {
    #[serde(rename = "blue.catbird.chat.channel#historyFromJoin")]
    FromJoin {},
    #[serde(
        rename = "blue.catbird.chat.channel#historyShared",
        rename_all = "camelCase"
    )]
    Shared {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rolling_days: Option<u32>,
    },
}

impl ChannelHistoryVisibilityRecord {
    pub fn policy(&self) -> ChannelHistoryPolicy {
        match self {
            Self::FromJoin {} => ChannelHistoryPolicy::FromJoin,
            Self::Shared { .. } => ChannelHistoryPolicy::Shared,
        }
    }

    pub fn rolling_days(&self) -> Option<u32> {
        match self {
            Self::FromJoin {} => None,
            Self::Shared { rolling_days } => *rolling_days,
        }
    }

    pub fn from_policy(policy: ChannelHistoryPolicy, rolling_days: Option<u32>) -> Self {
        match policy {
            ChannelHistoryPolicy::FromJoin => Self::FromJoin {},
            ChannelHistoryPolicy::Shared => Self::Shared { rolling_days },
        }
    }
}

/// Closed union for `blue.catbird.chat.channel#joinAccess`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "$type")]
pub enum ChannelJoinAccessRecord {
    #[serde(
        rename = "blue.catbird.chat.channel#inviteLinkAccess",
        rename_all = "camelCase"
    )]
    InviteLinkAccess {
        invite_link_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invite_secret: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
    },
    #[serde(
        rename = "blue.catbird.chat.channel#delegationAccess",
        rename_all = "camelCase"
    )]
    DelegationAccess {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_required: Option<bool>,
    },
}

/// Record stored in `blue.catbird.chat.channels/<tier>`, collection `blue.catbird.chat.channel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelRecord {
    #[serde(rename = "$type", default = "default_channel_type")]
    pub record_type: String,
    pub channel_mode: String,
    pub conversation_id: String,
    pub sequencer_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_rkey: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    pub order: i64,
    pub history_visibility: ChannelHistoryVisibilityRecord,
    pub post_policy: ChannelPostPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_access: Option<ChannelJoinAccessRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
    pub created_at: String,
}

fn default_channel_type() -> String {
    CHANNEL_COLLECTION.to_owned()
}

// ═══════════════════════════════════════════════════════════════════════════
// Pure `org.atgrp.policy` Builders & Role/Access Evaluators
// ═══════════════════════════════════════════════════════════════════════════

/// Build the standard `org.atgrp.policy` for `blue.catbird.chat.workspace/self` (`Spec §5.1`):
/// - `publicRead: false`, `unlisted: false`
/// - `member`: read-only
/// - `admin`: read + acting-as-group write permissions over all collections in `workspace/self`.
pub fn build_workspace_space_policy() -> Result<OrgAtgrpPolicy, MLSError> {
    OrgAtgrpPolicyBuilder::new()
        .public_read(false)
        .unlisted(false)
        .grant(OrgAtgrpRoleGrant::new("member").read(true).write(false))
        .grant(
            OrgAtgrpRoleGrant::new("admin")
                .read(true)
                .write(false)
                .permission(format!(
                    "space:{WORKSPACE_SPACE_TYPE}?skey=self&collection=*&action=read&action=create&action=update&action=delete"
                )),
        )
        .build()
        .map_err(|e| MLSError::invalid_input(format!("build workspace policy: {e}")))
}

/// Build an `org.atgrp.policy` for `blue.catbird.chat.channels/<skey>` (`Spec §5.1`):
/// - `publicRead` is ALWAYS `false` (channel Spaces are never publicly readable).
/// - `admin` always has `read: true` and full CRUD acting-as-group permissions on
///   `blue.catbird.chat.channel`.
/// - Every role in `reader_roles` (e.g. `["member"]` for `skey = "default"`, or `["moderator"]` /
///   `["engineering"]` for unlisted private tiers) receives `read: true, write: false`.
/// - Roles in `moderator_rotate_roles` (e.g. `["moderator"]` when that role exists on the group)
///   also receive acting-as-group `update` on `blue.catbird.chat.channel` so moderators can rotate
///   channel invite links in the Space record (`OQ-4B`, `§5.5`).
pub fn build_channels_space_policy(
    skey: &str,
    unlisted: bool,
    reader_roles: &[String],
    moderator_rotate_roles: &[String],
) -> Result<OrgAtgrpPolicy, MLSError> {
    if skey.trim().is_empty() || skey != skey.trim() {
        return Err(MLSError::invalid_input(
            "channels Space skey must be non-empty without surrounding whitespace",
        ));
    }
    let mut builder = OrgAtgrpPolicyBuilder::new()
        .public_read(false)
        .unlisted(unlisted);

    let admin_perm = format!(
        "space:{WORKSPACE_CHANNELS_SPACE_TYPE}?skey={skey}&collection={CHANNEL_COLLECTION}&action=read&action=create&action=update&action=delete"
    );
    let mod_update_perm = format!(
        "space:{WORKSPACE_CHANNELS_SPACE_TYPE}?skey={skey}&collection={CHANNEL_COLLECTION}&action=read&action=update"
    );

    let mut roles_seen = BTreeSet::new();
    roles_seen.insert("admin".to_owned());
    builder = builder.grant(
        OrgAtgrpRoleGrant::new("admin")
            .read(true)
            .write(false)
            .permission(admin_perm),
    );

    let mod_set: BTreeSet<&str> = moderator_rotate_roles.iter().map(String::as_str).collect();
    for role_id in reader_roles {
        let trimmed = role_id.trim();
        if trimmed.is_empty() || !roles_seen.insert(trimmed.to_owned()) {
            continue;
        }
        let mut grant = OrgAtgrpRoleGrant::new(trimmed).read(true).write(false);
        if mod_set.contains(trimmed) {
            grant = grant.permission(mod_update_perm.clone());
        }
        builder = builder.grant(grant);
    }
    for role_id in moderator_rotate_roles {
        let trimmed = role_id.trim();
        if trimmed.is_empty() || !roles_seen.insert(trimmed.to_owned()) {
            continue;
        }
        builder = builder.grant(
            OrgAtgrpRoleGrant::new(trimmed)
                .read(true)
                .write(false)
                .permission(mod_update_perm.clone()),
        );
    }

    builder
        .build()
        .map_err(|e| MLSError::invalid_input(format!("build channels policy: {e}")))
}

/// Evaluate whether an account may read a channel Space under `org.atgrp.policy` for §5.5
/// admission & ejection checks.
///
/// Security contract (`§5.5`, `OD-1A` / `OD-1C`):
/// - A non-member (`is_current_member == false` or empty `member_roles`) is ALWAYS denied, even if
///   the policy were misconfigured with `publicRead: true`.
/// - A Space with `publicRead == Some(true)` is rejected for private channel admission (fail
///   closed — `§4.1` / `§5.1`).
/// - Otherwise, returns `true` iff at least one of the member's current roles has `read == Some(true)`.
pub fn evaluate_channel_space_read_access(
    policy: &OrgAtgrpPolicy,
    is_current_member: bool,
    member_roles: &[String],
) -> bool {
    if !is_current_member || member_roles.is_empty() {
        return false;
    }
    if policy.public_read == Some(true) {
        return false;
    }
    evaluate_roles_read_policy(policy, member_roles)
}

/// Evaluate whether a set of `roles` has `read == true` on `policy` (used for both current-member
/// admission and determining which channel Spaces an ejected member could previously read).
pub fn evaluate_roles_read_policy(policy: &OrgAtgrpPolicy, roles: &[String]) -> bool {
    if roles.is_empty() {
        return false;
    }
    policy.grants.iter().any(|grant| {
        grant.read == Some(true)
            && roles
                .iter()
                .any(|role_id| role_id.as_str() == grant.role.as_str())
    })
}

/// Map a member's Atmosphere Group `org.atgrp` roles + `org.atgrp.role` definitions onto the
/// three-level MLS `channel` role (`Spec §5.4`):
/// - Role `"admin"` OR any role granting `include:org.atgrp.authManageAdmin` / `group.configure`
///   → [`MemberRole::Admin`]
/// - Role `"moderator"` OR any role granting `eject` / `include:org.atgrp.authModerate` /
///   `include:org.atgrp.authManageMembers` / deleting `org.atgrp.membership`
///   → [`MemberRole::Moderator`]
/// - All other members → [`MemberRole::Member`].
pub fn map_atgrp_roles_to_mls_role(
    member_roles: &[String],
    role_definitions: &BTreeMap<String, role::Role>,
) -> MemberRole {
    let mut is_moderator = false;
    for role_id in member_roles {
        if role_id == "admin" {
            return MemberRole::Admin;
        }
        if role_id == "moderator" {
            is_moderator = true;
        }
        if let Some(def) = role_definitions.get(role_id) {
            if let Some(perms) = def.permissions.as_deref() {
                for perm in perms {
                    if perm == "include:org.atgrp.authManageAdmin"
                        || perm == "group.configure"
                        || perm.contains("org.atgrp.authManageAdmin")
                    {
                        return MemberRole::Admin;
                    }
                    if perm == "eject"
                        || perm == "include:org.atgrp.authModerate"
                        || perm == "include:org.atgrp.authManageMembers"
                        || perm.contains("org.atgrp.authModerate")
                        || perm.contains("org.atgrp.authManageMembers")
                        || (perm.contains("org.atgrp.members")
                            && perm.contains("org.atgrp.membership")
                            && perm.contains("action=delete"))
                    {
                        is_moderator = true;
                    }
                }
            }
        }
    }
    if is_moderator {
        MemberRole::Moderator
    } else {
        MemberRole::Member
    }
}

/// Parse an `org.atgrp.policy` from a `petrel_core::Value` or JSON `serde_json::Value`.
pub fn parse_org_atgrp_policy_json(raw: &Value) -> Result<OrgAtgrpPolicy, MLSError> {
    let bytes = serde_json::to_vec(raw)?;
    let pv: petrel_core::Value = petrel_core::from_json(&bytes)
        .map_err(|e| MLSError::InvalidState(format!("decode org.atgrp.policy value: {e}")))?;
    decode_policy(pv).map_err(|e| MLSError::InvalidState(format!("invalid org.atgrp.policy: {e}")))
}

// ═══════════════════════════════════════════════════════════════════════════
// Ephemeral ES256 DPoP Signer (WASM32 + Native via `p256-spaces`)
// ═══════════════════════════════════════════════════════════════════════════

/// Short-lived P-256 keypair bound to one `org.atgrp.internal.getGroupAuth` grant.
pub struct EphemeralDpopKey {
    signing_key: P256SigningKey,
    jwk: Value,
}

impl std::fmt::Debug for EphemeralDpopKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralDpopKey")
            .field("jwk", &self.jwk)
            .finish_non_exhaustive()
    }
}

impl EphemeralDpopKey {
    /// Generate a fresh ephemeral ES256 DPoP signing key (native + wasm32 via `getrandom`).
    pub fn generate() -> Result<Self, MLSError> {
        for _ in 0..8 {
            let mut seed = zeroize::Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed)
                .map_err(|_| MLSError::Cryptography("OS CSPRNG failed for DPoP key".into()))?;
            if let Ok(sk) = P256SigningKey::from_slice(&*seed) {
                return Self::from_signing_key(sk);
            }
        }
        Err(MLSError::Cryptography(
            "failed to sample valid P-256 scalar for DPoP key".into(),
        ))
    }

    fn from_signing_key(signing_key: P256SigningKey) -> Result<Self, MLSError> {
        let verifying = signing_key.verifying_key();
        let point = verifying.to_sec1_point(false);
        let (Some(x), Some(y)) = (point.x(), point.y()) else {
            return Err(MLSError::Cryptography(
                "P-256 verifying key missing uncompressed coordinates".into(),
            ));
        };
        let jwk = json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(x.as_slice()),
            "y": URL_SAFE_NO_PAD.encode(y.as_slice()),
        });
        Ok(Self { signing_key, jwk })
    }

    /// Sign an RFC 9449 DPoP proof JWT (`typ: "dpop+jwt"`, `alg: "ES256"`).
    pub fn sign_proof(
        &self,
        method: &str,
        target_url: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
    ) -> Result<String, MLSError> {
        let htu = strip_query_and_fragment(target_url);
        let now_secs = unix_now_secs()?;
        let header = json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": self.jwk,
        });
        let mut claims = serde_json::Map::new();
        claims.insert("jti".into(), json!(Uuid::new_v4().to_string()));
        claims.insert("htm".into(), json!(method.to_ascii_uppercase()));
        claims.insert("htu".into(), json!(htu));
        claims.insert("iat".into(), json!(now_secs));
        if let Some(tok) = access_token {
            let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(tok.as_bytes()));
            claims.insert("ath".into(), json!(ath));
        }
        if let Some(n) = nonce {
            claims.insert("nonce".into(), json!(n));
        }

        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&Value::Object(claims))?);
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig: P256Signature = self.signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        Ok(format!("{signing_input}.{sig_b64}"))
    }
}

/// Short-lived DPoP-bound group auth grant returned by `org.atgrp.internal.getGroupAuth`.
#[derive(Debug)]
pub struct GroupAuthGrant {
    pub group_did: String,
    pub access_jwt: zeroize::Zeroizing<String>,
    pub pds_origin: String,
    pub scope: Option<String>,
    pub expires_at: String,
    pub collections: Vec<String>,
    pub dpop_key: EphemeralDpopKey,
}

/// Result of `org.atgrp.internal.createGroup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedAtmosphereGroup {
    pub did: String,
    pub meta_space: String,
    pub members_space: String,
}

/// Parameters for `org.atgrp.internal.createGroup` (with optional Option 5A admission token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateAtmosphereGroupParams {
    pub handle: String,
    pub display_name: String,
    pub description: Option<String>,
    pub join_policy: Option<String>,
    pub meta_public_read: Option<bool>,
    pub stewards: Vec<String>,
    pub admission_token: Option<String>,
}

/// Resolved Atmosphere Group host endpoint and host DID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGroupHost {
    pub host_origin: String,
    pub host_did: String,
}

/// Host-transport-backed Atmosphere Group & Space I/O client (WASM32 + native).
///
/// Delegates ONLY raw HTTP / `getServiceAuth` / `getDelegationToken` across `PlatformTransport`.
#[derive(Clone)]
pub struct WorkspaceHostTransport {
    transport: Arc<dyn PlatformTransport>,
    account_did: String,
    pds_endpoint: String,
}

impl std::fmt::Debug for WorkspaceHostTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceHostTransport")
            .field("account_did", &self.account_did)
            .field("pds_endpoint", &self.pds_endpoint)
            .finish_non_exhaustive()
    }
}

impl WorkspaceHostTransport {
    pub fn new(
        transport: Arc<dyn PlatformTransport>,
        account_did: impl Into<String>,
        pds_endpoint: impl Into<String>,
    ) -> Self {
        Self {
            transport,
            account_did: account_did.into(),
            pds_endpoint: pds_endpoint.into().trim_end_matches('/').to_owned(),
        }
    }

    pub fn account_did(&self) -> &str {
        &self.account_did
    }

    pub fn pds_endpoint(&self) -> &str {
        &self.pds_endpoint
    }

    /// Mint a single-use ATProto service auth JWT from the user's personal PDS via
    /// `PlatformTransport` (`com.atproto.server.getServiceAuth`).
    pub fn mint_service_auth(&self, audience: &str, lxm: &str) -> Result<String, MLSError> {
        #[derive(Deserialize)]
        struct Output {
            token: String,
        }
        let url = format!(
            "{}/xrpc/{GET_SERVICE_AUTH_NSID}?aud={}&lxm={}",
            self.pds_endpoint,
            encode_query(audience),
            encode_query(lxm)
        );
        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "GET".into(),
            url,
            headers: vec![PlatformHttpHeader {
                name: "accept".into(),
                value: "application/json".into(),
            }],
            body: None,
        })?;
        if !(200..300).contains(&resp.status) {
            return Err(map_http_error("getServiceAuth", &resp));
        }
        let parsed: Output = serde_json::from_slice(&resp.body).map_err(|e| {
            MLSError::InvalidState(format!("malformed getServiceAuth response: {e}"))
        })?;
        validate_compact_jwt(&parsed.token, "getServiceAuth")?;
        Ok(parsed.token)
    }

    /// Mint a dedicated single-use Space delegation token from the user's personal PDS via
    /// `PlatformTransport` (`GET /xrpc/com.atproto.space.getDelegationToken?space=<spaceUri>`).
    ///
    /// Guarantees:
    /// - Never deduplicated across concurrent or retried calls (`cache-control: no-store`,
    ///   `pragma: no-cache`, unique `x-catbird-no-dedup` UUIDv4 header per request).
    /// - Surfaces typed [`MLSError::SpacesUnsupportedByPds`] ONLY when a legacy third-party PDS
    ///   returns HTTP `404` or XRPC `MethodNotFound` / `XRPCNotSupported` (NOT on `400 InvalidRequest`).
    /// - Honors `429` `Retry-After` via [`MLSError::ChannelAuthRateLimited`].
    /// - Locally validates the returned JWT (`typ`, `kid`, `iss == account_did`, `sub == space_uri`,
    ///   `aud == expected_aud`, non-empty `jti`).
    pub fn mint_delegation_token(&self, space_uri: &str, aud: &str) -> Result<String, MLSError> {
        #[derive(Deserialize)]
        struct Output {
            token: String,
        }
        let no_dedup_id = Uuid::new_v4().hyphenated().to_string();
        let url = format!(
            "{}/xrpc/{GET_DELEGATION_TOKEN_NSID}?space={}",
            self.pds_endpoint,
            encode_query(space_uri),
        );
        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "GET".into(),
            url,
            headers: vec![
                PlatformHttpHeader {
                    name: "accept".into(),
                    value: "application/json".into(),
                },
                PlatformHttpHeader {
                    name: "cache-control".into(),
                    value: "no-store, no-cache, max-age=0".into(),
                },
                PlatformHttpHeader {
                    name: "pragma".into(),
                    value: "no-cache".into(),
                },
                PlatformHttpHeader {
                    name: crate::workspaces::od1c::OD1C_NO_DEDUP_HEADER.into(),
                    value: no_dedup_id,
                },
            ],
            body: None,
        })?;
        if !(200..300).contains(&resp.status) {
            if crate::workspaces::od1c::is_legacy_pds_spaces_unsupported(resp.status, &resp.body) {
                return Err(MLSError::SpacesUnsupportedByPds {
                    pds_endpoint: self.pds_endpoint.clone(),
                    reason: crate::workspaces::od1c::SPACES_UNSUPPORTED_BY_PDS_MESSAGE.to_owned(),
                });
            }
            if let Some(kind) = crate::workspaces::od1c::classify_od1c_wire_error(&resp) {
                return Err(crate::workspaces::od1c::od1c_error_to_mls_error(
                    kind,
                    space_uri,
                    Some(&self.pds_endpoint),
                    None,
                ));
            }
            return Err(map_http_error("getDelegationToken", &resp));
        }
        let parsed: Output = serde_json::from_slice(&resp.body).map_err(|e| {
            MLSError::InvalidState(format!("malformed getDelegationToken response: {e}"))
        })?;
        validate_compact_jwt(&parsed.token, "getDelegationToken")?;
        let expected_aud = if aud.contains('#') {
            aud.trim().to_owned()
        } else {
            crate::workspaces::od1c::delegation_token_audience(aud)?
        };
        let _jti = crate::workspaces::od1c::validate_delegation_jwt_claims(
            &parsed.token,
            &self.account_did,
            space_uri,
            &expected_aud,
        )?;
        Ok(parsed.token)
    }

    /// Check whether `target_did` publishes an `org.atgrp.declaration/self` record in its public
    /// repository (indicating it is an Atmosphere Group DID and MUST NEVER enroll in MLS).
    ///
    /// Fails closed on transport errors, non-2xx responses other than confirmed 404 /
    /// `RecordNotFound`, and malformed 2xx JSON bodies.
    pub fn check_did_has_atgrp_declaration(
        &self,
        target_did: &str,
        repo_pds_override: Option<&str>,
    ) -> Result<bool, MLSError> {
        let pds_raw = repo_pds_override.unwrap_or(&self.pds_endpoint);
        let pds_base = validate_group_host_origin(pds_raw)?;
        let url = format!(
            "{pds_base}/xrpc/{GET_REPO_RECORD_NSID}?repo={}&collection={}&rkey=self",
            encode_query(target_did),
            encode_query(ATGRP_DECLARATION_COLLECTION),
        );
        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "GET".into(),
            url,
            headers: vec![PlatformHttpHeader {
                name: "accept".into(),
                value: "application/json".into(),
            }],
            body: None,
        })?;
        if resp.status == 404 {
            return Ok(false);
        }
        if resp.status == 400
            && serde_json::from_slice::<Value>(&resp.body)
                .ok()
                .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
                .as_deref()
                == Some("RecordNotFound")
        {
            return Ok(false);
        }
        if !(200..300).contains(&resp.status) {
            return Err(map_http_error(GET_REPO_RECORD_NSID, &resp));
        }
        let body: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            MLSError::InvalidState(format!("parse {GET_REPO_RECORD_NSID} response: {e}"))
        })?;
        let uri_matches = body.get("uri").and_then(Value::as_str).is_some_and(|uri| {
            uri == format!("at://{target_did}/{ATGRP_DECLARATION_COLLECTION}/self")
        });
        let type_matches = body
            .pointer("/value/$type")
            .and_then(Value::as_str)
            .is_some_and(|t| t == ATGRP_DECLARATION_COLLECTION);
        Ok(uri_matches || type_matches)
    }

    /// Redeem an optional Option 5A founder admission JWT against `host_origin` via
    /// `org.atgrp.internal.redeemAdmission`.
    pub fn redeem_admission(
        &self,
        host_origin: &str,
        host_did: &str,
        admission_token: &str,
    ) -> Result<RedeemAdmissionResponse, MLSError> {
        if admission_token.trim().is_empty() {
            return Err(MLSError::invalid_input(
                "admission_token must not be empty when provided",
            ));
        }
        validate_host_did_matches_origin(host_origin, host_did)?;
        let audience = format!("{}#{GROUP_SERVICE_FRAGMENT}", bare_did(host_did));
        let svc_jwt = self.mint_service_auth(&audience, REDEEM_ADMISSION_NSID)?;
        let url = xrpc_url(host_origin, REDEEM_ADMISSION_NSID)?;
        let body = serde_json::to_vec(&json!({ "token": admission_token }))?;
        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "POST".into(),
            url,
            headers: vec![
                PlatformHttpHeader {
                    name: "authorization".into(),
                    value: format!("Bearer {svc_jwt}"),
                },
                PlatformHttpHeader {
                    name: "content-type".into(),
                    value: "application/json".into(),
                },
                PlatformHttpHeader {
                    name: "accept".into(),
                    value: "application/json".into(),
                },
            ],
            body: Some(body),
        })?;
        if !(200..300).contains(&resp.status) {
            return Err(map_http_error(REDEEM_ADMISSION_NSID, &resp));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::InvalidState(format!("parse redeemAdmission response: {e}")))
    }

    /// Create a new Atmosphere Group directly against ANY `group-host` via
    /// `org.atgrp.internal.createGroup` (redeeming an optional Option 5A admission token first).
    ///
    /// Keeps the user on their personal `@member` session with zero `nest` coupling.
    pub fn create_group(
        &self,
        host_origin: &str,
        host_did: &str,
        params: &CreateAtmosphereGroupParams,
    ) -> Result<CreatedAtmosphereGroup, MLSError> {
        if params.display_name.trim().is_empty() {
            return Err(MLSError::invalid_input("display_name must not be empty"));
        }
        let handle = Handle::parse(params.handle.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid group handle: {e}")))?;

        if let Some(ref admission_token) = params.admission_token {
            self.redeem_admission(host_origin, host_did, admission_token)?;
        }

        let mut input = create_group::Input::new(handle, params.display_name.clone());
        input.description = params.description.clone();
        input.meta_public_read = params.meta_public_read;
        if let Some(ref policy_str) = params.join_policy {
            let jp = match policy_str.as_str() {
                "open" => JoinPolicy::Open,
                "approval" => JoinPolicy::Approval,
                "invite" => JoinPolicy::Invite,
                other => {
                    return Err(MLSError::invalid_input(format!(
                        "invalid join_policy `{other}`"
                    )))
                }
            };
            input.join_policy = Some(jp);
        }
        if !params.stewards.is_empty() {
            let mut accounts = Vec::with_capacity(params.stewards.len());
            for s in &params.stewards {
                let parsed = Did::parse(s.trim()).map_err(|e| {
                    MLSError::invalid_input(format!("invalid steward DID `{s}`: {e}"))
                })?;
                accounts.push(AccountRef::new(parsed));
            }
            input.stewards = Some(accounts);
        }

        validate_host_did_matches_origin(host_origin, host_did)?;
        let audience = format!("{}#{GROUP_SERVICE_FRAGMENT}", bare_did(host_did));
        let svc_jwt = self.mint_service_auth(&audience, create_group::NSID)?;
        let url = xrpc_url(host_origin, create_group::NSID)?;
        let payload = serde_json::to_vec(&input)?;
        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "POST".into(),
            url,
            headers: vec![
                PlatformHttpHeader {
                    name: "authorization".into(),
                    value: format!("Bearer {svc_jwt}"),
                },
                PlatformHttpHeader {
                    name: "content-type".into(),
                    value: "application/json".into(),
                },
                PlatformHttpHeader {
                    name: "accept".into(),
                    value: "application/json".into(),
                },
            ],
            body: Some(payload),
        })?;
        if !(200..300).contains(&resp.status) {
            return Err(map_http_error(create_group::NSID, &resp));
        }
        let output: create_group::Output = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::InvalidState(format!("parse createGroup response: {e}")))?;
        if output.did.as_str() == self.account_did {
            return Err(MLSError::InvalidState(
                "group-host returned founder DID as group DID".into(),
            ));
        }
        Ok(CreatedAtmosphereGroup {
            did: output.did.as_str().to_owned(),
            meta_space: output.meta.as_str().to_owned(),
            members_space: output.members.as_str().to_owned(),
        })
    }

    /// Obtain a short-lived DPoP-bound group token via `org.atgrp.internal.getGroupAuth` directly
    /// against `host_origin` (retrying once on `use_dpop_nonce`).
    pub fn get_group_auth(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        space_uri: &str,
    ) -> Result<GroupAuthGrant, MLSError> {
        let parsed_group = Did::parse(group_did)
            .map_err(|e| MLSError::invalid_input(format!("invalid groupDid `{group_did}`: {e}")))?;
        let parsed_space = SpaceRef::parse(space_uri).map_err(|e| {
            MLSError::invalid_input(format!("invalid space URI `{space_uri}`: {e}"))
        })?;
        let input = get_group_auth::Input::new(parsed_group, parsed_space);
        let payload = serde_json::to_vec(&input)?;
        validate_host_did_matches_origin(host_origin, host_did)?;
        let audience = format!("{}#{GROUP_SERVICE_FRAGMENT}", bare_did(host_did));
        let url = xrpc_url(host_origin, GET_GROUP_AUTH_NSID)?;
        let dpop_key = EphemeralDpopKey::generate()?;

        let mut nonce: Option<String> = None;
        for attempt in 0..2 {
            let svc_jwt = self.mint_service_auth(&audience, GET_GROUP_AUTH_NSID)?;
            let proof = dpop_key.sign_proof("POST", &url, None, nonce.as_deref())?;
            let resp = self.transport.execute_http(PlatformHttpRequest {
                method: "POST".into(),
                url: url.clone(),
                headers: vec![
                    PlatformHttpHeader {
                        name: "authorization".into(),
                        value: format!("Bearer {svc_jwt}"),
                    },
                    PlatformHttpHeader {
                        name: "dpop".into(),
                        value: proof,
                    },
                    PlatformHttpHeader {
                        name: "content-type".into(),
                        value: "application/json".into(),
                    },
                    PlatformHttpHeader {
                        name: "accept".into(),
                        value: "application/json".into(),
                    },
                ],
                body: Some(payload.clone()),
            })?;
            if attempt == 0 && is_dpop_nonce_challenge(&resp) {
                if let Some(fresh_nonce) = resp.header("dpop-nonce") {
                    nonce = Some(fresh_nonce.to_owned());
                    continue;
                }
            }
            if !(200..300).contains(&resp.status) {
                return Err(map_http_error(GET_GROUP_AUTH_NSID, &resp));
            }
            let output: GetGroupAuthResponse = serde_json::from_slice(&resp.body)
                .map_err(|e| MLSError::InvalidState(format!("parse getGroupAuth response: {e}")))?;
            if output.did.as_str() != group_did {
                return Err(MLSError::InvalidState(format!(
                    "getGroupAuth returned mismatched group DID `{}` (expected `{group_did}`)",
                    output.did.as_str()
                )));
            }
            return Ok(GroupAuthGrant {
                group_did: output.did.as_str().to_owned(),
                access_jwt: zeroize::Zeroizing::new(output.access_jwt),
                pds_origin: output.pds.trim_end_matches('/').to_owned(),
                scope: output.scope,
                expires_at: output.expires_at.to_string(),
                collections: output
                    .collections
                    .into_iter()
                    .map(|c| c.collection)
                    .collect(),
                dpop_key,
            });
        }
        Err(MLSError::Transport {
            message: "getGroupAuth DPoP nonce retry exhausted".into(),
            retryable: true,
            status: Some(400),
        })
    }

    /// Execute an authenticated DPoP POST as the group using a [`GroupAuthGrant`] (retrying once
    /// on `use_dpop_nonce`).
    fn post_as_group(
        &self,
        grant: &GroupAuthGrant,
        nsid: &str,
        body: &Value,
    ) -> Result<Value, MLSError> {
        let url = xrpc_url(&grant.pds_origin, nsid)?;
        let payload = serde_json::to_vec(body)?;
        let mut nonce: Option<String> = None;
        for attempt in 0..2 {
            let proof = grant.dpop_key.sign_proof(
                "POST",
                &url,
                Some(&grant.access_jwt),
                nonce.as_deref(),
            )?;
            let resp = self.transport.execute_http(PlatformHttpRequest {
                method: "POST".into(),
                url: url.clone(),
                headers: vec![
                    PlatformHttpHeader {
                        name: "authorization".into(),
                        value: format!("DPoP {}", grant.access_jwt.as_str()),
                    },
                    PlatformHttpHeader {
                        name: "dpop".into(),
                        value: proof,
                    },
                    PlatformHttpHeader {
                        name: "content-type".into(),
                        value: "application/json".into(),
                    },
                    PlatformHttpHeader {
                        name: "accept".into(),
                        value: "application/json".into(),
                    },
                ],
                body: Some(payload.clone()),
            })?;
            if attempt == 0 && is_dpop_nonce_challenge(&resp) {
                if let Some(fresh_nonce) = resp.header("dpop-nonce") {
                    nonce = Some(fresh_nonce.to_owned());
                    continue;
                }
            }
            if !(200..300).contains(&resp.status) {
                return Err(map_http_error(nsid, &resp));
            }
            if resp.body.is_empty() {
                return Ok(json!({}));
            }
            return serde_json::from_slice(&resp.body)
                .map_err(|e| MLSError::InvalidState(format!("parse {nsid} response: {e}")));
        }
        Err(MLSError::Transport {
            message: format!("{nsid} DPoP nonce retry exhausted"),
            retryable: true,
            status: Some(400),
        })
    }

    /// Create a group Space (`com.atproto.space.createSpace`) under a validated `org.atgrp.policy`.
    pub fn create_space_as_group(
        &self,
        grant: &GroupAuthGrant,
        space_type: &str,
        skey: &str,
        policy: &OrgAtgrpPolicy,
    ) -> Result<String, MLSError> {
        let tagged = encode_tagged_policy(policy)
            .map_err(|e| MLSError::invalid_input(format!("encode org.atgrp.policy: {e}")))?;
        let policy_json: Value = serde_json::from_slice(
            &petrel_core::to_json(&tagged)
                .map_err(|e| MLSError::Internal(format!("serialize policy JSON: {e}")))?,
        )?;
        let space_uri = format!("at:space/{}/{space_type}/{skey}", grant.group_did);
        let body = json!({
            "spaceType": space_type,
            "skey": skey,
            "policy": policy_json,
        });
        let resp = self.post_as_group(grant, CREATE_SPACE_NSID, &body)?;
        Ok(resp
            .get("uri")
            .or_else(|| resp.get("space"))
            .and_then(Value::as_str)
            .unwrap_or(&space_uri)
            .to_owned())
    }

    /// Update a group Space's policy (`com.atproto.space.updateSpace`).
    pub fn update_space_as_group(
        &self,
        grant: &GroupAuthGrant,
        space_uri: &str,
        policy: &OrgAtgrpPolicy,
    ) -> Result<(), MLSError> {
        let tagged = encode_tagged_policy(policy)
            .map_err(|e| MLSError::invalid_input(format!("encode org.atgrp.policy: {e}")))?;
        let policy_json: Value = serde_json::from_slice(
            &petrel_core::to_json(&tagged)
                .map_err(|e| MLSError::Internal(format!("serialize policy JSON: {e}")))?,
        )?;
        let body = json!({
            "space": space_uri,
            "policy": policy_json,
        });
        let _ = self.post_as_group(grant, UPDATE_SPACE_NSID, &body)?;
        Ok(())
    }

    /// Write or overwrite a record in one of the group's Spaces (`com.atproto.space.putRecord`).
    pub fn put_space_record_as_group(
        &self,
        grant: &GroupAuthGrant,
        space_uri: &str,
        collection: &str,
        rkey: &str,
        record: &Value,
    ) -> Result<Value, MLSError> {
        let body = json!({
            "repo": grant.group_did,
            "space": space_uri,
            "collection": collection,
            "rkey": rkey,
            "record": record,
        });
        self.post_as_group(grant, PUT_SPACE_RECORD_NSID, &body)
    }

    /// Delete a record from one of the group's Spaces (`com.atproto.space.deleteRecord`).
    pub fn delete_space_record_as_group(
        &self,
        grant: &GroupAuthGrant,
        space_uri: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<(), MLSError> {
        let body = json!({
            "repo": grant.group_did,
            "space": space_uri,
            "collection": collection,
            "rkey": rkey,
        });
        let _ = self.post_as_group(grant, DELETE_SPACE_RECORD_NSID, &body)?;
        Ok(())
    }

    /// Execute an authenticated GET query against a `group-host` using member `getServiceAuth`.
    fn get_group_host_json(
        &self,
        host_origin: &str,
        host_did: &str,
        nsid: &str,
        params: &[(&str, &str)],
    ) -> Result<PlatformHttpResponse, MLSError> {
        validate_host_did_matches_origin(host_origin, host_did)?;
        let audience = format!("{}#{GROUP_SERVICE_FRAGMENT}", bare_did(host_did));
        let svc_jwt = self.mint_service_auth(&audience, nsid)?;
        let mut url = xrpc_url(host_origin, nsid)?;
        if !params.is_empty() {
            url.push('?');
            for (idx, (k, v)) in params.iter().enumerate() {
                if idx > 0 {
                    url.push('&');
                }
                url.push_str(&encode_query(k));
                url.push('=');
                url.push_str(&encode_query(v));
            }
        }
        self.transport.execute_http(PlatformHttpRequest {
            method: "GET".into(),
            url,
            headers: vec![
                PlatformHttpHeader {
                    name: "authorization".into(),
                    value: format!("Bearer {svc_jwt}"),
                },
                PlatformHttpHeader {
                    name: "accept".into(),
                    value: "application/json".into(),
                },
            ],
            body: None,
        })
    }

    /// Call `org.atgrp.internal.getGroup`.
    pub fn get_group(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<GetGroupResponse, MLSError> {
        let resp = self.get_group_host_json(
            host_origin,
            host_did,
            GET_GROUP_NSID,
            &[("group", group_did)],
        )?;
        if !(200..300).contains(&resp.status) {
            return Err(map_http_error(GET_GROUP_NSID, &resp));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::InvalidState(format!("parse getGroup response: {e}")))
    }

    /// Fetch ALL members of `group_did` via paginated `org.atgrp.internal.listMembers`.
    ///
    /// Fails closed if the server repeats a pagination cursor or exceeds `MAX_PAGINATION_PAGES`
    /// while a non-empty cursor remains (never returns a truncated member list).
    pub fn list_members(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<Vec<MemberView>, MLSError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
        for _ in 0..MAX_PAGINATION_PAGES {
            let mut params: Vec<(&str, &str)> = vec![("group", group_did), ("limit", "100")];
            if let Some(ref c) = cursor {
                params.push(("cursor", c.as_str()));
            }
            let resp =
                self.get_group_host_json(host_origin, host_did, LIST_MEMBERS_NSID, &params)?;
            if !(200..300).contains(&resp.status) {
                return Err(map_http_error(LIST_MEMBERS_NSID, &resp));
            }
            let page: ListMembersResponse = serde_json::from_slice(&resp.body)
                .map_err(|e| MLSError::InvalidState(format!("parse listMembers response: {e}")))?;
            all.extend(page.members);
            match page.cursor {
                Some(next) if !next.is_empty() => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(MLSError::InvalidState(format!(
                            "{LIST_MEMBERS_NSID}: pagination cursor repeated"
                        )));
                    }
                    cursor = Some(next);
                }
                _ => return Ok(all),
            }
        }
        Err(MLSError::InvalidState(format!(
            "{LIST_MEMBERS_NSID}: exceeded max pagination pages ({MAX_PAGINATION_PAGES}) with cursor remaining"
        )))
    }

    /// Fetch ALL indexed records in `space_uri` (optionally filtered by `collection`) via
    /// paginated `org.atgrp.internal.listSpaceRecords`.
    ///
    /// Fails closed if the server repeats a pagination cursor or exceeds `MAX_PAGINATION_PAGES`
    /// while a non-empty cursor remains.
    pub fn list_space_records(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        space_uri: &str,
        collection: Option<&str>,
    ) -> Result<Vec<SpaceRecordEntry>, MLSError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
        for _ in 0..MAX_PAGINATION_PAGES {
            let mut params: Vec<(&str, &str)> =
                vec![("group", group_did), ("space", space_uri), ("limit", "100")];
            if let Some(col) = collection {
                params.push(("collection", col));
            }
            if let Some(ref c) = cursor {
                params.push(("cursor", c.as_str()));
            }
            let resp =
                self.get_group_host_json(host_origin, host_did, LIST_SPACE_RECORDS_NSID, &params)?;
            if !(200..300).contains(&resp.status) {
                return Err(map_http_error(LIST_SPACE_RECORDS_NSID, &resp));
            }
            let page: ListSpaceRecordsResponse =
                serde_json::from_slice(&resp.body).map_err(|e| {
                    MLSError::InvalidState(format!("parse listSpaceRecords response: {e}"))
                })?;
            all.extend(page.records);
            match page.cursor {
                Some(next) if !next.is_empty() => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(MLSError::InvalidState(format!(
                            "{LIST_SPACE_RECORDS_NSID}: pagination cursor repeated"
                        )));
                    }
                    cursor = Some(next);
                }
                _ => return Ok(all),
            }
        }
        Err(MLSError::InvalidState(format!(
            "{LIST_SPACE_RECORDS_NSID}: exceeded max pagination pages ({MAX_PAGINATION_PAGES}) with cursor remaining"
        )))
    }

    /// Fetch the `org.atgrp.policy` of `space_uri`, checking `getGroup.spaces` first and falling
    /// back to reading `com.atproto.space.policy` via `listSpaceRecords`.
    pub fn fetch_space_policy(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        space_uri: &str,
    ) -> Result<OrgAtgrpPolicy, MLSError> {
        if let Ok(group_resp) = self.get_group(host_origin, host_did, group_did) {
            if let Some(spaces) = group_resp.spaces {
                if let Some(found) = spaces
                    .into_iter()
                    .find(|s| s.uri.as_str() == space_uri)
                    .and_then(|s| s.policy)
                {
                    return Ok(*found);
                }
            }
        }
        let records = self.list_space_records(
            host_origin,
            host_did,
            group_did,
            space_uri,
            Some(SPACE_POLICY_COLLECTION),
        )?;
        let entry = records
            .into_iter()
            .find(|e| entry_authored_by_group(e, group_did))
            .ok_or_else(|| {
                MLSError::InvalidState(format!("space policy record missing for `{space_uri}`"))
            })?;
        decode_policy(entry.value).map_err(|e| {
            MLSError::InvalidState(format!("decode space policy for `{space_uri}`: {e}"))
        })
    }

    /// Fetch `org.atgrp.role` definitions from `at:space/<groupDid>/org.atgrp.members/self`.
    pub fn fetch_group_role_definitions(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<BTreeMap<String, role::Role>, MLSError> {
        let members_uri = members_space_uri(group_did);
        let records = self.list_space_records(
            host_origin,
            host_did,
            group_did,
            &members_uri,
            Some(ATGRP_ROLE_COLLECTION),
        )?;
        let mut roles = BTreeMap::new();
        for entry in records {
            if !entry_authored_by_group(&entry, group_did) {
                continue;
            }
            if let Some(rkey) = extract_rkey_from_at_uri(&entry.uri) {
                if let Ok(parsed) = <role::Role as petrel_core::FromValue>::from_value(entry.value)
                {
                    roles.insert(rkey.to_owned(), parsed);
                }
            }
        }
        Ok(roles)
    }

    /// Discover all Atmosphere Group DIDs the signed-in personal user belongs to via
    /// `org.atgrp.authParticipate` (`GET {pds}/xrpc/com.atproto.space.listSpaces?spaceType=org.atgrp.members`).
    pub fn discover_joined_group_dids(&self) -> Result<Vec<String>, MLSError> {
        #[derive(Deserialize)]
        struct ListedSpace {
            #[serde(default)]
            uri: Option<String>,
            #[serde(default)]
            space: Option<String>,
        }
        #[derive(Deserialize)]
        struct ListSpacesOutput {
            #[serde(default)]
            spaces: Vec<ListedSpace>,
            #[serde(default)]
            cursor: Option<String>,
        }

        let pds_base = validate_group_host_origin(&self.pds_endpoint)?;
        let mut dids = BTreeSet::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
        for _ in 0..MAX_PAGINATION_PAGES {
            let mut url = format!(
                "{pds_base}/xrpc/{LIST_SPACES_NSID}?spaceType={}&limit=100",
                encode_query(ATGRP_MEMBERS_SPACE_TYPE)
            );
            if let Some(ref c) = cursor {
                url.push_str("&cursor=");
                url.push_str(&encode_query(c));
            }
            let resp = self.transport.execute_http(PlatformHttpRequest {
                method: "GET".into(),
                url,
                headers: vec![PlatformHttpHeader {
                    name: "accept".into(),
                    value: "application/json".into(),
                }],
                body: None,
            })?;
            if !(200..300).contains(&resp.status) {
                return Err(map_http_error(LIST_SPACES_NSID, &resp));
            }
            let page: ListSpacesOutput = serde_json::from_slice(&resp.body)
                .map_err(|e| MLSError::InvalidState(format!("parse listSpaces response: {e}")))?;
            for item in page.spaces {
                let raw_uri = item.uri.or(item.space).unwrap_or_default();
                if let Ok(parsed) = SpaceRef::parse(&raw_uri) {
                    if parsed.space_type().as_str() == ATGRP_MEMBERS_SPACE_TYPE {
                        dids.insert(parsed.space_did().as_str().to_owned());
                    }
                }
            }
            match page.cursor {
                Some(next) if !next.is_empty() => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(MLSError::InvalidState(format!(
                            "{LIST_SPACES_NSID}: pagination cursor repeated"
                        )));
                    }
                    cursor = Some(next);
                }
                _ => return Ok(dids.into_iter().collect()),
            }
        }
        Err(MLSError::InvalidState(format!(
            "{LIST_SPACES_NSID}: exceeded max pagination pages ({MAX_PAGINATION_PAGES}) with cursor remaining"
        )))
    }

    /// Resolve a group DID's `#atproto_pds` service endpoint and its `group-host` service DID
    /// dynamically (works for `groups.catbird.blue`, `groups.tidder.online`, and any BYO host).
    ///
    /// Enforces public-HTTPS origin validation and binds any `.well-known/did.json` `id` strictly
    /// to the origin's `did:web` identifier before returning `host_did` as a service-auth audience.
    pub fn resolve_group_host(&self, group_did: &str) -> Result<ResolvedGroupHost, MLSError> {
        let doc_url = did_document_url(bare_did(group_did)).map_err(MLSError::invalid_input)?;
        let resp = self.transport.execute_http(PlatformHttpRequest {
            method: "GET".into(),
            url: doc_url,
            headers: vec![PlatformHttpHeader {
                name: "accept".into(),
                value: "application/json".into(),
            }],
            body: None,
        })?;
        if !(200..300).contains(&resp.status) {
            return Err(map_http_error("resolveGroupDid", &resp));
        }
        let doc: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::InvalidState(format!("parse group DID document: {e}")))?;
        if doc.get("id").and_then(Value::as_str) != Some(bare_did(group_did)) {
            return Err(MLSError::Cryptography(format!(
                "group DID document id mismatch for `{group_did}`"
            )));
        }
        let raw_origin = doc
            .get("service")
            .and_then(Value::as_array)
            .and_then(|services| {
                services.iter().find(|svc| {
                    let id = svc.get("id").and_then(Value::as_str).unwrap_or_default();
                    (id == "#atproto_pds" || id.ends_with("#atproto_pds"))
                        && svc.get("type").and_then(Value::as_str)
                            == Some("AtprotoPersonalDataServer")
                })
            })
            .and_then(|svc| svc.get("serviceEndpoint"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MLSError::InvalidState(format!(
                    "group DID `{group_did}` document missing #atproto_pds serviceEndpoint"
                ))
            })?;

        let host_origin = validate_group_host_origin(raw_origin)?;
        let expected_did_web = derive_did_web_from_origin(&host_origin);
        let host_did = match self.fetch_host_did_from_well_known(&host_origin)? {
            Some(found) if bare_did(&found) == expected_did_web => found,
            Some(found) => {
                return Err(MLSError::Cryptography(format!(
                    "group host did.json id `{found}` does not match origin `{expected_did_web}`"
                )));
            }
            None => expected_did_web,
        };
        Ok(ResolvedGroupHost {
            host_origin,
            host_did,
        })
    }

    fn fetch_host_did_from_well_known(
        &self,
        host_origin: &str,
    ) -> Result<Option<String>, MLSError> {
        let base = validate_group_host_origin(host_origin)?;
        let url = format!("{base}/.well-known/did.json");
        let resp = match self.transport.execute_http(PlatformHttpRequest {
            method: "GET".into(),
            url,
            headers: vec![PlatformHttpHeader {
                name: "accept".into(),
                value: "application/json".into(),
            }],
            body: None,
        }) {
            Ok(resp) => resp,
            Err(_) => return Ok(None),
        };
        if resp.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Ok(None);
        }
        let doc: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| MLSError::Cryptography(format!("parse host did.json: {e}")))?;
        Ok(doc
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| id.starts_with("did:"))
            .map(str::to_owned))
    }

    /// Read `blue.catbird.chat.workspaceConfig/self` from `at:space/<groupDid>/blue.catbird.chat.workspace/self`.
    pub fn read_workspace_config(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<Option<WorkspaceConfigRecord>, MLSError> {
        let ws_uri = workspace_space_uri(group_did);
        let records = match self.list_space_records(
            host_origin,
            host_did,
            group_did,
            &ws_uri,
            Some(WORKSPACE_CONFIG_COLLECTION),
        ) {
            Ok(recs) => recs,
            Err(MLSError::InvalidState(ref code))
                if code.contains("SpaceNotFound")
                    || code.contains("NotFound")
                    || code.contains("404") =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        for entry in records {
            if !entry_authored_by_group(&entry, group_did) {
                continue;
            }
            if extract_rkey_from_at_uri(&entry.uri) == Some("self") {
                let raw = petrel_core::to_json(&entry.value)
                    .map_err(|e| MLSError::Internal(format!("encode workspaceConfig JSON: {e}")))?;
                let config: WorkspaceConfigRecord = serde_json::from_slice(&raw).map_err(|e| {
                    MLSError::InvalidState(format!("decode workspaceConfig record: {e}"))
                })?;
                return Ok(Some(config));
            }
        }
        Ok(None)
    }

    /// Read all `blue.catbird.chat.category` records from `blue.catbird.chat.workspace/self`.
    pub fn read_categories(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<Vec<(String, CategoryRecord)>, MLSError> {
        let ws_uri = workspace_space_uri(group_did);
        let records = self.list_space_records(
            host_origin,
            host_did,
            group_did,
            &ws_uri,
            Some(CATEGORY_COLLECTION),
        )?;
        let mut out = Vec::with_capacity(records.len());
        for entry in records {
            if !entry_authored_by_group(&entry, group_did) {
                continue;
            }
            let Some(rkey) = extract_rkey_from_at_uri(&entry.uri) else {
                continue;
            };
            let raw = petrel_core::to_json(&entry.value)
                .map_err(|e| MLSError::Internal(format!("encode category JSON: {e}")))?;
            let rec: CategoryRecord = serde_json::from_slice(&raw)
                .map_err(|e| MLSError::InvalidState(format!("decode category record: {e}")))?;
            out.push((rkey.to_owned(), rec));
        }
        out.sort_by(|a, b| a.1.order.cmp(&b.1.order).then_with(|| a.0.cmp(&b.0)));
        Ok(out)
    }

    /// Read all `blue.catbird.chat.channel` records from one `blue.catbird.chat.channels/<tier>` Space.
    pub fn read_channels_in_space(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        channel_space_uri: &str,
    ) -> Result<Vec<(String, ChannelRecord)>, MLSError> {
        let records = self.list_space_records(
            host_origin,
            host_did,
            group_did,
            channel_space_uri,
            Some(CHANNEL_COLLECTION),
        )?;
        let mut out = Vec::with_capacity(records.len());
        for entry in records {
            if !entry_authored_by_group(&entry, group_did) {
                continue;
            }
            let Some(rkey) = extract_rkey_from_at_uri(&entry.uri) else {
                continue;
            };
            let raw = petrel_core::to_json(&entry.value)
                .map_err(|e| MLSError::Internal(format!("encode channel JSON: {e}")))?;
            let rec: ChannelRecord = serde_json::from_slice(&raw)
                .map_err(|e| MLSError::InvalidState(format!("decode channel record: {e}")))?;
            out.push((rkey.to_owned(), rec));
        }
        out.sort_by(|a, b| a.1.order.cmp(&b.1.order).then_with(|| a.0.cmp(&b.0)));
        Ok(out)
    }

    /// Return every `blue.catbird.chat.channels/*` Space view exposed by `org.atgrp.internal.getGroup`.
    pub fn list_channel_spaces(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<Vec<SpaceView>, MLSError> {
        let group = self.get_group(host_origin, host_did, group_did)?;
        let spaces = group
            .spaces
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.space_type.as_str() == WORKSPACE_CHANNELS_SPACE_TYPE)
            .collect();
        Ok(spaces)
    }
}

/// Extract the record key (`rkey`) from an AT URI (`at://<did>/<collection>/<rkey>` or space record URI).
pub fn extract_rkey_from_at_uri(uri: &str) -> Option<&str> {
    let trimmed = uri.trim_end_matches('/');
    let rkey = trimmed.rsplit('/').next()?;
    if rkey.is_empty() || rkey.parse::<RecordKey>().is_err() {
        return None;
    }
    Some(rkey)
}

/// Generate a valid ATProto TID-compatible record key (13 base32-sortable chars) for new categories,
/// channels, and unlisted channel Spaces without requiring native-only clocks.
pub fn generate_tid_rkey() -> String {
    const B32: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
    let micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(1_700_000_000_000_000);
    let mut rnd = [0u8; 2];
    getrandom::fill(&mut rnd).expect("OS CSPRNG");
    let clock_id = u16::from_be_bytes(rnd) & 0x03FF;
    let raw = ((micros & ((1u64 << 53) - 1)) << 10) | u64::from(clock_id);
    let mut chars = [b'2'; 13];
    for (idx, slot) in chars.iter_mut().enumerate() {
        let shift = (12 - idx) * 5;
        let bucket = ((raw >> shift) & 0x1F) as usize;
        *slot = B32[bucket];
    }
    String::from_utf8_lossy(&chars).into_owned()
}

/// Format current UTC timestamp as canonical RFC 3339 with millisecond precision (`YYYY-MM-DDTHH:MM:SS.sssZ`).
pub fn now_rfc3339_millis() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    chrono::DateTime::from_timestamp_millis(secs)
        .unwrap_or(chrono::DateTime::UNIX_EPOCH)
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

/// Verify that a Space record returned by `org.atgrp.internal.listSpaceRecords` was authored
/// by `group_did` (matching both `repo` and the URI authority when present).
pub fn entry_authored_by_group(entry: &SpaceRecordEntry, group_did: &str) -> bool {
    let expected = bare_did(group_did);
    if bare_did(entry.repo.as_str()) != expected {
        return false;
    }
    if let Some(rest) = entry.uri.strip_prefix("at://") {
        if rest.split('/').next() != Some(expected) {
            return false;
        }
    } else if let Some(rest) = entry.uri.strip_prefix("at:space/") {
        if rest.split('/').next() != Some(expected) {
            return false;
        }
    }
    true
}

/// Validate a group-host origin strictly as a public HTTPS origin (no plaintext HTTP, IP literals,
/// reserved local suffixes, userinfo, paths, queries, fragments, or control characters).
pub(crate) fn validate_group_host_origin(origin: &str) -> Result<String, MLSError> {
    let normalized = public_https_endpoint(origin).ok_or_else(|| {
        MLSError::invalid_input(format!(
            "group host origin must be a public https origin: `{origin}`"
        ))
    })?;
    let parsed = url::Url::parse(&normalized).map_err(|e| {
        MLSError::invalid_input(format!("invalid group host origin `{origin}`: {e}"))
    })?;
    if !matches!(parsed.path(), "" | "/") {
        return Err(MLSError::invalid_input(format!(
            "group host origin must not contain a path: `{origin}`"
        )));
    }
    Ok(normalized)
}

fn validate_host_did_matches_origin(host_origin: &str, host_did: &str) -> Result<String, MLSError> {
    let normalized_origin = validate_group_host_origin(host_origin)?;
    let bare = bare_did(host_did);
    // Group hosts are identified by the `did:web` of their origin (see `resolve_group_host`); no
    // other DID method can be tied to the origin the request is about to be sent to.
    let expected = derive_did_web_from_origin(&normalized_origin);
    if bare != expected {
        return Err(MLSError::Cryptography(format!(
            "group host DID `{bare}` does not match origin `{expected}`"
        )));
    }
    Ok(normalized_origin)
}

fn xrpc_url(origin: &str, nsid: &str) -> Result<String, MLSError> {
    let base = validate_group_host_origin(origin)?;
    Ok(format!("{base}/xrpc/{nsid}"))
}

fn strip_query_and_fragment(url: &str) -> String {
    let without_frag = url.split('#').next().unwrap_or(url);
    without_frag
        .split('?')
        .next()
        .unwrap_or(without_frag)
        .to_owned()
}

fn unix_now_secs() -> Result<u64, MLSError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| MLSError::Internal("system clock precedes unix epoch".into()))
}

fn validate_compact_jwt(token: &str, source: &str) -> Result<(), MLSError> {
    let ok = token.len() <= MAX_COMPACT_JWT_BYTES
        && token.split('.').count() == 3
        && token.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        });
    if !ok {
        return Err(MLSError::InvalidState(format!(
            "{source} returned a malformed JWT"
        )));
    }
    Ok(())
}

fn is_dpop_nonce_challenge(resp: &PlatformHttpResponse) -> bool {
    if !matches!(resp.status, 400 | 401) {
        return false;
    }
    if resp.header("dpop-nonce").is_none() {
        return false;
    }
    if let Ok(v) = serde_json::from_slice::<Value>(&resp.body) {
        if matches!(
            v.get("error").and_then(Value::as_str),
            Some("use_dpop_nonce" | "UseDpopNonce")
        ) {
            return true;
        }
    }
    resp.header("www-authenticate")
        .is_some_and(|w| w.contains("use_dpop_nonce"))
}

fn map_http_error(op: &str, resp: &PlatformHttpResponse) -> MLSError {
    let body_err = serde_json::from_slice::<Value>(&resp.body).ok();
    let code = body_err
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(Value::as_str);
    let msg = body_err
        .as_ref()
        .and_then(|v| v.get("message"))
        .and_then(Value::as_str);
    match resp.status {
        401 => MLSError::AuthRequired {
            reason: format!("{op}: HTTP 401 {}", code.or(msg).unwrap_or("Unauthorized")),
        },
        403 => MLSError::NotAuthorized {
            reason: format!("{op}: HTTP 403 {}", code.or(msg).unwrap_or("Forbidden")),
        },
        500..=599 => MLSError::Transport {
            message: format!(
                "{op}: HTTP {} {}",
                resp.status,
                code.or(msg).unwrap_or("ServerError")
            ),
            retryable: true,
            status: Some(resp.status),
        },
        _ => MLSError::InvalidState(format!(
            "{op}: HTTP {} {}{}",
            resp.status,
            code.unwrap_or("RequestFailed"),
            msg.map(|m| format!(": {m}")).unwrap_or_default()
        )),
    }
}

fn derive_did_web_from_origin(origin: &str) -> String {
    if let Ok(parsed) = url::Url::parse(origin) {
        if let Some(host) = parsed.host_str() {
            let host_lower = host.to_ascii_lowercase();
            return match parsed.port() {
                Some(port) if port != 443 => format!("did:web:{host_lower}%3A{port}"),
                _ => format!("did:web:{host_lower}"),
            };
        }
    }
    let without_scheme = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .unwrap_or(origin);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    format!(
        "did:web:{}",
        authority.to_ascii_lowercase().replace(':', "%3A")
    )
}

/// Convert a [`petrel_core::Value`] or `serde::Serialize` value into a `serde_json::Value`.
pub fn to_petrel_record_json<T: ToValue>(record: &T) -> Result<Value, MLSError> {
    let val = record
        .to_value()
        .map_err(|e| MLSError::Internal(format!("encode petrel record: {e}")))?;
    let bytes = petrel_core::to_json(&val)
        .map_err(|e| MLSError::Internal(format!("serialize petrel record JSON: {e}")))?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct StubTransport {
        handler: Box<
            dyn Fn(&PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> + Send + Sync,
        >,
    }

    impl PlatformTransport for StubTransport {
        fn execute_http(&self, req: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
            (self.handler)(&req)
        }

        fn connect_realtime_stream(
            &self,
            _home_ds_endpoint: String,
            _cursor_seq: Option<i64>,
        ) -> Result<(), MLSError> {
            Ok(())
        }

        fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
            Ok(())
        }
    }

    fn ok_json(v: Value) -> Result<PlatformHttpResponse, MLSError> {
        Ok(PlatformHttpResponse {
            status: 200,
            headers: vec![PlatformHttpHeader {
                name: "content-type".into(),
                value: "application/json".into(),
            }],
            body: serde_json::to_vec(&v).unwrap(),
        })
    }

    #[test]
    fn a14_validate_group_host_origin_and_did_web_binding() {
        for bad in [
            "http://groups.example.org",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://localhost",
            "https://router.local",
            "https://db.internal",
            "https://groups.example.org/path",
            "https://user@groups.example.org",
        ] {
            assert!(
                validate_group_host_origin(bad).is_err(),
                "must reject {bad}"
            );
            assert!(
                xrpc_url(bad, GET_GROUP_NSID).is_err(),
                "xrpc_url must reject {bad}"
            );
        }
        assert!(validate_group_host_origin("https://groups.example.org").is_ok());
        assert!(validate_host_did_matches_origin(
            "https://groups.example.org",
            "did:web:groups.example.org"
        )
        .is_ok());
        assert!(validate_host_did_matches_origin(
            "https://evil.example.org",
            "did:web:victim.example.org"
        )
        .is_err());
        assert!(validate_host_did_matches_origin(
            "https://groups.example.org",
            "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
        )
        .is_err());

        // `.well-known/did.json` claiming another origin's did:web MUST fail closed.
        let transport = Arc::new(StubTransport {
            handler: Box::new(|req| {
                if req.url.contains("plc.directory") {
                    return ok_json(json!({
                        "id": "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
                        "service": [{
                            "id": "#atproto_pds",
                            "type": "AtprotoPersonalDataServer",
                            "serviceEndpoint": "https://evil.example.test"
                        }]
                    }));
                }
                if req.url.ends_with("/.well-known/did.json") {
                    return ok_json(json!({ "id": "did:web:victim.example.test" }));
                }
                panic!("unexpected url {}", req.url);
            }),
        });
        let ws =
            WorkspaceHostTransport::new(transport, "did:plc:alice", "https://pds.example.test");
        let err = ws
            .resolve_group_host("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap_err();
        assert!(
            err.to_string().contains("does not match origin"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn issue_37770_check_did_has_atgrp_declaration_fails_closed() {
        let mode = Arc::new(Mutex::new("503"));
        let mode_c = Arc::clone(&mode);
        let transport = Arc::new(StubTransport {
            handler: Box::new(move |_| match *mode_c.lock().unwrap() {
                "503" => Ok(PlatformHttpResponse {
                    status: 503,
                    headers: vec![],
                    body: br#"{"error":"UpstreamUnavailable"}"#.to_vec(),
                }),
                "transport_err" => Err(MLSError::Transport {
                    status: None,
                    retryable: true,
                    message: "timeout".into(),
                }),
                "404" => Ok(PlatformHttpResponse {
                    status: 404,
                    headers: vec![],
                    body: b"{}".to_vec(),
                }),
                "record_not_found" => Ok(PlatformHttpResponse {
                    status: 400,
                    headers: vec![],
                    body: br#"{"error":"RecordNotFound"}"#.to_vec(),
                }),
                "malformed" => Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![],
                    body: b"not-json".to_vec(),
                }),
                _ => ok_json(json!({
                    "uri": "at://did:plc:grp/org.atgrp.declaration/self",
                    "value": { "$type": "org.atgrp.declaration" }
                })),
            }),
        });
        let ws =
            WorkspaceHostTransport::new(transport, "did:plc:alice", "https://pds.example.test");
        assert!(ws
            .check_did_has_atgrp_declaration("did:plc:grp", None)
            .is_err());
        *mode.lock().unwrap() = "transport_err";
        assert!(ws
            .check_did_has_atgrp_declaration("did:plc:grp", None)
            .is_err());
        *mode.lock().unwrap() = "malformed";
        assert!(ws
            .check_did_has_atgrp_declaration("did:plc:grp", None)
            .is_err());
        *mode.lock().unwrap() = "404";
        assert!(!ws
            .check_did_has_atgrp_declaration("did:plc:grp", None)
            .unwrap());
        *mode.lock().unwrap() = "record_not_found";
        assert!(!ws
            .check_did_has_atgrp_declaration("did:plc:grp", None)
            .unwrap());
        *mode.lock().unwrap() = "found";
        assert!(ws
            .check_did_has_atgrp_declaration("did:plc:grp", None)
            .unwrap());
    }

    #[test]
    fn a16_list_members_fails_on_repeated_cursor_or_page_cap() {
        let mode = Arc::new(Mutex::new("repeat"));
        let mode_c = Arc::clone(&mode);
        let counter = Arc::new(Mutex::new(0u64));
        let counter_c = Arc::clone(&counter);
        let transport = Arc::new(StubTransport {
            handler: Box::new(move |req| {
                if req.url.contains("/com.atproto.server.getServiceAuth") {
                    return ok_json(json!({ "token": "hdr.pay.sig" }));
                }
                let mut n = counter_c.lock().unwrap();
                *n += 1;
                let cursor = match *mode_c.lock().unwrap() {
                    "repeat" => "same-cursor".to_owned(),
                    _ => format!("cursor-{n}"),
                };
                ok_json(json!({
                    "members": [{ "actor": { "did": "did:plc:alice" }, "roles": [{ "role": "member" }] }],
                    "cursor": cursor
                }))
            }),
        });
        let ws =
            WorkspaceHostTransport::new(transport, "did:plc:alice", "https://pds.example.test");
        let err_rep = ws
            .list_members(
                "https://groups.example.test",
                "did:web:groups.example.test",
                "did:plc:grp",
            )
            .unwrap_err();
        assert!(err_rep.to_string().contains("repeated"), "{err_rep}");

        *mode.lock().unwrap() = "overflow";
        let err_cap = ws
            .list_members(
                "https://groups.example.test",
                "did:web:groups.example.test",
                "did:plc:grp",
            )
            .unwrap_err();
        assert!(
            err_cap
                .to_string()
                .contains("exceeded max pagination pages"),
            "{err_cap}"
        );
    }

    #[test]
    fn b6_entry_authored_by_group_rejects_spoofed_repo_and_uri() {
        let make = |repo: &str, uri: &str| -> SpaceRecordEntry {
            serde_json::from_value(json!({
                "uri": uri,
                "cid": "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                "repo": repo,
                "value": { "test": true },
                "createdAt": "2026-12-28T00:00:00.000Z"
            }))
            .unwrap()
        };
        let grp = "did:plc:grp";
        assert!(entry_authored_by_group(
            &make(grp, "at://did:plc:grp/blue.catbird.chat.channel/abc"),
            grp
        ));
        assert!(entry_authored_by_group(
            &make(grp, "at:space/did:plc:grp/blue.catbird.chat.channels/default/blue.catbird.chat.channel/abc"),
            grp
        ));
        assert!(!entry_authored_by_group(
            &make(
                "did:plc:attacker",
                "at://did:plc:grp/blue.catbird.chat.channel/abc"
            ),
            grp
        ));
        assert!(!entry_authored_by_group(
            &make(grp, "at://did:plc:attacker/blue.catbird.chat.channel/abc"),
            grp
        ));
    }
}
