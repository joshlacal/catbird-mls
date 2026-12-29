//! Wave 4 `OD-1C` Server-Side Delegation-Token Client Engine (`Spec §4.1`, `§5.2–§5.5`, `§10`,
//! `§11 Phase 4`, `2026-12-25-od1c-delegation-token-finding.md`).
//!
//! Pure, `#![forbid(unsafe_code)]`, `wasm32`-compatible OD-1C protocol helpers, DTOs,
//! delegation-token claim validation, static `inviteSecret` stripping, stale-allow outage signal
//! parsing, and multi-process App-Group SQLCipher lease/refresh slot coordination logic.

#![forbid(unsafe_code)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use petrel_core::{Did, SpaceRef};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::client::did_url::bare_did;
use crate::client::traits::{PlatformHttpHeader, PlatformHttpResponse};
use crate::error::MLSError;
use crate::metadata::{
    validate_workspace_binding, WorkspaceBinding, WORKSPACE_CHANNELS_SPACE_TYPE,
};
use crate::orchestrator::canonical_transport::retry_after_secs;
use crate::workspaces::spaces::{ChannelJoinAccessRecord, ChannelRecord};

/// HTTP response header emitted by `mls-ds` when Wave 4 Policy B bounded stale-allow admits a
/// `channel` `sendMessage` while the workspace `group-host` is temporarily unreachable (`5xx`/timeout).
pub const WORKSPACE_HOST_STALE_ALLOW_HEADER: &str = "x-catbird-workspace-host-stale-allow";

/// JSON response field emitted by `mls-ds` on `blue.catbird.chat.sendMessage` alongside
/// [`WORKSPACE_HOST_STALE_ALLOW_HEADER`].
pub const WORKSPACE_HOST_STALE_ALLOW_FIELD: &str = "workspaceHostStaleAllow";

/// Per-request non-deduplication header attached to every `com.atproto.space.getDelegationToken`
/// GET so host HTTP clients / coalescers NEVER deduplicate single-use delegation tokens across
/// concurrent or retried calls.
pub const OD1C_NO_DEDUP_HEADER: &str = "x-catbird-no-dedup";

/// Proactive local positive lease hint duration per `(memberDid, channelSpaceUri)`: ~4.5 minutes
/// (270 seconds), comfortably inside `mls-ds`'s 4–6 minute jittered positive cache.
pub const OD1C_PROACTIVE_LEASE_TTL_MS: i64 = 270_000;

/// Policy B bounded stale-allow grace duration (15 minutes = 900 seconds, matching `mls-ds`).
pub const OD1C_STALE_ALLOW_GRACE_MS: i64 = 900_000;

/// Default multi-process OAuth/delegation refresh slot TTL (15 seconds) so an iOS Share Extension
/// and main app coordinate cleanly over shared App Group SQLCipher without racing refresh tokens.
pub const OD1C_REFRESH_SLOT_LEASE_MS: i64 = 15_000;

/// Signing domain for admin-only `setWorkspaceBinding` (`blue.catbird.chat.submitTransition`).
pub const SET_WORKSPACE_BINDING_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-SET-WORKSPACE-BINDING\0";

/// `$type` for `#setWorkspaceBindingBody`.
pub const SET_WORKSPACE_BINDING_BODY_TYPE: &str = "blue.catbird.chat.defs#setWorkspaceBindingBody";

/// `$type` for `#signedSetWorkspaceBinding`.
pub const SIGNED_SET_WORKSPACE_BINDING_TYPE: &str =
    "blue.catbird.chat.defs#signedSetWorkspaceBinding";

/// Default user-facing non-blocking outage banner copy surfaced during Policy B stale-allow.
pub const CHANNEL_AUTH_OUTAGE_BANNER_DEFAULT_MESSAGE: &str =
    "Workspace host is temporarily unreachable. Messages continue sending during a 15-minute grace window; new channel joins are paused until the host recovers.";

/// Clear user-facing explanation when a legacy third-party PDS lacks ATProto Spaces delegation support.
pub const SPACES_UNSUPPORTED_BY_PDS_MESSAGE: &str =
    "Your Personal Data Server does not support ATProto Spaces delegation tokens (com.atproto.space.getDelegationToken), which are required for verified Atmosphere Group workspace channels.";

/// `account_meta` key storing whether global OD-1C delegation-token enforcement is enabled on this client.
pub const OD1C_GLOBAL_ENABLED_META_KEY: &str = "workspaces_od1c_enabled";

/// `account_meta` key prefix storing per-channel OD-1C enforcement state (`channel_od1c_enabled:{cid}`).
pub fn channel_od1c_enabled_meta_key(conversation_id: &str) -> String {
    format!("channel_od1c_enabled:{conversation_id}")
}

/// `account_meta` key prefix storing a channel's registered server-side `WorkspaceBinding`
/// (`channel_workspace_binding:{cid}`).
pub fn channel_workspace_binding_meta_key(conversation_id: &str) -> String {
    format!("channel_workspace_binding:{conversation_id}")
}

// ═══════════════════════════════════════════════════════════════════════════
// Typed UniFFI + WASM + Serde DTOs
// ═══════════════════════════════════════════════════════════════════════════

/// Non-blocking workspace-host outage banner state exposed via UniFFI & WASM (`Task W4-2`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelAuthOutageState {
    /// `true` iff `mls-ds` recently authorized sends for this channel's Space under Policy B
    /// bounded stale-allow and the grace window has not yet expired.
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_space_uri: Option<String>,
    /// Unix timestamp in milliseconds when the 15-minute Policy B stale-allow grace window expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_grace_expires_at: Option<i64>,
    /// Remaining `Retry-After` backoff seconds if a `429 RateLimitExceeded` / `RateLimited`
    /// refusal is currently active (never sets `active = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Persisted SQLCipher row in `channel_delegation_leases` keyed by `(member_did, channel_space_uri)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct ChannelDelegationLeaseRecord {
    pub member_did: String,
    pub channel_space_uri: String,
    pub group_did: String,
    pub last_verified_at_ms: i64,
    pub lease_expires_at_ms: i64,
    pub stale_allow_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_grace_expires_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_until_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outage_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_holder_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_slot_expires_at_ms: Option<i64>,
    pub updated_at_ms: i64,
}

/// Atomic multi-process refresh-slot acquisition result (App Group SQLCipher coordination).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct DelegationRefreshSlotAcquisition {
    /// `true` iff this caller (`holder_id`) now owns the exclusive cold-cache refresh slot.
    pub acquired: bool,
    /// Current owner of the refresh slot (either this caller or the contending process).
    pub holder_id: String,
    /// Unix timestamp in milliseconds when the active refresh slot expires.
    pub slot_expires_at_ms: i64,
    /// `true` when another process already populated a warm proactive lease (`lease_expires_at_ms > now_ms`),
    /// so the caller can proceed immediately without minting a delegation token or refreshing OAuth.
    pub existing_lease_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at_ms: Option<i64>,
    /// Remaining `429 Retry-After` backoff in milliseconds if rate-limited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<i64>,
}

/// Typed classification of OD-1C channel auth / delegation HTTP errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
pub enum ChannelDelegationErrorKind {
    ChannelAuthorizationRequired,
    DelegationTokenRejected,
    ChannelAccessDenied,
    PublicReadSpaceForbidden,
    RateLimitExceeded { retry_after_seconds: u64 },
    SpacesUnsupportedByPds,
}

/// Input for OD-1C linkless channel admission or `approvalRequired` knock (`Spec §5.2`, `§11 Phase 4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct JoinChannelOd1cInput {
    pub group_did: String,
    pub host_origin: String,
    pub host_did: String,
    pub channel_space_uri: String,
    pub channel_rkey: String,
    pub conversation_id: String,
    pub sequencer_did: String,
    /// When `true`, submits an `approvalRequired` knock keyed by `(conversationId, requesterDid)`
    /// without requiring any `inviteLinkId` or `inviteSecret`.
    pub approval_required: bool,
}

/// Result returned by admin-signed `setWorkspaceBinding`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
#[serde(rename_all = "camelCase")]
pub struct SetWorkspaceBindingResult {
    pub conversation_id: String,
    pub seq: i64,
    pub state_version: i64,
    pub binding: WorkspaceBinding,
}

// ═══════════════════════════════════════════════════════════════════════════
// Pure Protocol Helpers (WASM32 + Native)
// ═══════════════════════════════════════════════════════════════════════════

/// Canonical delegation token audience `"{groupDid}#atproto_pds"` (`atproto` 0.9.0 `space_host_aud`).
pub fn delegation_token_audience(group_did: &str) -> Result<String, MLSError> {
    let bare = bare_did(group_did.trim());
    Did::parse(bare)
        .map_err(|e| MLSError::invalid_input(format!("invalid groupDid `{group_did}`: {e}")))?;
    Ok(format!("{bare}#atproto_pds"))
}

/// Parse and extract the canonical `<groupDid>` authority from a channel Space URI
/// `at:space/<groupDid>/blue.catbird.chat.channels/<skey>`.
pub fn channel_space_group_did(channel_space_uri: &str) -> Result<String, MLSError> {
    let trimmed = channel_space_uri.trim();
    if trimmed.contains('#') {
        return Err(MLSError::invalid_input(
            "channelSpaceUri must not contain a fragment",
        ));
    }
    let parsed = SpaceRef::parse(trimmed).map_err(|e| {
        MLSError::invalid_input(format!(
            "invalid channelSpaceUri `{channel_space_uri}`: {e}"
        ))
    })?;
    if parsed.space_type().as_str() != WORKSPACE_CHANNELS_SPACE_TYPE {
        return Err(MLSError::invalid_input(format!(
            "channelSpaceUri space type `{}` must be `{WORKSPACE_CHANNELS_SPACE_TYPE}`",
            parsed.space_type().as_str()
        )));
    }
    if parsed.skey().as_str().is_empty() {
        return Err(MLSError::invalid_input(
            "channelSpaceUri space key must not be empty",
        ));
    }
    Ok(parsed.space_did().as_str().to_owned())
}

/// Return `true` **ONLY** when a legacy third-party PDS indicates it does not implement
/// `com.atproto.space.getDelegationToken` (HTTP 404 or XRPC error `MethodNotFound` /
/// `XRPCNotSupported`).
///
/// Crucially returns `false` on `400 InvalidRequest` (which modern `bsky.social` PDSes return
/// when Spaces IS supported), `401`, `403`, `429`, and `5xx` server errors.
pub fn is_legacy_pds_spaces_unsupported(status: u16, body: &[u8]) -> bool {
    if status == 404 {
        return true;
    }
    if let Ok(parsed) = serde_json::from_slice::<Value>(body) {
        if let Some(code) = parsed.get("error").and_then(Value::as_str) {
            if code.eq_ignore_ascii_case("MethodNotFound")
                || code.eq_ignore_ascii_case("XRPCNotSupported")
            {
                return true;
            }
        }
    }
    false
}

/// Inspect HTTP response headers and optional JSON body on `sendMessage` to detect `mls-ds-od1c`'s
/// Policy B stale-allow outage signal (`X-Catbird-Workspace-Host-Stale-Allow: true` header and/or
/// `"workspaceHostStaleAllow": true` JSON field).
pub fn parse_stale_allow_signal(headers: &[PlatformHttpHeader], body: Option<&Value>) -> bool {
    let header_hit = headers.iter().any(|h| {
        h.name
            .eq_ignore_ascii_case(WORKSPACE_HOST_STALE_ALLOW_HEADER)
            && matches!(h.value.trim().to_ascii_lowercase().as_str(), "true" | "1")
    });
    if header_hit {
        return true;
    }
    body.and_then(|v| v.get(WORKSPACE_HOST_STALE_ALLOW_FIELD))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Classify an HTTP error response from `mls-ds` into an OD-1C [`ChannelDelegationErrorKind`]
/// when applicable.
pub fn classify_od1c_wire_error(resp: &PlatformHttpResponse) -> Option<ChannelDelegationErrorKind> {
    let parsed_code = serde_json::from_slice::<Value>(&resp.body)
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned));

    if resp.status == 429
        || matches!(
            parsed_code.as_deref(),
            Some("RateLimited" | "RateLimitExceeded")
        )
    {
        let retry_after = retry_after_secs(resp.header("retry-after"))
            .unwrap_or(1)
            .max(1);
        return Some(ChannelDelegationErrorKind::RateLimitExceeded {
            retry_after_seconds: retry_after,
        });
    }

    match parsed_code.as_deref() {
        Some("ChannelAuthorizationRequired") => {
            Some(ChannelDelegationErrorKind::ChannelAuthorizationRequired)
        }
        Some("DelegationTokenRejected") => {
            Some(ChannelDelegationErrorKind::DelegationTokenRejected)
        }
        Some("ChannelAccessDenied") => Some(ChannelDelegationErrorKind::ChannelAccessDenied),
        Some("PublicReadSpaceForbidden") => {
            Some(ChannelDelegationErrorKind::PublicReadSpaceForbidden)
        }
        _ => None,
    }
}

/// Map a [`ChannelDelegationErrorKind`] to its typed [`MLSError`] variant.
pub fn od1c_error_to_mls_error(
    kind: ChannelDelegationErrorKind,
    channel_space_uri: &str,
    pds_endpoint: Option<&str>,
    detail: Option<&str>,
) -> MLSError {
    match kind {
        ChannelDelegationErrorKind::ChannelAuthorizationRequired => {
            MLSError::ChannelAuthorizationRequired {
                channel_space_uri: channel_space_uri.to_owned(),
                reason: detail.unwrap_or("ChannelAuthorizationRequired").to_owned(),
            }
        }
        ChannelDelegationErrorKind::DelegationTokenRejected => MLSError::DelegationTokenRejected {
            channel_space_uri: channel_space_uri.to_owned(),
            reason: detail.unwrap_or("DelegationTokenRejected").to_owned(),
        },
        ChannelDelegationErrorKind::ChannelAccessDenied => MLSError::ChannelAccessDenied {
            channel_space_uri: channel_space_uri.to_owned(),
            reason: detail.unwrap_or("ChannelAccessDenied").to_owned(),
        },
        ChannelDelegationErrorKind::PublicReadSpaceForbidden => {
            MLSError::PublicReadSpaceForbidden {
                channel_space_uri: channel_space_uri.to_owned(),
                reason: detail
                    .unwrap_or("Channel Space has publicRead: true and cannot be bound under OD-1C")
                    .to_owned(),
            }
        }
        ChannelDelegationErrorKind::RateLimitExceeded {
            retry_after_seconds,
        } => MLSError::ChannelAuthRateLimited {
            channel_space_uri: channel_space_uri.to_owned(),
            retry_after_seconds: retry_after_seconds.max(1),
            reason: detail.unwrap_or("RateLimitExceeded").to_owned(),
        },
        ChannelDelegationErrorKind::SpacesUnsupportedByPds => MLSError::SpacesUnsupportedByPds {
            pds_endpoint: pds_endpoint.unwrap_or_default().to_owned(),
            reason: detail
                .unwrap_or(SPACES_UNSUPPORTED_BY_PDS_MESSAGE)
                .to_owned(),
        },
    }
}

/// Locally validate the structural header and claims of a minted `atproto-space-delegation+jwt`
/// before forwarding it to `mls-ds` (`2026-12-25-od1c-delegation-token-finding.md` §1.2, §6 #1).
///
/// Verifies:
/// - 3 non-empty base64url segments, `<= 16 KiB`
/// - `header.typ == "atproto-space-delegation+jwt"`
/// - `header.kid == "#atproto"`
/// - `claims.iss == expected_member_did`
/// - `claims.sub == expected_space_uri`
/// - `claims.aud == expected_aud` (`"{groupDid}#atproto_pds"`)
/// - `claims.jti` is a non-empty string
///
/// Returns the verified `jti` on success.
pub fn validate_delegation_jwt_claims(
    token: &str,
    expected_member_did: &str,
    expected_space_uri: &str,
    expected_aud: &str,
) -> Result<String, MLSError> {
    if token.len() > 16 * 1024 {
        return Err(MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: "delegation token exceeds maximum JWT size".into(),
        });
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: "delegation token is not a compact 3-part JWS".into(),
        });
    }
    let header_bytes =
        URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|e| MLSError::DelegationTokenRejected {
                channel_space_uri: expected_space_uri.to_owned(),
                reason: format!("invalid delegation JWT header base64url: {e}"),
            })?;
    let payload_bytes =
        URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|e| MLSError::DelegationTokenRejected {
                channel_space_uri: expected_space_uri.to_owned(),
                reason: format!("invalid delegation JWT payload base64url: {e}"),
            })?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|e| MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: format!("invalid delegation JWT header JSON: {e}"),
        })?;
    let claims: Value =
        serde_json::from_slice(&payload_bytes).map_err(|e| MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: format!("invalid delegation JWT payload JSON: {e}"),
        })?;

    if !matches!(
        header.get("alg").and_then(Value::as_str),
        Some("ES256" | "ES256K")
    ) {
        return Err(MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: "delegation JWT header.alg must be ES256 or ES256K".into(),
        });
    }
    if header.get("typ").and_then(Value::as_str) != Some("atproto-space-delegation+jwt") {
        return Err(MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: "delegation JWT header.typ must equal atproto-space-delegation+jwt".into(),
        });
    }
    if header.get("kid").and_then(Value::as_str) != Some("#atproto") {
        return Err(MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: "delegation JWT header.kid must equal #atproto".into(),
        });
    }
    if claims.get("iss").and_then(Value::as_str) != Some(bare_did(expected_member_did)) {
        return Err(MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: "delegation JWT iss does not match authenticated member DID".into(),
        });
    }
    if claims.get("sub").and_then(Value::as_str) != Some(expected_space_uri) {
        return Err(MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: "delegation JWT sub does not match channelSpaceUri".into(),
        });
    }
    if claims.get("aud").and_then(Value::as_str) != Some(expected_aud) {
        return Err(MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: format!("delegation JWT aud does not match expected `{expected_aud}`"),
        });
    }
    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .filter(|e| *e > 0)
        .ok_or_else(|| MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: "delegation JWT missing positive numeric exp".into(),
        })?;
    if let Some(raw_iat) = claims.get("iat").filter(|v| !v.is_null()) {
        let iat = raw_iat.as_i64().filter(|i| *i > 0).ok_or_else(|| {
            MLSError::DelegationTokenRejected {
                channel_space_uri: expected_space_uri.to_owned(),
                reason: "delegation JWT iat must be a positive integer".into(),
            }
        })?;
        if exp <= iat {
            return Err(MLSError::DelegationTokenRejected {
                channel_space_uri: expected_space_uri.to_owned(),
                reason: "delegation JWT exp must be strictly greater than iat".into(),
            });
        }
    }
    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MLSError::DelegationTokenRejected {
            channel_space_uri: expected_space_uri.to_owned(),
            reason: "delegation JWT missing non-empty jti".into(),
        })?;
    Ok(jti.to_owned())
}

/// Build the canonical `blue.catbird.chat.channel#delegationAccess` descriptor for an OD-1C
/// channel (carries zero static `inviteSecret`).
pub fn build_channel_join_access_for_od1c(approval_required: bool) -> ChannelJoinAccessRecord {
    ChannelJoinAccessRecord::DelegationAccess {
        approval_required: Some(approval_required),
    }
}

/// Enforce global static `inviteSecret` stripping on a `blue.catbird.chat.channel` Space record
/// whenever OD-1C is enabled (`Task W4-2`).
///
/// - When `od1c_enabled == false`, leaves `record` untouched and returns `false`.
/// - When `od1c_enabled == true`, guarantees zero static `inviteSecret` remains on `record`:
///   any legacy `InviteLinkAccess` (with or without `inviteSecret`) is migrated to
///   `ChannelJoinAccessRecord::DelegationAccess { approval_required }` preserving `approvalRequired`
///   semantics, and returns `true` iff `record.join_access` was modified.
pub fn strip_static_invite_secret_from_channel_record(
    record: &mut ChannelRecord,
    od1c_enabled: bool,
) -> bool {
    if !od1c_enabled {
        return false;
    }
    match record.join_access.take() {
        Some(ChannelJoinAccessRecord::InviteLinkAccess { mode, .. }) => {
            let approval_required = mode.as_deref() == Some("approvalRequired");
            record.join_access = Some(ChannelJoinAccessRecord::DelegationAccess {
                approval_required: Some(approval_required),
            });
            true
        }
        Some(existing @ ChannelJoinAccessRecord::DelegationAccess { .. }) => {
            record.join_access = Some(existing);
            false
        }
        None => {
            record.join_access = Some(ChannelJoinAccessRecord::DelegationAccess {
                approval_required: Some(false),
            });
            true
        }
    }
}

/// Serialize a validated [`WorkspaceBinding`] to the exact `blue.catbird.chat.defs#workspaceBinding`
/// wire JSON accepted by `mls-ds`'s `parse_workspace_binding_object` in `creationBody` and
/// `setWorkspaceBindingBody`.
pub fn workspace_binding_to_wire_json(binding: &WorkspaceBinding) -> Result<Value, MLSError> {
    validate_workspace_binding(binding)?;
    let mut obj = serde_json::Map::new();
    obj.insert("groupDid".into(), json!(binding.group_did));
    obj.insert("channelSpaceUri".into(), json!(binding.channel_space_uri));
    obj.insert("channelRkey".into(), json!(binding.channel_rkey));
    obj.insert("channelMode".into(), json!(binding.channel_mode));
    obj.insert(
        "historyPolicy".into(),
        json!(binding.history_policy.as_wire_str()),
    );
    obj.insert(
        "postPolicy".into(),
        json!(binding.post_policy.as_wire_str()),
    );
    if let Some(ref pred) = binding.predecessor_conversation_id {
        obj.insert("predecessorConversationId".into(), json!(pred));
    }
    Ok(Value::Object(obj))
}

/// Build the canonical `#setWorkspaceBindingBody` JSON object for admin-only
/// `blue.catbird.chat.submitTransition` (`CATBIRD-CHAT-SET-WORKSPACE-BINDING\0`).
#[allow(clippy::too_many_arguments)]
pub fn build_set_workspace_binding_body(
    transition_id: &str,
    actor_did: &str,
    actor_device_id: &str,
    key_id: &str,
    auth_generation: i64,
    prior: &Value,
    next: &Value,
    binding: &WorkspaceBinding,
    signed_at: &str,
) -> Result<Value, MLSError> {
    let binding_json = workspace_binding_to_wire_json(binding)?;
    Ok(json!({
        "$type": SET_WORKSPACE_BINDING_BODY_TYPE,
        "signatureDomain": SET_WORKSPACE_BINDING_SIGNATURE_DOMAIN,
        "transitionId": transition_id,
        "actorDid": actor_did,
        "actorDeviceId": actor_device_id,
        "keyId": key_id,
        "authGeneration": auth_generation,
        "prior": prior,
        "next": next,
        "workspaceBinding": binding_json,
        "idempotencyKey": transition_id,
        "signedAt": signed_at,
    }))
}

/// Build the canonical linkless `#inviteLinkRedemptionBody` JSON object for OD-1C channel joins
/// and `approvalRequired` knocks keyed by `(conversationId, requesterDid)` without requiring
/// `inviteLinkId` or `linkProofSignature`.
#[allow(clippy::too_many_arguments)]
pub fn build_linkless_channel_redemption_body(
    conversation_id: &str,
    sequencer_did: &str,
    transition_id: &str,
    actor_did: &str,
    actor_device_id: &str,
    key_id: &str,
    auth_generation: i64,
    recovery_request_id: &str,
    key_package_ref_b64: &str,
    signed_at: &str,
) -> Value {
    json!({
        "$type": "blue.catbird.chat.defs#inviteLinkRedemptionBody",
        "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REDEEM\0",
        "conversationId": conversation_id,
        "sequencerDid": sequencer_did,
        "transitionId": transition_id,
        "actorDid": actor_did,
        "actorDeviceId": actor_device_id,
        "keyId": key_id,
        "authGeneration": auth_generation,
        "recoveryRequestId": recovery_request_id,
        "keyPackageRef": key_package_ref_b64,
        "idempotencyKey": transition_id,
        "signedAt": signed_at,
    })
}

/// Attach top-level `"delegationToken": "<jwt>"` to a clean-chat JSON request envelope
/// (`sendMessage`, `requestLeafRecovery`, `submitTransition`, `redeemInviteLink`) without
/// altering the device-signed `signedRequest` bytes.
pub fn inject_delegation_token_into_request_json(
    base_body: &[u8],
    delegation_token: &str,
) -> Result<Vec<u8>, MLSError> {
    let mut val: Value = serde_json::from_slice(base_body)
        .map_err(|e| MLSError::Internal(format!("parse request JSON for delegationToken: {e}")))?;
    let obj = val.as_object_mut().ok_or_else(|| {
        MLSError::Internal("clean-chat request JSON root must be an object".into())
    })?;
    obj.insert("delegationToken".to_owned(), json!(delegation_token));
    serde_json::to_vec(&val).map_err(|e| {
        MLSError::Internal(format!("serialize request JSON with delegationToken: {e}"))
    })
}

/// Compute the Policy B stale-allow grace deadline (`last_verified_at_ms + 15m` when known,
/// never extending past `now_ms + 15m`).
pub fn compute_stale_grace_expires_at(last_verified_at_ms: i64, now_ms: i64) -> i64 {
    if last_verified_at_ms > 0 {
        last_verified_at_ms.saturating_add(OD1C_STALE_ALLOW_GRACE_MS)
    } else {
        now_ms.saturating_add(OD1C_STALE_ALLOW_GRACE_MS)
    }
}

/// Project a persisted [`ChannelDelegationLeaseRecord`] onto the UI-facing
/// [`ChannelAuthOutageState`] banner DTO at `now_ms` (pure, WASM32 + Native).
pub fn compute_channel_auth_outage_state(
    lease: Option<&ChannelDelegationLeaseRecord>,
    now_ms: i64,
) -> ChannelAuthOutageState {
    let Some(row) = lease else {
        return ChannelAuthOutageState::default();
    };
    let active_retry_after = row
        .retry_after_until_ms
        .filter(|until| *until > now_ms)
        .map(|until| {
            let remaining_ms = until.saturating_sub(now_ms);
            ((remaining_ms + 999) / 1_000).max(1) as u64
        });
    let stale_grace_valid =
        row.stale_allow_active && row.stale_grace_expires_at_ms.is_none_or(|exp| exp > now_ms);
    if stale_grace_valid {
        ChannelAuthOutageState {
            active: true,
            group_did: Some(row.group_did.clone()),
            channel_space_uri: Some(row.channel_space_uri.clone()),
            stale_grace_expires_at: row.stale_grace_expires_at_ms,
            retry_after_seconds: active_retry_after,
            message: Some(
                row.outage_message
                    .clone()
                    .unwrap_or_else(|| CHANNEL_AUTH_OUTAGE_BANNER_DEFAULT_MESSAGE.to_owned()),
            ),
        }
    } else if active_retry_after.is_some() {
        // 429 Retry-After backoff MUST NEVER activate stale-allow (`active = false`), while still
        // surfacing `retry_after_seconds` so callers know when to retry.
        ChannelAuthOutageState {
            active: false,
            group_did: Some(row.group_did.clone()),
            channel_space_uri: Some(row.channel_space_uri.clone()),
            stale_grace_expires_at: None,
            retry_after_seconds: active_retry_after,
            message: None,
        }
    } else {
        ChannelAuthOutageState {
            active: false,
            group_did: Some(row.group_did.clone()),
            channel_space_uri: Some(row.channel_space_uri.clone()),
            stale_grace_expires_at: None,
            retry_after_seconds: None,
            message: None,
        }
    }
}

/// Pure decision function for multi-process cold-cache refresh-slot coordination
/// (`try_acquire_delegation_refresh_slot`, shared across native SQLCipher `BEGIN IMMEDIATE` and
/// browser WASM `sqlite3mc`).
pub fn evaluate_delegation_refresh_slot(
    existing: Option<&ChannelDelegationLeaseRecord>,
    holder_id: &str,
    now_ms: i64,
    slot_ttl_ms: i64,
) -> DelegationRefreshSlotAcquisition {
    let clamped_ttl = slot_ttl_ms.max(1_000);
    if let Some(row) = existing {
        // 1. If another process already populated a warm proactive lease, short-circuit immediately.
        if row.lease_expires_at_ms > now_ms {
            return DelegationRefreshSlotAcquisition {
                acquired: false,
                holder_id: row
                    .refresh_holder_id
                    .clone()
                    .unwrap_or_else(|| holder_id.to_owned()),
                slot_expires_at_ms: 0,
                existing_lease_valid: true,
                lease_expires_at_ms: Some(row.lease_expires_at_ms),
                retry_after_ms: None,
            };
        }
        // 2. Active 429 Retry-After window: never spin or acquire refresh slot early.
        if let Some(until) = row.retry_after_until_ms.filter(|u| *u > now_ms) {
            return DelegationRefreshSlotAcquisition {
                acquired: false,
                holder_id: row
                    .refresh_holder_id
                    .clone()
                    .unwrap_or_else(|| holder_id.to_owned()),
                slot_expires_at_ms: 0,
                existing_lease_valid: false,
                lease_expires_at_ms: None,
                retry_after_ms: Some(until.saturating_sub(now_ms)),
            };
        }
        // 3. Another process holds an unexpired refresh slot -> do NOT race OAuth refresh tokens!
        if let (Some(active_holder), Some(exp)) = (
            row.refresh_holder_id.as_deref(),
            row.refresh_slot_expires_at_ms,
        ) {
            if active_holder != holder_id && exp > now_ms {
                return DelegationRefreshSlotAcquisition {
                    acquired: false,
                    holder_id: active_holder.to_owned(),
                    slot_expires_at_ms: exp,
                    existing_lease_valid: false,
                    lease_expires_at_ms: None,
                    retry_after_ms: None,
                };
            }
        }
    }
    // 4. Slot is free, expired, or re-entrant by the same holder: grant exclusive slot.
    DelegationRefreshSlotAcquisition {
        acquired: true,
        holder_id: holder_id.to_owned(),
        slot_expires_at_ms: now_ms.saturating_add(clamped_ttl),
        existing_lease_valid: false,
        lease_expires_at_ms: None,
        retry_after_ms: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::{ChannelHistoryPolicy, ChannelPostPolicy};
    use crate::workspaces::spaces::{
        channels_space_uri, ChannelHistoryVisibilityRecord, CHANNEL_COLLECTION,
        DEFAULT_CHANNELS_SKEY,
    };

    #[test]
    fn unit_od1c_audience_and_space_uri_validation() {
        let group = "did:plc:groupunit000000000000000";
        assert_eq!(
            delegation_token_audience(group).unwrap(),
            "did:plc:groupunit000000000000000#atproto_pds"
        );
        let uri = channels_space_uri(group, DEFAULT_CHANNELS_SKEY);
        assert_eq!(channel_space_group_did(&uri).unwrap(), group);
        assert!(channel_space_group_did(
            "at:space/did:plc:groupunit000000000000000/blue.catbird.chat.workspace/self"
        )
        .is_err());
        assert!(channel_space_group_did(&format!("{uri}#frag")).is_err());
    }

    #[test]
    fn unit_od1c_legacy_pds_classifier_is_strict() {
        assert!(is_legacy_pds_spaces_unsupported(404, b""));
        assert!(is_legacy_pds_spaces_unsupported(
            400,
            br#"{"error":"MethodNotFound"}"#
        ));
        assert!(is_legacy_pds_spaces_unsupported(
            501,
            br#"{"error":"XRPCNotSupported"}"#
        ));
        assert!(!is_legacy_pds_spaces_unsupported(
            400,
            br#"{"error":"InvalidRequest"}"#
        ));
        assert!(!is_legacy_pds_spaces_unsupported(
            403,
            br#"{"error":"NotAuthorized"}"#
        ));
        assert!(!is_legacy_pds_spaces_unsupported(
            429,
            br#"{"error":"RateLimitExceeded"}"#
        ));
        assert!(!is_legacy_pds_spaces_unsupported(
            500,
            br#"{"error":"InternalServerError"}"#
        ));
    }

    #[test]
    fn unit_od1c_delegation_jwt_claim_validation() {
        let group = "did:plc:groupunit000000000000000";
        let member = "did:plc:memberunit00000000000000";
        let space = channels_space_uri(group, DEFAULT_CHANNELS_SKEY);
        let aud = delegation_token_audience(group).unwrap();
        let make = |typ: &str, kid: &str, iss: &str, sub: &str, a: &str, jti: &str| {
            let h = URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&json!({"alg":"ES256","typ":typ,"kid":kid})).unwrap());
            let p = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(
                    &json!({"iss":iss,"sub":sub,"aud":a,"jti":jti,"exp":9999999999u64}),
                )
                .unwrap(),
            );
            format!("{h}.{p}.AAAA")
        };

        let good = make(
            "atproto-space-delegation+jwt",
            "#atproto",
            member,
            &space,
            &aud,
            "jti-1",
        );
        assert_eq!(
            validate_delegation_jwt_claims(&good, member, &space, &aud).unwrap(),
            "jti-1"
        );
        // Wrong typ / kid / iss / sub / aud / empty jti all fail closed
        assert!(validate_delegation_jwt_claims(
            &make(
                "atproto-space-credential+jwt",
                "#atproto",
                member,
                &space,
                &aud,
                "jti-1"
            ),
            member,
            &space,
            &aud
        )
        .is_err());
        assert!(validate_delegation_jwt_claims(
            &make(
                "atproto-space-delegation+jwt",
                "#other",
                member,
                &space,
                &aud,
                "jti-1"
            ),
            member,
            &space,
            &aud
        )
        .is_err());
        assert!(validate_delegation_jwt_claims(
            &make(
                "atproto-space-delegation+jwt",
                "#atproto",
                "did:plc:evil00000000000000000000",
                &space,
                &aud,
                "jti-1"
            ),
            member,
            &space,
            &aud
        )
        .is_err());
        assert!(validate_delegation_jwt_claims(
            &make(
                "atproto-space-delegation+jwt",
                "#atproto",
                member,
                &channels_space_uri(group, "other"),
                &aud,
                "jti-1"
            ),
            member,
            &space,
            &aud
        )
        .is_err());
        assert!(validate_delegation_jwt_claims(
            &make(
                "atproto-space-delegation+jwt",
                "#atproto",
                member,
                &space,
                "did:plc:other#atproto_pds",
                "jti-1"
            ),
            member,
            &space,
            &aud
        )
        .is_err());
        assert!(validate_delegation_jwt_claims(
            &make(
                "atproto-space-delegation+jwt",
                "#atproto",
                member,
                &space,
                &aud,
                ""
            ),
            member,
            &space,
            &aud
        )
        .is_err());

        // Strict alg (`ES256`/`ES256K` only) and numeric `exp`/`iat` checks
        let make_raw = |hdr: Value, pay: Value| {
            let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).unwrap());
            let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&pay).unwrap());
            format!("{h}.{p}.AAAA")
        };
        let valid_pay =
            json!({"iss":member,"sub":&space,"aud":&aud,"jti":"jti-k","iat":1000,"exp":1060});
        assert_eq!(
            validate_delegation_jwt_claims(
                &make_raw(
                    json!({"alg":"ES256K","typ":"atproto-space-delegation+jwt","kid":"#atproto"}),
                    valid_pay.clone()
                ),
                member,
                &space,
                &aud
            )
            .unwrap(),
            "jti-k"
        );
        for bad_alg in ["none", "HS256", "RS256"] {
            assert!(validate_delegation_jwt_claims(
                &make_raw(
                    json!({"alg":bad_alg,"typ":"atproto-space-delegation+jwt","kid":"#atproto"}),
                    valid_pay.clone()
                ),
                member,
                &space,
                &aud
            )
            .is_err());
        }
        let valid_hdr =
            json!({"alg":"ES256","typ":"atproto-space-delegation+jwt","kid":"#atproto"});
        // Missing exp, non-numeric exp, non-numeric iat, exp <= iat all fail closed
        for bad_pay in [
            json!({"iss":member,"sub":&space,"aud":&aud,"jti":"j1"}),
            json!({"iss":member,"sub":&space,"aud":&aud,"jti":"j1","exp":"not-a-number"}),
            json!({"iss":member,"sub":&space,"aud":&aud,"jti":"j1","exp":1060,"iat":"bad"}),
            json!({"iss":member,"sub":&space,"aud":&aud,"jti":"j1","iat":1060,"exp":1060}),
        ] {
            assert!(validate_delegation_jwt_claims(
                &make_raw(valid_hdr.clone(), bad_pay),
                member,
                &space,
                &aud
            )
            .is_err());
        }
    }

    #[test]
    fn unit_od1c_outage_state_and_refresh_slot_semantics() {
        let now = 1_767_000_000_000i64;
        let base = ChannelDelegationLeaseRecord {
            member_did: "did:plc:alice0000000000000000000".into(),
            channel_space_uri:
                "at:space/did:plc:group0000000000000000000/blue.catbird.chat.channels/default"
                    .into(),
            group_did: "did:plc:group0000000000000000000".into(),
            last_verified_at_ms: now - 300_000,
            lease_expires_at_ms: now - 30_000,
            stale_allow_active: false,
            stale_grace_expires_at_ms: None,
            retry_after_until_ms: Some(now + 12_500),
            retry_after_seconds: Some(15),
            outage_message: None,
            refresh_holder_id: None,
            refresh_slot_expires_at_ms: None,
            updated_at_ms: now,
        };
        // 429 retry_after MUST NEVER produce active stale-allow banner and MUST block slot acquisition!
        let outage_429 = compute_channel_auth_outage_state(Some(&base), now);
        assert!(!outage_429.active);
        assert_eq!(outage_429.retry_after_seconds, Some(13));
        let slot_429 = evaluate_delegation_refresh_slot(Some(&base), "ext", now, 15_000);
        assert!(!slot_429.acquired);
        assert_eq!(slot_429.retry_after_ms, Some(12_500));

        // Stale-allow active -> banner active with exact grace deadline
        let mut stale = base.clone();
        stale.retry_after_until_ms = None;
        stale.retry_after_seconds = None;
        stale.stale_allow_active = true;
        stale.stale_grace_expires_at_ms = Some(now + 600_000);
        let outage_stale = compute_channel_auth_outage_state(Some(&stale), now);
        assert!(outage_stale.active);
        assert_eq!(outage_stale.stale_grace_expires_at, Some(now + 600_000));
        assert!(outage_stale.message.is_some());

        // Expired grace window -> banner no longer active
        let outage_expired = compute_channel_auth_outage_state(Some(&stale), now + 600_001);
        assert!(!outage_expired.active);
    }

    #[test]
    fn unit_od1c_strip_static_invite_secret() {
        let mut rec = ChannelRecord {
            record_type: CHANNEL_COLLECTION.into(),
            channel_mode: "mls".into(),
            conversation_id: "11111111-1111-4111-8111-111111111111".into(),
            sequencer_did: "did:web:chat.catbird.blue".into(),
            category_rkey: None,
            name: "general".into(),
            topic: None,
            order: 100,
            history_visibility: ChannelHistoryVisibilityRecord::from_policy(
                ChannelHistoryPolicy::Shared,
                None,
            ),
            post_policy: ChannelPostPolicy::AllMembers,
            join_access: Some(ChannelJoinAccessRecord::InviteLinkAccess {
                invite_link_id: "22222222-2222-4222-8222-222222222222".into(),
                invite_secret: Some("secret-value-that-must-be-stripped-under-od1c".into()),
                mode: Some("open".into()),
            }),
            archived: Some(false),
            created_at: "2026-12-29T00:00:00.000Z".into(),
        };
        assert!(!strip_static_invite_secret_from_channel_record(
            &mut rec, false
        ));
        assert!(strip_static_invite_secret_from_channel_record(
            &mut rec, true
        ));
        assert_eq!(
            rec.join_access,
            Some(ChannelJoinAccessRecord::DelegationAccess {
                approval_required: Some(false),
            })
        );
        assert!(!strip_static_invite_secret_from_channel_record(
            &mut rec, true
        ));
    }
}
