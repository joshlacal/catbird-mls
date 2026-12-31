//! Group membership lifecycle and `D3` (`M-F01`) admin-only removal policy.

use serde::{Deserialize, Serialize};

use crate::MLSError;

/// Conversation membership role (`Spec §3.1 D3`, `CHAT_PROTOCOL.md` §4).
///
/// `Moderator` is valid ONLY on `conversationKind == "channel"` conversations
/// (`OQ-4B`: moderators may remove non-admin members and rotate channel invite links,
/// never mutate `workspaceBinding`, close channels, or promote/demote admins).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
#[serde(rename_all = "lowercase")]
pub enum MemberRole {
    Admin,
    Moderator,
    Member,
}

impl MemberRole {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Moderator => "moderator",
            Self::Member => "member",
        }
    }

    pub fn from_wire_str(raw: &str) -> Result<Self, MLSError> {
        match raw {
            "admin" => Ok(Self::Admin),
            "moderator" => Ok(Self::Moderator),
            "member" => Ok(Self::Member),
            other => Err(MLSError::invalid_input(format!(
                "unsupported member role `{other}`"
            ))),
        }
    }
}

/// Enforce `D3` (`M-F01`): only a conversation admin may remove another member in a group.
/// Self-leave (`target_dids == [actor_did]`) is always permitted for any active member.
pub fn enforce_admin_removal_policy(
    actor_did: &str,
    actor_role: MemberRole,
    target_dids: &[String],
) -> Result<(), MLSError> {
    if actor_did.trim().is_empty() {
        return Err(MLSError::invalid_input("actor_did must not be empty"));
    }
    if target_dids.is_empty() {
        return Err(MLSError::invalid_input("target_dids must not be empty"));
    }

    let is_self_leave_only = target_dids.iter().all(|did| did == actor_did);
    if is_self_leave_only {
        return Ok(());
    }

    match actor_role {
        MemberRole::Admin => Ok(()),
        MemberRole::Moderator | MemberRole::Member => Err(MLSError::insufficient_permissions(
            "D3/M-F01: non-admin member cannot remove another member",
        )),
    }
}

/// Enforce `OQ-4B` channel removal policy:
/// - On `conversationKind == "channel"`: active `Admin` may remove any non-self target (last-admin
///   checks still apply), and active `Moderator` may remove `Member` targets only (NEVER `Admin`).
/// - On `direct` / `group`: delegates to strict [`enforce_admin_removal_policy`].
pub fn enforce_channel_removal_policy(
    conversation_kind: Option<&str>,
    actor_did: &str,
    actor_role: MemberRole,
    target_did: &str,
    target_role: Option<MemberRole>,
) -> Result<(), MLSError> {
    if conversation_kind != Some("channel") {
        return enforce_admin_removal_policy(actor_did, actor_role, &[target_did.to_owned()]);
    }
    if actor_did.trim().is_empty() {
        return Err(MLSError::invalid_input("actor_did must not be empty"));
    }
    if target_did.trim().is_empty() {
        return Err(MLSError::invalid_input("target_did must not be empty"));
    }
    if target_did == actor_did {
        return Ok(());
    }
    match actor_role {
        MemberRole::Admin => Ok(()),
        MemberRole::Moderator => match target_role {
            Some(MemberRole::Admin) => Err(MLSError::insufficient_permissions(
                "OQ-4B: channel moderator cannot remove an admin",
            )),
            _ => Ok(()),
        },
        MemberRole::Member => Err(MLSError::insufficient_permissions(
            "D3/M-F01: channel member cannot remove another member",
        )),
    }
}
