//! Direct-request orchestration primitives shared by every client.
//!
//! A public view is a projection. Only verified signed controls may change
//! account consent; imports and decryptions change exact-device crypto state.
#[path = "direct_request_intent.rs"]
mod intent;
#[path = "direct_request_origin.rs"]
mod origin;
#[path = "direct_request_projection.rs"]
mod projection;
#[allow(unused_imports)]
pub use intent::DirectRequestIntent;
pub(crate) use projection::DirectRequestProjection;

use super::direct_request_types::*;
use super::{OrchestratorError, Result};

pub fn validate_direct_request_input(input: &DirectRequestInput) -> Result<()> {
    use crate::chat_v2::ids::{BareDid, CanonicalUuid};
    let invalid = || OrchestratorError::InvalidInput("Invalid direct request input".into());
    CanonicalUuid::parse(&input.draft_id).map_err(|_| invalid())?;
    BareDid::parse(&input.recipient_did).map_err(|_| invalid())?;
    if input.text.trim().is_empty()
        || input.text.len()
            > crate::chat_v2::transcript::direct_request::MAX_REQUEST_TEXT_UTF8_BYTES
    {
        return Err(invalid());
    }
    if let Some(invitation) = &input.invitation {
        for did in [
            &invitation.authority_did,
            &invitation.invited_by_did,
            &invitation.recipient_did,
        ] {
            BareDid::parse(did).map_err(|_| invalid())?;
        }
        for id in [
            &invitation.conversation_id,
            &invitation.invitation_transition_id,
            &invitation.invited_by_device_id,
        ] {
            CanonicalUuid::parse(id).map_err(|_| invalid())?;
        }
        if invitation.recipient_did != input.recipient_did {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Crypto-only update. Deliberately has no consent field and cannot authorize
/// an account action. The persisted imported Welcome remains valid even when
/// the separately authenticated introduction fails decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestPreviewUpdate {
    BeginImport,
    Imported,
    Decrypted {
        text: String,
        invitation: Option<GroupInvitationReference>,
    },
    Unavailable {
        code: RequestPreviewFailure,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestPreviewFailure {
    ImportExpired,
    DeviceNotAddressed,
    InvalidIntroduction,
    InvalidApplicationBinding,
}
impl RequestPreviewFailure {
    pub fn code(self) -> &'static str {
        match self {
            Self::ImportExpired => "ImportExpired",
            Self::DeviceNotAddressed => "DeviceNotAddressed",
            Self::InvalidIntroduction => "InvalidIntroduction",
            Self::InvalidApplicationBinding => "InvalidApplicationBinding",
        }
    }
}

/// This reducer runs only after the caller verifies the envelope/AAD and
/// durably records its import/decrypt result. It never dispatches a message
/// insertion, read receipt, bot forwarding, or any other ordinary effect.
pub fn reduce_request_preview(
    view: &DirectRequestView,
    update: RequestPreviewUpdate,
) -> DirectRequestView {
    let mut next = view.clone();
    match update {
        RequestPreviewUpdate::BeginImport => {
            if next.crypto != RequestCrypto::Ready {
                next.crypto = RequestCrypto::Importing;
            }
        }
        RequestPreviewUpdate::Imported => next.crypto = RequestCrypto::Ready,
        RequestPreviewUpdate::Decrypted { text, invitation } => {
            next.crypto = RequestCrypto::Ready;
            next.preview = Some(RequestPreview::Ready { text, invitation });
        }
        RequestPreviewUpdate::Unavailable { code } => {
            // Never discard a previously authenticated preview merely because
            // another delivery expired or a retry observed malformed bytes.
            if !matches!(next.preview, Some(RequestPreview::Ready { .. })) {
                next.preview = Some(RequestPreview::Unavailable {
                    code: code.code().into(),
                });
            }
            if next.crypto != RequestCrypto::Ready {
                next.crypto = RequestCrypto::Unavailable;
            }
        }
    }
    next.capabilities = RequestCapabilities::derive(
        next.consent,
        next.crypto,
        matches!(next.preview, Some(RequestPreview::Ready { .. })),
    );
    next
}

/// Validate the protected close transition before a provider atomically retires
/// its group and stores the next projection. No network authority is inferred.
pub fn validate_closed_request_projection(
    cid: &str,
    expected: &[u8],
    next: &[u8],
) -> std::result::Result<Vec<u8>, crate::MLSError> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    fn failed<E>(_: E) -> crate::MLSError {
        crate::MLSError::StorageFailed
    }
    let parsed: DirectRequestProjection = serde_json::from_slice(next).map_err(failed)?;
    let closed = DirectRequestProjection::decode(next, &parsed.owner_did, &parsed.device_id)
        .map_err(failed)?;
    let view = closed
        .view(&parsed.owner_did, &parsed.device_id)
        .map_err(failed)?;
    let old = DirectRequestProjection::decode(expected, &parsed.owner_did, &parsed.device_id)
        .map_err(failed)?;
    if view.conversation_id != cid
        || view.consent != RequestConsent::Closed
        || closed.close_proof.is_none()
        || old.publication != closed.publication
        || old.publication_receipt != closed.publication_receipt
        || old.sender_public_key != closed.sender_public_key
        || (old.close_proof.is_some() && expected != next)
    {
        return Err(crate::MLSError::StorageFailed);
    }
    let publication: serde_json::Value =
        serde_json::from_slice(&closed.publication).map_err(failed)?;
    STANDARD
        .decode(
            publication["body"]["next"]["groupId"]
                .as_str()
                .ok_or(crate::MLSError::StorageFailed)?,
        )
        .map_err(failed)
}
