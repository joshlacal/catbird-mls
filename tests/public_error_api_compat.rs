//! Downstream Rust API stability compile checks for exported error types.
//!
//! Compiled as an external crate against `catbird_mls` to guarantee:
//! 1. `MLSError::Transport { status, retryable, message }` retains its prior 3-field shape.
//! 2. `MlsFfiError::Transport { status, retryable, message }` retains its prior 3-field shape.
//! 3. Exhaustive `match` statements on `catbird_mls::chat_v2::endpoint_error::ChatErrorCode`
//!    without a wildcard arm continue to compile without modification.

use catbird_mls::chat_v2::endpoint_error::ChatErrorCode;
use catbird_mls::{MLSError, MlsFfiError};

#[test]
fn mls_error_transport_keeps_prior_three_field_constructor_and_pattern() {
    let err = MLSError::Transport {
        status: Some(503),
        retryable: true,
        message: "service unavailable".into(),
    };

    match &err {
        MLSError::Transport {
            status,
            retryable,
            message,
        } => {
            assert_eq!(*status, Some(503));
            assert!(*retryable);
            assert_eq!(message, "service unavailable");
        }
        other => panic!("expected MLSError::Transport, got {other:?}"),
    }

    let ffi_err = MlsFfiError::from(err);
    match ffi_err {
        MlsFfiError::Transport {
            status,
            retryable,
            message,
        } => {
            assert_eq!(status, Some(503));
            assert!(retryable);
            assert_eq!(message, "service unavailable");
        }
        other => panic!("expected MlsFfiError::Transport, got {other:?}"),
    }
}

#[test]
fn chat_error_code_exhaustive_match_remains_backward_compatible() {
    fn exhaustive_match_without_wildcard(code: ChatErrorCode) -> &'static str {
        match code {
            ChatErrorCode::AccountSessionExpired => "AccountSessionExpired",
            ChatErrorCode::AccessOutsideMembershipInterval => "AccessOutsideMembershipInterval",
            ChatErrorCode::AcknowledgementConflict => "AcknowledgementConflict",
            ChatErrorCode::AdminRequired => "AdminRequired",
            ChatErrorCode::AuthenticationGenerationConflict => "AuthenticationGenerationConflict",
            ChatErrorCode::BlobAlreadyExists => "BlobAlreadyExists",
            ChatErrorCode::BlobBindingConflict => "BlobBindingConflict",
            ChatErrorCode::BlobBound => "BlobBound",
            ChatErrorCode::BlobConflict => "BlobConflict",
            ChatErrorCode::BlobHashMismatch => "BlobHashMismatch",
            ChatErrorCode::BlobNotFound => "BlobNotFound",
            ChatErrorCode::BlobQuotaExceeded => "BlobQuotaExceeded",
            ChatErrorCode::BlobSizeMismatch => "BlobSizeMismatch",
            ChatErrorCode::BlockedRelationship => "BlockedRelationship",
            ChatErrorCode::CancellationConflict => "CancellationConflict",
            ChatErrorCode::CapacityUnavailable => "CapacityUnavailable",
            ChatErrorCode::CommitterSelfRemovalForbidden => "CommitterSelfRemovalForbidden",
            ChatErrorCode::ConversationAlreadyExists => "ConversationAlreadyExists",
            ChatErrorCode::ConversationCloseNotAllowed => "ConversationCloseNotAllowed",
            ChatErrorCode::ConversationLeafLimitReached => "ConversationLeafLimitReached",
            ChatErrorCode::ConversationNotAccepted => "ConversationNotAccepted",
            ChatErrorCode::ConversationNotFound => "ConversationNotFound",
            ChatErrorCode::CoordinateOverflow => "CoordinateOverflow",
            ChatErrorCode::CursorExpired => "CursorExpired",
            ChatErrorCode::CutoverRequired => "CutoverRequired",
            ChatErrorCode::DeviceAlreadyExists => "DeviceAlreadyExists",
            ChatErrorCode::DeviceBindingMismatch => "DeviceBindingMismatch",
            ChatErrorCode::DeviceLimitReached => "DeviceLimitReached",
            ChatErrorCode::DeviceNotFound => "DeviceNotFound",
            ChatErrorCode::DeviceNotLeaf => "DeviceNotLeaf",
            ChatErrorCode::DeviceNotRegistered => "DeviceNotRegistered",
            ChatErrorCode::DeviceRevoked => "DeviceRevoked",
            ChatErrorCode::DeviceTombstoned => "DeviceTombstoned",
            ChatErrorCode::DirectParticipantMutationForbidden => {
                "DirectParticipantMutationForbidden"
            }
            ChatErrorCode::DuplicateDeviceLeaf => "DuplicateDeviceLeaf",
            ChatErrorCode::ExternalCommitForbidden => "ExternalCommitForbidden",
            ChatErrorCode::GroupInvitesDisabled => "GroupInvitesDisabled",
            ChatErrorCode::IdempotencyConflict => "IdempotencyConflict",
            ChatErrorCode::InvalidApplicationMessage => "InvalidApplicationMessage",
            ChatErrorCode::InvalidCommit => "InvalidCommit",
            ChatErrorCode::InvalidGenesisGroupInfo => "InvalidGenesisGroupInfo",
            ChatErrorCode::InvalidKeyPackage => "InvalidKeyPackage",
            ChatErrorCode::InvalidLeaveManifest => "InvalidLeaveManifest",
            ChatErrorCode::InvalidMetadataSnapshot => "InvalidMetadataSnapshot",
            ChatErrorCode::InvalidMlsArtifact => "InvalidMlsArtifact",
            ChatErrorCode::InvalidRequest => "InvalidRequest",
            ChatErrorCode::InvalidSignature => "InvalidSignature",
            ChatErrorCode::InvalidTicket => "InvalidTicket",
            ChatErrorCode::InvalidWelcomeMapping => "InvalidWelcomeMapping",
            ChatErrorCode::InventoryIncomplete => "InventoryIncomplete",
            ChatErrorCode::InventorySessionExpired => "InventorySessionExpired",
            ChatErrorCode::InventorySessionMismatch => "InventorySessionMismatch",
            ChatErrorCode::InvitationLimitReached => "InvitationLimitReached",
            ChatErrorCode::InvitationNotFound => "InvitationNotFound",
            ChatErrorCode::InvitationNotPending => "InvitationNotPending",
            ChatErrorCode::InvitationProvenanceMismatch => "InvitationProvenanceMismatch",
            ChatErrorCode::KeyPackageInventoryLimitReached => "KeyPackageInventoryLimitReached",
            ChatErrorCode::KeyPackageUnavailable => "KeyPackageUnavailable",
            ChatErrorCode::LastAdminRequired => "LastAdminRequired",
            ChatErrorCode::LeafRecoveryAlreadyOpen => "LeafRecoveryAlreadyOpen",
            ChatErrorCode::LeafRecoveryExpired => "LeafRecoveryExpired",
            ChatErrorCode::LeafRecoveryNotFound => "LeafRecoveryNotFound",
            ChatErrorCode::LeafRecoverySuperseded => "LeafRecoverySuperseded",
            ChatErrorCode::LeaveAlreadyPending => "LeaveAlreadyPending",
            ChatErrorCode::LeaveRequestExpired => "LeaveRequestExpired",
            ChatErrorCode::LeaveRequestNotFound => "LeaveRequestNotFound",
            ChatErrorCode::LeaveRequestStale => "LeaveRequestStale",
            ChatErrorCode::MessagesDisabled => "MessagesDisabled",
            ChatErrorCode::MetadataNonceReuse => "MetadataNonceReuse",
            ChatErrorCode::MetadataVersionOverflow => "MetadataVersionOverflow",
            ChatErrorCode::MissingMetadataSnapshot => "MissingMetadataSnapshot",
            ChatErrorCode::NotAuthorized => "NotAuthorized",
            ChatErrorCode::NotEntitled => "NotEntitled",
            ChatErrorCode::NotFollowedByRecipient => "NotFollowedByRecipient",
            ChatErrorCode::NotMember => "NotMember",
            ChatErrorCode::NotParticipant => "NotParticipant",
            ChatErrorCode::ParticipantLeafLimitReached => "ParticipantLeafLimitReached",
            ChatErrorCode::ParticipantLimitReached => "ParticipantLimitReached",
            ChatErrorCode::ProtocolUpgradeRequired => "ProtocolUpgradeRequired",
            ChatErrorCode::RateLimited => "RateLimited",
            ChatErrorCode::RecipientNotReady => "RecipientNotReady",
            ChatErrorCode::RejectionConflict => "RejectionConflict",
            ChatErrorCode::RelationshipPolicyUnavailable => "RelationshipPolicyUnavailable",
            ChatErrorCode::ResetAlreadyPending => "ResetAlreadyPending",
            ChatErrorCode::ResetRequestNotFound => "ResetRequestNotFound",
            ChatErrorCode::ResetRequestStale => "ResetRequestStale",
            ChatErrorCode::StaleCoordinates => "StaleCoordinates",
            ChatErrorCode::StandaloneProposalForbidden => "StandaloneProposalForbidden",
            ChatErrorCode::UnsupportedMlsProfile => "UnsupportedMlsProfile",
            ChatErrorCode::UploadTicketExpired => "UploadTicketExpired",
            ChatErrorCode::UploadTicketNotFound => "UploadTicketNotFound",
            ChatErrorCode::WelcomeExpired => "WelcomeExpired",
            ChatErrorCode::WelcomeNotFound => "WelcomeNotFound",
            ChatErrorCode::WelcomeSuperseded => "WelcomeSuperseded",
            ChatErrorCode::Unknown(_) => "Unknown",
        }
    }

    assert_eq!(
        exhaustive_match_without_wildcard(ChatErrorCode::RateLimited),
        "RateLimited"
    );
    assert_eq!(
        exhaustive_match_without_wildcard(ChatErrorCode::parse("AccountTakedown")),
        "Unknown"
    );
}
