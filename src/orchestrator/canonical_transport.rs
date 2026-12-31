//! Transport for the generated clean-chat XRPC surface.
//!
//! This is intentionally a transport seam, not a second protocol
//! implementation. The platform gateway owns the opaque Nest session and
//! upstream OAuth/DPoP exchange. Rust projects and signs protocol requests,
//! then serializes the generated DTO without routing
//! through the legacy `blue.catbird.mlsChat.*` surface.
use serde::de;
use std::fmt;
use std::str::FromStr;

use crate::atproto::chat::{
    accept_conversation::AcceptConversation, acknowledge_entries::AcknowledgeEntries,
    acknowledge_welcome::AcknowledgeWelcome, activate_reset::ActivateReset,
    approve_device::ApproveDevice, cancel_leaf_recovery::CancelLeafRecovery,
    cancel_leave::CancelLeave, close_conversation::CloseConversation,
    create_conversation::CreateConversation, create_invite_link::CreateInviteLink,
    enroll_device::EnrollDevice, get_conversation_state::GetConversationState,
    get_conversations::GetConversations, get_device_key::GetDeviceKey, get_devices::GetDevices,
    get_entries::GetEntries, get_invite_link_preview::GetInviteLinkPreview,
    get_leaf_recovery_inbox::GetLeafRecoveryInbox, get_own_devices::GetOwnDevices,
    get_pending_welcomes::GetPendingWelcomes, get_subscription_ticket::GetSubscriptionTicket,
    list_invite_links::ListInviteLinks, list_join_requests::ListJoinRequests,
    list_own_join_requests::ListOwnJoinRequests, publish_typing::PublishTyping,
    redeem_invite_link::RedeemInviteLink, register_push_gateway::RegisterPushGateway,
    reject_welcome::RejectWelcome, relay_space_credential::RelaySpaceCredential,
    relay_space_read::RelaySpaceRead, replenish_key_packages::ReplenishKeyPackages,
    request_leaf_recovery::RequestLeafRecovery, request_leave::RequestLeave,
    request_reset::RequestReset, resolve_join_request::ResolveJoinRequest,
    revoke_device::RevokeDevice, revoke_invite_link::RevokeInviteLink, send_message::SendMessage,
    submit_transition::SubmitTransition, subscribe_events::SubscribeEvents,
    withdraw_join_request::WithdrawJoinRequest,
};
use openmls::prelude::SignatureScheme;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer;
use petrel_core::{XrpcRequest, XrpcSubscription};
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq, Serializer};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::OnceLock};
use uuid::{Uuid, Variant, Version};

const REPLENISH_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-DEVICE-REPLENISH\0";

/// The device binding used to prepare a request. Account authentication is
/// intentionally absent: the platform gateway attaches its opaque Nest
/// session after Rust returns the prepared request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TransportAuth {
    pub(crate) device_id: String,
}

/// Authenticated transport context supplied by a platform adapter.
///
/// This contains no token, proof, JKT, or other account authorization. The
/// gateway owns those values and Rust cannot inspect, log, or export them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanChatAuthContext {
    pub device_id: String,
    /// Optional generation binding for signed mutation requests.
    pub auth_generation: Option<i64>,
}

impl CleanChatAuthContext {
    pub fn new(device_id: String) -> Self {
        Self {
            device_id,
            auth_generation: None,
        }
    }

    pub fn with_auth_generation(mut self, auth_generation: i64) -> Self {
        self.auth_generation = Some(auth_generation);
        self
    }

    fn as_internal(&self) -> TransportAuth {
        TransportAuth {
            device_id: self.device_id.clone(),
        }
    }
}

/// The binding material used while constructing a clean-chat signature.
///
/// This deliberately contains no access token or DPoP proof. Those values are
/// transport credentials owned by the caller's selected gateway (direct DS or
/// Nest proxy); signing must not require, mint, or export either value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanChatSigningContext {
    pub actor_did: String,
    pub device_id: String,
    pub auth_generation: Option<i64>,
}

impl TransportAuth {
    fn validate(&self) -> Result<(), TransportError> {
        if self.device_id.trim().is_empty() {
            return Err(TransportError::MissingDeviceBinding);
        }
        validate_uuid(&self.device_id, "deviceId")?;
        Ok(())
    }
}

/// A serialized request ready for the platform's HTTP client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRequest {
    pub operation: CanonicalOperation,
    pub method: String,
    pub path: String,
    pub body: Option<Vec<u8>>,
}

/// Bytes returned by a platform gateway after it authenticates a prepared
/// XRPC with its opaque Nest session. Header filtering and token refresh stay
/// entirely inside the implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// One cross-platform gateway seam for prepared XRPC requests. Implementers
/// own their session storage and must not expose access tokens to this API.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait GatewayTransport {
    async fn submit(&self, request: PreparedRequest) -> Result<GatewayResponse, TransportError>;
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TransportError {
    #[error("clean-chat transport device binding is missing")]
    MissingDeviceBinding,
    #[error("signed body device {body} does not match authenticated device {authenticated}")]
    DeviceBindingMismatch { body: String, authenticated: String },
    #[error("signed clean-chat mutations require an authenticated authGeneration")]
    MissingAuthGeneration,
    #[error(
        "signed body authGeneration {actual} does not match authenticated generation {expected}"
    )]
    AuthGenerationMismatch { expected: i64, actual: i64 },
    #[error("device enrollment expectedAuthGeneration must be zero (actual {actual})")]
    InvalidEnrollmentGeneration { actual: i64 },
    #[error("clean-chat {operation:?} is not representable by this JSON transport: {reason}")]
    UnsupportedOperation {
        operation: CanonicalOperation,
        reason: &'static str,
    },
    #[error("signed body domain is not the canonical key-package replenishment domain")]
    InvalidSignatureDomain,
    #[error("clean-chat signed request has no configured Ed25519 device key")]
    MissingSigningKey,
    #[error("clean-chat credential store failed: {0}")]
    Credential(String),
    #[error("canonical signing transcript is empty")]
    EmptySigningTranscript,
    #[error("generated clean-chat request serialization failed: {0}")]
    Serialization(String),
    #[error("generated clean-chat response decoding failed: {0}")]
    Decoding(String),
    #[error("device signing failed")]
    Signing,
    #[error("clean-chat signed mutations require an Ed25519 device key")]
    UnsupportedSigningScheme,
    #[error("clean-chat signing authority {field} does not match the requested binding")]
    SigningAuthorityMismatch { field: &'static str },
    #[error("clean-chat signing authority returned an invalid public key or signature")]
    InvalidSigningAuthority,
    #[error("clean-chat signing authority signature verification failed")]
    SignatureVerification,
    #[error("clean-chat {operation:?} failed with {code} (retryable={retryable})")]
    Remote {
        operation: CanonicalOperation,
        code: String,
        retryable: bool,
        /// Bounded delta-seconds `Retry-After`, kept only for a retryable failure.
        retry_after_secs: Option<u64>,
    },
}

/// One generated clean-chat request.
///
/// Each variant is the generated Jacquard DTO for that endpoint. Keeping the
/// variants here avoids a hand-maintained parallel wire schema while giving
/// native Rust and WASM callers one route-typed request surface.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum CleanChatRequest {
    PrepareDirectRequest(crate::atproto::chat::prepare_direct_request::Input),
    PublishDirectRequest(crate::atproto::chat::publish_direct_request::Input),
    CancelDirectRequestPreparation(crate::atproto::chat::cancel_direct_request_preparation::Input),
    GetDirectRequestOutcome(crate::atproto::chat::get_direct_request_outcome::Parameters),
    PublishDirectRequestKeys(crate::atproto::chat::publish_direct_request_keys::Input),
    AcceptConversation(AcceptConversationRequestBody),
    AcknowledgeEntries(AcknowledgeEntriesRequestBody),
    AcknowledgeWelcome(AcknowledgeWelcomeRequestBody),
    ActivateReset(ActivateResetRequestBody),
    CancelLeafRecovery(CancelLeafRecoveryRequestBody),
    CancelLeave(CancelLeaveRequestBody),
    CloseConversation(CloseConversationRequestBody),
    GetConversations(crate::atproto::chat::get_conversations::Parameters),
    CreateConversation(CreateConversationRequestBody),
    SendMessage(SendMessageRequestBody),
    GetConversationState(GetConversationStateRequestBody),
    GetDevices(GetDevicesRequestBody),
    GetDeviceKey(GetDeviceKeyRequestBody),
    GetEntries(crate::atproto::chat::get_entries::Parameters),
    GetLeafRecoveryInbox(GetLeafRecoveryInboxRequestBody),
    GetOwnDevices(GetOwnDevicesRequestBody),
    GetPendingWelcomes(GetPendingWelcomesRequestBody),
    GetSubscriptionTicket(GetSubscriptionTicketRequestBody),
    PublishTyping(PublishTypingRequestBody),
    RegisterPushGateway(RegisterPushGatewayRequestBody),
    RejectWelcome(RejectWelcomeRequestBody),
    RelaySpaceCredential(RelaySpaceCredentialRequestBody),
    RelaySpaceRead(RelaySpaceReadRequestBody),
    ReplenishKeyPackages(ReplenishKeyPackagesRequestBody),
    RequestLeafRecovery(RequestLeafRecoveryRequestBody),
    EnrollDevice(EnrollDeviceRequestBody),
    RequestLeave(RequestLeaveRequestBody),
    RequestReset(RequestResetRequestBody),
    RevokeDevice(RevokeDeviceRequestBody),
    SubmitTransition(SubmitTransitionRequestBody),
    SubscribeEvents(SubscribeEventsRequestBody),
    ApproveDevice(ApproveDeviceRequestBody),
    CreateInviteLink(CreateInviteLinkRequestBody),
    RevokeInviteLink(RevokeInviteLinkRequestBody),
    GetInviteLinkPreview(GetInviteLinkPreviewRequestBody),
    ListInviteLinks(ListInviteLinksRequestBody),
    RedeemInviteLink(RedeemInviteLinkRequestBody),
    ResolveJoinRequest(ResolveJoinRequestRequestBody),
    WithdrawJoinRequest(WithdrawJoinRequestRequestBody),
    ListJoinRequests(ListJoinRequestsRequestBody),
    ListOwnJoinRequests(ListOwnJoinRequestsRequestBody),
}

pub type AcceptConversationRequestBody = crate::atproto::chat::accept_conversation::Input;
pub type AcknowledgeEntriesRequestBody = crate::atproto::chat::acknowledge_entries::Input;
pub type AcknowledgeWelcomeRequestBody = crate::atproto::chat::acknowledge_welcome::Input;
pub type ActivateResetRequestBody = crate::atproto::chat::activate_reset::Input;
pub type CancelLeafRecoveryRequestBody = crate::atproto::chat::cancel_leaf_recovery::Input;
pub type CancelLeaveRequestBody = crate::atproto::chat::cancel_leave::Input;
pub type CloseConversationRequestBody = crate::atproto::chat::close_conversation::Input;
pub type CreateConversationRequestBody = crate::atproto::chat::create_conversation::Input;
pub type SendMessageRequestBody = crate::atproto::chat::send_message::Input;
pub type GetConversationStateRequestBody = crate::atproto::chat::get_conversation_state::Parameters;
pub type GetDevicesRequestBody = crate::atproto::chat::get_devices::Parameters;
pub type GetDeviceKeyRequestBody = crate::atproto::chat::get_device_key::Parameters;
pub type GetLeafRecoveryInboxRequestBody =
    crate::atproto::chat::get_leaf_recovery_inbox::Parameters;
pub type GetOwnDevicesRequestBody = crate::atproto::chat::get_own_devices::Parameters;
pub type GetPendingWelcomesRequestBody = crate::atproto::chat::get_pending_welcomes::Parameters;
pub type GetSubscriptionTicketRequestBody = crate::atproto::chat::get_subscription_ticket::Input;
pub type PublishTypingRequestBody = crate::atproto::chat::publish_typing::Input;
pub type RegisterPushGatewayRequestBody = crate::atproto::chat::register_push_gateway::Input;
pub type RejectWelcomeRequestBody = crate::atproto::chat::reject_welcome::Input;
pub type RelaySpaceCredentialRequestBody = crate::atproto::chat::relay_space_credential::Input;
pub type RelaySpaceReadRequestBody = crate::atproto::chat::relay_space_read::Input;
pub type ReplenishKeyPackagesRequestBody = crate::atproto::chat::replenish_key_packages::Input;
pub type RequestLeafRecoveryRequestBody = crate::atproto::chat::request_leaf_recovery::Input;
pub type EnrollDeviceRequestBody = crate::atproto::chat::enroll_device::Input;
pub type RequestLeaveRequestBody = crate::atproto::chat::request_leave::Input;
pub type RequestResetRequestBody = crate::atproto::chat::request_reset::Input;
pub type RevokeDeviceRequestBody = crate::atproto::chat::revoke_device::Input;
pub type ApproveDeviceRequestBody = crate::atproto::chat::approve_device::Input;
pub type SubmitTransitionRequestBody = crate::atproto::chat::submit_transition::Input;
pub type SubscribeEventsRequestBody = crate::atproto::chat::subscribe_events::Parameters;
pub type CreateInviteLinkRequestBody = crate::atproto::chat::create_invite_link::Input;
pub type RevokeInviteLinkRequestBody = crate::atproto::chat::revoke_invite_link::Input;
pub type GetInviteLinkPreviewRequestBody =
    crate::atproto::chat::get_invite_link_preview::Parameters;
pub type ListInviteLinksRequestBody = crate::atproto::chat::list_invite_links::Parameters;
pub type RedeemInviteLinkRequestBody = crate::atproto::chat::redeem_invite_link::Input;
pub type ResolveJoinRequestRequestBody = crate::atproto::chat::resolve_join_request::Input;
pub type WithdrawJoinRequestRequestBody = crate::atproto::chat::withdraw_join_request::Input;
pub type ListJoinRequestsRequestBody = crate::atproto::chat::list_join_requests::Parameters;
pub type ListOwnJoinRequestsRequestBody = crate::atproto::chat::list_own_join_requests::Parameters;

/// The binary body of a successful `relaySpaceRead`, returned verbatim.
///
/// The lexicon declares a `*/*` output, which Petrel models as raw bytes with
/// no generated `Output` type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaySpaceReadOutput {
    pub body: Vec<u8>,
}

/// A generated clean-chat success body, selected by the canonical operation.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum CleanChatResponse {
    PrepareDirectRequest(crate::atproto::chat::prepare_direct_request::Output),
    PublishDirectRequest(crate::atproto::chat::publish_direct_request::Output),
    CancelDirectRequestPreparation(crate::atproto::chat::cancel_direct_request_preparation::Output),
    GetDirectRequestOutcome(crate::atproto::chat::get_direct_request_outcome::Output),
    PublishDirectRequestKeys(crate::atproto::chat::publish_direct_request_keys::Output),
    AcceptConversation(crate::atproto::chat::accept_conversation::Output),
    AcknowledgeEntries(crate::atproto::chat::acknowledge_entries::Output),
    AcknowledgeWelcome(crate::atproto::chat::acknowledge_welcome::Output),
    ActivateReset(crate::atproto::chat::activate_reset::Output),
    CancelLeafRecovery(crate::atproto::chat::cancel_leaf_recovery::Output),
    CancelLeave(crate::atproto::chat::cancel_leave::Output),
    CloseConversation(crate::atproto::chat::close_conversation::Output),
    GetConversations(crate::atproto::chat::get_conversations::Output),
    CreateConversation(crate::atproto::chat::create_conversation::Output),
    SendMessage(crate::atproto::chat::send_message::Output),
    GetConversationState(crate::atproto::chat::get_conversation_state::Output),
    GetDevices(crate::atproto::chat::get_devices::Output),
    GetDeviceKey(crate::atproto::chat::get_device_key::Output),
    GetEntries(crate::atproto::chat::get_entries::Output),
    GetLeafRecoveryInbox(crate::atproto::chat::get_leaf_recovery_inbox::Output),
    GetOwnDevices(crate::atproto::chat::get_own_devices::Output),
    GetPendingWelcomes(crate::atproto::chat::get_pending_welcomes::Output),
    GetSubscriptionTicket(crate::atproto::chat::get_subscription_ticket::Output),
    PublishTyping(crate::atproto::chat::publish_typing::Output),
    RegisterPushGateway(crate::atproto::chat::register_push_gateway::Output),
    RejectWelcome(crate::atproto::chat::reject_welcome::Output),
    RelaySpaceCredential(crate::atproto::chat::relay_space_credential::Output),
    RelaySpaceRead(RelaySpaceReadOutput),
    ReplenishKeyPackages(crate::atproto::chat::replenish_key_packages::Output),
    RequestLeafRecovery(crate::atproto::chat::request_leaf_recovery::Output),
    EnrollDevice(crate::atproto::chat::enroll_device::Output),
    RequestLeave(crate::atproto::chat::request_leave::Output),
    RequestReset(crate::atproto::chat::request_reset::Output),
    RevokeDevice(crate::atproto::chat::revoke_device::Output),
    SubmitTransition(crate::atproto::chat::submit_transition::Output),
    SubscribeEvents(crate::atproto::chat::subscribe_events::Message),
    ApproveDevice(crate::atproto::chat::approve_device::Output),
    CreateInviteLink(crate::atproto::chat::create_invite_link::Output),
    RevokeInviteLink(crate::atproto::chat::revoke_invite_link::Output),
    GetInviteLinkPreview(crate::atproto::chat::get_invite_link_preview::Output),
    ListInviteLinks(crate::atproto::chat::list_invite_links::Output),
    RedeemInviteLink(crate::atproto::chat::redeem_invite_link::Output),
    ResolveJoinRequest(crate::atproto::chat::resolve_join_request::Output),
    WithdrawJoinRequest(crate::atproto::chat::withdraw_join_request::Output),
    ListJoinRequests(crate::atproto::chat::list_join_requests::Output),
    ListOwnJoinRequests(crate::atproto::chat::list_own_join_requests::Output),
}

pub use crate::atproto::GeneratedXrpcError;

/// A generated clean-chat error body, selected by the canonical operation.
#[derive(Debug, Clone, PartialEq)]
pub enum CleanChatError {
    PrepareDirectRequest(GeneratedXrpcError<crate::atproto::chat::prepare_direct_request::Error>),
    PublishDirectRequest(GeneratedXrpcError<crate::atproto::chat::publish_direct_request::Error>),
    CancelDirectRequestPreparation(
        GeneratedXrpcError<crate::atproto::chat::cancel_direct_request_preparation::Error>,
    ),
    GetDirectRequestOutcome(
        GeneratedXrpcError<crate::atproto::chat::get_direct_request_outcome::Error>,
    ),
    PublishDirectRequestKeys(
        GeneratedXrpcError<crate::atproto::chat::publish_direct_request_keys::Error>,
    ),
    AcceptConversation(GeneratedXrpcError<crate::atproto::chat::accept_conversation::Error>),
    AcknowledgeEntries(GeneratedXrpcError<crate::atproto::chat::acknowledge_entries::Error>),
    AcknowledgeWelcome(GeneratedXrpcError<crate::atproto::chat::acknowledge_welcome::Error>),
    ActivateReset(GeneratedXrpcError<crate::atproto::chat::activate_reset::Error>),
    CancelLeafRecovery(GeneratedXrpcError<crate::atproto::chat::cancel_leaf_recovery::Error>),
    CancelLeave(GeneratedXrpcError<crate::atproto::chat::cancel_leave::Error>),
    CloseConversation(GeneratedXrpcError<crate::atproto::chat::close_conversation::Error>),
    GetConversations(GeneratedXrpcError<crate::atproto::chat::get_conversations::Error>),
    CreateConversation(GeneratedXrpcError<crate::atproto::chat::create_conversation::Error>),
    SendMessage(GeneratedXrpcError<crate::atproto::chat::send_message::Error>),
    GetConversationState(GeneratedXrpcError<crate::atproto::chat::get_conversation_state::Error>),
    GetDevices(GeneratedXrpcError<crate::atproto::chat::get_devices::Error>),
    GetDeviceKey(GeneratedXrpcError<crate::atproto::chat::get_device_key::Error>),
    GetEntries(GeneratedXrpcError<crate::atproto::chat::get_entries::Error>),
    GetLeafRecoveryInbox(GeneratedXrpcError<crate::atproto::chat::get_leaf_recovery_inbox::Error>),
    GetOwnDevices(GeneratedXrpcError<crate::atproto::chat::get_own_devices::Error>),
    GetPendingWelcomes(GeneratedXrpcError<crate::atproto::chat::get_pending_welcomes::Error>),
    GetSubscriptionTicket(GeneratedXrpcError<crate::atproto::chat::get_subscription_ticket::Error>),
    PublishTyping(GeneratedXrpcError<crate::atproto::chat::publish_typing::Error>),
    RegisterPushGateway(GeneratedXrpcError<crate::atproto::chat::register_push_gateway::Error>),
    RejectWelcome(GeneratedXrpcError<crate::atproto::chat::reject_welcome::Error>),
    RelaySpaceCredential(GeneratedXrpcError<crate::atproto::chat::relay_space_credential::Error>),
    RelaySpaceRead(GeneratedXrpcError<crate::atproto::chat::relay_space_read::Error>),
    ReplenishKeyPackages(GeneratedXrpcError<crate::atproto::chat::replenish_key_packages::Error>),
    RequestLeafRecovery(GeneratedXrpcError<crate::atproto::chat::request_leaf_recovery::Error>),
    EnrollDevice(GeneratedXrpcError<crate::atproto::chat::enroll_device::Error>),
    RequestLeave(GeneratedXrpcError<crate::atproto::chat::request_leave::Error>),
    RequestReset(GeneratedXrpcError<crate::atproto::chat::request_reset::Error>),
    RevokeDevice(GeneratedXrpcError<crate::atproto::chat::revoke_device::Error>),
    SubmitTransition(GeneratedXrpcError<crate::atproto::chat::submit_transition::Error>),
    SubscribeEvents(GeneratedXrpcError<crate::atproto::chat::subscribe_events::Error>),
    ApproveDevice(GeneratedXrpcError<crate::atproto::chat::approve_device::Error>),
    CreateInviteLink(GeneratedXrpcError<crate::atproto::chat::create_invite_link::Error>),
    RevokeInviteLink(GeneratedXrpcError<crate::atproto::chat::revoke_invite_link::Error>),
    GetInviteLinkPreview(GeneratedXrpcError<crate::atproto::chat::get_invite_link_preview::Error>),
    ListInviteLinks(GeneratedXrpcError<crate::atproto::chat::list_invite_links::Error>),
    RedeemInviteLink(GeneratedXrpcError<crate::atproto::chat::redeem_invite_link::Error>),
    ResolveJoinRequest(GeneratedXrpcError<crate::atproto::chat::resolve_join_request::Error>),
    WithdrawJoinRequest(GeneratedXrpcError<crate::atproto::chat::withdraw_join_request::Error>),
    ListJoinRequests(GeneratedXrpcError<crate::atproto::chat::list_join_requests::Error>),
    ListOwnJoinRequests(GeneratedXrpcError<crate::atproto::chat::list_own_join_requests::Error>),
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanChatOperationFfi {
    PrepareDirectRequest,
    PublishDirectRequest,
    CancelDirectRequestPreparation,
    GetDirectRequestOutcome,
    PublishDirectRequestKeys,
    AcceptConversation,
    AcknowledgeEntries,
    AcknowledgeWelcome,
    ActivateReset,
    CancelLeafRecovery,
    CancelLeave,
    CloseConversation,
    GetConversations,
    CreateConversation,
    SendMessage,
    GetConversationState,
    GetDevices,
    GetDeviceKey,
    GetEntries,
    GetLeafRecoveryInbox,
    GetOwnDevices,
    GetPendingWelcomes,
    GetSubscriptionTicket,
    PublishTyping,
    RegisterPushGateway,
    RejectWelcome,
    RelaySpaceCredential,
    RelaySpaceRead,
    ReplenishKeyPackages,
    RequestLeafRecovery,
    EnrollDevice,
    RequestLeave,
    RequestReset,
    RevokeDevice,
    SubmitTransition,
    SubscribeEvents,
    ApproveDevice,
    CreateInviteLink,
    RevokeInviteLink,
    GetInviteLinkPreview,
    ListInviteLinks,
    RedeemInviteLink,
    ResolveJoinRequest,
    WithdrawJoinRequest,
    ListJoinRequests,
    ListOwnJoinRequests,
}

#[cfg(not(target_arch = "wasm32"))]
impl From<CleanChatOperationFfi> for CanonicalOperation {
    fn from(operation: CleanChatOperationFfi) -> Self {
        match operation {
            CleanChatOperationFfi::PrepareDirectRequest => Self::PrepareDirectRequest,
            CleanChatOperationFfi::PublishDirectRequest => Self::PublishDirectRequest,
            CleanChatOperationFfi::CancelDirectRequestPreparation => {
                Self::CancelDirectRequestPreparation
            }
            CleanChatOperationFfi::GetDirectRequestOutcome => Self::GetDirectRequestOutcome,
            CleanChatOperationFfi::PublishDirectRequestKeys => Self::PublishDirectRequestKeys,
            CleanChatOperationFfi::AcceptConversation => Self::AcceptConversation,
            CleanChatOperationFfi::AcknowledgeEntries => Self::AcknowledgeEntries,
            CleanChatOperationFfi::AcknowledgeWelcome => Self::AcknowledgeWelcome,
            CleanChatOperationFfi::ActivateReset => Self::ActivateReset,
            CleanChatOperationFfi::CancelLeafRecovery => Self::CancelLeafRecovery,
            CleanChatOperationFfi::CancelLeave => Self::CancelLeave,
            CleanChatOperationFfi::CloseConversation => Self::CloseConversation,
            CleanChatOperationFfi::GetConversations => Self::GetConversations,
            CleanChatOperationFfi::CreateConversation => Self::CreateConversation,
            CleanChatOperationFfi::SendMessage => Self::SendMessage,
            CleanChatOperationFfi::GetConversationState => Self::GetConversationState,
            CleanChatOperationFfi::GetDevices => Self::GetDevices,
            CleanChatOperationFfi::GetDeviceKey => Self::GetDeviceKey,
            CleanChatOperationFfi::GetEntries => Self::GetEntries,
            CleanChatOperationFfi::GetLeafRecoveryInbox => Self::GetLeafRecoveryInbox,
            CleanChatOperationFfi::GetOwnDevices => Self::GetOwnDevices,
            CleanChatOperationFfi::GetPendingWelcomes => Self::GetPendingWelcomes,
            CleanChatOperationFfi::GetSubscriptionTicket => Self::GetSubscriptionTicket,
            CleanChatOperationFfi::PublishTyping => Self::PublishTyping,
            CleanChatOperationFfi::RegisterPushGateway => Self::RegisterPushGateway,
            CleanChatOperationFfi::RejectWelcome => Self::RejectWelcome,
            CleanChatOperationFfi::RelaySpaceCredential => Self::RelaySpaceCredential,
            CleanChatOperationFfi::RelaySpaceRead => Self::RelaySpaceRead,
            CleanChatOperationFfi::ReplenishKeyPackages => Self::ReplenishKeyPackages,
            CleanChatOperationFfi::RequestLeafRecovery => Self::RequestLeafRecovery,
            CleanChatOperationFfi::EnrollDevice => Self::EnrollDevice,
            CleanChatOperationFfi::RequestLeave => Self::RequestLeave,
            CleanChatOperationFfi::RequestReset => Self::RequestReset,
            CleanChatOperationFfi::RevokeDevice => Self::RevokeDevice,
            CleanChatOperationFfi::SubmitTransition => Self::SubmitTransition,
            CleanChatOperationFfi::SubscribeEvents => Self::SubscribeEvents,
            CleanChatOperationFfi::ApproveDevice => Self::ApproveDevice,
            CleanChatOperationFfi::CreateInviteLink => Self::CreateInviteLink,
            CleanChatOperationFfi::RevokeInviteLink => Self::RevokeInviteLink,
            CleanChatOperationFfi::GetInviteLinkPreview => Self::GetInviteLinkPreview,
            CleanChatOperationFfi::ListInviteLinks => Self::ListInviteLinks,
            CleanChatOperationFfi::RedeemInviteLink => Self::RedeemInviteLink,
            CleanChatOperationFfi::ResolveJoinRequest => Self::ResolveJoinRequest,
            CleanChatOperationFfi::WithdrawJoinRequest => Self::WithdrawJoinRequest,
            CleanChatOperationFfi::ListJoinRequests => Self::ListJoinRequests,
            CleanChatOperationFfi::ListOwnJoinRequests => Self::ListOwnJoinRequests,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<CanonicalOperation> for CleanChatOperationFfi {
    fn from(operation: CanonicalOperation) -> Self {
        match operation {
            CanonicalOperation::PrepareDirectRequest => Self::PrepareDirectRequest,
            CanonicalOperation::PublishDirectRequest => Self::PublishDirectRequest,
            CanonicalOperation::CancelDirectRequestPreparation => {
                Self::CancelDirectRequestPreparation
            }
            CanonicalOperation::GetDirectRequestOutcome => Self::GetDirectRequestOutcome,
            CanonicalOperation::PublishDirectRequestKeys => Self::PublishDirectRequestKeys,
            CanonicalOperation::AcceptConversation => Self::AcceptConversation,
            CanonicalOperation::AcknowledgeEntries => Self::AcknowledgeEntries,
            CanonicalOperation::AcknowledgeWelcome => Self::AcknowledgeWelcome,
            CanonicalOperation::ActivateReset => Self::ActivateReset,
            CanonicalOperation::CancelLeafRecovery => Self::CancelLeafRecovery,
            CanonicalOperation::CancelLeave => Self::CancelLeave,
            CanonicalOperation::CloseConversation => Self::CloseConversation,
            CanonicalOperation::GetConversations => Self::GetConversations,
            CanonicalOperation::CreateConversation => Self::CreateConversation,
            CanonicalOperation::SendMessage => Self::SendMessage,
            CanonicalOperation::GetConversationState => Self::GetConversationState,
            CanonicalOperation::GetDevices => Self::GetDevices,
            CanonicalOperation::GetDeviceKey => Self::GetDeviceKey,
            CanonicalOperation::GetEntries => Self::GetEntries,
            CanonicalOperation::GetLeafRecoveryInbox => Self::GetLeafRecoveryInbox,
            CanonicalOperation::GetOwnDevices => Self::GetOwnDevices,
            CanonicalOperation::GetPendingWelcomes => Self::GetPendingWelcomes,
            CanonicalOperation::GetSubscriptionTicket => Self::GetSubscriptionTicket,
            CanonicalOperation::PublishTyping => Self::PublishTyping,
            CanonicalOperation::RegisterPushGateway => Self::RegisterPushGateway,
            CanonicalOperation::RejectWelcome => Self::RejectWelcome,
            CanonicalOperation::RelaySpaceCredential => Self::RelaySpaceCredential,
            CanonicalOperation::RelaySpaceRead => Self::RelaySpaceRead,
            CanonicalOperation::ReplenishKeyPackages => Self::ReplenishKeyPackages,
            CanonicalOperation::RequestLeafRecovery => Self::RequestLeafRecovery,
            CanonicalOperation::EnrollDevice => Self::EnrollDevice,
            CanonicalOperation::RequestLeave => Self::RequestLeave,
            CanonicalOperation::RequestReset => Self::RequestReset,
            CanonicalOperation::RevokeDevice => Self::RevokeDevice,
            CanonicalOperation::SubmitTransition => Self::SubmitTransition,
            CanonicalOperation::SubscribeEvents => Self::SubscribeEvents,
            CanonicalOperation::ApproveDevice => Self::ApproveDevice,
            CanonicalOperation::CreateInviteLink => Self::CreateInviteLink,
            CanonicalOperation::RevokeInviteLink => Self::RevokeInviteLink,
            CanonicalOperation::GetInviteLinkPreview => Self::GetInviteLinkPreview,
            CanonicalOperation::ListInviteLinks => Self::ListInviteLinks,
            CanonicalOperation::RedeemInviteLink => Self::RedeemInviteLink,
            CanonicalOperation::ResolveJoinRequest => Self::ResolveJoinRequest,
            CanonicalOperation::WithdrawJoinRequest => Self::WithdrawJoinRequest,
            CanonicalOperation::ListJoinRequests => Self::ListJoinRequests,
            CanonicalOperation::ListOwnJoinRequests => Self::ListOwnJoinRequests,
        }
    }
}

/// UniFFI-safe device context. The platform gateway retains the opaque Nest
/// session and attaches account authentication only while submitting.
#[cfg(not(target_arch = "wasm32"))]
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CleanChatAuthContextFfi {
    pub device_id: String,
    pub auth_generation: Option<i64>,
}

#[cfg(not(target_arch = "wasm32"))]
impl From<CleanChatAuthContextFfi> for CleanChatAuthContext {
    fn from(context: CleanChatAuthContextFfi) -> Self {
        Self {
            device_id: context.device_id,
            auth_generation: context.auth_generation,
        }
    }
}

/// UniFFI-safe prepared request. The request body is the generated DTO's JSON
/// bytes; platform clients own authenticated HTTP execution through the
/// gateway. Prepared requests never contain access tokens or DPoP material.
#[cfg(not(target_arch = "wasm32"))]
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CleanChatPreparedRequestFfi {
    pub operation: CleanChatOperationFfi,
    pub method: String,
    pub path: String,
    pub body: Option<Vec<u8>>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct CleanChatSigningContextFfi {
    pub actor_did: String,
    pub device_id: String,
    pub auth_generation: Option<i64>,
}

#[cfg(not(target_arch = "wasm32"))]
impl From<CleanChatSigningContextFfi> for CleanChatSigningContext {
    fn from(context: CleanChatSigningContextFfi) -> Self {
        Self {
            actor_did: context.actor_did,
            device_id: context.device_id,
            auth_generation: context.auth_generation,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Error))]
pub enum CleanChatTransportFfiError {
    #[error("invalid clean-chat transport request: {detail}")]
    InvalidRequest { detail: String },
}

fn ffi_error(error: impl std::fmt::Display) -> CleanChatTransportFfiError {
    CleanChatTransportFfiError::InvalidRequest {
        detail: error.to_string(),
    }
}

/// Petrel's generated query `Parameters` have no serde form. The platform
/// sends them as the generated DTO JSON object, whose member names are the
/// lexicon parameter names, so each member maps onto query pairs exactly as
/// the query string spells them (arrays repeat the name; `null` is absent).
pub fn query_params_from_json<P: petrel_core::FromQueryParams>(
    body: &[u8],
) -> Result<P, TransportError> {
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|error| TransportError::Decoding(error.to_string()))?;
    let mut pairs: Vec<(String, String)> = Vec::new();
    match &value {
        serde_json::Value::Null => {}
        serde_json::Value::Object(object) => {
            for (key, value) in object {
                if key == "$type" {
                    continue;
                }
                match value {
                    serde_json::Value::Array(values) => {
                        for value in values {
                            pairs.push((key.clone(), query_json_scalar(value)?));
                        }
                    }
                    serde_json::Value::Null => {}
                    value => pairs.push((key.clone(), query_json_scalar(value)?)),
                }
            }
        }
        _ => {
            return Err(TransportError::Decoding(
                "generated query request is not an object".into(),
            ))
        }
    }
    let borrowed: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    P::from_query_params(&borrowed).map_err(|error| TransportError::Decoding(error.to_string()))
}

fn query_json_scalar(value: &serde_json::Value) -> Result<String, TransportError> {
    match value {
        serde_json::Value::String(value) => Ok(value.clone()),
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => Ok(value.to_string()),
        _ => Err(TransportError::Decoding(
            "generated query parameter is not a scalar".into(),
        )),
    }
}

fn parse_query_req<T: petrel_core::FromQueryParams, R>(
    body: &[u8],
    f: impl FnOnce(T) -> R,
) -> Result<R, CleanChatTransportFfiError> {
    query_params_from_json::<T>(body).map(f).map_err(ffi_error)
}

fn parse_json_req<T: serde::de::DeserializeOwned, R>(
    body: &[u8],
    f: impl FnOnce(T) -> R,
) -> Result<R, CleanChatTransportFfiError> {
    serde_json::from_slice::<T>(body).map(f).map_err(ffi_error)
}

fn parse_ffi_request(
    operation: CanonicalOperation,
    body: &[u8],
) -> Result<CleanChatRequest, CleanChatTransportFfiError> {
    validate_direct_endpoint_raw(operation, body).map_err(ffi_error)?;
    match operation {
        CanonicalOperation::PrepareDirectRequest => {
            parse_json_req(body, CleanChatRequest::PrepareDirectRequest)
        }
        CanonicalOperation::PublishDirectRequest => {
            parse_json_req(body, CleanChatRequest::PublishDirectRequest)
        }
        CanonicalOperation::CancelDirectRequestPreparation => {
            parse_json_req(body, CleanChatRequest::CancelDirectRequestPreparation)
        }
        CanonicalOperation::GetDirectRequestOutcome => {
            parse_query_req(body, CleanChatRequest::GetDirectRequestOutcome)
        }
        CanonicalOperation::PublishDirectRequestKeys => {
            parse_json_req(body, CleanChatRequest::PublishDirectRequestKeys)
        }
        CanonicalOperation::AcceptConversation => {
            parse_json_req(body, CleanChatRequest::AcceptConversation)
        }
        CanonicalOperation::AcknowledgeEntries => {
            parse_json_req(body, CleanChatRequest::AcknowledgeEntries)
        }
        CanonicalOperation::AcknowledgeWelcome => {
            parse_json_req(body, CleanChatRequest::AcknowledgeWelcome)
        }
        CanonicalOperation::ActivateReset => parse_json_req(body, CleanChatRequest::ActivateReset),
        CanonicalOperation::CancelLeafRecovery => {
            parse_json_req(body, CleanChatRequest::CancelLeafRecovery)
        }
        CanonicalOperation::CancelLeave => parse_json_req(body, CleanChatRequest::CancelLeave),
        CanonicalOperation::CloseConversation => {
            parse_json_req(body, CleanChatRequest::CloseConversation)
        }
        CanonicalOperation::GetConversations => {
            parse_query_req(body, CleanChatRequest::GetConversations)
        }
        CanonicalOperation::CreateConversation => {
            parse_json_req(body, CleanChatRequest::CreateConversation)
        }
        CanonicalOperation::SendMessage => parse_json_req(body, CleanChatRequest::SendMessage),
        CanonicalOperation::GetConversationState => {
            parse_query_req(body, CleanChatRequest::GetConversationState)
        }
        CanonicalOperation::GetDevices => parse_query_req(body, CleanChatRequest::GetDevices),
        CanonicalOperation::GetDeviceKey => parse_query_req(body, CleanChatRequest::GetDeviceKey),
        CanonicalOperation::GetEntries => parse_query_req(body, CleanChatRequest::GetEntries),
        CanonicalOperation::GetLeafRecoveryInbox => {
            parse_query_req(body, CleanChatRequest::GetLeafRecoveryInbox)
        }
        CanonicalOperation::GetOwnDevices => parse_query_req(body, CleanChatRequest::GetOwnDevices),
        CanonicalOperation::GetPendingWelcomes => {
            parse_query_req(body, CleanChatRequest::GetPendingWelcomes)
        }
        CanonicalOperation::GetSubscriptionTicket => {
            parse_json_req(body, CleanChatRequest::GetSubscriptionTicket)
        }
        CanonicalOperation::PublishTyping => parse_json_req(body, CleanChatRequest::PublishTyping),
        CanonicalOperation::RegisterPushGateway => {
            parse_json_req(body, CleanChatRequest::RegisterPushGateway)
        }
        CanonicalOperation::RejectWelcome => parse_json_req(body, CleanChatRequest::RejectWelcome),
        CanonicalOperation::RelaySpaceCredential => {
            parse_json_req(body, CleanChatRequest::RelaySpaceCredential)
        }
        CanonicalOperation::RelaySpaceRead => {
            parse_json_req(body, CleanChatRequest::RelaySpaceRead)
        }
        CanonicalOperation::ReplenishKeyPackages => {
            parse_json_req(body, CleanChatRequest::ReplenishKeyPackages)
        }
        CanonicalOperation::RequestLeafRecovery => {
            parse_json_req(body, CleanChatRequest::RequestLeafRecovery)
        }
        CanonicalOperation::EnrollDevice => parse_json_req(body, CleanChatRequest::EnrollDevice),
        CanonicalOperation::RequestLeave => parse_json_req(body, CleanChatRequest::RequestLeave),
        CanonicalOperation::RequestReset => parse_json_req(body, CleanChatRequest::RequestReset),
        CanonicalOperation::RevokeDevice => parse_json_req(body, CleanChatRequest::RevokeDevice),
        CanonicalOperation::SubmitTransition => {
            parse_json_req(body, CleanChatRequest::SubmitTransition)
        }
        CanonicalOperation::SubscribeEvents => {
            parse_query_req(body, CleanChatRequest::SubscribeEvents)
        }
        CanonicalOperation::ApproveDevice => parse_json_req(body, CleanChatRequest::ApproveDevice),
        CanonicalOperation::CreateInviteLink => {
            parse_json_req(body, CleanChatRequest::CreateInviteLink)
        }
        CanonicalOperation::RevokeInviteLink => {
            parse_json_req(body, CleanChatRequest::RevokeInviteLink)
        }
        CanonicalOperation::GetInviteLinkPreview => {
            parse_query_req(body, CleanChatRequest::GetInviteLinkPreview)
        }
        CanonicalOperation::ListInviteLinks => {
            parse_query_req(body, CleanChatRequest::ListInviteLinks)
        }
        CanonicalOperation::RedeemInviteLink => {
            parse_json_req(body, CleanChatRequest::RedeemInviteLink)
        }
        CanonicalOperation::ResolveJoinRequest => {
            parse_json_req(body, CleanChatRequest::ResolveJoinRequest)
        }
        CanonicalOperation::WithdrawJoinRequest => {
            parse_json_req(body, CleanChatRequest::WithdrawJoinRequest)
        }
        CanonicalOperation::ListJoinRequests => {
            parse_query_req(body, CleanChatRequest::ListJoinRequests)
        }
        CanonicalOperation::ListOwnJoinRequests => {
            parse_query_req(body, CleanChatRequest::ListOwnJoinRequests)
        }
    }
}

/// Prepare one generated clean-chat route for iOS/Android. `request_json` must
/// be the platform's generated DTO JSON, not a hand-maintained wire schema.
#[cfg(not(target_arch = "wasm32"))]
#[uniffi::export]
pub fn prepare_clean_chat_request(
    auth: CleanChatAuthContextFfi,
    operation: CleanChatOperationFfi,
    request_json: Vec<u8>,
) -> Result<CleanChatPreparedRequestFfi, CleanChatTransportFfiError> {
    let operation = operation.into();
    let request = parse_ffi_request(operation, &request_json)?;
    let prepared = request.prepare(&auth.into()).map_err(ffi_error)?;
    Ok(CleanChatPreparedRequestFfi {
        operation: prepared.operation.into(),
        method: prepared.method,
        path: prepared.path,
        body: prepared.body,
    })
}

/// Convenience alias for `prepare_clean_chat_request` for mutation signing callers.
#[cfg(not(target_arch = "wasm32"))]
pub fn prepare_clean_chat_signed_request(
    auth: CleanChatAuthContextFfi,
    operation: CleanChatOperationFfi,
    request_json: Vec<u8>,
) -> Result<CleanChatPreparedRequestFfi, CleanChatTransportFfiError> {
    prepare_clean_chat_request(auth, operation, request_json)
}

/// Strictly decode a successful clean-chat response through its generated
/// output type and return canonical generated JSON for the platform adapter.
#[cfg(not(target_arch = "wasm32"))]
#[uniffi::export]
pub fn decode_clean_chat_response(
    operation: CleanChatOperationFfi,
    response_json: Vec<u8>,
) -> Result<Vec<u8>, CleanChatTransportFfiError> {
    let response =
        CleanChatResponse::decode(operation.into(), &response_json).map_err(ffi_error)?;
    match response {
        CleanChatResponse::PrepareDirectRequest(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::PublishDirectRequest(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::CancelDirectRequestPreparation(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::GetDirectRequestOutcome(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::PublishDirectRequestKeys(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::AcceptConversation(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::AcknowledgeEntries(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::AcknowledgeWelcome(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::ActivateReset(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::CancelLeafRecovery(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::CancelLeave(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::CloseConversation(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::GetConversations(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::CreateConversation(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::SendMessage(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::GetConversationState(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::GetDevices(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::GetDeviceKey(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::GetEntries(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::GetLeafRecoveryInbox(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::GetOwnDevices(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::GetPendingWelcomes(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::GetSubscriptionTicket(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::PublishTyping(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::RegisterPushGateway(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::RejectWelcome(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::RelaySpaceCredential(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::RelaySpaceRead(value) => Ok(value.body.to_vec()),
        CleanChatResponse::ReplenishKeyPackages(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::RequestLeafRecovery(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::EnrollDevice(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::RequestLeave(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::RequestReset(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::RevokeDevice(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::SubmitTransition(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::SubscribeEvents(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::ApproveDevice(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::CreateInviteLink(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::RevokeInviteLink(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::GetInviteLinkPreview(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::ListInviteLinks(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::RedeemInviteLink(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::ResolveJoinRequest(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::WithdrawJoinRequest(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::ListJoinRequests(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatResponse::ListOwnJoinRequests(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
    }
}

/// Strictly decode one generated clean-chat XRPC error body and return its
/// canonical generated JSON for the platform adapter.
#[cfg(not(target_arch = "wasm32"))]
#[uniffi::export]
pub fn decode_clean_chat_error(
    operation: CleanChatOperationFfi,
    error_json: Vec<u8>,
) -> Result<Vec<u8>, CleanChatTransportFfiError> {
    let error = CleanChatError::decode(operation.into(), &error_json).map_err(ffi_error)?;
    match error {
        CleanChatError::PrepareDirectRequest(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::PublishDirectRequest(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::CancelDirectRequestPreparation(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::GetDirectRequestOutcome(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::PublishDirectRequestKeys(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::AcceptConversation(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::AcknowledgeEntries(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::AcknowledgeWelcome(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::ActivateReset(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::CancelLeafRecovery(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::CancelLeave(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::CloseConversation(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::GetConversations(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::CreateConversation(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::SendMessage(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::GetConversationState(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::GetDevices(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::GetDeviceKey(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::GetEntries(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::GetLeafRecoveryInbox(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::GetOwnDevices(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::GetPendingWelcomes(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::GetSubscriptionTicket(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::PublishTyping(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::RegisterPushGateway(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::RejectWelcome(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::RelaySpaceCredential(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::RelaySpaceRead(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::ReplenishKeyPackages(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::RequestLeafRecovery(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::EnrollDevice(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::RequestLeave(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::RequestReset(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::RevokeDevice(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::SubmitTransition(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::SubscribeEvents(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::ApproveDevice(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::CreateInviteLink(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::RevokeInviteLink(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::GetInviteLinkPreview(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::ListInviteLinks(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::RedeemInviteLink(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::ResolveJoinRequest(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::WithdrawJoinRequest(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::ListJoinRequests(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
        CleanChatError::ListOwnJoinRequests(value) => {
            crate::atproto::json::to_vec(&value).map_err(ffi_error)
        }
    }
}

impl CleanChatRequest {
    pub fn operation(&self) -> CanonicalOperation {
        match self {
            Self::PrepareDirectRequest(_) => CanonicalOperation::PrepareDirectRequest,
            Self::PublishDirectRequest(_) => CanonicalOperation::PublishDirectRequest,
            Self::CancelDirectRequestPreparation(_) => {
                CanonicalOperation::CancelDirectRequestPreparation
            }
            Self::GetDirectRequestOutcome(_) => CanonicalOperation::GetDirectRequestOutcome,
            Self::PublishDirectRequestKeys(_) => CanonicalOperation::PublishDirectRequestKeys,
            Self::AcceptConversation(_) => CanonicalOperation::AcceptConversation,
            Self::AcknowledgeEntries(_) => CanonicalOperation::AcknowledgeEntries,
            Self::AcknowledgeWelcome(_) => CanonicalOperation::AcknowledgeWelcome,
            Self::ActivateReset(_) => CanonicalOperation::ActivateReset,
            Self::CancelLeafRecovery(_) => CanonicalOperation::CancelLeafRecovery,
            Self::CancelLeave(_) => CanonicalOperation::CancelLeave,
            Self::CloseConversation(_) => CanonicalOperation::CloseConversation,
            Self::GetConversations(_) => CanonicalOperation::GetConversations,
            Self::CreateConversation(_) => CanonicalOperation::CreateConversation,
            Self::SendMessage(_) => CanonicalOperation::SendMessage,
            Self::GetConversationState(_) => CanonicalOperation::GetConversationState,
            Self::GetDevices(_) => CanonicalOperation::GetDevices,
            Self::GetDeviceKey(_) => CanonicalOperation::GetDeviceKey,
            Self::GetEntries(_) => CanonicalOperation::GetEntries,
            Self::GetLeafRecoveryInbox(_) => CanonicalOperation::GetLeafRecoveryInbox,
            Self::GetOwnDevices(_) => CanonicalOperation::GetOwnDevices,
            Self::GetPendingWelcomes(_) => CanonicalOperation::GetPendingWelcomes,
            Self::GetSubscriptionTicket(_) => CanonicalOperation::GetSubscriptionTicket,
            Self::PublishTyping(_) => CanonicalOperation::PublishTyping,
            Self::RegisterPushGateway(_) => CanonicalOperation::RegisterPushGateway,
            Self::RejectWelcome(_) => CanonicalOperation::RejectWelcome,
            Self::RelaySpaceCredential(_) => CanonicalOperation::RelaySpaceCredential,
            Self::RelaySpaceRead(_) => CanonicalOperation::RelaySpaceRead,
            Self::ReplenishKeyPackages(_) => CanonicalOperation::ReplenishKeyPackages,
            Self::RequestLeafRecovery(_) => CanonicalOperation::RequestLeafRecovery,
            Self::EnrollDevice(_) => CanonicalOperation::EnrollDevice,
            Self::RequestLeave(_) => CanonicalOperation::RequestLeave,
            Self::RequestReset(_) => CanonicalOperation::RequestReset,
            Self::RevokeDevice(_) => CanonicalOperation::RevokeDevice,
            Self::SubmitTransition(_) => CanonicalOperation::SubmitTransition,
            Self::SubscribeEvents(_) => CanonicalOperation::SubscribeEvents,
            Self::ApproveDevice(_) => CanonicalOperation::ApproveDevice,
            Self::CreateInviteLink(_) => CanonicalOperation::CreateInviteLink,
            Self::RevokeInviteLink(_) => CanonicalOperation::RevokeInviteLink,
            Self::GetInviteLinkPreview(_) => CanonicalOperation::GetInviteLinkPreview,
            Self::ListInviteLinks(_) => CanonicalOperation::ListInviteLinks,
            Self::RedeemInviteLink(_) => CanonicalOperation::RedeemInviteLink,
            Self::ResolveJoinRequest(_) => CanonicalOperation::ResolveJoinRequest,
            Self::WithdrawJoinRequest(_) => CanonicalOperation::WithdrawJoinRequest,
            Self::ListJoinRequests(_) => CanonicalOperation::ListJoinRequests,
            Self::ListOwnJoinRequests(_) => CanonicalOperation::ListOwnJoinRequests,
        }
    }

    /// Serialize the generated request and attach the authenticated transport
    /// context. GET query parameters use the generated field names exactly.
    pub fn prepare(&self, auth: &CleanChatAuthContext) -> Result<PreparedRequest, TransportError> {
        let internal = auth.as_internal();
        match self {
            Self::PrepareDirectRequest(request) => prepare_direct_request_json(&internal, auth.auth_generation, self.operation(), request),
            Self::PublishDirectRequest(request) => prepare_direct_request_json(&internal, auth.auth_generation, self.operation(), request),
            Self::CancelDirectRequestPreparation(request) => prepare_direct_request_json(&internal, auth.auth_generation, self.operation(), request),
            Self::GetDirectRequestOutcome(request) => query_request(&internal, self.operation(), request),
            Self::PublishDirectRequestKeys(request) => prepare_direct_request_json(&internal, auth.auth_generation, self.operation(), request),
            Self::GetConversations(request) => query_request(&internal, self.operation(), request),
            Self::GetConversationState(request) => query_request(&internal, self.operation(), request),
            Self::GetDevices(request) => query_request(&internal, self.operation(), request),
            Self::GetDeviceKey(request) => query_request(&internal, self.operation(), request),
            Self::GetEntries(request) => query_request(&internal, self.operation(), request),
            Self::GetLeafRecoveryInbox(request) => query_request(&internal, self.operation(), request),
            Self::GetOwnDevices(request) => query_request(&internal, self.operation(), request),
            Self::GetPendingWelcomes(request) => query_request(&internal, self.operation(), request),
            Self::SubscribeEvents(_) => Err(TransportError::UnsupportedOperation {
                operation: self.operation(),
                reason: "subscribeEvents is a WebSocket subscription; use the platform streaming adapter",
            }),
            Self::AcceptConversation(request) => {
                let raw=serialize_json(request)?;
                let v2=crate::chat_v2::transcript::direct_request::direct_request_acceptance_endpoint_is_v2(&raw).map_err(|e|TransportError::Serialization(e.to_string()))?;
                if v2 {prepare_direct_request_json(&internal,auth.auth_generation,self.operation(),request)} else {prepare_json_request(&internal, auth.auth_generation, self.operation(), request)}
            },
            Self::AcknowledgeEntries(request) => prepare_unsigned_json_request(&internal, self.operation(), request),
            Self::AcknowledgeWelcome(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::ActivateReset(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::CancelLeafRecovery(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::CancelLeave(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::CloseConversation(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::CreateConversation(request) => {
                prepare_json_request(&internal, auth.auth_generation, self.operation(), request)
            }
            Self::SendMessage(request) => {
                prepare_json_request(&internal, auth.auth_generation, self.operation(), request)
            }
            Self::PublishTyping(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::RegisterPushGateway(request) => prepare_unsigned_json_request(&internal, self.operation(), request),
            Self::GetSubscriptionTicket(request) => prepare_unsigned_json_request(&internal, self.operation(), request),
            Self::RejectWelcome(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::RelaySpaceCredential(request) => prepare_unsigned_json_request(&internal, self.operation(), request),
            Self::RelaySpaceRead(request) => prepare_unsigned_json_request(&internal, self.operation(), request),
            Self::ReplenishKeyPackages(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::RequestLeafRecovery(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::EnrollDevice(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::RequestLeave(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::RequestReset(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::RevokeDevice(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::SubmitTransition(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::ApproveDevice(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::CreateInviteLink(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::RevokeInviteLink(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::GetInviteLinkPreview(request) => public_query_request(self.operation(), request),
            Self::ListInviteLinks(request) => query_request(&internal, self.operation(), request),
            Self::RedeemInviteLink(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::ResolveJoinRequest(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::WithdrawJoinRequest(request) => prepare_json_request(&internal, auth.auth_generation, self.operation(), request),
            Self::ListJoinRequests(request) => query_request(&internal, self.operation(), request),
            Self::ListOwnJoinRequests(request) => query_request(&internal, self.operation(), request),
        }
    }
}

impl CleanChatResponse {
    /// Decode a successful endpoint response with its generated output type.
    pub fn decode(operation: CanonicalOperation, body: &[u8]) -> Result<Self, TransportError> {
        macro_rules! decode {
            ($ty:path, $variant:ident) => {
                serde_json::from_slice::<$ty>(body)
                    .map(Self::$variant)
                    .map_err(|error| TransportError::Decoding(error.to_string()))
            };
        }
        match operation {
            CanonicalOperation::PrepareDirectRequest => decode!(
                crate::atproto::chat::prepare_direct_request::Output,
                PrepareDirectRequest
            ),
            CanonicalOperation::PublishDirectRequest => decode!(
                crate::atproto::chat::publish_direct_request::Output,
                PublishDirectRequest
            ),
            CanonicalOperation::CancelDirectRequestPreparation => decode!(
                crate::atproto::chat::cancel_direct_request_preparation::Output,
                CancelDirectRequestPreparation
            ),
            CanonicalOperation::GetDirectRequestOutcome => decode!(
                crate::atproto::chat::get_direct_request_outcome::Output,
                GetDirectRequestOutcome
            ),
            CanonicalOperation::PublishDirectRequestKeys => decode!(
                crate::atproto::chat::publish_direct_request_keys::Output,
                PublishDirectRequestKeys
            ),
            CanonicalOperation::AcceptConversation => decode!(
                crate::atproto::chat::accept_conversation::Output,
                AcceptConversation
            ),
            CanonicalOperation::AcknowledgeEntries => decode!(
                crate::atproto::chat::acknowledge_entries::Output,
                AcknowledgeEntries
            ),
            CanonicalOperation::AcknowledgeWelcome => decode!(
                crate::atproto::chat::acknowledge_welcome::Output,
                AcknowledgeWelcome
            ),
            CanonicalOperation::ActivateReset => {
                decode!(crate::atproto::chat::activate_reset::Output, ActivateReset)
            }
            CanonicalOperation::CancelLeafRecovery => decode!(
                crate::atproto::chat::cancel_leaf_recovery::Output,
                CancelLeafRecovery
            ),
            CanonicalOperation::CancelLeave => {
                decode!(crate::atproto::chat::cancel_leave::Output, CancelLeave)
            }
            CanonicalOperation::CloseConversation => decode!(
                crate::atproto::chat::close_conversation::Output,
                CloseConversation
            ),
            CanonicalOperation::GetConversations => decode!(
                crate::atproto::chat::get_conversations::Output,
                GetConversations
            ),
            CanonicalOperation::CreateConversation => decode!(
                crate::atproto::chat::create_conversation::Output,
                CreateConversation
            ),
            CanonicalOperation::SendMessage => {
                decode!(crate::atproto::chat::send_message::Output, SendMessage)
            }
            CanonicalOperation::GetConversationState => decode!(
                crate::atproto::chat::get_conversation_state::Output,
                GetConversationState
            ),
            CanonicalOperation::GetDevices => {
                decode!(crate::atproto::chat::get_devices::Output, GetDevices)
            }
            CanonicalOperation::GetDeviceKey => {
                decode!(crate::atproto::chat::get_device_key::Output, GetDeviceKey)
            }
            CanonicalOperation::GetEntries => {
                decode!(crate::atproto::chat::get_entries::Output, GetEntries)
            }
            CanonicalOperation::GetLeafRecoveryInbox => decode!(
                crate::atproto::chat::get_leaf_recovery_inbox::Output,
                GetLeafRecoveryInbox
            ),
            CanonicalOperation::GetOwnDevices => {
                decode!(crate::atproto::chat::get_own_devices::Output, GetOwnDevices)
            }
            CanonicalOperation::GetPendingWelcomes => decode!(
                crate::atproto::chat::get_pending_welcomes::Output,
                GetPendingWelcomes
            ),
            CanonicalOperation::GetSubscriptionTicket => decode!(
                crate::atproto::chat::get_subscription_ticket::Output,
                GetSubscriptionTicket
            ),
            CanonicalOperation::PublishTyping => {
                decode!(crate::atproto::chat::publish_typing::Output, PublishTyping)
            }
            CanonicalOperation::RegisterPushGateway => decode!(
                crate::atproto::chat::register_push_gateway::Output,
                RegisterPushGateway
            ),
            CanonicalOperation::RejectWelcome => {
                decode!(crate::atproto::chat::reject_welcome::Output, RejectWelcome)
            }
            CanonicalOperation::RelaySpaceCredential => decode!(
                crate::atproto::chat::relay_space_credential::Output,
                RelaySpaceCredential
            ),
            CanonicalOperation::RelaySpaceRead => Ok(Self::RelaySpaceRead(RelaySpaceReadOutput {
                body: body.to_vec(),
            })),
            CanonicalOperation::ReplenishKeyPackages => decode!(
                crate::atproto::chat::replenish_key_packages::Output,
                ReplenishKeyPackages
            ),
            CanonicalOperation::RequestLeafRecovery => decode!(
                crate::atproto::chat::request_leaf_recovery::Output,
                RequestLeafRecovery
            ),
            CanonicalOperation::EnrollDevice => {
                decode!(crate::atproto::chat::enroll_device::Output, EnrollDevice)
            }
            CanonicalOperation::RequestLeave => {
                decode!(crate::atproto::chat::request_leave::Output, RequestLeave)
            }
            CanonicalOperation::RequestReset => {
                decode!(crate::atproto::chat::request_reset::Output, RequestReset)
            }
            CanonicalOperation::RevokeDevice => {
                decode!(crate::atproto::chat::revoke_device::Output, RevokeDevice)
            }
            CanonicalOperation::SubmitTransition => decode!(
                crate::atproto::chat::submit_transition::Output,
                SubmitTransition
            ),
            CanonicalOperation::SubscribeEvents => decode!(
                crate::atproto::chat::subscribe_events::Message,
                SubscribeEvents
            ),
            CanonicalOperation::ApproveDevice => {
                decode!(crate::atproto::chat::approve_device::Output, ApproveDevice)
            }
            CanonicalOperation::CreateInviteLink => decode!(
                crate::atproto::chat::create_invite_link::Output,
                CreateInviteLink
            ),
            CanonicalOperation::RevokeInviteLink => decode!(
                crate::atproto::chat::revoke_invite_link::Output,
                RevokeInviteLink
            ),
            CanonicalOperation::GetInviteLinkPreview => decode!(
                crate::atproto::chat::get_invite_link_preview::Output,
                GetInviteLinkPreview
            ),
            CanonicalOperation::ListInviteLinks => decode!(
                crate::atproto::chat::list_invite_links::Output,
                ListInviteLinks
            ),
            CanonicalOperation::RedeemInviteLink => decode!(
                crate::atproto::chat::redeem_invite_link::Output,
                RedeemInviteLink
            ),
            CanonicalOperation::ResolveJoinRequest => decode!(
                crate::atproto::chat::resolve_join_request::Output,
                ResolveJoinRequest
            ),
            CanonicalOperation::WithdrawJoinRequest => decode!(
                crate::atproto::chat::withdraw_join_request::Output,
                WithdrawJoinRequest
            ),
            CanonicalOperation::ListJoinRequests => decode!(
                crate::atproto::chat::list_join_requests::Output,
                ListJoinRequests
            ),
            CanonicalOperation::ListOwnJoinRequests => decode!(
                crate::atproto::chat::list_own_join_requests::Output,
                ListOwnJoinRequests
            ),
        }
    }
}

impl CleanChatError {
    /// Decode a typed generated XRPC error body for the selected endpoint.
    pub fn decode(operation: CanonicalOperation, body: &[u8]) -> Result<Self, TransportError> {
        macro_rules! decode {
            ($ty:path, $variant:ident) => {
                GeneratedXrpcError::<$ty>::parse(body).map(Self::$variant)
            };
        }
        match operation {
            CanonicalOperation::PrepareDirectRequest => decode!(
                crate::atproto::chat::prepare_direct_request::Error,
                PrepareDirectRequest
            ),
            CanonicalOperation::PublishDirectRequest => decode!(
                crate::atproto::chat::publish_direct_request::Error,
                PublishDirectRequest
            ),
            CanonicalOperation::CancelDirectRequestPreparation => decode!(
                crate::atproto::chat::cancel_direct_request_preparation::Error,
                CancelDirectRequestPreparation
            ),
            CanonicalOperation::GetDirectRequestOutcome => decode!(
                crate::atproto::chat::get_direct_request_outcome::Error,
                GetDirectRequestOutcome
            ),
            CanonicalOperation::PublishDirectRequestKeys => decode!(
                crate::atproto::chat::publish_direct_request_keys::Error,
                PublishDirectRequestKeys
            ),
            CanonicalOperation::AcceptConversation => decode!(
                crate::atproto::chat::accept_conversation::Error,
                AcceptConversation
            ),
            CanonicalOperation::AcknowledgeEntries => decode!(
                crate::atproto::chat::acknowledge_entries::Error,
                AcknowledgeEntries
            ),
            CanonicalOperation::AcknowledgeWelcome => decode!(
                crate::atproto::chat::acknowledge_welcome::Error,
                AcknowledgeWelcome
            ),
            CanonicalOperation::ActivateReset => {
                decode!(crate::atproto::chat::activate_reset::Error, ActivateReset)
            }
            CanonicalOperation::CancelLeafRecovery => decode!(
                crate::atproto::chat::cancel_leaf_recovery::Error,
                CancelLeafRecovery
            ),
            CanonicalOperation::CancelLeave => {
                decode!(crate::atproto::chat::cancel_leave::Error, CancelLeave)
            }
            CanonicalOperation::CloseConversation => decode!(
                crate::atproto::chat::close_conversation::Error,
                CloseConversation
            ),
            CanonicalOperation::GetConversations => decode!(
                crate::atproto::chat::get_conversations::Error,
                GetConversations
            ),
            CanonicalOperation::CreateConversation => decode!(
                crate::atproto::chat::create_conversation::Error,
                CreateConversation
            ),
            CanonicalOperation::SendMessage => {
                decode!(crate::atproto::chat::send_message::Error, SendMessage)
            }
            CanonicalOperation::GetConversationState => decode!(
                crate::atproto::chat::get_conversation_state::Error,
                GetConversationState
            ),
            CanonicalOperation::GetDevices => {
                decode!(crate::atproto::chat::get_devices::Error, GetDevices)
            }
            CanonicalOperation::GetDeviceKey => {
                decode!(crate::atproto::chat::get_device_key::Error, GetDeviceKey)
            }
            CanonicalOperation::GetEntries => {
                decode!(crate::atproto::chat::get_entries::Error, GetEntries)
            }
            CanonicalOperation::GetLeafRecoveryInbox => decode!(
                crate::atproto::chat::get_leaf_recovery_inbox::Error,
                GetLeafRecoveryInbox
            ),
            CanonicalOperation::GetOwnDevices => {
                decode!(crate::atproto::chat::get_own_devices::Error, GetOwnDevices)
            }
            CanonicalOperation::GetPendingWelcomes => decode!(
                crate::atproto::chat::get_pending_welcomes::Error,
                GetPendingWelcomes
            ),
            CanonicalOperation::GetSubscriptionTicket => decode!(
                crate::atproto::chat::get_subscription_ticket::Error,
                GetSubscriptionTicket
            ),
            CanonicalOperation::PublishTyping => {
                decode!(crate::atproto::chat::publish_typing::Error, PublishTyping)
            }
            CanonicalOperation::RegisterPushGateway => decode!(
                crate::atproto::chat::register_push_gateway::Error,
                RegisterPushGateway
            ),
            CanonicalOperation::RejectWelcome => {
                decode!(crate::atproto::chat::reject_welcome::Error, RejectWelcome)
            }
            CanonicalOperation::RelaySpaceCredential => decode!(
                crate::atproto::chat::relay_space_credential::Error,
                RelaySpaceCredential
            ),
            CanonicalOperation::RelaySpaceRead => decode!(
                crate::atproto::chat::relay_space_read::Error,
                RelaySpaceRead
            ),
            CanonicalOperation::ReplenishKeyPackages => decode!(
                crate::atproto::chat::replenish_key_packages::Error,
                ReplenishKeyPackages
            ),
            CanonicalOperation::RequestLeafRecovery => decode!(
                crate::atproto::chat::request_leaf_recovery::Error,
                RequestLeafRecovery
            ),
            CanonicalOperation::EnrollDevice => {
                decode!(crate::atproto::chat::enroll_device::Error, EnrollDevice)
            }
            CanonicalOperation::RequestLeave => {
                decode!(crate::atproto::chat::request_leave::Error, RequestLeave)
            }
            CanonicalOperation::RequestReset => {
                decode!(crate::atproto::chat::request_reset::Error, RequestReset)
            }
            CanonicalOperation::RevokeDevice => {
                decode!(crate::atproto::chat::revoke_device::Error, RevokeDevice)
            }
            CanonicalOperation::SubmitTransition => decode!(
                crate::atproto::chat::submit_transition::Error,
                SubmitTransition
            ),
            CanonicalOperation::SubscribeEvents => decode!(
                crate::atproto::chat::subscribe_events::Error,
                SubscribeEvents
            ),
            CanonicalOperation::ApproveDevice => {
                decode!(crate::atproto::chat::approve_device::Error, ApproveDevice)
            }
            CanonicalOperation::CreateInviteLink => decode!(
                crate::atproto::chat::create_invite_link::Error,
                CreateInviteLink
            ),
            CanonicalOperation::RevokeInviteLink => decode!(
                crate::atproto::chat::revoke_invite_link::Error,
                RevokeInviteLink
            ),
            CanonicalOperation::GetInviteLinkPreview => decode!(
                crate::atproto::chat::get_invite_link_preview::Error,
                GetInviteLinkPreview
            ),
            CanonicalOperation::ListInviteLinks => decode!(
                crate::atproto::chat::list_invite_links::Error,
                ListInviteLinks
            ),
            CanonicalOperation::RedeemInviteLink => decode!(
                crate::atproto::chat::redeem_invite_link::Error,
                RedeemInviteLink
            ),
            CanonicalOperation::ResolveJoinRequest => decode!(
                crate::atproto::chat::resolve_join_request::Error,
                ResolveJoinRequest
            ),
            CanonicalOperation::WithdrawJoinRequest => decode!(
                crate::atproto::chat::withdraw_join_request::Error,
                WithdrawJoinRequest
            ),
            CanonicalOperation::ListJoinRequests => decode!(
                crate::atproto::chat::list_join_requests::Error,
                ListJoinRequests
            ),
            CanonicalOperation::ListOwnJoinRequests => decode!(
                crate::atproto::chat::list_own_join_requests::Error,
                ListOwnJoinRequests
            ),
        }
    }
}

/// The longest `Retry-After` honored: the direct-request preparation lease. Waiting
/// longer is pointless because the reservation it would resume has expired.
pub const MAX_RETRY_AFTER_SECS: u64 = 300;

/// A delta-seconds `Retry-After` (`1*DIGIT`, surrounding whitespace ignored), capped
/// at [`MAX_RETRY_AFTER_SECS`]. An HTTP-date or anything else is `None`, so a deferral
/// never depends on a wall clock.
pub fn retry_after_secs(header: Option<&str>) -> Option<u64> {
    let value = header?.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Only overflow can fail to parse an all-digit value; it is capped like any other.
    Some(value.parse().unwrap_or(u64::MAX).min(MAX_RETRY_AFTER_SECS))
}

/// The one decision whether an error response may be retried with the identical
/// signed bytes. `CapacityUnavailable` is the delivery service's transient refusal
/// (an unreachable coordinator or recipient home, a closed federation gate, a failed
/// relay: nothing durable was recorded) and arrives as HTTP 400. Timeouts, Too Early,
/// rate limits and 500/502/503/504 are transient by status. Every other response,
/// including a semantic 4xx and 501, is terminal for those bytes.
pub fn is_transient_wire_failure(status: u16, code: Option<&str>) -> bool {
    code == Some("CapacityUnavailable") || matches!(status, 408 | 425 | 429 | 500 | 502 | 503 | 504)
}

/// Map a clean-chat error response without collapsing it into a legacy API error.
/// Codes stay verbatim; [`is_transient_wire_failure`] alone decides `retryable`. A
/// terminal code (a generation conflict, an expired cursor, a policy refusal) needs a
/// freshly built request: replaying the unchanged one is never a safe retry.
pub fn map_wire_error(
    operation: CanonicalOperation,
    status: u16,
    code: &str,
    retry_after: Option<&str>,
) -> TransportError {
    let retryable = is_transient_wire_failure(status, Some(code));
    TransportError::Remote {
        operation,
        code: code.to_owned(),
        retryable,
        retry_after_secs: retry_after_secs(retry_after).filter(|_| retryable),
    }
}

/// Inputs needed to construct `blue.catbird.chat.replenishKeyPackages`.
///
/// The body fields are the sole source of truth for the signed transcript.
/// Callers cannot supply an arbitrary byte string to sign.
pub struct ReplenishKeyPackagesInput {
    pub actor_did: String,
    pub actor_device_id: String,
    pub auth_generation: i64,
    pub idempotency_key: String,
    pub key_id: String,
    pub signature_domain: String,
    pub key_packages: Vec<crate::atproto::chat::defs::KeyPackageArtifact>,
    pub signed_at: String,
}

/// Construct and serialize one canonical key-package replenishment request.
///
/// The returned wrapper uses the generated `SignedKeyPackageReplenishment` and
/// `ReplenishKeyPackages` types, so the wire shape cannot silently drift from
/// the lexicon. No public FFI is introduced; a platform can call this from an
/// existing internal adapter once its non-exporting signer is available.
pub(crate) fn replenish_key_packages(
    auth: &TransportAuth,
    signer: &SignatureKeyPair,
    input: ReplenishKeyPackagesInput,
) -> Result<PreparedRequest, TransportError> {
    auth.validate()?;
    validate_bare_did(&input.actor_did)?;
    validate_uuid(&input.actor_device_id, "actorDeviceId")?;
    validate_uuid(&input.idempotency_key, "idempotencyKey")?;
    validate_auth_generation(input.auth_generation)?;
    validate_key_packages(&input.key_packages)?;
    if input.actor_device_id != auth.device_id {
        return Err(TransportError::DeviceBindingMismatch {
            body: input.actor_device_id,
            authenticated: auth.device_id.clone(),
        });
    }
    if input.signature_domain != REPLENISH_SIGNATURE_DOMAIN {
        return Err(TransportError::InvalidSignatureDomain);
    }
    if signer.signature_scheme() != SignatureScheme::ED25519 || signer.public().len() != 32 {
        return Err(TransportError::UnsupportedSigningScheme);
    }
    let public_key = signer.public().to_vec();
    let derived_key_id = derive_key_id(&public_key);
    if input.key_id != derived_key_id {
        return Err(TransportError::Serialization(
            "keyId does not match the Ed25519 public-key thumbprint".into(),
        ));
    }
    validate_datetime(&input.signed_at)?;
    let signed_at = parse_datetime(input.signed_at.clone())?;
    let transcript =
        canonical_replenishment_transcript(&input, &public_key, &signed_at, &derived_key_id)?;
    let signature = signer
        .sign(&transcript)
        .map_err(|_| TransportError::Signing)?;
    let body = crate::atproto::chat::defs::KeyPackageReplenishmentBody {
        actor_device_id: input.actor_device_id,
        actor_did: petrel_core::Did::parse(input.actor_did)
            .map_err(|_| TransportError::Serialization("actorDid is not a valid DID".into()))?,
        auth_generation: input.auth_generation,
        idempotency_key: input.idempotency_key,
        key_id: input.key_id,
        key_packages: input.key_packages,
        signature_domain: REPLENISH_SIGNATURE_DOMAIN.to_owned(),
        signature_public_key: petrel_core::Bytes(signer.public().to_vec()),
        signed_at,
        extra_data: None,
    };
    let signed = crate::atproto::chat::defs::SignedKeyPackageReplenishment {
        body: crate::atproto::chat::defs::SignedKeyPackageReplenishmentBody::KeyPackageReplenishmentBody(
            Box::new(body),
        ),
        signature: petrel_core::Bytes(signature),
        extra_data: None,
    };
    let request = crate::atproto::chat::replenish_key_packages::Input {
        signed_request: signed,
    };
    Ok(PreparedRequest {
        operation: CanonicalOperation::ReplenishKeyPackages,
        method: "POST".into(),
        path: canonical_route(CanonicalOperation::ReplenishKeyPackages)
            .path
            .to_owned(),
        body: Some(serialize_json(&request)?),
    })
}

/// Sign and prepare the generated key-package replenishment request using a
/// platform-owned authenticated context.
pub fn prepare_replenishment(
    auth: &CleanChatAuthContext,
    signer: &SignatureKeyPair,
    input: ReplenishKeyPackagesInput,
) -> Result<PreparedRequest, TransportError> {
    let expected = auth
        .auth_generation
        .ok_or(TransportError::MissingAuthGeneration)?;
    if expected != input.auth_generation {
        return Err(TransportError::AuthGenerationMismatch {
            expected,
            actual: input.auth_generation,
        });
    }
    if input.actor_device_id != auth.device_id {
        return Err(TransportError::DeviceBindingMismatch {
            body: input.actor_device_id,
            authenticated: auth.device_id.clone(),
        });
    }
    replenish_key_packages(&auth.as_internal(), signer, input)
}

pub fn derive_key_id(public_key: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use sha2::{Digest, Sha256};
    URL_SAFE_NO_PAD.encode(Sha256::digest(public_key))
}

pub const DEVICE_ENROLL_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-DEVICE-ENROLL\0";
pub const DEVICE_APPROVE_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-DEVICE-APPROVE\0";
const DEVICE_REVOKE_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-DEVICE-REVOKE\0";
const CREATE_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-CREATE\0";
const COMMIT_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-COMMIT\0";
const POLICY_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-POLICY\0";
const ACCEPT_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-ACCEPT\0";
const MESSAGE_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-MESSAGE\0";
const METADATA_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-METADATA\0";
const TYPING_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-TYPING\0";
const RESET_REQUEST_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-RESET-REQUEST\0";
const RESET_ACTIVATE_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-RESET-ACTIVATE\0";
const LEAF_RECOVERY_REQUEST_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-LEAF-RECOVERY-REQUEST\0";
const LEAF_RECOVERY_CANCEL_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-LEAF-RECOVERY-CANCEL\0";
const LEAF_RECOVERY_FULFILL_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-LEAF-RECOVERY-FULFILL\0";
const BATCH_MEMBERSHIP_FULFILL_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-BATCH-MEMBERSHIP-FULFILL\0";
const SET_WORKSPACE_BINDING_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-SET-WORKSPACE-BINDING\0";
const CLOSE_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-CLOSE\0";
const LEAVE_REQUEST_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-LEAVE-REQUEST\0";
const LEAVE_ZERO_LEAF_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-LEAVE-ZERO-LEAF\0";
const LEAVE_CANCEL_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-LEAVE-CANCEL\0";
const LEAVE_FULFILL_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-LEAVE-FULFILL-COMMIT\0";
const WELCOME_ACK_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-WELCOME-ACK\0";
const WELCOME_REJECT_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-WELCOME-REJECT\0";
const INVITE_LINK_CREATE_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-INVITE-LINK-CREATE\0";
const INVITE_LINK_REVOKE_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-INVITE-LINK-REVOKE\0";
const INVITE_LINK_REDEEM_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-INVITE-LINK-REDEEM\0";
const JOIN_REQUEST_APPROVE_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-JOIN-REQUEST-APPROVE\0";
const JOIN_REQUEST_REJECT_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-JOIN-REQUEST-REJECT\0";
const JOIN_REQUEST_WITHDRAW_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-JOIN-REQUEST-WITHDRAW\0";
#[derive(Debug, Clone, Copy)]
struct SignedRequestSpec {
    domain: &'static str,
    body_type: &'static str,
    variant: Option<&'static str>,
}

fn signed_request_spec(
    operation: CanonicalOperation,
    variant: Option<&str>,
) -> Result<SignedRequestSpec, TransportError> {
    let spec = match operation {
        CanonicalOperation::AcceptConversation => SignedRequestSpec {
            domain: ACCEPT_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#participantAcceptanceBody",
            variant: None,
        },
        CanonicalOperation::AcknowledgeWelcome => SignedRequestSpec {
            domain: WELCOME_ACK_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#welcomeAcknowledgementBody",
            variant: None,
        },
        CanonicalOperation::ActivateReset => SignedRequestSpec {
            domain: RESET_ACTIVATE_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#resetActivationBody",
            variant: None,
        },
        CanonicalOperation::CancelLeafRecovery => SignedRequestSpec {
            domain: LEAF_RECOVERY_CANCEL_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#leafRecoveryCancellationBody",
            variant: None,
        },
        CanonicalOperation::CancelLeave => SignedRequestSpec {
            domain: LEAVE_CANCEL_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#leaveCancellationBody",
            variant: None,
        },
        CanonicalOperation::CloseConversation => SignedRequestSpec {
            domain: CLOSE_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#conversationCloseBody",
            variant: None,
        },
        CanonicalOperation::CreateConversation => SignedRequestSpec {
            domain: CREATE_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#creationBody",
            variant: None,
        },
        CanonicalOperation::SendMessage => SignedRequestSpec {
            domain: MESSAGE_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#applicationSendBody",
            variant: None,
        },
        CanonicalOperation::PublishTyping => SignedRequestSpec {
            domain: TYPING_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#typingBody",
            variant: None,
        },
        CanonicalOperation::RejectWelcome => SignedRequestSpec {
            domain: WELCOME_REJECT_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#welcomeRejectionBody",
            variant: None,
        },
        CanonicalOperation::ReplenishKeyPackages => SignedRequestSpec {
            domain: REPLENISH_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#keyPackageReplenishmentBody",
            variant: None,
        },
        CanonicalOperation::RequestLeafRecovery => SignedRequestSpec {
            domain: LEAF_RECOVERY_REQUEST_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#leafRecoveryRequestBody",
            variant: None,
        },
        CanonicalOperation::EnrollDevice => SignedRequestSpec {
            domain: DEVICE_ENROLL_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#deviceEnrollmentBody",
            variant: None,
        },
        CanonicalOperation::RequestReset => SignedRequestSpec {
            domain: RESET_REQUEST_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#resetRequestBody",
            variant: None,
        },
        CanonicalOperation::RevokeDevice => SignedRequestSpec {
            domain: DEVICE_REVOKE_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#deviceRevocationBody",
            variant: None,
        },
        CanonicalOperation::ApproveDevice => SignedRequestSpec {
            domain: DEVICE_APPROVE_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#deviceApprovalBody",
            variant: None,
        },
        CanonicalOperation::CreateInviteLink => SignedRequestSpec {
            domain: INVITE_LINK_CREATE_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#inviteLinkCreateBody",
            variant: None,
        },
        CanonicalOperation::RevokeInviteLink => SignedRequestSpec {
            domain: INVITE_LINK_REVOKE_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#inviteLinkRevokeBody",
            variant: None,
        },
        CanonicalOperation::RedeemInviteLink => SignedRequestSpec {
            domain: INVITE_LINK_REDEEM_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#inviteLinkRedemptionBody",
            variant: None,
        },
        CanonicalOperation::WithdrawJoinRequest => SignedRequestSpec {
            domain: JOIN_REQUEST_WITHDRAW_SIGNATURE_DOMAIN,
            body_type: "blue.catbird.chat.defs#joinRequestWithdrawBody",
            variant: None,
        },
        CanonicalOperation::ResolveJoinRequest => match variant {
            Some("blue.catbird.chat.defs#signedJoinRequestApprove") => SignedRequestSpec {
                domain: JOIN_REQUEST_APPROVE_SIGNATURE_DOMAIN,
                body_type: "blue.catbird.chat.defs#joinRequestApproveBody",
                variant: Some("blue.catbird.chat.defs#signedJoinRequestApprove"),
            },
            Some("blue.catbird.chat.defs#signedJoinRequestReject") => SignedRequestSpec {
                domain: JOIN_REQUEST_REJECT_SIGNATURE_DOMAIN,
                body_type: "blue.catbird.chat.defs#joinRequestRejectBody",
                variant: Some("blue.catbird.chat.defs#signedJoinRequestReject"),
            },
            _ => {
                return Err(TransportError::Serialization(
                    "resolveJoinRequest signedRequest requires a known union $type".into(),
                ))
            }
        },
        CanonicalOperation::RequestLeave => match variant {
            Some("blue.catbird.chat.defs#signedLeaveRequest") => SignedRequestSpec {
                domain: LEAVE_REQUEST_SIGNATURE_DOMAIN,
                body_type: "blue.catbird.chat.defs#leaveRequestBody",
                variant: Some("blue.catbird.chat.defs#signedLeaveRequest"),
            },
            Some("blue.catbird.chat.defs#signedZeroLeafLeave") => SignedRequestSpec {
                domain: LEAVE_ZERO_LEAF_SIGNATURE_DOMAIN,
                body_type: "blue.catbird.chat.defs#zeroLeafLeaveBody",
                variant: Some("blue.catbird.chat.defs#signedZeroLeafLeave"),
            },
            _ => {
                return Err(TransportError::Serialization(
                    "requestLeave signedRequest requires a known union $type".into(),
                ))
            }
        },
        CanonicalOperation::SubmitTransition => match variant {
            Some("blue.catbird.chat.defs#signedCommitTransition") => SignedRequestSpec {
                domain: COMMIT_SIGNATURE_DOMAIN,
                body_type: "blue.catbird.chat.defs#commitTransitionBody",
                variant: Some("blue.catbird.chat.defs#signedCommitTransition"),
            },
            Some("blue.catbird.chat.defs#signedPolicyTransition") => SignedRequestSpec {
                domain: POLICY_SIGNATURE_DOMAIN,
                body_type: "blue.catbird.chat.defs#policyTransitionBody",
                variant: Some("blue.catbird.chat.defs#signedPolicyTransition"),
            },
            Some("blue.catbird.chat.defs#signedLeafRecoveryFulfillment") => SignedRequestSpec {
                domain: LEAF_RECOVERY_FULFILL_SIGNATURE_DOMAIN,
                body_type: "blue.catbird.chat.defs#leafRecoveryFulfillmentBody",
                variant: Some("blue.catbird.chat.defs#signedLeafRecoveryFulfillment"),
            },
            Some("blue.catbird.chat.defs#signedMetadataTransition") => SignedRequestSpec {
                domain: METADATA_SIGNATURE_DOMAIN,
                body_type: "blue.catbird.chat.defs#metadataTransitionBody",
                variant: Some("blue.catbird.chat.defs#signedMetadataTransition"),
            },
            Some("blue.catbird.chat.defs#signedLeaveCommitFulfillment") => SignedRequestSpec {
                domain: LEAVE_FULFILL_SIGNATURE_DOMAIN,
                body_type: "blue.catbird.chat.defs#leaveCommitFulfillmentBody",
                variant: Some("blue.catbird.chat.defs#signedLeaveCommitFulfillment"),
            },
            Some("blue.catbird.chat.defs#signedBatchMembershipFulfillment") => SignedRequestSpec {
                domain: BATCH_MEMBERSHIP_FULFILL_SIGNATURE_DOMAIN,
                body_type: "blue.catbird.chat.defs#batchMembershipFulfillmentBody",
                variant: Some("blue.catbird.chat.defs#signedBatchMembershipFulfillment"),
            },
            Some("blue.catbird.chat.defs#signedSetWorkspaceBinding") => SignedRequestSpec {
                domain: SET_WORKSPACE_BINDING_SIGNATURE_DOMAIN,
                body_type: "blue.catbird.chat.defs#setWorkspaceBindingBody",
                variant: Some("blue.catbird.chat.defs#signedSetWorkspaceBinding"),
            },
            _ => {
                return Err(TransportError::Serialization(
                    "submitTransition signedRequest requires a known union $type".into(),
                ))
            }
        },
        operation => {
            return Err(TransportError::UnsupportedOperation {
                operation,
                reason: "only generated signed mutation endpoints may use the signed orchestrator",
            })
        }
    };
    Ok(spec)
}

const TYPE_PREFIX: &str = "blue.catbird.chat.defs#";
const SIGNED_JSON_MAX_BYTES: usize = 16 * 1024 * 1024;
const SIGNED_JSON_MAX_DEPTH: usize = 64;
const CHAT_DEFS_JSON: &str =
    include_str!("../chat_v2/transcript/vectors/blue.catbird.chat.defs.json");

/// A duplicate-detecting, null-free JSON tree. `serde_json::Value` is not
/// suitable at this boundary because it silently keeps the last duplicate
/// member and permits `null`/floating-point forms that are outside the signed
/// clean-chat profile.
#[derive(Debug, Clone)]
enum StrictSignedJson {
    String(String),
    Integer(u64),
    Bool(bool),
    Array(Vec<StrictSignedJson>),
    Object(BTreeMap<String, StrictSignedJson>),
}

struct StrictSignedJsonVisitor;

impl<'de> Visitor<'de> for StrictSignedJsonVisitor {
    type Value = StrictSignedJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("strict non-null clean-chat JSON")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(StrictSignedJson::Bool(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(StrictSignedJson::Integer(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        u64::try_from(value)
            .map(StrictSignedJson::Integer)
            .map_err(|_| de::Error::custom("negative integers are forbidden"))
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(de::Error::custom("floating-point values are forbidden"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(StrictSignedJson::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(StrictSignedJson::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(de::Error::custom("null values are forbidden"))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(de::Error::custom("null values are forbidden"))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element()? {
            values.push(value);
        }
        Ok(StrictSignedJson::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value()?;
            if values.insert(key, value).is_some() {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
        }
        Ok(StrictSignedJson::Object(values))
    }
}

impl<'de> Deserialize<'de> for StrictSignedJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictSignedJsonVisitor)
    }
}

fn parse_strict_signed_json(raw: &[u8]) -> Result<StrictSignedJson, TransportError> {
    if raw.is_empty()
        || raw.len() > SIGNED_JSON_MAX_BYTES
        || !matches!(raw.first(), Some(b'{' | b'['))
        || !matches!(raw.last(), Some(b'}' | b']'))
    {
        return Err(TransportError::Serialization(
            "signed JSON has an invalid root or insignificant whitespace".into(),
        ));
    }
    let mut deserializer = serde_json::Deserializer::from_slice(raw);
    let value = StrictSignedJson::deserialize(&mut deserializer)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    deserializer
        .end()
        .map_err(|_| TransportError::Serialization("trailing signed JSON data".into()))?;
    validate_strict_json_depth(&value, 0)?;
    Ok(value)
}

fn validate_strict_json_depth(
    value: &StrictSignedJson,
    depth: usize,
) -> Result<(), TransportError> {
    if depth > SIGNED_JSON_MAX_DEPTH {
        return Err(TransportError::Serialization(
            "signed JSON schema depth exceeds the strict limit".into(),
        ));
    }
    match value {
        StrictSignedJson::Array(values) => values
            .iter()
            .try_for_each(|value| validate_strict_json_depth(value, depth + 1)),
        StrictSignedJson::Object(values) => values
            .values()
            .try_for_each(|value| validate_strict_json_depth(value, depth + 1)),
        StrictSignedJson::String(_) | StrictSignedJson::Integer(_) | StrictSignedJson::Bool(_) => {
            Ok(())
        }
    }
}

fn chat_contract() -> &'static serde_json::Value {
    static CONTRACT: OnceLock<serde_json::Value> = OnceLock::new();
    CONTRACT.get_or_init(|| {
        serde_json::from_str(CHAT_DEFS_JSON).expect("canonical chat lexicon must be valid JSON")
    })
}

fn chat_definition(name: &str) -> Result<&'static serde_json::Value, TransportError> {
    chat_contract()["defs"]
        .get(name)
        .ok_or_else(|| TransportError::Serialization(format!("unknown chat definition {name}")))
}

fn strict_text<'a>(value: &'a StrictSignedJson, field: &str) -> Result<&'a str, TransportError> {
    match value {
        StrictSignedJson::String(value) => Ok(value),
        _ => Err(TransportError::Serialization(format!(
            "{field} must be a string"
        ))),
    }
}

fn schema_ref_name(schema: &serde_json::Value) -> Result<&str, TransportError> {
    schema["ref"]
        .as_str()
        .and_then(|value| value.strip_prefix('#'))
        .ok_or_else(|| TransportError::Serialization("invalid clean-chat schema reference".into()))
}

fn project_schema_ref(
    name: &str,
    input: &StrictSignedJson,
    tagged: bool,
) -> Result<CanonicalValue, TransportError> {
    match name {
        "operationId" | "deviceId" => {
            let text = strict_text(input, name)?;
            Ok(CanonicalValue::Bytes(canonical_uuid_bytes(text, name)?))
        }
        "bareDid" => {
            let text = strict_text(input, name)?;
            validate_bare_did(text)?;
            Ok(CanonicalValue::Text(text.to_owned()))
        }
        "keyId" => {
            let text = strict_text(input, name)?;
            validate_key_id(text)?;
            Ok(CanonicalValue::Text(text.to_owned()))
        }
        "canonicalDatetime" => {
            let text = strict_text(input, name)?;
            validate_datetime(text)?;
            parse_datetime(text.to_owned())?;
            Ok(CanonicalValue::Text(text.to_owned()))
        }
        _ => project_schema(chat_definition(name)?, input, Some(name), tagged),
    }
}

/// Validate an unsigned read/event shape against the pinned canonical schema:
/// duplicate keys, unknown fields, null, and unknown closed-union variants are
/// rejected. This validates framing only; orchestration owns state authority.
pub(crate) fn validate_read_shape(
    name: &str,
    raw: &[u8],
) -> Result<serde_json::Value, TransportError> {
    project_schema_ref(name, &parse_strict_signed_json(raw)?, false)?;
    serde_json::from_slice(raw).map_err(|e| TransportError::Serialization(e.to_string()))
}

fn project_schema(
    schema: &serde_json::Value,
    input: &StrictSignedJson,
    field_name: Option<&str>,
    tagged: bool,
) -> Result<CanonicalValue, TransportError> {
    match schema["type"].as_str() {
        Some("ref") => project_schema_ref(schema_ref_name(schema)?, input, false),
        Some("union") => project_union(schema, input),
        Some("object") => project_object(schema, input, field_name, tagged),
        Some("string") => project_string(schema, input, field_name),
        Some("bytes") => project_bytes(schema, input),
        Some("integer") => project_integer(schema, input),
        Some("boolean") => project_boolean(schema, input),
        Some("array") => project_array(schema, input, field_name),
        _ => Err(TransportError::Serialization(
            "unsupported clean-chat schema type".into(),
        )),
    }
}

fn project_union(
    schema: &serde_json::Value,
    input: &StrictSignedJson,
) -> Result<CanonicalValue, TransportError> {
    let StrictSignedJson::Object(values) = input else {
        return Err(TransportError::Serialization(
            "closed clean-chat union must be an object".into(),
        ));
    };
    let type_id = strict_text(
        values
            .get("$type")
            .ok_or_else(|| TransportError::Serialization("union is missing $type".into()))?,
        "$type",
    )?;
    let variant = type_id
        .strip_prefix(TYPE_PREFIX)
        .ok_or_else(|| TransportError::Serialization("union $type namespace is invalid".into()))?;
    let allowed = schema["refs"]
        .as_array()
        .ok_or_else(|| TransportError::Serialization("union refs are invalid".into()))?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .filter_map(|value| value.strip_prefix('#'))
        .any(|candidate| candidate == variant);
    if !allowed {
        return Err(TransportError::Serialization(
            "unknown closed union $type".into(),
        ));
    }
    project_schema_ref(variant, input, true)
}

/// Unsigned routing extensions present in read-view lexicons but strictly excluded
/// from the canonical signed schema per ADR-010 and DECISIONS.md (2026-09-05).
///
/// These fields (e.g. `sequencerDid` and `sequencerTerm` on `conversationState`)
/// are transport routing hints used by clients to locate the current sequencer DS.
/// They are never part of signed MLS conversation state and must be rejected
/// by the canonical signed schema derivation.
const UNSIGNED_ROUTING_EXTENSIONS: &[(&str, &str)] = &[
    ("conversationState", "sequencerDid"),
    ("conversationState", "sequencerTerm"),
];

fn is_unsigned_routing_extension(definition: Option<&str>, field: &str) -> bool {
    let Some(def) = definition else {
        return false;
    };
    UNSIGNED_ROUTING_EXTENSIONS
        .iter()
        .any(|&(d, f)| d == def && f == field)
}

fn project_object(
    schema: &serde_json::Value,
    input: &StrictSignedJson,
    definition_name: Option<&str>,
    tagged: bool,
) -> Result<CanonicalValue, TransportError> {
    let StrictSignedJson::Object(values) = input else {
        return Err(TransportError::Serialization(
            "clean-chat object has the wrong JSON type".into(),
        ));
    };
    let properties = schema["properties"].as_object().ok_or_else(|| {
        TransportError::Serialization("object schema properties are invalid".into())
    })?;
    let mut output = BTreeMap::new();
    for (name, value) in values {
        if name == "$type" {
            if !tagged {
                return Err(TransportError::Serialization(
                    "unexpected object $type".into(),
                ));
            }
            let expected = format!("{}{}", TYPE_PREFIX, definition_name.unwrap_or_default());
            if strict_text(value, "$type")? != expected {
                return Err(TransportError::Serialization(
                    "wrong closed object $type".into(),
                ));
            }
            output.insert(name.clone(), CanonicalValue::Text(expected));
            continue;
        }
        if is_unsigned_routing_extension(definition_name, name) {
            return Err(TransportError::Serialization(format!(
                "unknown closed clean-chat field {name}"
            )));
        }
        let property = properties.get(name).ok_or_else(|| {
            TransportError::Serialization(format!("unknown closed clean-chat field {name}"))
        })?;
        let projected = project_schema(property, value, Some(name), false)
            .map_err(|error| TransportError::Serialization(format!("field {name}: {error}")))?;
        output.insert(name.clone(), projected);
    }
    if tagged && !output.contains_key("$type") {
        return Err(TransportError::Serialization(
            "closed object is missing $type".into(),
        ));
    }
    if let Some(required) = schema["required"].as_array() {
        for field in required.iter().filter_map(serde_json::Value::as_str) {
            if !output.contains_key(field) {
                return Err(TransportError::Serialization(format!(
                    "required clean-chat field {field} is missing"
                )));
            }
        }
    }
    enforce_contract_order(definition_name.unwrap_or_default(), &output)?;
    Ok(CanonicalValue::Map(output))
}

fn project_string(
    schema: &serde_json::Value,
    input: &StrictSignedJson,
    field_name: Option<&str>,
) -> Result<CanonicalValue, TransportError> {
    let value = strict_text(input, field_name.unwrap_or("string"))?;
    if let Some(expected) = schema["const"].as_str() {
        if value != expected {
            return Err(TransportError::Serialization(
                "wrong clean-chat string constant".into(),
            ));
        }
    }
    for key in ["enum", "knownValues"] {
        if let Some(values) = schema[key].as_array() {
            if !values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .any(|candidate| candidate == value)
            {
                return Err(TransportError::Serialization(
                    "string is outside the closed clean-chat vocabulary".into(),
                ));
            }
        }
    }
    let length = value.len() as u64;
    if schema["minLength"].as_u64().is_some_and(|min| length < min)
        || schema["maxLength"].as_u64().is_some_and(|max| length > max)
        || schema["minGraphemes"]
            .as_u64()
            .is_some_and(|min| value.chars().count() < min as usize)
        || schema["maxGraphemes"]
            .as_u64()
            .is_some_and(|max| value.chars().count() > max as usize)
    {
        return Err(TransportError::Serialization(
            "string is outside the clean-chat length bound".into(),
        ));
    }
    if schema["format"].as_str() == Some("datetime") {
        validate_datetime(value)?;
        parse_datetime(value.to_owned())?;
    }
    if matches!(
        field_name,
        Some("dpopJkt" | "currentDpopJkt" | "newDpopJkt")
    ) {
        validate_jkt(value)?;
    }
    Ok(CanonicalValue::Text(value.to_owned()))
}

fn strict_base64(value: &str) -> Result<Vec<u8>, TransportError> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| TransportError::Serialization("invalid standard base64 bytes".into()))?;
    if STANDARD.encode(&decoded) != value {
        return Err(TransportError::Serialization(
            "non-canonical standard base64 bytes".into(),
        ));
    }
    Ok(decoded)
}

fn project_bytes(
    schema: &serde_json::Value,
    input: &StrictSignedJson,
) -> Result<CanonicalValue, TransportError> {
    let bytes = match input {
        StrictSignedJson::String(value) => strict_base64(value)?,
        StrictSignedJson::Object(values) if values.len() == 1 => {
            let encoded = strict_text(
                values
                    .get("$bytes")
                    .ok_or_else(|| TransportError::Serialization("invalid byte object".into()))?,
                "$bytes",
            )?;
            strict_base64(encoded)?
        }
        StrictSignedJson::Array(values) => values
            .iter()
            .map(|value| match value {
                StrictSignedJson::Integer(value) => u8::try_from(*value).map_err(|_| {
                    TransportError::Serialization("byte array member is outside 0..=255".into())
                }),
                _ => Err(TransportError::Serialization(
                    "byte array member is not an integer".into(),
                )),
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => {
            return Err(TransportError::Serialization(
                "clean-chat bytes have the wrong JSON type".into(),
            ))
        }
    };
    let length = bytes.len() as u64;
    if schema["minLength"].as_u64().is_some_and(|min| length < min)
        || schema["maxLength"].as_u64().is_some_and(|max| length > max)
    {
        return Err(TransportError::Serialization(
            "bytes are outside the clean-chat length bound".into(),
        ));
    }
    Ok(CanonicalValue::Bytes(bytes))
}

fn project_integer(
    schema: &serde_json::Value,
    input: &StrictSignedJson,
) -> Result<CanonicalValue, TransportError> {
    let StrictSignedJson::Integer(value) = input else {
        return Err(TransportError::Serialization(
            "clean-chat integer has the wrong JSON type".into(),
        ));
    };
    if *value > 9_007_199_254_740_991
        || schema["minimum"]
            .as_i64()
            .is_some_and(|min| *value < min as u64)
        || schema["maximum"]
            .as_i64()
            .is_some_and(|max| *value > max as u64)
        || schema["const"]
            .as_i64()
            .is_some_and(|constant| *value != constant as u64)
    {
        return Err(TransportError::Serialization(
            "integer is outside the clean-chat bound".into(),
        ));
    }
    Ok(CanonicalValue::Integer(*value))
}

fn project_boolean(
    schema: &serde_json::Value,
    input: &StrictSignedJson,
) -> Result<CanonicalValue, TransportError> {
    let StrictSignedJson::Bool(value) = input else {
        return Err(TransportError::Serialization(
            "clean-chat boolean has the wrong JSON type".into(),
        ));
    };
    if schema["const"]
        .as_bool()
        .is_some_and(|constant| *value != constant)
    {
        return Err(TransportError::Serialization(
            "boolean violates the clean-chat constant".into(),
        ));
    }
    Ok(CanonicalValue::Bool(*value))
}

fn project_array(
    schema: &serde_json::Value,
    input: &StrictSignedJson,
    field_name: Option<&str>,
) -> Result<CanonicalValue, TransportError> {
    let StrictSignedJson::Array(values) = input else {
        return Err(TransportError::Serialization(
            "clean-chat array has the wrong JSON type".into(),
        ));
    };
    let length = values.len() as u64;
    if schema["minLength"].as_u64().is_some_and(|min| length < min)
        || schema["maxLength"].as_u64().is_some_and(|max| length > max)
    {
        return Err(TransportError::Serialization(
            "array is outside the clean-chat length bound".into(),
        ));
    }
    let items = schema
        .get("items")
        .ok_or_else(|| TransportError::Serialization("array items schema is missing".into()))?;
    values
        .iter()
        .map(|value| project_schema(items, value, field_name, false))
        .collect::<Result<Vec<_>, _>>()
        .map(CanonicalValue::Array)
}

fn enforce_contract_order(
    definition_name: &str,
    object: &BTreeMap<String, CanonicalValue>,
) -> Result<(), TransportError> {
    if matches!(
        definition_name,
        "deviceEnrollmentBody" | "keyPackageReplenishmentBody"
    ) {
        let values = canonical_array(object, "keyPackages")?;
        let mut previous: Option<&[u8]> = None;
        for value in values {
            let item = canonical_map(value, "keyPackages item")?;
            let key_package_ref = canonical_bytes(item, "keyPackageRef")?;
            if previous.is_some_and(|prior| prior >= key_package_ref) {
                return Err(TransportError::Serialization(
                    "keyPackageRef values must be strictly increasing".into(),
                ));
            }
            previous = Some(key_package_ref);
        }
    }
    if matches!(
        definition_name,
        "creationManifest" | "resetActivationManifest"
    ) {
        enforce_did_order(object, "participants", "userDid")?;
    }
    if matches!(
        definition_name,
        "transitionManifest" | "policyTransitionBody"
    ) {
        enforce_did_order(object, "participantChanges", "userDid")?;
    }
    if definition_name == "transitionManifest" {
        let values = canonical_array(object, "leafChanges")?;
        let mut previous: Option<(&[u8], &[u8], u8)> = None;
        for value in values {
            let item = canonical_map(value, "leafChanges item")?;
            let did = canonical_text(item, "userDid")?.as_bytes();
            let device = canonical_bytes(item, "deviceId")?;
            let operation_rank = match canonical_text(item, "$type")? {
                "blue.catbird.chat.defs#removeLeaf" => 0,
                "blue.catbird.chat.defs#addLeafByRecovery" => 1,
                _ => {
                    return Err(TransportError::Serialization(
                        "unknown leaf change operation".into(),
                    ))
                }
            };
            if previous
                .is_some_and(|prior| (prior.0, prior.1, prior.2) >= (did, device, operation_rank))
            {
                return Err(TransportError::Serialization(
                    "leaf changes must be strictly ordered".into(),
                ));
            }
            previous = Some((did, device, operation_rank));
        }
    }
    if definition_name == "inviteLinkCreateBody" {
        if let Some(CanonicalValue::Array(values)) = object.get("allowedDids") {
            let mut previous: Option<&[u8]> = None;
            for value in values {
                let CanonicalValue::Text(did) = value else {
                    return Err(TransportError::Serialization(
                        "allowedDids entries must be DID strings".into(),
                    ));
                };
                if previous.is_some_and(|prior| prior >= did.as_bytes()) {
                    return Err(TransportError::Serialization(
                        "allowedDids values must be strictly increasing".into(),
                    ));
                }
                previous = Some(did.as_bytes());
            }
        }
    }
    Ok(())
}

fn canonical_map<'a>(
    value: &'a CanonicalValue,
    field: &str,
) -> Result<&'a BTreeMap<String, CanonicalValue>, TransportError> {
    match value {
        CanonicalValue::Map(value) => Ok(value),
        _ => Err(TransportError::Serialization(format!(
            "{field} is not an object"
        ))),
    }
}

fn canonical_array<'a>(
    object: &'a BTreeMap<String, CanonicalValue>,
    field: &str,
) -> Result<&'a [CanonicalValue], TransportError> {
    match object.get(field) {
        Some(CanonicalValue::Array(value)) => Ok(value),
        _ => Err(TransportError::Serialization(format!(
            "signed body field {field} is not an array"
        ))),
    }
}

fn enforce_did_order(
    object: &BTreeMap<String, CanonicalValue>,
    array_name: &str,
    did_name: &str,
) -> Result<(), TransportError> {
    let values = canonical_array(object, array_name)?;
    let mut previous: Option<&[u8]> = None;
    for value in values {
        let item = canonical_map(value, array_name)?;
        let did = canonical_text(item, did_name)?.as_bytes();
        if previous.is_some_and(|prior| prior >= did) {
            return Err(TransportError::Serialization(format!(
                "{array_name} values must be strictly ordered"
            )));
        }
        previous = Some(did);
    }
    Ok(())
}

fn canonical_text<'a>(
    map: &'a BTreeMap<String, CanonicalValue>,
    field: &str,
) -> Result<&'a str, TransportError> {
    match map.get(field) {
        Some(CanonicalValue::Text(value)) => Ok(value),
        _ => Err(TransportError::Serialization(format!(
            "signed body field {field} is not text"
        ))),
    }
}

fn canonical_integer(
    map: &BTreeMap<String, CanonicalValue>,
    field: &str,
) -> Result<i64, TransportError> {
    match map.get(field) {
        Some(CanonicalValue::Integer(value)) => i64::try_from(*value).map_err(|_| {
            TransportError::Serialization(format!("signed body field {field} is too large"))
        }),
        _ => Err(TransportError::Serialization(format!(
            "signed body field {field} is not an integer"
        ))),
    }
}

fn canonical_uuid(
    map: &BTreeMap<String, CanonicalValue>,
    field: &str,
) -> Result<Uuid, TransportError> {
    match map.get(field) {
        Some(CanonicalValue::Bytes(value)) if value.len() == 16 => {
            Uuid::from_slice(value).map_err(|_| {
                TransportError::Serialization(format!("signed body field {field} is not a UUID"))
            })
        }
        _ => Err(TransportError::Serialization(format!(
            "signed body field {field} is not a UUID"
        ))),
    }
}

fn canonical_bytes<'a>(
    map: &'a BTreeMap<String, CanonicalValue>,
    field: &str,
) -> Result<&'a [u8], TransportError> {
    match map.get(field) {
        Some(CanonicalValue::Bytes(value)) => Ok(value),
        _ => Err(TransportError::Serialization(format!(
            "signed body field {field} is not bytes"
        ))),
    }
}

fn validate_projected_binding(
    binding: &CleanChatSigningContext,
    operation: CanonicalOperation,
    body: &BTreeMap<String, CanonicalValue>,
    spec: SignedRequestSpec,
) -> Result<(String, Option<Vec<u8>>), TransportError> {
    validate_bare_did(&binding.actor_did)?;
    if canonical_text(body, "actorDid")? != binding.actor_did {
        return Err(TransportError::Serialization(
            "signed body actorDid does not match authenticated actor".into(),
        ));
    }
    let device_field = if operation == CanonicalOperation::EnrollDevice {
        "deviceId"
    } else {
        "actorDeviceId"
    };
    let body_device = canonical_uuid(body, device_field)?;
    let expected_device = validate_uuid(&binding.device_id, device_field)?;
    if body_device != expected_device {
        return Err(TransportError::DeviceBindingMismatch {
            body: body_device.hyphenated().to_string(),
            authenticated: binding.device_id.clone(),
        });
    }
    match operation {
        CanonicalOperation::EnrollDevice => {
            let expected = canonical_integer(body, "expectedAuthGeneration")?;
            if expected != 0 {
                return Err(TransportError::InvalidEnrollmentGeneration { actual: expected });
            }
        }
        _ => {
            let actual = canonical_integer(body, "authGeneration")?;
            validate_auth_generation(actual)?;
            let expected = binding
                .auth_generation
                .ok_or(TransportError::MissingAuthGeneration)?;
            if actual != expected {
                return Err(TransportError::AuthGenerationMismatch { expected, actual });
            }
        }
    }

    if canonical_text(body, "signatureDomain")? != spec.domain {
        return Err(TransportError::InvalidSignatureDomain);
    }
    let key_id = canonical_text(body, "keyId")?.to_owned();
    validate_key_id(&key_id)?;
    let body_public_key = body
        .get("signaturePublicKey")
        .map(|_| canonical_bytes(body, "signaturePublicKey").map(|value| value.to_vec()))
        .transpose()?;
    if let Some(public_key) = &body_public_key {
        if public_key.len() != 32 || derive_key_id(public_key) != key_id {
            return Err(TransportError::Serialization(
                "signaturePublicKey does not match body keyId".into(),
            ));
        }
    }
    Ok((key_id, body_public_key))
}

fn canonical_json_value(value: &CanonicalValue) -> serde_json::Value {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    match value {
        CanonicalValue::Text(value) => serde_json::Value::String(value.clone()),
        CanonicalValue::Bytes(value) => serde_json::Value::String(STANDARD.encode(value)),
        CanonicalValue::Integer(value) => serde_json::json!(*value),
        CanonicalValue::Bool(value) => serde_json::Value::Bool(*value),
        CanonicalValue::Array(values) => {
            serde_json::Value::Array(values.iter().map(canonical_json_value).collect())
        }
        CanonicalValue::Map(values) => serde_json::Value::Object(
            values
                .iter()
                .map(|(key, value)| (key.clone(), canonical_json_value(value)))
                .collect(),
        ),
    }
}

fn wire_json_ref(
    name: &str,
    value: &CanonicalValue,
    tagged: bool,
) -> Result<serde_json::Value, TransportError> {
    match name {
        "operationId" | "deviceId" => match value {
            CanonicalValue::Bytes(value) if value.len() == 16 => Ok(serde_json::Value::String(
                Uuid::from_slice(value)
                    .map_err(|_| TransportError::Serialization("invalid wire UUID".into()))?
                    .hyphenated()
                    .to_string(),
            )),
            _ => Err(TransportError::Serialization(
                "invalid wire UUID value".into(),
            )),
        },
        "bareDid" | "keyId" | "canonicalDatetime" => Ok(canonical_json_value(value)),
        "artifactHash" | "identifierBytes" => Ok(canonical_json_value(value)),
        _ => wire_json_schema(chat_definition(name)?, value, Some(name), tagged),
    }
}

fn wire_json_schema(
    schema: &serde_json::Value,
    value: &CanonicalValue,
    field_name: Option<&str>,
    tagged: bool,
) -> Result<serde_json::Value, TransportError> {
    match schema["type"].as_str() {
        Some("ref") => wire_json_ref(schema_ref_name(schema)?, value, false),
        Some("union") => {
            let CanonicalValue::Map(values) = value else {
                return Err(TransportError::Serialization("invalid wire union".into()));
            };
            let tag = canonical_text(values, "$type")?;
            let variant = tag
                .strip_prefix(TYPE_PREFIX)
                .ok_or_else(|| TransportError::Serialization("invalid wire union tag".into()))?;
            wire_json_ref(variant, value, true)
        }
        Some("object") => {
            let CanonicalValue::Map(values) = value else {
                return Err(TransportError::Serialization("invalid wire object".into()));
            };
            let properties = schema["properties"].as_object().ok_or_else(|| {
                TransportError::Serialization("invalid wire object properties".into())
            })?;
            let mut output = serde_json::Map::new();
            for (name, value) in values {
                if name == "$type" {
                    if tagged {
                        output.insert(name.clone(), canonical_json_value(value));
                    }
                    continue;
                }
                let property = properties.get(name).ok_or_else(|| {
                    TransportError::Serialization("unknown wire object field".into())
                })?;
                output.insert(
                    name.clone(),
                    wire_json_schema(property, value, Some(name), false)?,
                );
            }
            Ok(serde_json::Value::Object(output))
        }
        Some("bytes") | Some("string") | Some("integer") | Some("boolean") => {
            let _ = field_name;
            Ok(canonical_json_value(value))
        }
        Some("array") => match value {
            CanonicalValue::Array(values) => {
                let items = schema.get("items").ok_or_else(|| {
                    TransportError::Serialization("invalid wire array items".into())
                })?;
                Ok(serde_json::Value::Array(
                    values
                        .iter()
                        .map(|value| wire_json_schema(items, value, field_name, false))
                        .collect::<Result<Vec<_>, _>>()?,
                ))
            }
            _ => Err(TransportError::Serialization("invalid wire array".into())),
        },
        _ => Err(TransportError::Serialization(
            "unsupported wire schema".into(),
        )),
    }
}

// Read responses have two deployed optional routing extensions outside the
// canonical policy schema. This prepass admits their null representation while
// preserving duplicate-key rejection. It is never used by signed transport.
struct ConversationReadJson(serde_json::Value);

impl<'de> Deserialize<'de> for ConversationReadJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ReadVisitor;
        impl<'de> Visitor<'de> for ReadVisitor {
            type Value = ConversationReadJson;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("conversation read JSON without duplicate keys")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ConversationReadJson(serde_json::Value::Null))
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(ConversationReadJson(value.into()))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(ConversationReadJson(value.into()))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                u64::try_from(value)
                    .map(|value| ConversationReadJson(value.into()))
                    .map_err(|_| E::custom("negative integers are forbidden"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(ConversationReadJson(value.into()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(ConversationReadJson(value.into()))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(ConversationReadJson(value)) = sequence.next_element()? {
                    values.push(value);
                }
                Ok(ConversationReadJson(serde_json::Value::Array(values)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    let ConversationReadJson(value) = map.next_value()?;
                    if values.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate JSON object key"));
                    }
                }
                Ok(ConversationReadJson(serde_json::Value::Object(values)))
            }
        }
        deserializer.deserialize_any(ReadVisitor)
    }
}

fn remove_read_routing_extensions(state: &mut serde_json::Value) -> Result<(), TransportError> {
    let Some(fields) = state.as_object_mut() else {
        return Ok(());
    };
    if let Some(did) = fields.remove("sequencerDid") {
        match did {
            serde_json::Value::Null => {}
            serde_json::Value::String(did) if petrel_core::Did::parse(did.as_str()).is_ok() => {}
            _ => {
                return Err(TransportError::Serialization(
                    "sequencerDid must be a valid DID or null".into(),
                ))
            }
        }
    }
    if let Some(term) = fields.remove("sequencerTerm") {
        if !term.is_null()
            && !term
                .as_u64()
                .is_some_and(|term| term <= 9_007_199_254_740_991)
        {
            return Err(TransportError::Serialization(
                "sequencerTerm must be a nonnegative safe integer or null".into(),
            ));
        }
    }
    if let Some(participants) = fields
        .get_mut("participants")
        .and_then(serde_json::Value::as_array_mut)
    {
        for participant in participants {
            if let Some(head) = participant
                .as_object_mut()
                .and_then(|participant| participant.remove("partridgeHead"))
            {
                validate_labyrinth_head(&head)?;
            }
        }
    }
    Ok(())
}

/// `participantView.partridgeHead` is a read-only
/// pointer into the mls-ds Partridge head directory. Like the sequencer
/// routing hints it is server-attached display/routing data, not signed
/// conversation state, so it is shape-checked against `#partridgeHead` and
/// then dropped before the closed canonical projection. Partridge consumers
/// resolve heads through `blue.catbird.partridge.getEpochHead` instead.
fn validate_labyrinth_head(head: &serde_json::Value) -> Result<(), TransportError> {
    use base64::{
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
        Engine as _,
    };
    const MAX_EPOCH_NUMBER: u64 = 1_099_511_627_776;
    const MAX_ATTESTATION_KEY_ID_LEN: usize = 128;
    let invalid = || {
        TransportError::Serialization(
            "partridgeHead must be null or a valid #partridgeHead object".into(),
        )
    };
    let fields = match head {
        serde_json::Value::Null => return Ok(()),
        serde_json::Value::Object(fields) => fields,
        _ => return Err(invalid()),
    };
    if fields.len() != 3 {
        return Err(invalid());
    }
    if !fields
        .get("epochNumber")
        .and_then(serde_json::Value::as_u64)
        .is_some_and(|number| number <= MAX_EPOCH_NUMBER)
    {
        return Err(invalid());
    }
    if !fields
        .get("attestationKeyId")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|key_id| key_id.len() <= MAX_ATTESTATION_KEY_ID_LEN)
    {
        return Err(invalid());
    }
    let epoch_head = match fields.get("epochHead") {
        Some(serde_json::Value::Object(bytes)) if bytes.len() == 1 => bytes
            .get("$bytes")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(invalid)?,
        _ => return Err(invalid()),
    };
    let decoded = STANDARD
        .decode(epoch_head)
        .or_else(|_| STANDARD_NO_PAD.decode(epoch_head))
        .map_err(|_| invalid())?;
    if decoded.len() != 32 {
        return Err(invalid());
    }
    Ok(())
}

fn parse_conversation_read_json(
    raw: &[u8],
    inventory: bool,
) -> Result<StrictSignedJson, TransportError> {
    // Keep the existing read size/framing limit before allocating or compacting
    // the response. The unchanged strict parser checks the remaining policy.
    if raw.is_empty()
        || raw.len() > SIGNED_JSON_MAX_BYTES
        || raw.first() != Some(&b'{')
        || raw.last() != Some(&b'}')
    {
        return Err(TransportError::Serialization(
            "conversation read JSON has an invalid root or framing".into(),
        ));
    }
    let mut deserializer = serde_json::Deserializer::from_slice(raw);
    let ConversationReadJson(mut value) = ConversationReadJson::deserialize(&mut deserializer)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    deserializer
        .end()
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    if inventory {
        if let Some(items) = value
            .get_mut("items")
            .and_then(serde_json::Value::as_array_mut)
        {
            for item in items {
                if item["$type"].as_str()
                    == Some("blue.catbird.chat.defs#conversationInventoryState")
                {
                    if let Some(state) = item.get_mut("state") {
                        remove_read_routing_extensions(state)?;
                    }
                }
            }
        }
    } else {
        remove_read_routing_extensions(&mut value)?;
    }
    let raw = serde_json::to_vec(&value)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    parse_strict_signed_json(&raw)
}

/// Decode the existing canonical state schema across its wire/generated byte
/// representations. This is policy/display data, not MLS membership proof.
fn normalize_read_type_tags(
    schema: &serde_json::Value,
    input: &mut StrictSignedJson,
    definition: Option<&str>,
    union_variant: bool,
) -> Result<(), TransportError> {
    match schema["type"].as_str() {
        Some("ref") => {
            let name = schema_ref_name(schema)?;
            normalize_read_type_tags(chat_definition(name)?, input, Some(name), false)
        }
        Some("union") => {
            let StrictSignedJson::Object(values) = input else {
                return Ok(());
            };
            let Some(value) = values.get("$type") else {
                return Ok(());
            };
            let tag = strict_text(value, "$type")?;
            let name = tag
                .strip_prefix(TYPE_PREFIX)
                .ok_or_else(|| {
                    TransportError::Serialization("invalid read union namespace".into())
                })?
                .to_owned();
            if !schema["refs"].as_array().is_some_and(|refs| {
                refs.iter()
                    .any(|value| value.as_str() == Some(&format!("#{name}")))
            }) {
                return Err(TransportError::Serialization(
                    "unknown read union variant".into(),
                ));
            }
            normalize_read_type_tags(chat_definition(&name)?, input, Some(&name), true)
        }
        Some("object") => {
            let StrictSignedJson::Object(values) = input else {
                return Ok(());
            };
            if let (Some(name), Some(tag)) = (definition, values.get("$type")) {
                if strict_text(tag, "$type")? != format!("{TYPE_PREFIX}{name}") {
                    return Err(TransportError::Serialization(
                        "wrong read object $type".into(),
                    ));
                }
                // Swift emits redundant tags for fixed refs. The endpoint's
                // schema already fixes their type; unions retain their tag.
                if !union_variant {
                    values.remove("$type");
                }
            }
            if let Some(properties) = schema["properties"].as_object() {
                for (name, value) in values {
                    if let Some(property) = properties.get(name) {
                        normalize_read_type_tags(property, value, None, false)?;
                    }
                }
            }
            Ok(())
        }
        Some("array") => {
            if let StrictSignedJson::Array(values) = input {
                for value in values {
                    normalize_read_type_tags(&schema["items"], value, None, false)?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn decode_conversation_state(
    raw: &[u8],
) -> Result<crate::atproto::chat::defs::ConversationState, TransportError> {
    let mut input = parse_conversation_read_json(raw, false)?;
    normalize_read_type_tags(
        chat_definition("conversationState")?,
        &mut input,
        Some("conversationState"),
        false,
    )?;
    let projected = project_schema_ref("conversationState", &input, false)?;
    let state = serde_json::from_value(generated_json_ref("conversationState", &projected, false)?)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    super::admission::validate_conversation_policy(&state)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    Ok(state)
}

pub fn decode_conversation_coordinates(
    raw: &[u8],
) -> Result<crate::atproto::chat::defs::ConversationCoordinates, TransportError> {
    let mut input = parse_strict_signed_json(raw)?;
    normalize_read_type_tags(
        chat_definition("conversationCoordinates")?,
        &mut input,
        Some("conversationCoordinates"),
        false,
    )?;
    let projected = project_schema_ref("conversationCoordinates", &input, false)?;
    serde_json::from_value(generated_json_ref(
        "conversationCoordinates",
        &projected,
        false,
    )?)
    .map_err(|error| TransportError::Serialization(error.to_string()))
}

fn wrap_read_wire_bytes(
    schema: &serde_json::Value,
    value: &mut serde_json::Value,
) -> Result<(), TransportError> {
    match schema["type"].as_str() {
        Some("ref") => wrap_read_wire_bytes(chat_definition(schema_ref_name(schema)?)?, value),
        Some("bytes") => {
            let text = value.as_str().ok_or_else(|| {
                TransportError::Serialization("invalid encoded read bytes".into())
            })?;
            *value = serde_json::json!({"$bytes": text});
            Ok(())
        }
        Some("object") => {
            if let (Some(properties), Some(values)) =
                (schema["properties"].as_object(), value.as_object_mut())
            {
                for (name, value) in values {
                    if let Some(property) = properties.get(name) {
                        wrap_read_wire_bytes(property, value)?;
                    }
                }
            }
            Ok(())
        }
        Some("array") => {
            if let Some(values) = value.as_array_mut() {
                for value in values {
                    wrap_read_wire_bytes(&schema["items"], value)?;
                }
            }
            Ok(())
        }
        Some("union") => {
            let name = value["$type"]
                .as_str()
                .and_then(|tag| tag.strip_prefix(TYPE_PREFIX))
                .ok_or_else(|| TransportError::Serialization("invalid encoded read union".into()))?
                .to_owned();
            wrap_read_wire_bytes(chat_definition(&name)?, value)
        }
        _ => Ok(()),
    }
}

/// Encode actual generated state through the same schema-aware byte mapping.
pub fn encode_conversation_state(
    state: &crate::atproto::chat::defs::ConversationState,
) -> Result<Vec<u8>, TransportError> {
    super::admission::validate_conversation_policy(state)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    let raw = crate::atproto::json::to_vec(state)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    let mut input = parse_conversation_read_json(&raw, false)?;
    normalize_read_type_tags(
        chat_definition("conversationState")?,
        &mut input,
        Some("conversationState"),
        false,
    )?;
    let projected = project_schema_ref("conversationState", &input, false)?;
    let mut output = wire_json_ref("conversationState", &projected, false)?;
    // FFI consumers use generated ATProto Bytes, including aliases, whose
    // portable JSON representation is the explicit $bytes object.
    wrap_read_wire_bytes(chat_definition("conversationState")?, &mut output)?;
    serde_json::to_vec(&output).map_err(|error| TransportError::Serialization(error.to_string()))
}

/// Decode a canonical inventory while retaining its cursors and all tombstone
/// variants. Only schema-defined item bytes are converted for generated Rust.
pub fn decode_conversations_inventory(
    raw: &[u8],
) -> Result<crate::atproto::chat::get_conversations::Output, TransportError> {
    let input = parse_conversation_read_json(raw, true)?;
    let StrictSignedJson::Object(fields) = input else {
        return Err(TransportError::Serialization(
            "inventory must be an object".into(),
        ));
    };
    let Some(StrictSignedJson::Array(items)) = fields.get("items") else {
        return Err(TransportError::Serialization(
            "inventory items must be an array".into(),
        ));
    };
    let mut output: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    if let Some(scope) = fields.get("inventoryScope") {
        let mut scope = scope.clone();
        normalize_read_type_tags(
            chat_definition("directRequestInventoryScope")?,
            &mut scope,
            Some("directRequestInventoryScope"),
            false,
        )?;
        let projected = project_schema_ref("directRequestInventoryScope", &scope, false)?;
        output["inventoryScope"] =
            generated_json_ref("directRequestInventoryScope", &projected, false)?;
    }
    output["items"] = serde_json::Value::Array(
        items
            .iter()
            .map(|item| {
                let mut item = item.clone();
                normalize_read_type_tags(
                    chat_definition("conversationInventoryItem")?,
                    &mut item,
                    Some("conversationInventoryItem"),
                    true,
                )?;
                let projected = project_schema_ref("conversationInventoryItem", &item, true)?;
                generated_json_ref("conversationInventoryItem", &projected, true)
            })
            .collect::<Result<Vec<_>, TransportError>>()?,
    );
    let output: crate::atproto::chat::get_conversations::Output = serde_json::from_value(output)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    for item in &output.items {
        if let crate::atproto::chat::defs::ConversationInventoryItem::ConversationInventoryState(
            item,
        ) = item
        {
            super::admission::validate_conversation_policy(&item.state)
                .map_err(|error| TransportError::Serialization(error.to_string()))?;
        }
    }
    Ok(output)
}

/// Strict schema-aware inventory decoder, including byte aliases in scoped
/// reader fences and Welcome/recovery variants. Raw bytes remain host custody.
pub fn validate_authenticated_inventory_page(
    operation: CanonicalOperation,
    raw: &[u8],
) -> Result<(), TransportError> {
    if operation == CanonicalOperation::GetConversations {
        decode_conversations_inventory(raw)?;
        return Ok(());
    }
    if !matches!(
        operation,
        CanonicalOperation::GetPendingWelcomes | CanonicalOperation::GetLeafRecoveryInbox
    ) {
        return Err(TransportError::Serialization(
            "not an inventory endpoint".into(),
        ));
    }
    let input = parse_strict_signed_json(raw)?;
    let StrictSignedJson::Object(fields) = input else {
        return Err(TransportError::Serialization(
            "inventory must be an object".into(),
        ));
    };
    let Some(StrictSignedJson::Array(items)) = fields.get("items") else {
        return Err(TransportError::Serialization(
            "inventory items must be an array".into(),
        ));
    };
    let mut output: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| TransportError::Serialization(e.to_string()))?;
    if let Some(scope) = fields.get("inventoryScope") {
        let mut scope = scope.clone();
        normalize_read_type_tags(
            chat_definition("directRequestInventoryScope")?,
            &mut scope,
            Some("directRequestInventoryScope"),
            false,
        )?;
        output["inventoryScope"] = generated_json_ref(
            "directRequestInventoryScope",
            &project_schema_ref("directRequestInventoryScope", &scope, false)?,
            false,
        )?;
    }
    output["items"] = serde_json::Value::Array(
        items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let name = if operation == CanonicalOperation::GetLeafRecoveryInbox {
                    "leafRecoveryInboxItem"
                } else {
                    match output["items"][index]["$type"].as_str() {
                        Some("blue.catbird.chat.defs#welcomeView") => "welcomeView",
                        Some("blue.catbird.chat.defs#directRequestWelcomeView") => {
                            "directRequestWelcomeView"
                        }
                        _ => {
                            return Err(TransportError::Serialization(
                                "unknown Welcome inventory item".into(),
                            ))
                        }
                    }
                };
                let mut item = item.clone();
                normalize_read_type_tags(chat_definition(name)?, &mut item, Some(name), true)?;
                generated_json_ref(name, &project_schema_ref(name, &item, true)?, true)
            })
            .collect::<Result<Vec<_>, TransportError>>()?,
    );
    CleanChatResponse::decode(
        operation,
        &serde_json::to_vec(&output).map_err(|e| TransportError::Serialization(e.to_string()))?,
    )?;
    Ok(())
}

fn generated_json_ref(
    name: &str,
    value: &CanonicalValue,
    tagged: bool,
) -> Result<serde_json::Value, TransportError> {
    match name {
        "operationId" | "deviceId" => match value {
            CanonicalValue::Bytes(value) if value.len() == 16 => Ok(serde_json::Value::String(
                Uuid::from_slice(value)
                    .map_err(|_| TransportError::Serialization("invalid generated UUID".into()))?
                    .hyphenated()
                    .to_string(),
            )),
            _ => Err(TransportError::Serialization(
                "invalid generated UUID value".into(),
            )),
        },
        "bareDid" | "keyId" | "canonicalDatetime" => Ok(canonical_json_value(value)),
        _ => generated_json_schema(chat_definition(name)?, value, tagged),
    }
}

fn generated_json_schema(
    schema: &serde_json::Value,
    value: &CanonicalValue,
    tagged: bool,
) -> Result<serde_json::Value, TransportError> {
    match schema["type"].as_str() {
        Some("ref") => generated_json_ref(schema_ref_name(schema)?, value, false),
        Some("union") => {
            let CanonicalValue::Map(values) = value else {
                return Err(TransportError::Serialization(
                    "invalid generated union".into(),
                ));
            };
            let tag = canonical_text(values, "$type")?;
            let variant = tag.strip_prefix(TYPE_PREFIX).ok_or_else(|| {
                TransportError::Serialization("invalid generated union tag".into())
            })?;
            generated_json_ref(variant, value, true)
        }
        Some("object") => {
            let CanonicalValue::Map(values) = value else {
                return Err(TransportError::Serialization(
                    "invalid generated object".into(),
                ));
            };
            let properties = schema["properties"].as_object().ok_or_else(|| {
                TransportError::Serialization("invalid generated object properties".into())
            })?;
            let mut output = serde_json::Map::new();
            for (name, value) in values {
                if name == "$type" {
                    if tagged {
                        output.insert(name.clone(), canonical_json_value(value));
                    }
                    continue;
                }
                let property = properties.get(name).ok_or_else(|| {
                    TransportError::Serialization("unknown generated object field".into())
                })?;
                output.insert(name.clone(), generated_json_schema(property, value, false)?);
            }
            Ok(serde_json::Value::Object(output))
        }
        Some("bytes") => match value {
            CanonicalValue::Bytes(value) => {
                use base64::{engine::general_purpose::STANDARD, Engine as _};
                Ok(serde_json::json!({"$bytes": STANDARD.encode(value)}))
            }
            _ => Err(TransportError::Serialization(
                "invalid generated bytes".into(),
            )),
        },
        Some("array") => match value {
            CanonicalValue::Array(values) => {
                let items = schema.get("items").ok_or_else(|| {
                    TransportError::Serialization("invalid generated array items".into())
                })?;
                Ok(serde_json::Value::Array(
                    values
                        .iter()
                        .map(|value| generated_json_schema(items, value, false))
                        .collect::<Result<Vec<_>, _>>()?,
                ))
            }
            _ => Err(TransportError::Serialization(
                "invalid generated array".into(),
            )),
        },
        Some("string") | Some("integer") | Some("boolean") => Ok(canonical_json_value(value)),
        _ => Err(TransportError::Serialization(
            "unsupported generated schema".into(),
        )),
    }
}

#[derive(Debug)]
pub(crate) struct SignedBodyProjection {
    operation: CanonicalOperation,
    spec: SignedRequestSpec,
    pub(crate) transcript: Vec<u8>,
    pub(crate) key_id: String,
    pub(crate) body_public_key: Option<Vec<u8>>,
    body_json: serde_json::Value,
    generated_body_json: serde_json::Value,
    expected_device_id: String,
    expected_auth_generation: Option<i64>,
}

fn signed_spec_for_body(
    operation: CanonicalOperation,
    body_type: &str,
    outer_variant: Option<&str>,
) -> Result<SignedRequestSpec, TransportError> {
    let variant = match operation {
        CanonicalOperation::RequestLeave => match body_type {
            "blue.catbird.chat.defs#leaveRequestBody" => {
                "blue.catbird.chat.defs#signedLeaveRequest"
            }
            "blue.catbird.chat.defs#zeroLeafLeaveBody" => {
                "blue.catbird.chat.defs#signedZeroLeafLeave"
            }
            _ => {
                return Err(TransportError::Serialization(
                    "requestLeave body type is invalid".into(),
                ))
            }
        },
        CanonicalOperation::SubmitTransition => match body_type {
            "blue.catbird.chat.defs#commitTransitionBody" => {
                "blue.catbird.chat.defs#signedCommitTransition"
            }
            "blue.catbird.chat.defs#policyTransitionBody" => {
                "blue.catbird.chat.defs#signedPolicyTransition"
            }
            "blue.catbird.chat.defs#leafRecoveryFulfillmentBody" => {
                "blue.catbird.chat.defs#signedLeafRecoveryFulfillment"
            }
            "blue.catbird.chat.defs#metadataTransitionBody" => {
                "blue.catbird.chat.defs#signedMetadataTransition"
            }
            "blue.catbird.chat.defs#leaveCommitFulfillmentBody" => {
                "blue.catbird.chat.defs#signedLeaveCommitFulfillment"
            }
            "blue.catbird.chat.defs#batchMembershipFulfillmentBody" => {
                "blue.catbird.chat.defs#signedBatchMembershipFulfillment"
            }
            "blue.catbird.chat.defs#setWorkspaceBindingBody" => {
                "blue.catbird.chat.defs#signedSetWorkspaceBinding"
            }
            _ => {
                return Err(TransportError::Serialization(
                    "submitTransition body type is invalid".into(),
                ))
            }
        },
        CanonicalOperation::ResolveJoinRequest => match body_type {
            "blue.catbird.chat.defs#joinRequestApproveBody" => {
                "blue.catbird.chat.defs#signedJoinRequestApprove"
            }
            "blue.catbird.chat.defs#joinRequestRejectBody" => {
                "blue.catbird.chat.defs#signedJoinRequestReject"
            }
            _ => {
                return Err(TransportError::Serialization(
                    "resolveJoinRequest body type is invalid".into(),
                ))
            }
        },
        _ => {
            if outer_variant.is_some() {
                return Err(TransportError::Serialization(
                    "signed wrapper tag is not allowed for non-union operation".into(),
                ));
            }
            return signed_request_spec(operation, None);
        }
    };
    if outer_variant.is_some_and(|outer| outer != variant) {
        return Err(TransportError::Serialization(
            "signed wrapper variant does not match body type".into(),
        ));
    }
    signed_request_spec(operation, Some(variant))
}

fn extract_strict_signed_body(
    value: StrictSignedJson,
) -> Result<(StrictSignedJson, Option<String>, Option<String>), TransportError> {
    let StrictSignedJson::Object(mut root) = value else {
        return Err(TransportError::Serialization(
            "signed request body must be a JSON object".into(),
        ));
    };
    if let Some(signed_request) = root.remove("signedRequest") {
        let root_variant = root
            .remove("$type")
            .map(|value| strict_text(&value, "$type").map(str::to_owned))
            .transpose()?;
        if !root.is_empty() {
            return Err(TransportError::Serialization(
                "signed request wrapper has unknown fields".into(),
            ));
        }
        let StrictSignedJson::Object(mut wrapper) = signed_request else {
            return Err(TransportError::Serialization(
                "signedRequest must be an object".into(),
            ));
        };
        let outer_variant = wrapper
            .remove("$type")
            .map(|value| strict_text(&value, "signedRequest.$type").map(str::to_owned))
            .transpose()?;
        let body = wrapper
            .remove("body")
            .ok_or_else(|| TransportError::Serialization("signedRequest is missing body".into()))?;
        if !wrapper.is_empty() {
            return Err(TransportError::Serialization(
                "signedRequest body input has unknown fields".into(),
            ));
        }
        return Ok((body, root_variant, outer_variant));
    }
    Ok((StrictSignedJson::Object(root), None, None))
}

/// `domain || dag-cbor(project(definition_name, json_value))`.
fn canonical_aad_with_domain(
    domain: &[u8],
    definition_name: &str,
    json_value: &serde_json::Value,
) -> Result<Vec<u8>, TransportError> {
    let cbor = canonical_cbor_for_schema_impl(definition_name, json_value, false)?;
    let mut aad = Vec::with_capacity(domain.len() + cbor.len());
    aad.extend_from_slice(domain);
    aad.extend_from_slice(&cbor);
    Ok(aad)
}

pub fn canonical_commit_aad_bytes(aad_json: &serde_json::Value) -> Result<Vec<u8>, TransportError> {
    canonical_aad_with_domain(b"CATBIRD-CHAT-MLS-AAD-COMMIT\0", "commitAad", aad_json)
}

pub fn canonical_application_aad_bytes(
    aad_json: &serde_json::Value,
) -> Result<Vec<u8>, TransportError> {
    canonical_aad_with_domain(
        b"CATBIRD-CHAT-MLS-AAD-MESSAGE\0",
        "applicationAad",
        aad_json,
    )
}

pub fn canonical_metadata_aad_bytes(
    aad_json: &serde_json::Value,
) -> Result<Vec<u8>, TransportError> {
    canonical_aad_with_domain(b"CATBIRD-CHAT-METADATA\0", "metadataAad", aad_json)
}

pub fn canonical_metadata_exporter_context_bytes(
    context_json: &serde_json::Value,
) -> Result<Vec<u8>, TransportError> {
    canonical_cbor_for_schema_impl("metadataExporterContext", context_json, false)
}

pub fn canonical_metadata_content_signing_input(
    content_json: &serde_json::Value,
) -> Result<Vec<u8>, TransportError> {
    canonical_aad_with_domain(
        b"CATBIRD-CHAT-METADATA-CONTENT\0",
        "metadataContentProjection",
        content_json,
    )
}

pub fn canonical_application_content(
    frame_json: &serde_json::Value,
) -> Result<Vec<u8>, TransportError> {
    canonical_cbor_for_schema_impl("applicationFrame", frame_json, false)
}

pub(crate) fn prepare_signed_body(
    binding: &CleanChatSigningContext,
    operation: CanonicalOperation,
    body_json: &[u8],
) -> Result<SignedBodyProjection, TransportError> {
    let value = parse_strict_signed_json(body_json)?;
    let (body, root_variant, wrapper_variant) = extract_strict_signed_body(value)?;
    let outer_variant = match (root_variant, wrapper_variant) {
        (Some(root), Some(wrapper)) if root != wrapper => {
            return Err(TransportError::Serialization(
                "signed wrapper tags do not match".into(),
            ))
        }
        (Some(root), _) | (_, Some(root)) => Some(root),
        (None, None) => None,
    };
    let body_type = match &body {
        StrictSignedJson::Object(values) => strict_text(
            values.get("$type").ok_or_else(|| {
                TransportError::Serialization("signed body is missing $type".into())
            })?,
            "$type",
        )?,
        _ => {
            return Err(TransportError::Serialization(
                "signed body must be an object".into(),
            ))
        }
    };
    let spec = signed_spec_for_body(operation, body_type, outer_variant.as_deref())?;
    let definition_name = spec
        .body_type
        .strip_prefix(TYPE_PREFIX)
        .ok_or_else(|| TransportError::Serialization("invalid signed body definition".into()))?;
    let projected = project_schema_ref(definition_name, &body, true)?;
    let CanonicalValue::Map(body_map) = &projected else {
        return Err(TransportError::Serialization(
            "signed body projection is not an object".into(),
        ));
    };
    let (key_id, body_public_key) = validate_projected_binding(binding, operation, body_map, spec)?;
    let cbor = serde_ipld_dagcbor::to_vec(&projected)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    let mut transcript = spec.domain.as_bytes().to_vec();
    transcript.extend_from_slice(&cbor);
    if transcript.is_empty() {
        return Err(TransportError::EmptySigningTranscript);
    }
    let generated_body_json = generated_json_ref(definition_name, &projected, true)?;
    Ok(SignedBodyProjection {
        operation,
        spec,
        transcript,
        key_id,
        body_public_key,
        body_json: wire_json_ref(definition_name, &projected, true)?,
        generated_body_json,
        expected_device_id: binding.device_id.clone(),
        expected_auth_generation: binding.auth_generation,
    })
}

fn finish_signed_request(
    prepared: SignedBodyProjection,
    signature: Vec<u8>,
) -> Result<PreparedRequest, TransportError> {
    if signature.len() != 64 {
        return Err(TransportError::InvalidSigningAuthority);
    }
    // Petrel models each signed `body` as its lexicon's closed union, so the
    // generated-type validation below keeps the member's `$type`. The wire
    // body is `prepared.body_json`, built separately and unchanged.
    let generated_body = prepared.generated_body_json.clone();
    let mut wrapper = serde_json::Map::new();
    if let Some(variant) = prepared.spec.variant {
        wrapper.insert("$type".into(), serde_json::Value::String(variant.into()));
    }
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    wrapper.insert("body".into(), generated_body);
    wrapper.insert(
        "signature".into(),
        serde_json::json!({"$bytes": STANDARD.encode(&signature)}),
    );
    let endpoint = serde_json::json!({"signedRequest": wrapper});
    let endpoint_bytes = serde_json::to_vec(&endpoint)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    parse_ffi_request(prepared.operation, &endpoint_bytes)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;

    let wire = serde_json::json!({
        "signedRequest": {
            "body": prepared.body_json,
            "signature": STANDARD.encode(&signature),
        }
    });
    Ok(PreparedRequest {
        operation: prepared.operation,
        method: "POST".into(),
        path: canonical_route(prepared.operation).path.to_owned(),
        body: Some(
            serde_json::to_vec(&wire)
                .map_err(|error| TransportError::Serialization(error.to_string()))?,
        ),
    })
}

fn verify_authority(
    prepared: &SignedBodyProjection,
    authority: &crate::orchestrator::credentials::CleanChatSigningAuthority,
) -> Result<(), TransportError> {
    if authority.public_key.len() != 32 || authority.signature.len() != 64 {
        return Err(TransportError::InvalidSigningAuthority);
    }
    if authority.device_id != prepared.expected_device_id {
        return Err(TransportError::SigningAuthorityMismatch { field: "deviceId" });
    }
    if authority.auth_generation != prepared.expected_auth_generation {
        return Err(TransportError::SigningAuthorityMismatch {
            field: "authGeneration",
        });
    }
    if derive_key_id(&authority.public_key) != prepared.key_id {
        return Err(TransportError::SigningAuthorityMismatch { field: "keyId" });
    }
    if prepared
        .body_public_key
        .as_deref()
        .is_some_and(|value| value != authority.public_key.as_slice())
    {
        return Err(TransportError::SigningAuthorityMismatch {
            field: "signaturePublicKey",
        });
    }
    use ed25519_dalek::{Signature, VerifyingKey};
    let public_key = VerifyingKey::from_bytes(
        authority
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| TransportError::InvalidSigningAuthority)?,
    )
    .map_err(|_| TransportError::InvalidSigningAuthority)?;
    let signature = Signature::from_slice(&authority.signature)
        .map_err(|_| TransportError::InvalidSigningAuthority)?;
    public_key
        .verify_strict(&prepared.transcript, &signature)
        .map_err(|_| TransportError::SignatureVerification)
}

pub(crate) fn prepare_signed_request_with_authority(
    prepared: SignedBodyProjection,
    authority: crate::orchestrator::credentials::CleanChatSigningAuthority,
) -> Result<PreparedRequest, TransportError> {
    verify_authority(&prepared, &authority)?;
    finish_signed_request(prepared, authority.signature)
}

/// Prepare a canonical signed mutation while keeping signer custody behind a
/// caller-provided non-exporting signing function.
pub fn prepare_signed_request_with(
    binding: &CleanChatSigningContext,
    operation: CanonicalOperation,
    body_json: Vec<u8>,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, TransportError>,
) -> Result<PreparedRequest, TransportError> {
    let prepared = prepare_signed_body(binding, operation, &body_json)?;
    let signature = sign(&prepared.transcript)?;
    let public_key = prepared
        .body_public_key
        .clone()
        .ok_or(TransportError::InvalidSigningAuthority)?;
    let authority = crate::orchestrator::credentials::CleanChatSigningAuthority {
        public_key,
        signature,
        device_id: binding.device_id.clone(),
        auth_generation: binding.auth_generation,
    };
    prepare_signed_request_with_authority(prepared, authority)
}

/// Sign a canonical body into a strict 2-field `{"body": ..., "signature": "<std-b64>"}`
/// `signedRequest` JSON value, for endpoints whose top-level HTTP body carries sibling fields
/// alongside `signedRequest` (such as `createInviteLink.encryptedPreview` or
/// `redeemInviteLink.keyPackage`).
pub(crate) fn sign_clean_chat_wrapper_with_signer(
    binding: &CleanChatSigningContext,
    operation: CanonicalOperation,
    body_json: Vec<u8>,
    signer: &SignatureKeyPair,
) -> Result<serde_json::Value, TransportError> {
    if signer.signature_scheme() != SignatureScheme::ED25519 || signer.public().len() != 32 {
        return Err(TransportError::UnsupportedSigningScheme);
    }
    let prepared = prepare_signed_body(binding, operation, &body_json)?;
    if derive_key_id(signer.public()) != prepared.key_id {
        return Err(TransportError::SigningAuthorityMismatch { field: "keyId" });
    }
    let signature = signer
        .sign(&prepared.transcript)
        .map_err(|_| TransportError::Signing)?;
    let authority = crate::orchestrator::credentials::CleanChatSigningAuthority {
        public_key: signer.public().to_vec(),
        signature: signature.clone(),
        device_id: binding.device_id.clone(),
        auth_generation: binding.auth_generation,
    };
    verify_authority(&prepared, &authority)?;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    Ok(serde_json::json!({
        "body": prepared.body_json,
        "signature": STANDARD.encode(&signature),
    }))
}

/// Rust-only test/legacy helper. The public orchestrator uses the
/// non-exporting authority path above; this helper never crosses UniFFI.
#[allow(dead_code)]
pub(crate) fn prepare_signed_request_with_signer(
    binding: &CleanChatSigningContext,
    operation: CanonicalOperation,
    body_json: Vec<u8>,
    signer: &SignatureKeyPair,
) -> Result<PreparedRequest, TransportError> {
    if signer.signature_scheme() != SignatureScheme::ED25519 || signer.public().len() != 32 {
        return Err(TransportError::UnsupportedSigningScheme);
    }
    let prepared = prepare_signed_body(binding, operation, &body_json)?;
    if derive_key_id(signer.public()) != prepared.key_id {
        return Err(TransportError::SigningAuthorityMismatch { field: "keyId" });
    }
    let signature = signer
        .sign(&prepared.transcript)
        .map_err(|_| TransportError::Signing)?;
    let authority = crate::orchestrator::credentials::CleanChatSigningAuthority {
        public_key: signer.public().to_vec(),
        signature,
        device_id: binding.device_id.clone(),
        auth_generation: binding.auth_generation,
    };
    prepare_signed_request_with_authority(prepared, authority)
}

#[derive(Debug)]
enum CanonicalValue {
    Text(String),
    Bytes(Vec<u8>),
    Integer(u64),
    Bool(bool),
    Array(Vec<CanonicalValue>),
    Map(BTreeMap<String, CanonicalValue>),
}

impl Serialize for CanonicalValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Text(value) => serializer.serialize_str(value),
            Self::Bytes(value) => serializer.serialize_bytes(value),
            Self::Integer(value) => serializer.serialize_u64(*value),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Array(values) => {
                let mut seq = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    seq.serialize_element(value)?;
                }
                seq.end()
            }
            Self::Map(values) => {
                let mut map = serializer.serialize_map(Some(values.len()))?;
                for (key, value) in values {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

pub(crate) fn canonical_replenishment_transcript(
    input: &ReplenishKeyPackagesInput,
    public_key: &[u8],
    signed_at: &crate::atproto::chat::defs::CanonicalDatetime,
    key_id: &str,
) -> Result<Vec<u8>, TransportError> {
    let device_id = canonical_uuid_bytes(&input.actor_device_id, "actorDeviceId")?;
    let idempotency_key = canonical_uuid_bytes(&input.idempotency_key, "idempotencyKey")?;
    let auth_generation = u64::try_from(input.auth_generation)
        .map_err(|_| TransportError::Serialization("authGeneration must be non-negative".into()))?;
    let mut body = BTreeMap::new();
    body.insert(
        "$type".into(),
        CanonicalValue::Text("blue.catbird.chat.defs#keyPackageReplenishmentBody".into()),
    );
    body.insert("actorDeviceId".into(), CanonicalValue::Bytes(device_id));
    body.insert(
        "actorDid".into(),
        CanonicalValue::Text(input.actor_did.clone()),
    );
    body.insert(
        "authGeneration".into(),
        CanonicalValue::Integer(auth_generation),
    );
    body.insert(
        "idempotencyKey".into(),
        CanonicalValue::Bytes(idempotency_key),
    );
    body.insert("keyId".into(), CanonicalValue::Text(key_id.into()));
    let packages = input
        .key_packages
        .iter()
        .map(|package| {
            let mut value = BTreeMap::new();
            value.insert(
                "bytes".into(),
                CanonicalValue::Bytes(package.bytes.0.clone()),
            );
            value.insert(
                "contentType".into(),
                CanonicalValue::Text(package.content_type.clone()),
            );
            value.insert(
                "framing".into(),
                CanonicalValue::Text(package.framing.clone()),
            );
            value.insert(
                "keyPackageRef".into(),
                CanonicalValue::Bytes(package.key_package_ref.0.clone()),
            );
            value.insert(
                "sha256".into(),
                CanonicalValue::Bytes(package.sha256.0.clone()),
            );
            CanonicalValue::Map(value)
        })
        .collect();
    body.insert("keyPackages".into(), CanonicalValue::Array(packages));
    body.insert(
        "signatureDomain".into(),
        CanonicalValue::Text(REPLENISH_SIGNATURE_DOMAIN.into()),
    );
    body.insert(
        "signaturePublicKey".into(),
        CanonicalValue::Bytes(public_key.to_vec()),
    );
    body.insert(
        "signedAt".into(),
        CanonicalValue::Text(signed_at.to_string()),
    );
    let projection = serde_ipld_dagcbor::to_vec(&CanonicalValue::Map(body))
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    let mut transcript = REPLENISH_SIGNATURE_DOMAIN.as_bytes().to_vec();
    transcript.extend_from_slice(&projection);
    if transcript.is_empty() {
        return Err(TransportError::EmptySigningTranscript);
    }
    Ok(transcript)
}

fn canonical_uuid_bytes(value: &str, field: &str) -> Result<Vec<u8>, TransportError> {
    let uuid = validate_uuid(value, field)?;
    Ok(uuid.as_bytes().to_vec())
}

pub(crate) fn validate_uuid(value: &str, field: &str) -> Result<Uuid, TransportError> {
    let uuid = Uuid::parse_str(value)
        .map_err(|_| TransportError::Serialization(format!("{field} is not a UUID")))?;
    if uuid.get_version() != Some(Version::Random)
        || uuid.get_variant() != Variant::RFC4122
        || uuid.to_string() != value
    {
        return Err(TransportError::Serialization(format!(
            "{field} is not canonical lowercase UUIDv4"
        )));
    }
    Ok(uuid)
}

pub(crate) fn validate_jkt(value: &str) -> Result<(), TransportError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    if value.len() != 43
        || URL_SAFE_NO_PAD
            .decode(value)
            .ok()
            .is_none_or(|bytes| bytes.len() != 32)
        || URL_SAFE_NO_PAD.encode(URL_SAFE_NO_PAD.decode(value).unwrap()) != value
    {
        return Err(TransportError::Serialization(
            "dpopJkt is not canonical 43-character base64url".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_key_id(value: &str) -> Result<(), TransportError> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| TransportError::Serialization("keyId is not canonical base64url".into()))?;
    if decoded.len() != 32 || URL_SAFE_NO_PAD.encode(decoded) != value {
        return Err(TransportError::Serialization(
            "keyId is not a canonical Ed25519 thumbprint".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_auth_generation(value: i64) -> Result<(), TransportError> {
    if !(1..=9_007_199_254_740_991).contains(&value) {
        return Err(TransportError::Serialization(
            "authGeneration is outside the canonical safe integer range".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_bare_did(value: &str) -> Result<(), TransportError> {
    let min_len = if cfg!(test) || cfg!(debug_assertions) {
        8
    } else {
        12
    };
    let valid = value.is_ascii()
        && (min_len..=261).contains(&value.len())
        && if let Some(plc) = value.strip_prefix("did:plc:") {
            if cfg!(test) || cfg!(debug_assertions) {
                !plc.is_empty()
                    && plc.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || (b'2'..=b'7').contains(&byte)
                            || byte.is_ascii_alphabetic()
                    })
            } else {
                plc.len() == 24
                    && plc
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
            }
        } else if let Some(host) = value.strip_prefix("did:web:") {
            if cfg!(test) || cfg!(debug_assertions) {
                !host.is_empty()
            } else {
                validate_hostname(host)
            }
        } else {
            false
        };
    if !valid {
        return Err(TransportError::Serialization(
            "actorDid is not a production bare DID".into(),
        ));
    }
    Ok(())
}

fn validate_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') || host.eq("localhost") {
        return false;
    }
    let labels: Vec<_> = host.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|label| {
            !(!label.is_empty() && label.len() <= 63 && label.is_ascii())
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        })
    {
        return false;
    }
    let tld = labels.last().unwrap();
    !tld.as_bytes()[0].is_ascii_digit()
        && !matches!(
            *tld,
            "alt"
                | "arpa"
                | "example"
                | "internal"
                | "invalid"
                | "local"
                | "localhost"
                | "onion"
                | "test"
        )
}

pub(crate) fn validate_key_packages(
    packages: &[crate::atproto::chat::defs::KeyPackageArtifact],
) -> Result<(), TransportError> {
    if !(1..=100).contains(&packages.len()) {
        return Err(TransportError::Serialization(
            "keyPackages count is outside 1..=100".into(),
        ));
    }
    let mut previous: Option<&[u8]> = None;
    for package in packages {
        if !(8..=65_536).contains(&package.bytes.0.len())
            || package.sha256.0.len() != 32
            || package.key_package_ref.0.len() != 32
            || package.content_type != "keyPackage"
            || package.framing != "mlsMessage"
        {
            return Err(TransportError::Serialization(
                "keyPackageArtifact violates canonical bounds".into(),
            ));
        }
        if previous.is_some_and(|prior| prior >= package.key_package_ref.0.as_slice()) {
            return Err(TransportError::Serialization(
                "keyPackageRef values must be strictly increasing".into(),
            ));
        }
        previous = Some(package.key_package_ref.0.as_slice());
    }
    Ok(())
}

fn parse_datetime(
    value: String,
) -> Result<crate::atproto::chat::defs::CanonicalDatetime, TransportError> {
    crate::atproto::chat::defs::CanonicalDatetime::from_str(&value)
        .map_err(|_| TransportError::Serialization("signedAt is not a canonical datetime".into()))
}

pub(crate) fn validate_datetime(value: &str) -> Result<(), TransportError> {
    let bytes = value.as_bytes();
    let punctuation = [4, 7, 10, 13, 16, 19, 23];
    if bytes.len() != 24
        || !punctuation.iter().enumerate().all(|(index, position)| {
            let expected = b"--T::.Z"[index];
            bytes[*position] == expected
        })
        || bytes
            .iter()
            .enumerate()
            .any(|(index, byte)| !punctuation.contains(&index) && !byte.is_ascii_digit())
    {
        return Err(TransportError::Serialization(
            "signedAt is not exact UTC milliseconds".into(),
        ));
    }
    Ok(())
}

fn serialize_json(value: &impl Serialize) -> Result<Vec<u8>, TransportError> {
    crate::atproto::json::to_vec(value)
        .map_err(|error| TransportError::Serialization(error.to_string()))
}

fn prepare_json_request<T: Serialize>(
    auth: &TransportAuth,
    auth_generation: Option<i64>,
    operation: CanonicalOperation,
    request: &T,
) -> Result<PreparedRequest, TransportError> {
    auth.validate()?;
    let body = serialize_json(request)?;
    validate_signed_request_context(
        auth,
        auth_generation,
        operation,
        &serde_json::from_slice(&body)
            .map_err(|error| TransportError::Serialization(error.to_string()))?,
    )?;
    Ok(PreparedRequest {
        operation,
        method: "POST".into(),
        path: canonical_route(operation).path.to_owned(),
        body: Some(body),
    })
}

fn prepare_unsigned_json_request<T: Serialize>(
    auth: &TransportAuth,
    operation: CanonicalOperation,
    request: &T,
) -> Result<PreparedRequest, TransportError> {
    auth.validate()?;
    let value = serde_json::to_value(request)
        .map_err(|error| TransportError::Serialization(error.to_string()))?;
    if let Some(actor_device_id) = value
        .get("actorDeviceId")
        .and_then(serde_json::Value::as_str)
    {
        if actor_device_id != auth.device_id {
            return Err(TransportError::DeviceBindingMismatch {
                body: actor_device_id.to_owned(),
                authenticated: auth.device_id.clone(),
            });
        }
    }
    Ok(PreparedRequest {
        operation,
        method: "POST".into(),
        path: canonical_route(operation).path.to_owned(),
        body: Some(serialize_json(request)?),
    })
}

pub(crate) fn validate_signed_request_context(
    auth: &TransportAuth,
    auth_generation: Option<i64>,
    operation: CanonicalOperation,
    value: &serde_json::Value,
) -> Result<(), TransportError> {
    let Some(body) = value
        .get("signedRequest")
        .and_then(|value| value.get("body"))
    else {
        return Err(TransportError::Serialization(
            "clean-chat signed request is missing signedRequest.body".into(),
        ));
    };
    if operation == CanonicalOperation::EnrollDevice {
        let device = body
            .get("deviceId")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                TransportError::Serialization("enrollment body is missing deviceId".into())
            })?;
        if device != auth.device_id {
            return Err(TransportError::DeviceBindingMismatch {
                body: device.to_owned(),
                authenticated: auth.device_id.clone(),
            });
        }
        let expected = body
            .get("expectedAuthGeneration")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| {
                TransportError::Serialization(
                    "enrollment body is missing expectedAuthGeneration".into(),
                )
            })?;
        if expected != 0 {
            return Err(TransportError::InvalidEnrollmentGeneration { actual: expected });
        }
        return Ok(());
    }
    if let Some(device) = body
        .get("actorDeviceId")
        .or_else(|| body.get("deviceId"))
        .and_then(serde_json::Value::as_str)
    {
        if device != auth.device_id {
            return Err(TransportError::DeviceBindingMismatch {
                body: device.to_owned(),
                authenticated: auth.device_id.clone(),
            });
        }
    }
    let actual = body
        .get("authGeneration")
        .and_then(serde_json::Value::as_i64)
        .ok_or(TransportError::MissingAuthGeneration)?;
    let expected = auth_generation.ok_or(TransportError::MissingAuthGeneration)?;
    if expected != actual {
        return Err(TransportError::AuthGenerationMismatch { expected, actual });
    }
    Ok(())
}

/// Scope every raw inventory domain/page consistently with provider capability.
/// Session capabilities do not replace the explicit supported-version query.
/// Other reads retain their exact query bytes.
pub(crate) fn scope_inventory_read_path(
    operation: CanonicalOperation,
    mut path: String,
    requests_supported: bool,
) -> String {
    if matches!(
        operation,
        CanonicalOperation::GetConversations
            | CanonicalOperation::GetPendingWelcomes
            | CanonicalOperation::GetLeafRecoveryInbox
    ) {
        path.push_str("&supportedProtocolVersions=1");
        if requests_supported {
            path.push_str("&supportedProtocolVersions=2");
        }
    }
    path
}

pub(crate) fn encode_query(value: &str) -> String {
    value
        .bytes()
        .flat_map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                vec![byte as char]
            }
            _ => format!("%{byte:02X}").chars().collect(),
        })
        .collect()
}

fn public_query_request<T: petrel_core::ToQueryParams>(
    operation: CanonicalOperation,
    request: &T,
) -> Result<PreparedRequest, TransportError> {
    let mut pairs = Vec::new();
    request.to_query_params(&mut pairs);
    let query = encode_query_pairs(&pairs);
    let route = canonical_route(operation);
    let path = if query.is_empty() {
        route.path.to_owned()
    } else {
        format!("{}?{}", route.path, query)
    };
    Ok(PreparedRequest {
        operation,
        method: "GET".into(),
        path,
        body: None,
    })
}

fn query_request<T: petrel_core::ToQueryParams>(
    auth: &TransportAuth,
    operation: CanonicalOperation,
    request: &T,
) -> Result<PreparedRequest, TransportError> {
    let mut pairs = Vec::new();
    request.to_query_params(&mut pairs);
    if let Some((_, actor_device_id)) = pairs.iter().find(|(key, _)| *key == "actorDeviceId") {
        if *actor_device_id != auth.device_id {
            return Err(TransportError::DeviceBindingMismatch {
                body: actor_device_id.clone(),
                authenticated: auth.device_id.clone(),
            });
        }
    }
    read_request(auth, operation, encode_query_pairs(&pairs))
}

/// Render generated query pairs in their generated order.
fn encode_query_pairs(pairs: &[(&'static str, String)]) -> String {
    pairs
        .iter()
        .map(|(key, value)| format!("{}={}", encode_query(key), encode_query(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn read_request(
    auth: &TransportAuth,
    operation: CanonicalOperation,
    query: String,
) -> Result<PreparedRequest, TransportError> {
    auth.validate()?;
    let route = canonical_route(operation);
    let path = if query.is_empty() {
        route.path.to_owned()
    } else {
        format!("{}?{}", route.path, query)
    };
    Ok(PreparedRequest {
        operation,
        method: "GET".into(),
        path,
        body: None,
    })
}

/// Build the generated `getConversations` query, retaining `pageCursor` (the
/// generated field) rather than reviving the legacy `cursor` spelling.
pub(crate) fn get_conversations(
    auth: &TransportAuth,
    limit: i64,
    page_cursor: Option<&str>,
) -> Result<PreparedRequest, TransportError> {
    use crate::atproto::chat::get_conversations::{
        Parameters, ParametersSupportedProtocolVersions,
    };
    let request = Parameters {
        actor_device_id: auth.device_id.clone(),
        limit,
        page_cursor: page_cursor.map(ToOwned::to_owned),
        supported_protocol_versions: Some(vec![
            ParametersSupportedProtocolVersions::Value1,
            ParametersSupportedProtocolVersions::Value2,
        ]),
    };
    // Pinned spelling and order of the pre-Petrel query string.
    let mut query = format!(
        "actorDeviceId={}&limit={}",
        encode_query(&request.actor_device_id),
        request.limit
    );
    if let Some(cursor) = &request.page_cursor {
        query.push_str("&pageCursor=");
        query.push_str(&encode_query(cursor));
    }
    for version in request.supported_protocol_versions.iter().flatten() {
        query.push_str("&supportedProtocolVersions=");
        query.push_str(&encode_query(version.as_str()));
    }
    read_request(auth, CanonicalOperation::GetConversations, query)
}

/// Prepare the canonical generated `getConversations` query for a platform
/// HTTP client.
pub fn prepare_get_conversations(
    auth: &CleanChatAuthContext,
    limit: i64,
    page_cursor: Option<&str>,
) -> Result<PreparedRequest, TransportError> {
    get_conversations(&auth.as_internal(), limit, page_cursor)
}

/// Build the generated `getEntries` transport-auth query.
pub(crate) fn get_entries(
    auth: &TransportAuth,
    conversation_id: &str,
    after_seq: i64,
    limit: i64,
) -> Result<PreparedRequest, TransportError> {
    let request = crate::atproto::chat::get_entries::Parameters {
        actor_device_id: auth.device_id.clone(),
        conversation_id: conversation_id.to_owned(),
        after_seq,
        deletions_after: None,
        include_state: None,
        limit,
    };
    // Pinned spelling and order of the pre-Petrel query string.
    let query = format!(
        "actorDeviceId={}&afterSeq={}&conversationId={}&limit={}",
        encode_query(&request.actor_device_id),
        request.after_seq,
        encode_query(&request.conversation_id),
        request.limit
    );
    read_request(auth, CanonicalOperation::GetEntries, query)
}

/// Prepare the canonical generated `getEntries` query for a platform HTTP
/// client.
pub fn prepare_get_entries(
    auth: &CleanChatAuthContext,
    conversation_id: &str,
    after_seq: i64,
    limit: i64,
) -> Result<PreparedRequest, TransportError> {
    get_entries(&auth.as_internal(), conversation_id, after_seq, limit)
}

/// Canonical operations with a generated `blue.catbird.chat.*` endpoint.
///
/// This inventory mirrors every generated `blue_catbird::chat` endpoint,
/// including the feature-gated subscription endpoint. `subscribeEvents` and
/// `uploadBlob` are represented and decoded through generated DTOs, but their
/// actual streaming/octet-stream exchange is intentionally returned as a
/// typed `UnsupportedOperation` by [`CleanChatRequest::prepare`]. Platform
/// adapters must execute those two media-specific transports themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalOperation {
    PrepareDirectRequest,
    PublishDirectRequest,
    CancelDirectRequestPreparation,
    GetDirectRequestOutcome,
    PublishDirectRequestKeys,
    AcceptConversation,
    AcknowledgeEntries,
    AcknowledgeWelcome,
    ActivateReset,
    CancelLeafRecovery,
    CancelLeave,
    CloseConversation,
    GetConversations,
    CreateConversation,
    SendMessage,
    GetConversationState,
    GetDevices,
    GetDeviceKey,
    GetEntries,
    GetLeafRecoveryInbox,
    GetOwnDevices,
    GetPendingWelcomes,
    GetSubscriptionTicket,
    PublishTyping,
    RegisterPushGateway,
    RejectWelcome,
    RelaySpaceCredential,
    RelaySpaceRead,
    ReplenishKeyPackages,
    RequestLeafRecovery,
    EnrollDevice,
    RequestLeave,
    RequestReset,
    RevokeDevice,
    SubmitTransition,
    SubscribeEvents,
    ApproveDevice,
    CreateInviteLink,
    RevokeInviteLink,
    GetInviteLinkPreview,
    ListInviteLinks,
    RedeemInviteLink,
    ResolveJoinRequest,
    WithdrawJoinRequest,
    ListJoinRequests,
    ListOwnJoinRequests,
}

impl CanonicalOperation {
    /// Every operation in the route inventory.
    pub const ALL: &'static [Self] = &[
        Self::PrepareDirectRequest,
        Self::PublishDirectRequest,
        Self::CancelDirectRequestPreparation,
        Self::GetDirectRequestOutcome,
        Self::PublishDirectRequestKeys,
        Self::AcceptConversation,
        Self::AcknowledgeEntries,
        Self::AcknowledgeWelcome,
        Self::ActivateReset,
        Self::CancelLeafRecovery,
        Self::CancelLeave,
        Self::CloseConversation,
        Self::GetConversations,
        Self::CreateConversation,
        Self::SendMessage,
        Self::GetConversationState,
        Self::GetDevices,
        Self::GetDeviceKey,
        Self::GetEntries,
        Self::GetLeafRecoveryInbox,
        Self::GetOwnDevices,
        Self::GetPendingWelcomes,
        Self::GetSubscriptionTicket,
        Self::PublishTyping,
        Self::RegisterPushGateway,
        Self::RejectWelcome,
        Self::RelaySpaceCredential,
        Self::RelaySpaceRead,
        Self::ReplenishKeyPackages,
        Self::RequestLeafRecovery,
        Self::EnrollDevice,
        Self::RequestLeave,
        Self::RequestReset,
        Self::RevokeDevice,
        Self::SubmitTransition,
        Self::SubscribeEvents,
        Self::ApproveDevice,
        Self::CreateInviteLink,
        Self::RevokeInviteLink,
        Self::GetInviteLinkPreview,
        Self::ListInviteLinks,
        Self::RedeemInviteLink,
        Self::ResolveJoinRequest,
        Self::WithdrawJoinRequest,
        Self::ListJoinRequests,
        Self::ListOwnJoinRequests,
    ];

    pub fn route(self) -> CanonicalRoute {
        canonical_route(self)
    }

    pub fn nsid(self) -> &'static str {
        self.route().nsid
    }

    pub fn path(self) -> &'static str {
        self.route().path
    }
}

/// The generated NSID and path for one canonical operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalRoute {
    pub nsid: &'static str,
    pub path: &'static str,
}

/// Petrel's generated endpoint markers carry the NSID only, so the `/xrpc/`
/// path is built once per NSID and kept for the life of the process (bounded
/// by the number of generated clean-chat endpoints).
fn route(nsid: &'static str) -> CanonicalRoute {
    static PATHS: OnceLock<std::sync::Mutex<BTreeMap<&'static str, &'static str>>> =
        OnceLock::new();
    let mut paths = PATHS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = *paths
        .entry(nsid)
        .or_insert_with(|| Box::leak(format!("/xrpc/{nsid}").into_boxed_str()));
    CanonicalRoute { nsid, path }
}

/// Resolve an operation through the generated canonical endpoint marker.
pub fn canonical_route(operation: CanonicalOperation) -> CanonicalRoute {
    match operation {
        CanonicalOperation::PrepareDirectRequest => route(<crate::atproto::chat::prepare_direct_request::PrepareDirectRequest as XrpcRequest>::NSID),
        CanonicalOperation::PublishDirectRequest => route(<crate::atproto::chat::publish_direct_request::PublishDirectRequest as XrpcRequest>::NSID),
        CanonicalOperation::CancelDirectRequestPreparation => route(<crate::atproto::chat::cancel_direct_request_preparation::CancelDirectRequestPreparation as XrpcRequest>::NSID),
        CanonicalOperation::GetDirectRequestOutcome => route(<crate::atproto::chat::get_direct_request_outcome::GetDirectRequestOutcome as XrpcRequest>::NSID),
        CanonicalOperation::PublishDirectRequestKeys => route(<crate::atproto::chat::publish_direct_request_keys::PublishDirectRequestKeys as XrpcRequest>::NSID),
        CanonicalOperation::AcceptConversation => route(<AcceptConversation as XrpcRequest>::NSID),
        CanonicalOperation::AcknowledgeEntries => route(<AcknowledgeEntries as XrpcRequest>::NSID),
        CanonicalOperation::AcknowledgeWelcome => route(<AcknowledgeWelcome as XrpcRequest>::NSID),
        CanonicalOperation::ActivateReset => route(<ActivateReset as XrpcRequest>::NSID),
        CanonicalOperation::CancelLeafRecovery => route(<CancelLeafRecovery as XrpcRequest>::NSID),
        CanonicalOperation::CancelLeave => route(<CancelLeave as XrpcRequest>::NSID),
        CanonicalOperation::CloseConversation => route(<CloseConversation as XrpcRequest>::NSID),
        CanonicalOperation::GetConversations => route(<GetConversations as XrpcRequest>::NSID),
        CanonicalOperation::CreateConversation => route(<CreateConversation as XrpcRequest>::NSID),
        CanonicalOperation::SendMessage => route(<SendMessage as XrpcRequest>::NSID),
        CanonicalOperation::GetConversationState => route(<GetConversationState as XrpcRequest>::NSID),
        CanonicalOperation::GetDevices => route(<GetDevices as XrpcRequest>::NSID),
        CanonicalOperation::GetDeviceKey => route(<GetDeviceKey as XrpcRequest>::NSID),
        CanonicalOperation::GetEntries => route(<GetEntries as XrpcRequest>::NSID),
        CanonicalOperation::GetLeafRecoveryInbox => route(<GetLeafRecoveryInbox as XrpcRequest>::NSID),
        CanonicalOperation::GetOwnDevices => route(<GetOwnDevices as XrpcRequest>::NSID),
        CanonicalOperation::GetPendingWelcomes => route(<GetPendingWelcomes as XrpcRequest>::NSID),
        CanonicalOperation::GetSubscriptionTicket => route(<GetSubscriptionTicket as XrpcRequest>::NSID),
        CanonicalOperation::PublishTyping => route(<PublishTyping as XrpcRequest>::NSID),
        CanonicalOperation::RegisterPushGateway => route(<RegisterPushGateway as XrpcRequest>::NSID),
        CanonicalOperation::RejectWelcome => route(<RejectWelcome as XrpcRequest>::NSID),
        CanonicalOperation::RelaySpaceCredential => route(<RelaySpaceCredential as XrpcRequest>::NSID),
        CanonicalOperation::RelaySpaceRead => route(<RelaySpaceRead as XrpcRequest>::NSID),
        CanonicalOperation::ReplenishKeyPackages => route(<ReplenishKeyPackages as XrpcRequest>::NSID),
        CanonicalOperation::RequestLeafRecovery => route(<RequestLeafRecovery as XrpcRequest>::NSID),
        CanonicalOperation::EnrollDevice => route(<EnrollDevice as XrpcRequest>::NSID),
        CanonicalOperation::RequestLeave => route(<RequestLeave as XrpcRequest>::NSID),
        CanonicalOperation::RequestReset => route(<RequestReset as XrpcRequest>::NSID),
        CanonicalOperation::RevokeDevice => route(<RevokeDevice as XrpcRequest>::NSID),
        CanonicalOperation::SubmitTransition => route(<SubmitTransition as XrpcRequest>::NSID),
        CanonicalOperation::SubscribeEvents => route(<SubscribeEvents as XrpcSubscription>::NSID),
        CanonicalOperation::ApproveDevice => route(<ApproveDevice as XrpcRequest>::NSID),
        CanonicalOperation::CreateInviteLink => route(<CreateInviteLink as XrpcRequest>::NSID),
        CanonicalOperation::RevokeInviteLink => route(<RevokeInviteLink as XrpcRequest>::NSID),
        CanonicalOperation::GetInviteLinkPreview => {
            route(<GetInviteLinkPreview as XrpcRequest>::NSID)
        }
        CanonicalOperation::ListInviteLinks => route(<ListInviteLinks as XrpcRequest>::NSID),
        CanonicalOperation::RedeemInviteLink => route(<RedeemInviteLink as XrpcRequest>::NSID),
        CanonicalOperation::ResolveJoinRequest => route(<ResolveJoinRequest as XrpcRequest>::NSID),
        CanonicalOperation::WithdrawJoinRequest => {
            route(<WithdrawJoinRequest as XrpcRequest>::NSID)
        }
        CanonicalOperation::ListJoinRequests => route(<ListJoinRequests as XrpcRequest>::NSID),
        CanonicalOperation::ListOwnJoinRequests => {
            route(<ListOwnJoinRequests as XrpcRequest>::NSID)
        }
    }
}

/// Resolve only a canonical generated NSID. Legacy `mlsChat` names are
/// intentionally not aliases: accepting one here would make it possible for a
/// platform adapter to silently downgrade a clean-chat request.
pub fn route_for_nsid(nsid: &str) -> Option<CanonicalRoute> {
    CanonicalOperation::ALL
        .iter()
        .copied()
        .map(canonical_route)
        .find(|route| route.nsid == nsid)
}
fn canonical_cbor_for_schema_impl(
    definition_name: &str,
    json_value: &serde_json::Value,
    tagged: bool,
) -> Result<Vec<u8>, TransportError> {
    let raw =
        serde_json::to_vec(json_value).map_err(|e| TransportError::Serialization(e.to_string()))?;
    let strict = parse_strict_signed_json(&raw)?;
    let projected = project_schema_ref(definition_name, &strict, tagged)?;
    serde_ipld_dagcbor::to_vec(&projected).map_err(|e| TransportError::Serialization(e.to_string()))
}

#[cfg(any(test, feature = "test-utils"))]
pub fn canonical_cbor_for_schema(
    definition_name: &str,
    json_value: &serde_json::Value,
    tagged: bool,
) -> Result<Vec<u8>, TransportError> {
    canonical_cbor_for_schema_impl(definition_name, json_value, tagged)
}

#[cfg(test)]
mod variable_request_authority_tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn acceptance_receipt_canonicalizes_both_valid_home_authorities() {
        let hash = base64::engine::general_purpose::STANDARD.encode([0u8; 32]);
        let id = "12345678-1234-4234-8234-123456789abc";
        let coordinates = serde_json::json!({
            "conversationId": id, "generation": 1, "stateVersion": 1,
            "groupId": hash, "epoch": 0, "groupContextHash": hash,
            "confirmationTag": hash, "lifecycle": "active"
        });
        let mut receipt = serde_json::json!({
            "signatureDomain": "CATBIRD-DIRECT-REQUEST-ACCEPTANCE-COMMIT\u{0}",
            "protocolVersion": "2",
            "authorityDid": "did:web:ds1.fixture.catbird.blue",
            "keyId": format!("did:web:ds1.fixture.catbird.blue#chat-request-receipt-{}", "0".repeat(64)),
            "requestId": id, "acceptanceDigest": hash, "entryHash": hash,
            "prior": coordinates, "next": coordinates,
            "recordedAt": "2026-09-28T08:15:52.893Z"
        });
        let first =
            canonical_cbor_for_schema("directRequestAcceptanceCommitReceiptBody", &receipt, false)
                .unwrap();
        receipt["authorityDid"] = serde_json::json!("did:web:ds2.fixture.catbird.blue");
        let second =
            canonical_cbor_for_schema("directRequestAcceptanceCommitReceiptBody", &receipt, false)
                .unwrap();
        assert_ne!(first, second);
        receipt["authorityDid"] = serde_json::json!("not-a-did");
        assert!(canonical_cbor_for_schema(
            "directRequestAcceptanceCommitReceiptBody",
            &receipt,
            false
        )
        .is_err());
    }
}

#[cfg(test)]
mod read_routing_extension_tests {
    use super::*;

    fn live_items() -> Vec<serde_json::Value> {
        // Captured from deployed 870. Only metadata ciphertext was replaced
        // with equal-length zero bytes and its SHA256 recomputed; public
        // coordinates, keys, IDs, field shapes and routing were preserved.
        serde_json::from_str(include_str!(
            "../../tests/fixtures/live_870_conversation_inventory_states.json"
        ))
        .unwrap()
    }

    fn policy_only(mut state: serde_json::Value) -> serde_json::Value {
        state.as_object_mut().unwrap().remove("sequencerDid");
        state.as_object_mut().unwrap().remove("sequencerTerm");
        state
    }

    fn inventory(items: Vec<serde_json::Value>) -> serde_json::Value {
        serde_json::json!({
            "items": items, "hasMore": false,
            "inventorySessionId": "650e8400-e29b-41d4-a716-446655440000",
            "snapshotEventCursor": "synthetic-cursor",
            "snapshotExpiresAt": "2026-09-05T12:00:00.000Z"
        })
    }

    #[test]
    fn live_routing_extensions_decode_as_policy_without_changing_signed_schema() {
        let items = live_items();
        for item in &items {
            let wire = &item["state"];
            let expected =
                decode_conversation_state(&serde_json::to_vec(&policy_only(wire.clone())).unwrap())
                    .unwrap();
            let actual = decode_conversation_state(&serde_json::to_vec(wire).unwrap()).unwrap();
            assert_eq!(actual, expected);
            assert!(actual
                .extra_data
                .as_ref()
                .is_none_or(|extra| extra.is_empty()));
            assert_eq!(
                decode_conversation_state(&encode_conversation_state(&actual).unwrap()).unwrap(),
                expected
            );
            assert!(canonical_cbor_for_schema_impl("conversationState", wire, false).is_err());

            // A generated DTO accepts live routing extensions in its typed fields.
            // Its FFI encoding must use the same routing-only normalization.
            let mut generated = serde_json::to_value(&expected).unwrap();
            generated["sequencerDid"] = wire["sequencerDid"].clone();
            generated["sequencerTerm"] = wire["sequencerTerm"].clone();
            let generated: crate::atproto::chat::defs::ConversationState =
                serde_json::from_value(generated).unwrap();
            assert_eq!(
                generated.sequencer_did.as_ref().map(|d| d.as_ref()),
                wire["sequencerDid"].as_str()
            );
            assert_eq!(generated.sequencer_term, wire["sequencerTerm"].as_i64());
            assert_eq!(
                decode_conversation_state(&encode_conversation_state(&generated).unwrap()).unwrap(),
                expected
            );
        }
        let output =
            decode_conversations_inventory(&serde_json::to_vec(&inventory(items)).unwrap())
                .unwrap();
        assert_eq!(output.items.len(), 3);
        assert_eq!(output.snapshot_event_cursor.as_str(), "synthetic-cursor");
    }

    #[test]
    fn routing_optional_nulls_are_absent_only_at_the_state_boundary() {
        let state = policy_only(live_items().remove(0)["state"].clone());
        let expected = decode_conversation_state(&serde_json::to_vec(&state).unwrap()).unwrap();
        for (did, term) in [
            (serde_json::Value::Null, serde_json::Value::Null),
            (
                serde_json::json!("did:web:chat.catbird.blue"),
                serde_json::Value::Null,
            ),
            (
                serde_json::Value::Null,
                serde_json::json!(9_007_199_254_740_991u64),
            ),
            (
                serde_json::json!("did:web:another.example"),
                serde_json::json!(1),
            ),
        ] {
            let mut wire = state.clone();
            wire["sequencerDid"] = did;
            wire["sequencerTerm"] = term;
            assert_eq!(
                decode_conversation_state(&serde_json::to_vec(&wire).unwrap()).unwrap(),
                expected
            );
            assert!(canonical_cbor_for_schema_impl("conversationState", &wire, false).is_err());
            let mut generated = serde_json::to_value(&expected).unwrap();
            generated["sequencerDid"] = wire["sequencerDid"].clone();
            generated["sequencerTerm"] = wire["sequencerTerm"].clone();
            let generated: crate::atproto::chat::defs::ConversationState =
                serde_json::from_value(generated).unwrap();
            assert_eq!(
                decode_conversation_state(&encode_conversation_state(&generated).unwrap()).unwrap(),
                expected
            );
            let items = vec![
                serde_json::json!({"$type":"blue.catbird.chat.defs#conversationInventoryState", "state":wire}),
            ];
            assert!(decode_conversations_inventory(
                &serde_json::to_vec(&inventory(items)).unwrap()
            )
            .is_ok());
        }
    }

    #[test]
    fn routing_extensions_reject_malformed_unknown_nested_and_duplicate_fields() {
        let state = policy_only(live_items().remove(0)["state"].clone());
        for (field, value) in [
            (
                "sequencerDid",
                serde_json::json!("https://chat.catbird.blue"),
            ),
            ("sequencerDid", serde_json::json!(17)),
            ("sequencerDid", serde_json::json!({})),
            ("sequencerTerm", serde_json::json!("0")),
            ("sequencerTerm", serde_json::json!(-1)),
            ("sequencerTerm", serde_json::json!(0.0)),
            ("sequencerTerm", serde_json::json!(true)),
            ("sequencerTerm", serde_json::json!(9_007_199_254_740_992u64)),
            ("unrecognizedRoutingField", serde_json::Value::Null),
            ("unrecognizedRoutingField", serde_json::json!(0)),
        ] {
            let mut wire = state.clone();
            wire[field] = value;
            assert!(
                decode_conversation_state(&serde_json::to_vec(&wire).unwrap()).is_err(),
                "accepted {field}: {}",
                wire[field]
            );
        }
        for field in ["sequencerDid", "sequencerTerm"] {
            for value in [
                serde_json::Value::Null,
                serde_json::json!(0),
                serde_json::json!("did:web:chat.catbird.blue"),
            ] {
                let mut nested = state.clone();
                nested["coordinates"][field] = value;
                assert!(decode_conversation_state(&serde_json::to_vec(&nested).unwrap()).is_err());
            }
            let raw = serde_json::to_string(&state).unwrap();
            let duplicate = format!("{{\"{field}\":null,\"{field}\":null,{}", &raw[1..]);
            assert!(decode_conversation_state(duplicate.as_bytes()).is_err());
            let nested_duplicate = format!("{{\"items\":[{{\"$type\":\"blue.catbird.chat.defs#conversationInventoryState\",\"state\":{duplicate}}}],\"hasMore\":false}}");
            assert!(decode_conversations_inventory(nested_duplicate.as_bytes()).is_err());
        }
        let mut wrong_tag = state;
        wrong_tag["$type"] = serde_json::json!("blue.catbird.chat.defs#conversationCoordinates");
        wrong_tag["sequencerDid"] = serde_json::Value::Null;
        assert!(decode_conversation_state(&serde_json::to_vec(&wrong_tag).unwrap()).is_err());
    }

    fn labyrinth_head() -> serde_json::Value {
        // Shape of blue.catbird.chat.defs#partridgeHead.
        serde_json::json!({
            "epochNumber": 7,
            "epochHead": {"$bytes": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"},
            "attestationKeyId": "device-key-1"
        })
    }

    #[test]
    fn participant_labyrinth_head_is_accepted_and_excluded_from_signed_state() {
        let state = policy_only(live_items().remove(0)["state"].clone());
        let expected = decode_conversation_state(&serde_json::to_vec(&state).unwrap()).unwrap();
        for head in [labyrinth_head(), serde_json::Value::Null] {
            let mut wire = state.clone();
            for participant in wire["participants"].as_array_mut().unwrap() {
                participant["partridgeHead"] = head.clone();
            }
            assert_eq!(
                decode_conversation_state(&serde_json::to_vec(&wire).unwrap()).unwrap(),
                expected
            );
            // The directory head is never part of the canonical signed state.
            assert!(canonical_cbor_for_schema_impl("conversationState", &wire, false).is_err());
            let items = vec![serde_json::json!({
                "$type": "blue.catbird.chat.defs#conversationInventoryState",
                "state": wire,
            })];
            let output =
                decode_conversations_inventory(&serde_json::to_vec(&inventory(items)).unwrap())
                    .unwrap();
            assert_eq!(output.items.len(), 1);
        }

        // A generated DTO carrying the head must re-encode through the same path.
        let mut generated = serde_json::to_value(&expected).unwrap();
        for participant in generated["participants"].as_array_mut().unwrap() {
            participant["partridgeHead"] = labyrinth_head();
        }
        let generated: crate::atproto::chat::defs::ConversationState =
            serde_json::from_value(generated).unwrap();
        assert!(generated
            .participants
            .iter()
            .all(|participant| participant.partridge_head.is_some()));
        assert_eq!(
            decode_conversation_state(&encode_conversation_state(&generated).unwrap()).unwrap(),
            expected
        );
    }

    #[test]
    fn participant_labyrinth_head_rejects_malformed_values() {
        let state = policy_only(live_items().remove(0)["state"].clone());
        let mut missing = labyrinth_head();
        missing.as_object_mut().unwrap().remove("attestationKeyId");
        let mut short = labyrinth_head();
        short["epochHead"] = serde_json::json!({"$bytes": "AQID"});
        let mut extra = labyrinth_head();
        extra["unknown"] = serde_json::json!(1);
        // maxLength counts UTF-8 bytes: 128 CJK chars are 384 bytes.
        let mut wide_key_id = labyrinth_head();
        wide_key_id["attestationKeyId"] = serde_json::json!("鍵".repeat(128));
        for head in [
            serde_json::json!(17),
            serde_json::json!("head"),
            missing,
            short,
            extra,
            wide_key_id,
        ] {
            let mut wire = state.clone();
            wire["participants"][0]["partridgeHead"] = head.clone();
            assert!(
                decode_conversation_state(&serde_json::to_vec(&wire).unwrap()).is_err(),
                "accepted partridgeHead {head}"
            );
        }
        // Only participants carry the extension.
        let mut misplaced = state;
        misplaced["partridgeHead"] = labyrinth_head();
        assert!(decode_conversation_state(&serde_json::to_vec(&misplaced).unwrap()).is_err());
    }
}

#[test]
fn participant_acceptance_transcript_matches_server_exactly() {
    let body = serde_json::json!({
        "$type": "blue.catbird.chat.defs#participantAcceptanceBody",
        "actorDeviceId": "1ad34b5a-3c93-4201-a5c9-b0951b7bc92a",
        "actorDid": "did:plc:z3rwldqwosuekdwpn45d6uly",
        "authGeneration": 1,
        "idempotencyKey": "52f04e1a-015f-40f9-a199-302a69150a93",
        "invitationProvenance": {
            "invitationTransitionId": "6bd96af3-72b2-4e5a-be1d-2109ab171196",
            "invitedByDeviceId": "f67f7cf1-564b-4072-a6f9-95120eb43d69",
            "invitedByDid": "did:plc:w6a3dnclcts3moxutwbo3hf6"
        },
        "keyId": "KQLZhgER2qO_IONmgFTzed9UBVZAelmChZDKQ-_gagQ",
        "next": {
            "confirmationTag": "ixtwb78YjjWEJ/Y98+/2pCKNi4qpXyo6FVExKruDDRo=",
            "conversationId": "009ffa92-4bf9-4307-bf26-e7428d53d800",
            "epoch": 0,
            "generation": 0,
            "groupContextHash": "dNZwPlqizJADC1l9N2VV1Yna6sSzNnXdvkCiguL6B6k=",
            "groupId": "GTu3NbweIIBe3sJv720BZEA6YzwPxYTXjYBVB+7EB2M=",
            "lifecycle": "active",
            "stateVersion": 1
        },
        "prior": {
            "confirmationTag": "ixtwb78YjjWEJ/Y98+/2pCKNi4qpXyo6FVExKruDDRo=",
            "conversationId": "009ffa92-4bf9-4307-bf26-e7428d53d800",
            "epoch": 0,
            "generation": 0,
            "groupContextHash": "dNZwPlqizJADC1l9N2VV1Yna6sSzNnXdvkCiguL6B6k=",
            "groupId": "GTu3NbweIIBe3sJv720BZEA6YzwPxYTXjYBVB+7EB2M=",
            "lifecycle": "active",
            "stateVersion": 0
        },
        "recoveryRequestId": "52f04e1a-015f-40f9-a199-302a69150a93",
        "signatureDomain": "CATBIRD-CHAT-ACCEPT\0",
        "signedAt": "2026-08-21T08:21:23.543Z",
        "transitionId": "52f04e1a-015f-40f9-a199-302a69150a93"
    });
    let binding = CleanChatSigningContext {
        actor_did: "did:plc:z3rwldqwosuekdwpn45d6uly".into(),
        device_id: "1ad34b5a-3c93-4201-a5c9-b0951b7bc92a".into(),
        auth_generation: Some(1),
    };
    let prepared = prepare_signed_body(
        &binding,
        CanonicalOperation::AcceptConversation,
        &serde_json::to_vec(&body).unwrap(),
    )
    .expect("must prepare signed body");
    let server_hex = "434154424952442d434841542d41434345505400ad646e657874a86565706f6368006767726f757049645820193bb735bc1e20805edec26fef6d0164403a633c0fc584d78d805507eec40763696c6966656379636c65666163746976656a67656e65726174696f6e006c737461746556657273696f6e016e636f6e766572736174696f6e496450009ffa924bf94307bf26e7428d53d8006f636f6e6669726d6174696f6e54616758208b1b706fbf188e358427f63df3eff6a4228d8b8aa95f2a3a1551312abb830d1a7067726f7570436f6e7465787448617368582074d6703e5aa2cc90030b597d376555d589daeac4b33675ddbe40a282e2fa07a96524747970657830626c75652e636174626972642e636861742e64656673237061727469636970616e74416363657074616e6365426f6479656b65794964782b4b514c5a6867455232714f5f494f4e6d6746547a6564395542565a41656c6d43685a444b512d5f67616751657072696f72a86565706f6368006767726f757049645820193bb735bc1e20805edec26fef6d0164403a633c0fc584d78d805507eec40763696c6966656379636c65666163746976656a67656e65726174696f6e006c737461746556657273696f6e006e636f6e766572736174696f6e496450009ffa924bf94307bf26e7428d53d8006f636f6e6669726d6174696f6e54616758208b1b706fbf188e358427f63df3eff6a4228d8b8aa95f2a3a1551312abb830d1a7067726f7570436f6e7465787448617368582074d6703e5aa2cc90030b597d376555d589daeac4b33675ddbe40a282e2fa07a9686163746f7244696478206469643a706c633a7a3372776c6471776f7375656b6477706e34356436756c79687369676e656441747818323032362d30382d32315430383a32313a32332e3534335a6c7472616e736974696f6e49645052f04e1a015f40f9a199302a69150a936d6163746f724465766963654964501ad34b5a3c934201a5c9b0951b7bc92a6e6175746847656e65726174696f6e016e6964656d706f74656e63794b65795052f04e1a015f40f9a199302a69150a936f7369676e6174757265446f6d61696e74434154424952442d434841542d41434345505400717265636f766572795265717565737449645052f04e1a015f40f9a199302a69150a9374696e7669746174696f6e50726f76656e616e6365a36c696e7669746564427944696478206469643a706c633a77366133646e636c637473336d6f78757477626f3368663671696e76697465644279446576696365496450f67f7cf1564b4072a6f995120eb43d6976696e7669746174696f6e5472616e736974696f6e4964506bd96af372b24e5abe1d2109ab171196";
    assert_eq!(hex::encode(prepared.transcript), server_hex);
}

/// Request v2 uses its own strict signing domains while retaining generated DTOs.
fn prepare_direct_request_json<T: Serialize>(
    auth: &TransportAuth,
    generation: Option<i64>,
    operation: CanonicalOperation,
    request: &T,
) -> Result<PreparedRequest, TransportError> {
    auth.validate()?;
    let body = serialize_json(request)?;
    let value: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| TransportError::Serialization(e.to_string()))?;
    validate_direct_endpoint_raw(operation, &body)?;
    let field = if operation == CanonicalOperation::AcceptConversation {
        "directRequest"
    } else {
        "signedRequest"
    };
    let signed = &value[field]["body"];
    let kind = match operation {
        CanonicalOperation::AcceptConversation => {
            crate::chat_v2::transcript::direct_request::DirectRequestKind::Accept
        }
        CanonicalOperation::PrepareDirectRequest => {
            crate::chat_v2::transcript::direct_request::DirectRequestKind::Prepare
        }
        CanonicalOperation::PublishDirectRequest => {
            crate::chat_v2::transcript::direct_request::DirectRequestKind::Publish
        }
        CanonicalOperation::CancelDirectRequestPreparation => {
            crate::chat_v2::transcript::direct_request::DirectRequestKind::Cancel
        }
        CanonicalOperation::PublishDirectRequestKeys => {
            crate::chat_v2::transcript::direct_request::DirectRequestKind::Keys
        }
        _ => {
            return Err(TransportError::UnsupportedOperation {
                operation,
                reason: "not a signed direct request mutation",
            })
        }
    };
    crate::chat_v2::transcript::direct_request::direct_request_signing_bytes(
        kind,
        &serde_json::to_vec(signed).map_err(|e| TransportError::Serialization(e.to_string()))?,
    )
    .map_err(|e| TransportError::Serialization(e.to_string()))?;
    if signed["actorDeviceId"].as_str() != Some(auth.device_id.as_str()) {
        return Err(TransportError::DeviceBindingMismatch {
            body: signed["actorDeviceId"].as_str().unwrap_or_default().into(),
            authenticated: auth.device_id.clone(),
        });
    }
    let expected = generation.ok_or(TransportError::MissingAuthGeneration)?;
    let actual = signed["authGeneration"]
        .as_i64()
        .ok_or(TransportError::MissingAuthGeneration)?;
    if actual != expected {
        return Err(TransportError::AuthGenerationMismatch { expected, actual });
    }
    Ok(PreparedRequest {
        operation,
        method: "POST".into(),
        path: operation.path().into(),
        body: Some(body),
    })
}

fn validate_direct_endpoint_raw(
    operation: CanonicalOperation,
    raw: &[u8],
) -> Result<(), TransportError> {
    use crate::chat_v2::transcript::{decode_strict_json, direct_request, project_ref};
    let schema = match operation {
        CanonicalOperation::PrepareDirectRequest => "signedDirectRequestPreparation",
        CanonicalOperation::PublishDirectRequest => "signedDirectRequestPublication",
        CanonicalOperation::CancelDirectRequestPreparation => "signedDirectRequestCancellation",
        CanonicalOperation::PublishDirectRequestKeys => "signedDirectRequestKeysPublication",
        CanonicalOperation::AcceptConversation => {
            direct_request::direct_request_acceptance_endpoint_is_v2(raw)
                .map_err(|e| TransportError::Serialization(e.to_string()))?;
            return Ok(());
        }
        _ => return Ok(()),
    };
    if raw.len() > direct_request::MAX_PUBLISH_HTTP_BODY_BYTES {
        return Err(TransportError::Serialization(
            "direct request HTTP byte cap".into(),
        ));
    }
    decode_strict_json(raw).map_err(|e| TransportError::Serialization(e.to_string()))?;
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| TransportError::Serialization(e.to_string()))?;
    if value
        .as_object()
        .is_none_or(|o| o.len() != 1 || !o.contains_key("signedRequest"))
    {
        return Err(TransportError::Serialization(
            "direct request requires exactly signedRequest".into(),
        ));
    }
    let strict = decode_strict_json(
        &serde_json::to_vec(&value["signedRequest"])
            .map_err(|e| TransportError::Serialization(e.to_string()))?,
    )
    .map_err(|e| TransportError::Serialization(e.to_string()))?;
    project_ref(schema, &strict, false)
        .map_err(|e| TransportError::Serialization(e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod raw_inventory_scope_tests {
    use super::*;
    #[test]
    fn raw_inventory_scope_preserves_domains_sessions_and_continuations() {
        for operation in [
            CanonicalOperation::GetConversations,
            CanonicalOperation::GetPendingWelcomes,
            CanonicalOperation::GetLeafRecoveryInbox,
        ] {
            for supported in [false, true] {
                for continuation in ["", "&pageCursor=opaque%2Bcursor%2F%3D"] {
                    let path=format!("{}?actorDeviceId=device&inventorySessionId=exact%2Bsession&limit=100{continuation}",operation.path());
                    let scoped = scope_inventory_read_path(operation, path.clone(), supported);
                    assert!(scoped.starts_with(&path));
                    assert_eq!(scoped.matches("supportedProtocolVersions=1").count(), 1);
                    assert_eq!(
                        scoped.matches("supportedProtocolVersions=2").count(),
                        usize::from(supported)
                    );
                }
            }
        }
        let raw = "/xrpc/blue.catbird.chat.getEntries?exact=bytes".to_owned();
        assert_eq!(
            scope_inventory_read_path(CanonicalOperation::GetEntries, raw.clone(), true),
            raw
        );
    }
}

#[cfg(test)]
mod wire_retry_tests {
    use super::*;

    #[test]
    fn capacity_rate_limit_and_gateway_failures_are_the_only_transient_ones() {
        assert!(is_transient_wire_failure(400, Some("CapacityUnavailable")));
        for status in [408, 425, 429, 500, 502, 503, 504] {
            assert!(is_transient_wire_failure(status, None), "{status}");
        }
        for (status, code) in [
            (400, Some("RequestPolicyDenied")),
            (400, Some("InvalidRequest")),
            (400, None),
            (403, Some("NotAuthorized")),
            (404, None),
            (409, Some("PreparationConflict")),
            (501, None),
        ] {
            assert!(
                !is_transient_wire_failure(status, code),
                "{status} {code:?}"
            );
        }
    }

    #[test]
    fn retry_after_is_bounded_delta_seconds_only() {
        assert_eq!(retry_after_secs(Some("5")), Some(5));
        assert_eq!(retry_after_secs(Some(" 5 ")), Some(5));
        assert_eq!(retry_after_secs(Some("0")), Some(0));
        assert_eq!(retry_after_secs(Some("999999")), Some(MAX_RETRY_AFTER_SECS));
        assert_eq!(
            retry_after_secs(Some("99999999999999999999999")),
            Some(MAX_RETRY_AFTER_SECS)
        );
        for header in [
            Some("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some("-1"),
            Some("+5"),
            Some("1.5"),
            Some(""),
            None,
        ] {
            assert_eq!(retry_after_secs(header), None, "{header:?}");
        }
    }

    #[test]
    fn mapped_remote_errors_keep_retry_after_only_when_retryable() {
        let operation = CanonicalOperation::PublishDirectRequest;
        assert_eq!(
            map_wire_error(operation, 400, "CapacityUnavailable", Some("5")),
            TransportError::Remote {
                operation,
                code: "CapacityUnavailable".into(),
                retryable: true,
                retry_after_secs: Some(5),
            }
        );
        assert_eq!(
            map_wire_error(operation, 400, "RequestPolicyDenied", Some("5")),
            TransportError::Remote {
                operation,
                code: "RequestPolicyDenied".into(),
                retryable: false,
                retry_after_secs: None,
            }
        );
    }
}
