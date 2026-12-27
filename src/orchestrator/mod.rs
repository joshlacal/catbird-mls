pub mod account_exit;
pub mod admission;
pub mod api_client;
pub mod canonical_transport;
pub mod constants;
pub mod control_journal;
pub mod credential_binding;
pub mod credentials;
pub mod direct_request_bootstrap;
pub mod direct_request_journal;
pub mod direct_request_keys;
pub mod direct_request_shared_crypto;
pub mod direct_request_types;
pub mod direct_requests;
pub mod error;
pub mod lifecycle;
pub mod mls_provider;
pub(crate) mod pagination;
pub mod storage;
pub mod subscription;
pub mod types;
pub mod welcome_ack;
pub mod welcome_recovery;

#[cfg(test)]
mod canonical_transport_tests;

// Re-exports for convenience
#[allow(unused_imports)]
pub use api_client::MLSAPIClient;
#[allow(unused_imports)]
pub use canonical_transport::canonical_application_aad_bytes;
#[cfg(any(test, feature = "test-utils"))]
#[allow(unused_imports)]
pub use canonical_transport::{
    canonical_application_content, canonical_cbor_for_schema, canonical_metadata_aad_bytes,
    canonical_metadata_content_signing_input, canonical_metadata_exporter_context_bytes,
};
#[allow(unused_imports)]
pub use canonical_transport::{
    canonical_commit_aad_bytes, canonical_route, map_wire_error, prepare_get_conversations,
    prepare_get_entries, prepare_replenishment, route_for_nsid, CanonicalOperation,
    CleanChatAuthContext, CleanChatError, CleanChatRequest, CleanChatResponse,
    CleanChatSigningContext, GatewayResponse, GatewayTransport, PreparedRequest,
    ReplenishKeyPackagesInput, TransportError,
};
#[cfg(not(target_arch = "wasm32"))]
#[allow(unused_imports)]
pub use canonical_transport::{
    decode_clean_chat_error, decode_clean_chat_response, prepare_clean_chat_request,
    prepare_clean_chat_signed_request, CleanChatAuthContextFfi, CleanChatOperationFfi,
    CleanChatPreparedRequestFfi, CleanChatSigningContextFfi, CleanChatTransportFfiError,
};
#[allow(unused_imports)]
pub use constants::*;
#[allow(unused_imports)]
pub use credential_binding::{
    extract_key_package_binding, CredentialVerification, KeyPackageBindingInfo,
};
#[allow(unused_imports)]
pub use credentials::{CleanChatSigningAuthority, CredentialStore};
#[allow(unused_imports)]
pub use direct_request_types::*;
#[allow(unused_imports)]
pub use error::{OrchestratorError, Result};
#[allow(unused_imports)]
pub use mls_provider::{
    MlsCryptoContext, MlsDecryptOutcome, OwnEchoProof, ReservedApplicationSend,
};
#[allow(unused_imports)]
pub use storage::MLSStorageBackend;
#[allow(unused_imports)]
pub use types::*;
#[allow(unused_imports)]
pub use welcome_recovery::*;
