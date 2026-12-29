//! Projection of strict wire JSON through the embedded lexicon contract.
//!
//! The canonical embedded `blue.catbird.chat.defs.json` projection lives in
//! [`catbird_chat_protocol::contract`]; this module re-exports it and provides
//! [`project_signed_body`] for `chat_v2`'s [`SignedMutationKind`].

use super::strict_json::StrictJson;
use super::{CanonicalBody, CanonicalValue, SignedMutationKind};

pub use catbird_chat_protocol::contract::{
    definition, project_ref, ProjectionError, TYPE_PREFIX, UUID_REF_NAMES,
};

/// Projects a signed body through the definition its kind names.
pub fn project_signed_body(
    kind: SignedMutationKind,
    body: &StrictJson,
) -> Result<CanonicalBody, ProjectionError> {
    match project_ref(kind.body_name(), body, true)? {
        CanonicalValue::Map(map) => Ok(map),
        _ => Err(ProjectionError::FieldType { expected: "object" }),
    }
}
