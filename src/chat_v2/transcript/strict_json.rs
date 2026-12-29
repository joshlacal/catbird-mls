//! The strict JSON profile a signed body must arrive in.
//!
//! Delegated to [`catbird_chat_protocol::strict_json`] so client and server
//! enforce one canonical strict clean-chat JSON profile.

pub use catbird_chat_protocol::strict_json::{
    decode_standard_base64, decode_strict_json, encode_standard_base64, StrictJson,
    StrictJsonError, StrictJsonVisitor, MAX_SIGNED_JSON_BYTES,
};
