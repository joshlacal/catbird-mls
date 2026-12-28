//! Cross-platform bounds for attacker-controlled MLS wire messages.
//!
//! This module is intentionally available on native and WASM targets. The
//! direct native API, legacy C FFI, and platform-agnostic orchestrator must all
//! reject oversized inputs before padding removal, cloning, or OpenMLS parsing.

use crate::error::MLSError;

/// Maximum encoded size accepted for an inbound MLS wire message.
///
/// Preserves the legacy C FFI's 100 MiB compatibility ceiling while applying
/// it consistently to every first-party processing surface.
pub(crate) const MAX_INBOUND_MLS_MESSAGE_BYTES: usize = 100 * 1024 * 1024;

pub(crate) fn validate_inbound_mls_message_len(
    len: usize,
    input_name: &'static str,
) -> Result<(), MLSError> {
    if len > MAX_INBOUND_MLS_MESSAGE_BYTES {
        return Err(MLSError::invalid_input(format!(
            "{input_name} length {len} exceeds maximum {MAX_INBOUND_MLS_MESSAGE_BYTES}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbound_limit_accepts_boundary_and_rejects_one_byte_over() {
        assert!(
            validate_inbound_mls_message_len(MAX_INBOUND_MLS_MESSAGE_BYTES, "group_info").is_ok()
        );
        assert!(
            validate_inbound_mls_message_len(MAX_INBOUND_MLS_MESSAGE_BYTES + 1, "group_info")
                .is_err()
        );
    }
}
