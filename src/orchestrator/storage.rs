use async_trait::async_trait;

use super::error::Result;
use super::types::*;

#[cfg(not(target_arch = "wasm32"))]
pub trait MLSStorageBackendBounds: Send + Sync {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + ?Sized> MLSStorageBackendBounds for T {}

#[cfg(target_arch = "wasm32")]
pub trait MLSStorageBackendBounds {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MLSStorageBackendBounds for T {}

/// Optional storage methods that are security-critical rather than merely
/// informational.
pub const REQUIRED_RECOVERY_PERSISTENCE_METHODS: &[&str] = &[
    "get_recovery_state",
    "set_recovery_backoff",
    "clear_recovery_backoff",
    "set_last_global_rejoin_attempt_at",
];

pub(crate) fn require_recovery_persistence_capabilities<S: MLSStorageBackend + ?Sized>(
    storage: &S,
) -> Result<()> {
    let implemented = storage.implemented_optional_methods();
    let missing: Vec<&str> = REQUIRED_RECOVERY_PERSISTENCE_METHODS
        .iter()
        .copied()
        .filter(|method| !implemented.contains(method))
        .collect();
    if !missing.is_empty() {
        return Err(super::error::OrchestratorError::Storage(format!(
            "storage backend must implement required recovery persistence methods: {}",
            missing.join(", ")
        )));
    }
    Ok(())
}

/// Platform-agnostic persistent storage backend trait for recovery persistence checks.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait MLSStorageBackend: MLSStorageBackendBounds {
    async fn get_recovery_state(&self) -> Result<PersistedRecoveryState> {
        Err(super::error::OrchestratorError::Storage(
            "get_recovery_state is required for recovery rate limiting".to_string(),
        ))
    }

    async fn set_recovery_backoff(&self, _entry: &PersistedRecoveryBackoff) -> Result<()> {
        Err(super::error::OrchestratorError::Storage(
            "set_recovery_backoff is required for recovery rate limiting".to_string(),
        ))
    }

    async fn clear_recovery_backoff(&self, _conversation_id: &str) -> Result<()> {
        Err(super::error::OrchestratorError::Storage(
            "clear_recovery_backoff is required for recovery rate limiting".to_string(),
        ))
    }

    async fn set_last_global_rejoin_attempt_at(&self, _at_ms: i64) -> Result<()> {
        Err(super::error::OrchestratorError::Storage(
            "set_last_global_rejoin_attempt_at is required for recovery rate limiting".to_string(),
        ))
    }

    fn implemented_optional_methods(&self) -> &'static [&'static str] {
        &[]
    }
}

#[cfg(test)]
mod fail_closed_default_tests {
    use super::*;

    struct MissingRecoveryBackoffStorage;

    #[async_trait]
    impl MLSStorageBackend for MissingRecoveryBackoffStorage {}

    #[tokio::test]
    async fn omitted_recovery_backoff_persistence_fails_closed() {
        let storage = MissingRecoveryBackoffStorage;
        let entry = PersistedRecoveryBackoff {
            conversation_id: "convo-security".to_string(),
            failed_rejoin_count: 3,
            last_attempt_at_ms: 1234,
            quarantined_until_ms: Some(5678),
        };

        let read_error = storage
            .get_recovery_state()
            .await
            .expect_err("omitted get_recovery_state must not report authoritative empty state");
        let set_error = storage
            .set_recovery_backoff(&entry)
            .await
            .expect_err("omitted set_recovery_backoff must not report durable success");
        let clear_error = storage
            .clear_recovery_backoff(&entry.conversation_id)
            .await
            .expect_err("omitted clear_recovery_backoff must not report durable success");
        let global_error = storage
            .set_last_global_rejoin_attempt_at(entry.last_attempt_at_ms)
            .await
            .expect_err("omitted global rejoin timestamp write must not report durable success");

        assert!(read_error.to_string().contains("get_recovery_state"));
        assert!(set_error.to_string().contains("set_recovery_backoff"));
        assert!(clear_error.to_string().contains("clear_recovery_backoff"));
        assert!(global_error
            .to_string()
            .contains("set_last_global_rejoin_attempt_at"));

        let initialization_error = require_recovery_persistence_capabilities(&storage)
            .expect_err("an omitted recovery persistence backend must be rejected at startup");
        assert!(initialization_error
            .to_string()
            .contains("get_recovery_state"));
    }
}
