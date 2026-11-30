use crate::error::MLSError;

#[uniffi::export(callback_interface)]
#[async_trait::async_trait]
pub trait KeychainAccess: Send + Sync {
    async fn read(&self, key: String) -> Result<Option<Vec<u8>>, MLSError>;
    async fn write(&self, key: String, value: Vec<u8>) -> Result<(), MLSError>;
    async fn delete(&self, key: String) -> Result<(), MLSError>;
}

/// Rust-internal synchronous Keychain fast path (`PlatformKeyStore` / `PushKeystore`) so
/// `OpenMlsKvStorage` never spawns an ephemeral Tokio runtime on synchronous client paths.
pub(crate) trait SyncKeychainAccess: KeychainAccess {
    fn read_sync(&self, key: String) -> Result<Option<Vec<u8>>, MLSError>;
    fn write_sync(&self, key: String, value: Vec<u8>) -> Result<(), MLSError>;
    fn delete_sync(&self, key: String) -> Result<(), MLSError>;
}
