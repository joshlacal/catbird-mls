//! UniFFI foreign callback traits returning structured [`PlatformCallbackError`].
//!
//! Direct Rust callers (such as `catmos`, `catmos-cli`, `catbird-mls-web`, and native tests)
//! implement the native traits in [`crate::client::traits`] and [`crate::push::processor`],
//! whose methods return [`crate::error::MLSError`]. Mobile Swift and Kotlin hosts implement
//! these narrow FFI traits instead so they only construct [`PlatformCallbackError`] variants;
//! the zero-cost adapters below translate errors into [`MLSError`] at the FFI boundary.

use std::sync::Arc;

use crate::client::{PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse};
use crate::error::{MLSError, PlatformCallbackError};
use crate::push::{AuthorizedPeerDeviceKey, PushFetchBundle};

/// Platform key custody trait exported across UniFFI (`Spec §6.3`, `Gate 9`, `I8`).
#[uniffi::export(with_foreign)]
pub trait PlatformKeyStore: Send + Sync {
    /// Load or generate the 32-byte raw SQLCipher key for `<account_did_hash>.db`.
    fn load_or_create_db_key(
        &self,
        account_did_hash: String,
    ) -> Result<Vec<u8>, PlatformCallbackError>;

    /// Load a serialized OpenMLS signature keypair by canonical key ID.
    fn load_signature_keypair(
        &self,
        key_id: String,
    ) -> Result<Option<Vec<u8>>, PlatformCallbackError>;

    /// Persist a serialized OpenMLS signature keypair by canonical key ID.
    fn store_signature_keypair(
        &self,
        key_id: String,
        keypair_bytes: Vec<u8>,
    ) -> Result<(), PlatformCallbackError>;

    /// Delete all Keychain/Keystore secrets for `account_did_hash` on sign-out.
    fn delete_account_keys(&self, account_did_hash: String) -> Result<(), PlatformCallbackError>;

    /// Load a non-expired cached `chat-dpop` / service-auth token (`I10`).
    fn load_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
    ) -> Result<Option<String>, PlatformCallbackError>;

    /// Cache a fresh `chat-dpop` / service-auth token for NSE / background push catch-up (`I10`).
    fn store_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
        token: String,
        expires_at_ms: i64,
    ) -> Result<(), PlatformCallbackError>;
}

/// Platform network transport trait exported across UniFFI (`Spec §6.3`, `D1`, `Gate 7`).
#[uniffi::export(with_foreign)]
pub trait PlatformTransport: Send + Sync {
    /// Execute an HTTP request against the user's home `mls-ds` or ATProto PDS,
    /// preserving `Atproto-Space-Mac` and `Atproto-Space-Credential` headers.
    fn execute_http(
        &self,
        request: PlatformHttpRequest,
    ) -> Result<PlatformHttpResponse, PlatformCallbackError>;

    /// Start or reconnect the single home-`mls-ds` realtime WebSocket stream (`D1`).
    fn connect_realtime_stream(
        &self,
        home_ds_endpoint: String,
        cursor_seq: Option<i64>,
    ) -> Result<(), PlatformCallbackError>;

    /// Close the realtime WebSocket stream cleanly (e.g. on backgrounding or sign-out).
    fn disconnect_realtime_stream(&self) -> Result<(), PlatformCallbackError>;
}

/// Synchronous keystore interface exported across UniFFI for NSE / FCM (`I8`, `I10`).
#[uniffi::export(with_foreign)]
pub trait PushKeystore: Send + Sync {
    /// Load the 32-byte raw SQLCipher DB key for `<account_did_hash>.db`.
    fn load_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, PlatformCallbackError>;

    /// Load a serialized OpenMLS signature keypair from platform Keychain/Keystore if stored externally.
    fn load_signature_keypair(
        &self,
        key_id: String,
    ) -> Result<Option<Vec<u8>>, PlatformCallbackError>;

    /// Return a non-expired cached `chat-dpop` / service-auth JWT, or `None` if missing/expired (`I10`).
    fn load_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
    ) -> Result<Option<String>, PlatformCallbackError>;
}

/// Synchronous blocking HTTP transport exported across UniFFI for NSE / FCM catch-up (`G1`).
#[uniffi::export(with_foreign)]
pub trait PushFetchTransport: Send + Sync {
    /// Fetch getEntries at the configured service with this exact query, signed headers, and cached authorization.
    fn fetch_missing_entries(
        &self,
        canonical_query: String,
        read_headers: Vec<PlatformHttpHeader>,
        chat_dpop_token: String,
    ) -> Result<PushFetchBundle, PlatformCallbackError>;

    /// Legacy callback retained for host compatibility. The foreground SDK verifies repository proofs.
    fn get_authorized_device_keys(
        &self,
        did: String,
        chat_dpop_token: Option<String>,
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, PlatformCallbackError>;
}

struct FfiPlatformKeyStoreAdapter(Arc<dyn PlatformKeyStore>);

impl crate::client::PlatformKeyStore for FfiPlatformKeyStoreAdapter {
    fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        self.0
            .load_or_create_db_key(account_did_hash)
            .map_err(MLSError::from)
    }

    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        self.0
            .load_signature_keypair(key_id)
            .map_err(MLSError::from)
    }

    fn store_signature_keypair(
        &self,
        key_id: String,
        keypair_bytes: Vec<u8>,
    ) -> Result<(), MLSError> {
        self.0
            .store_signature_keypair(key_id, keypair_bytes)
            .map_err(MLSError::from)
    }

    fn delete_account_keys(&self, account_did_hash: String) -> Result<(), MLSError> {
        self.0
            .delete_account_keys(account_did_hash)
            .map_err(MLSError::from)
    }

    fn load_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
    ) -> Result<Option<String>, MLSError> {
        self.0
            .load_cached_chat_dpop_token(account_did_hash)
            .map_err(MLSError::from)
    }

    fn store_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
        token: String,
        expires_at_ms: i64,
    ) -> Result<(), MLSError> {
        self.0
            .store_cached_chat_dpop_token(account_did_hash, token, expires_at_ms)
            .map_err(MLSError::from)
    }
}

struct FfiPlatformTransportAdapter(Arc<dyn PlatformTransport>);

impl crate::client::PlatformTransport for FfiPlatformTransportAdapter {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        self.0.execute_http(request).map_err(MLSError::from)
    }

    fn connect_realtime_stream(
        &self,
        home_ds_endpoint: String,
        cursor_seq: Option<i64>,
    ) -> Result<(), MLSError> {
        self.0
            .connect_realtime_stream(home_ds_endpoint, cursor_seq)
            .map_err(MLSError::from)
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        self.0.disconnect_realtime_stream().map_err(MLSError::from)
    }
}

struct FfiPushKeystoreAdapter(Arc<dyn PushKeystore>);

impl crate::push::PushKeystore for FfiPushKeystoreAdapter {
    fn load_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
        self.0.load_db_key(account_did_hash).map_err(MLSError::from)
    }

    fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
        self.0
            .load_signature_keypair(key_id)
            .map_err(MLSError::from)
    }

    fn load_cached_chat_dpop_token(
        &self,
        account_did_hash: String,
    ) -> Result<Option<String>, MLSError> {
        self.0
            .load_cached_chat_dpop_token(account_did_hash)
            .map_err(MLSError::from)
    }
}

struct FfiPushFetchTransportAdapter(Arc<dyn PushFetchTransport>);

impl crate::push::PushFetchTransport for FfiPushFetchTransportAdapter {
    fn fetch_missing_entries(
        &self,
        canonical_query: String,
        read_headers: Vec<PlatformHttpHeader>,
        chat_dpop_token: String,
    ) -> Result<PushFetchBundle, MLSError> {
        self.0
            .fetch_missing_entries(canonical_query, read_headers, chat_dpop_token)
            .map_err(MLSError::from)
    }

    fn get_authorized_device_keys(
        &self,
        did: String,
        chat_dpop_token: Option<String>,
    ) -> Result<Vec<AuthorizedPeerDeviceKey>, MLSError> {
        self.0
            .get_authorized_device_keys(did, chat_dpop_token)
            .map_err(MLSError::from)
    }
}

pub(crate) fn adapt_platform_keystore(
    inner: Arc<dyn PlatformKeyStore>,
) -> Arc<dyn crate::client::PlatformKeyStore> {
    Arc::new(FfiPlatformKeyStoreAdapter(inner))
}

pub(crate) fn adapt_platform_transport(
    inner: Arc<dyn PlatformTransport>,
) -> Arc<dyn crate::client::PlatformTransport> {
    Arc::new(FfiPlatformTransportAdapter(inner))
}

pub(crate) fn adapt_push_keystore(
    inner: Arc<dyn PushKeystore>,
) -> Arc<dyn crate::push::PushKeystore> {
    Arc::new(FfiPushKeystoreAdapter(inner))
}

pub(crate) fn adapt_push_fetch_transport(
    inner: Arc<dyn PushFetchTransport>,
) -> Arc<dyn crate::push::PushFetchTransport> {
    Arc::new(FfiPushFetchTransportAdapter(inner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::MlsFfiError;

    struct StubKeyStore;

    impl PlatformKeyStore for StubKeyStore {
        fn load_or_create_db_key(
            &self,
            account_did_hash: String,
        ) -> Result<Vec<u8>, PlatformCallbackError> {
            if account_did_hash == "ok" {
                Ok(vec![0x11; 32])
            } else {
                Err(PlatformCallbackError::keystore("device locked"))
            }
        }

        fn load_signature_keypair(
            &self,
            key_id: String,
        ) -> Result<Option<Vec<u8>>, PlatformCallbackError> {
            if key_id == "missing" {
                Ok(None)
            } else {
                Err(PlatformCallbackError::invalid_input("bad key_id"))
            }
        }

        fn store_signature_keypair(
            &self,
            _key_id: String,
            _keypair_bytes: Vec<u8>,
        ) -> Result<(), PlatformCallbackError> {
            Ok(())
        }

        fn delete_account_keys(
            &self,
            _account_did_hash: String,
        ) -> Result<(), PlatformCallbackError> {
            Err(PlatformCallbackError::internal("keychain busy"))
        }

        fn load_cached_chat_dpop_token(
            &self,
            _account_did_hash: String,
        ) -> Result<Option<String>, PlatformCallbackError> {
            Err(PlatformCallbackError::auth_required("session expired"))
        }

        fn store_cached_chat_dpop_token(
            &self,
            _account_did_hash: String,
            _token: String,
            _expires_at_ms: i64,
        ) -> Result<(), PlatformCallbackError> {
            Ok(())
        }
    }

    struct StubTransport;

    impl PlatformTransport for StubTransport {
        fn execute_http(
            &self,
            request: PlatformHttpRequest,
        ) -> Result<PlatformHttpResponse, PlatformCallbackError> {
            if request.url.ends_with("/ok") {
                Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![],
                    body: b"ok".to_vec(),
                })
            } else {
                Err(PlatformCallbackError::transport(
                    Some(503),
                    true,
                    "upstream offline",
                ))
            }
        }

        fn connect_realtime_stream(
            &self,
            _home_ds_endpoint: String,
            _cursor_seq: Option<i64>,
        ) -> Result<(), PlatformCallbackError> {
            Err(PlatformCallbackError::auth_required("dpop rejected"))
        }

        fn disconnect_realtime_stream(&self) -> Result<(), PlatformCallbackError> {
            Ok(())
        }
    }

    struct StubPushKeystore;

    impl PushKeystore for StubPushKeystore {
        fn load_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, PlatformCallbackError> {
            if account_did_hash == "ok" {
                Ok(vec![0x22; 32])
            } else {
                Err(PlatformCallbackError::invalid_input("unknown hash"))
            }
        }

        fn load_signature_keypair(
            &self,
            _key_id: String,
        ) -> Result<Option<Vec<u8>>, PlatformCallbackError> {
            Ok(None)
        }

        fn load_cached_chat_dpop_token(
            &self,
            _account_did_hash: String,
        ) -> Result<Option<String>, PlatformCallbackError> {
            Ok(Some("tok".into()))
        }
    }

    struct StubPushTransport;

    impl PushFetchTransport for StubPushTransport {
        fn fetch_missing_entries(
            &self,
            canonical_query: String,
            _read_headers: Vec<PlatformHttpHeader>,
            _chat_dpop_token: String,
        ) -> Result<PushFetchBundle, PlatformCallbackError> {
            if canonical_query == "ok" {
                Ok(PushFetchBundle {
                    entries: vec![],
                    metadata_snapshot: None,
                    authorized_device_keys: vec![],
                })
            } else {
                Err(PlatformCallbackError::transport(None, true, "nse timeout"))
            }
        }

        fn get_authorized_device_keys(
            &self,
            _did: String,
            _chat_dpop_token: Option<String>,
        ) -> Result<Vec<AuthorizedPeerDeviceKey>, PlatformCallbackError> {
            Ok(vec![])
        }
    }

    #[test]
    fn ffi_callback_adapters_forward_values_and_preserve_structured_errors() {
        let ks = adapt_platform_keystore(Arc::new(StubKeyStore));
        assert_eq!(
            ks.load_or_create_db_key("ok".into()).unwrap(),
            vec![0x11; 32]
        );
        assert_eq!(
            MlsFfiError::from(ks.load_or_create_db_key("locked".into()).unwrap_err()),
            MlsFfiError::Internal {
                message: "device locked".into(),
            }
        );
        assert_eq!(ks.load_signature_keypair("missing".into()).unwrap(), None);
        assert_eq!(
            MlsFfiError::from(ks.load_signature_keypair("bad".into()).unwrap_err()),
            MlsFfiError::InvalidInput {
                message: "bad key_id".into(),
            }
        );
        assert_eq!(
            MlsFfiError::from(ks.delete_account_keys("any".into()).unwrap_err()),
            MlsFfiError::Internal {
                message: "keychain busy".into(),
            }
        );
        assert_eq!(
            MlsFfiError::from(ks.load_cached_chat_dpop_token("any".into()).unwrap_err()),
            MlsFfiError::AuthRequired {
                reason: "session expired".into(),
            }
        );
        ks.store_signature_keypair("k".into(), vec![1]).unwrap();
        ks.store_cached_chat_dpop_token("a".into(), "t".into(), 1)
            .unwrap();

        let tr = adapt_platform_transport(Arc::new(StubTransport));
        let ok_resp = tr
            .execute_http(PlatformHttpRequest {
                method: "GET".into(),
                url: "https://ds.example/ok".into(),
                headers: vec![],
                body: None,
            })
            .unwrap();
        assert_eq!(ok_resp.status, 200);
        assert_eq!(
            MlsFfiError::from(
                tr.execute_http(PlatformHttpRequest {
                    method: "GET".into(),
                    url: "https://ds.example/fail".into(),
                    headers: vec![],
                    body: None,
                })
                .unwrap_err()
            ),
            MlsFfiError::Transport {
                status: Some(503),
                retryable: true,
                message: "upstream offline".into(),
                retry_after_secs: None,
            }
        );
        assert_eq!(
            MlsFfiError::from(
                tr.connect_realtime_stream("https://ds.example".into(), None)
                    .unwrap_err()
            ),
            MlsFfiError::AuthRequired {
                reason: "dpop rejected".into(),
            }
        );
        tr.disconnect_realtime_stream().unwrap();

        let pks = adapt_push_keystore(Arc::new(StubPushKeystore));
        assert_eq!(pks.load_db_key("ok".into()).unwrap(), vec![0x22; 32]);
        assert_eq!(
            MlsFfiError::from(pks.load_db_key("bad".into()).unwrap_err()),
            MlsFfiError::InvalidInput {
                message: "unknown hash".into(),
            }
        );
        assert_eq!(pks.load_signature_keypair("k".into()).unwrap(), None);
        assert_eq!(
            pks.load_cached_chat_dpop_token("ok".into()).unwrap(),
            Some("tok".into())
        );

        let ptr = adapt_push_fetch_transport(Arc::new(StubPushTransport));
        assert!(ptr
            .fetch_missing_entries("ok".into(), vec![], "tok".into())
            .unwrap()
            .entries
            .is_empty());
        assert_eq!(
            MlsFfiError::from(
                ptr.fetch_missing_entries("fail".into(), vec![], "tok".into())
                    .unwrap_err()
            ),
            MlsFfiError::Transport {
                status: None,
                retryable: true,
                message: "nse timeout".into(),
                retry_after_secs: None,
            }
        );
        assert!(ptr
            .get_authorized_device_keys("did:plc:x".into(), None)
            .unwrap()
            .is_empty());
    }
}
