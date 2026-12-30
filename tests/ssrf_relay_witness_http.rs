//! Integration tests verifying production (non-`cfg(test)`) SSRF and anonymous-client invariants
//! for QR rendezvous relays, firehose witness queries, and PDS Spaces probes.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[cfg(feature = "fixture-public-reads")]
use catbird_mls::client::qr_rendezvous::QrRendezvousChannelKind;
use catbird_mls::client::qr_rendezvous::{
    classify_and_validate_channel_url, relay_http, RendezvousChannelCreated, RendezvousPollResult,
};
use catbird_mls::client::spaces_gate::probe_and_check_spaces_eligibility;
use catbird_mls::client::traits::{
    in_memory_public_reads, PlatformHttpHeader, PlatformHttpRequest, PlatformHttpResponse,
    PlatformTransport,
};
use catbird_mls::client::witness::{query_witness_actor_best_effort, validate_witness_endpoint};
use catbird_mls::MLSError;

struct PanicTransport;

impl PlatformTransport for PanicTransport {
    fn execute_http(&self, request: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
        panic!(
            "PlatformTransport::execute_http must not be called for {}",
            request.url
        );
    }

    fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
        Ok(())
    }

    fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
        Ok(())
    }
}

#[test]
fn always_rejected_ssrf_and_reserved_endpoints_fail_closed() {
    let blocked = [
        "https://127.0.0.1",
        "https://127.0.0.1:8443/rendezvous/abc",
        "https://169.254.169.254",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1",
        "https://[::1]",
        "https://service.local",
        "https://service.internal",
        "https://singlelabel",
        "https://user@relay.catbird.blue",
        "https://relay.catbird.blue/?q=1",
        "https://relay.catbird.blue/#frag",
        "https://relay.catbird.blue/\r\n",
    ];
    for url in blocked {
        assert!(
            classify_and_validate_channel_url(url).is_err(),
            "classify_and_validate_channel_url must reject {url}"
        );
        assert!(
            validate_witness_endpoint(url).is_err(),
            "validate_witness_endpoint must reject {url}"
        );
        assert!(
            probe_and_check_spaces_eligibility("did:plc:alice", url, &[], &PanicTransport).is_err(),
            "probe_and_check_spaces_eligibility must reject {url} before calling transport"
        );
    }
}

#[cfg(not(feature = "fixture-public-reads"))]
#[test]
fn production_build_rejects_plaintext_loopback_endpoints() {
    for url in [
        "http://127.0.0.1",
        "http://127.0.0.1:8080/rendezvous/abc",
        "http://[::1]",
        "http://[::1]:8080/rendezvous/abc",
        "http://localhost",
        "http://localhost:8080/rendezvous/abc",
    ] {
        assert!(
            classify_and_validate_channel_url(url).is_err(),
            "production classify_and_validate_channel_url must reject {url}"
        );
        assert!(
            validate_witness_endpoint(url).is_err(),
            "production validate_witness_endpoint must reject {url}"
        );
        assert!(
            probe_and_check_spaces_eligibility("did:plc:alice", url, &[], &PanicTransport).is_err(),
            "production probe_and_check_spaces_eligibility must reject {url}"
        );
    }
}

#[cfg(feature = "fixture-public-reads")]
#[test]
fn fixture_public_reads_feature_permits_plaintext_loopback_for_local_harnesses() {
    for url in [
        "http://127.0.0.1:8080/rendezvous/abc",
        "http://[::1]:8080/rendezvous/abc",
        "http://localhost:8080/rendezvous/abc",
    ] {
        assert_eq!(
            classify_and_validate_channel_url(url).unwrap(),
            QrRendezvousChannelKind::StatelessRelay
        );
        assert!(validate_witness_endpoint(url).is_ok());
    }
}

#[cfg(not(feature = "fixture-public-reads"))]
#[test]
fn production_relay_and_witness_http_never_invoke_platform_transport() {
    // `.invalid` is RFC 2606 reserved and fails DNS resolution in `PUBLIC_CLIENT` without
    // making any external connection or touching `PanicTransport::execute_http`.
    assert!(
        relay_http::post_rendezvous_offer(&PanicTransport, "https://relay.invalid", b"offer")
            .is_err()
    );
    assert!(relay_http::get_rendezvous_frame(
        &PanicTransport,
        "https://relay.invalid/rendezvous/chan-1",
        None,
    )
    .is_err());
    assert!(relay_http::put_rendezvous_frame(
        &PanicTransport,
        "https://relay.invalid/rendezvous/chan-1",
        "\"1\"",
        b"frame",
    )
    .is_err());
    assert!(relay_http::delete_rendezvous_channel(
        &PanicTransport,
        "https://relay.invalid/rendezvous/chan-1",
    )
    .is_ok());
    assert!(query_witness_actor_best_effort(
        "https://witness.invalid",
        "did:plc:alice",
        &PanicTransport,
    )
    .is_none());
    assert!(probe_and_check_spaces_eligibility(
        "did:plc:alice",
        "https://pds.invalid",
        &[],
        &PanicTransport,
    )
    .is_err());
}

#[test]
fn in_memory_public_reads_still_serves_relay_and_witness_fixtures() {
    struct FixtureTransport {
        calls: AtomicUsize,
    }
    impl PlatformTransport for FixtureTransport {
        fn execute_http(
            &self,
            request: PlatformHttpRequest,
        ) -> Result<PlatformHttpResponse, MLSError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if request.url.contains("/witness/v1/actor") {
                return Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![],
                    body: br#"{"did":"did:plc:alice","devices":[],"anomalies":[]}"#.to_vec(),
                });
            }
            if request.url.ends_with("/xrpc/com.atproto.space.getSpace") {
                return Ok(PlatformHttpResponse {
                    status: 400,
                    headers: vec![],
                    body: br#"{"error":"InvalidRequest","message":"missing space"}"#.to_vec(),
                });
            }
            match request.method.as_str() {
                "POST" => Ok(PlatformHttpResponse {
                    status: 201,
                    headers: vec![],
                    body: serde_json::to_vec(&RendezvousChannelCreated {
                        id: "c1".to_owned(),
                        url: "https://relay.catbird.blue/rendezvous/c1".to_owned(),
                        expires_in: 180,
                        etag: "\"1\"".to_owned(),
                    })
                    .unwrap(),
                }),
                "GET" => Ok(PlatformHttpResponse {
                    status: 304,
                    headers: vec![
                        PlatformHttpHeader {
                            name: "ETag".to_owned(),
                            value: "\"1\"".to_owned(),
                        },
                        PlatformHttpHeader {
                            name: "X-Rendezvous-Expires-In".to_owned(),
                            value: "175".to_owned(),
                        },
                    ],
                    body: vec![],
                }),
                other => Err(MLSError::Internal(format!("unexpected {other}"))),
            }
        }

        fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
            Ok(())
        }

        fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
            Ok(())
        }
    }

    let inner = Arc::new(FixtureTransport {
        calls: AtomicUsize::new(0),
    });
    let transport = in_memory_public_reads(inner.clone());

    let created = relay_http::post_rendezvous_offer(
        transport.as_ref(),
        "https://relay.catbird.blue",
        b"offer",
    )
    .unwrap();
    assert_eq!(created.url, "https://relay.catbird.blue/rendezvous/c1");

    let poll =
        relay_http::get_rendezvous_frame(transport.as_ref(), &created.url, Some("\"1\"")).unwrap();
    assert_eq!(
        poll,
        RendezvousPollResult::NotModified {
            etag: "\"1\"".to_owned(),
            expires_in: Some(175),
        }
    );

    let snapshot = query_witness_actor_best_effort(
        "https://witness.catbird.blue",
        "did:plc:alice",
        transport.as_ref(),
    )
    .unwrap();
    assert_eq!(snapshot.did, "did:plc:alice");

    let spaces_status = probe_and_check_spaces_eligibility(
        "did:plc:alice",
        "https://pds.catbird.blue",
        &[],
        transport.as_ref(),
    )
    .unwrap();
    assert!(!spaces_status.eligible);
    assert_eq!(inner.calls.load(Ordering::SeqCst), 4);
}

#[cfg(feature = "labyrinth")]
#[tokio::test]
async fn decoupled_reqwest_transport_default_rejects_ssrf_and_plaintext() {
    use catbird_mls::labyrinth::decoupled::{HttpRequest, HttpTransport, ReqwestHttpTransport};

    let transport = ReqwestHttpTransport::default();
    let blocked = [
        "http://witness.example.com/xrpc/blue.catbird.partridge.getCustodianBinding",
        "https://127.0.0.1/xrpc/com.atproto.space.getSpace",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/xrpc/com.atproto.space.getSpace",
        "https://[::1]/xrpc/com.atproto.space.getSpace",
        "https://service.local/xrpc/com.atproto.space.getSpace",
        "https://service.internal/xrpc/com.atproto.space.getSpace",
        "https://singlelabel/xrpc/com.atproto.space.getSpace",
        "https://user:pass@witness.example.com/xrpc/foo",
        "https://witness.example.com/xrpc/foo#frag",
        "https://witness.example.com/xrpc/foo\r\n",
        "https://witness.invalid/xrpc/blue.catbird.partridge.getCustodianBinding?did=did%3Aplc%3Aalice",
    ];
    for url in blocked {
        let err = transport
            .send(HttpRequest {
                method: "GET".into(),
                url: url.into(),
                headers: vec![],
                body: None,
            })
            .await
            .expect_err(&format!("ReqwestHttpTransport::default must reject {url}"));
        assert!(!err.is_empty());
    }

    #[cfg(not(feature = "fixture-public-reads"))]
    for url in [
        "http://127.0.0.1:8080/xrpc/foo",
        "http://[::1]:8080/xrpc/foo",
        "http://localhost:8080/xrpc/foo",
    ] {
        assert!(
            transport
                .send(HttpRequest {
                    method: "GET".into(),
                    url: url.into(),
                    headers: vec![],
                    body: None,
                })
                .await
                .is_err(),
            "production ReqwestHttpTransport::default must reject {url}"
        );
    }
}

#[cfg(feature = "labyrinth")]
#[tokio::test]
async fn decoupled_reqwest_transport_enforces_byte_cap_and_preserves_auth_header() {
    use catbird_mls::labyrinth::decoupled::{HttpRequest, HttpTransport, ReqwestHttpTransport};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // Request 1: echo whether Authorization header was received in a small body.
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            let body = if req_text.contains("authorization: bearer test-secret-jwt") {
                "auth-ok"
            } else {
                "auth-missing"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
        // Request 2: chunked response exceeding the 16-byte cap without Content-Length.
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            let resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Transfer-Encoding: chunked\r\n",
                "Connection: close\r\n\r\n",
                "a\r\n0123456789\r\n",
                "a\r\n0123456789\r\n",
                "0\r\n\r\n",
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let transport = ReqwestHttpTransport::with_client(client).with_max_response_bytes(16);

    let ok = transport
        .send(HttpRequest {
            method: "GET".into(),
            url: format!("http://{addr}/xrpc/test.auth"),
            headers: vec![("Authorization".into(), "Bearer test-secret-jwt".into())],
            body: None,
        })
        .await
        .unwrap();
    assert_eq!(ok.status, 200);
    assert_eq!(ok.body, b"auth-ok");

    let err = transport
        .send(HttpRequest {
            method: "GET".into(),
            url: format!("http://{addr}/xrpc/test.oversized"),
            headers: vec![],
            body: None,
        })
        .await
        .expect_err("chunked response exceeding byte cap must fail");
    assert!(
        err.contains("byte limit"),
        "expected byte limit error, got: {err}"
    );

    server.await.unwrap();
}

#[test]
fn spaces_probe_deployment_compatibility_400_401_unsupported_limit_and_timeout() {
    use catbird_mls::client::spaces_gate::{
        SpacesUnavailableReason, REQUIRED_LABYRINTH_OAUTH_SCOPES,
    };
    use std::collections::VecDeque;
    use std::sync::Mutex;

    struct ScriptedSpacesTransport {
        responses: Mutex<VecDeque<Result<PlatformHttpResponse, MLSError>>>,
        requests: Mutex<Vec<PlatformHttpRequest>>,
    }

    impl ScriptedSpacesTransport {
        fn new(responses: Vec<Result<PlatformHttpResponse, MLSError>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                requests: Mutex::new(Vec::new()),
            }
        }
    }

    impl PlatformTransport for ScriptedSpacesTransport {
        fn execute_http(
            &self,
            request: PlatformHttpRequest,
        ) -> Result<PlatformHttpResponse, MLSError> {
            self.requests.lock().unwrap().push(request);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted response")
        }

        fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
            Ok(())
        }

        fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
            Ok(())
        }
    }

    let all_scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let missing_scopes = vec!["atproto".to_string()];

    let inner = Arc::new(ScriptedSpacesTransport::new(vec![
        // 1. 400 InvalidRequest with all scopes -> eligible
        Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: br#"{"error":"InvalidRequest","message":"missing required param"}"#.to_vec(),
        }),
        // 2. 400 InvalidRequest with missing scopes -> MissingOAuthScopes
        Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: br#"{"error":"InvalidRequest"}"#.to_vec(),
        }),
        // 3. 401 AuthMissing with all scopes -> eligible
        Ok(PlatformHttpResponse {
            status: 401,
            headers: vec![],
            body: br#"{"error":"AuthMissing","message":"Authentication Required"}"#.to_vec(),
        }),
        // 4. 401 AuthMissing with missing scopes -> MissingOAuthScopes
        Ok(PlatformHttpResponse {
            status: 401,
            headers: vec![],
            body: br#"{"error":"AuthMissing"}"#.to_vec(),
        }),
        // 5. 404 Not Found -> PdsDoesNotSupportSpaces
        Ok(PlatformHttpResponse {
            status: 404,
            headers: vec![],
            body: br#"{"error":"NotFound"}"#.to_vec(),
        }),
        // 6. 501 Not Implemented -> PdsDoesNotSupportSpaces
        Ok(PlatformHttpResponse {
            status: 501,
            headers: vec![],
            body: br#"{"error":"MethodNotImplemented"}"#.to_vec(),
        }),
        // 7. 400 XRPCNotSupported -> PdsDoesNotSupportSpaces
        Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: br#"{"error":"XRPCNotSupported"}"#.to_vec(),
        }),
        // 8. 400 MethodNotImplemented -> PdsDoesNotSupportSpaces
        Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: br#"{"error":"MethodNotImplemented"}"#.to_vec(),
        }),
        // 9. 500 Internal Server Error -> retryable Transport error
        Ok(PlatformHttpResponse {
            status: 500,
            headers: vec![],
            body: br#"{"error":"InternalServerError"}"#.to_vec(),
        }),
        // 10. 502 Bad Gateway -> retryable Transport error
        Ok(PlatformHttpResponse {
            status: 502,
            headers: vec![],
            body: b"Bad Gateway".to_vec(),
        }),
        // 11. 503 Service Unavailable -> retryable Transport error
        Ok(PlatformHttpResponse {
            status: 503,
            headers: vec![],
            body: br#"{"error":"UpstreamUnavailable"}"#.to_vec(),
        }),
        // 12. 504 Gateway Timeout -> retryable Transport error
        Ok(PlatformHttpResponse {
            status: 504,
            headers: vec![],
            body: b"Gateway Timeout".to_vec(),
        }),
        // 13. Exact 64 KiB response -> accepted
        Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: vec![b' '; 64 * 1024],
        }),
        // 14. 64 KiB + 1 byte response -> rejected by request_public byte cap
        Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: vec![b' '; 64 * 1024 + 1],
        }),
        // 15. Timeout outcome from request_public -> propagates MLSError::Internal
        Err(MLSError::Internal(
            "anonymous public HTTP request: deadline has elapsed".to_string(),
        )),
    ]));
    let transport = in_memory_public_reads(inner.clone());

    let s400 = probe_and_check_spaces_eligibility(
        "did:plc:alice",
        "https://pds.catbird.blue/",
        &all_scopes,
        transport.as_ref(),
    )
    .unwrap();
    assert!(s400.eligible);
    assert_eq!(s400.reason, SpacesUnavailableReason::Available);
    assert!(s400.bluesky_dms_available);

    let s400_missing = probe_and_check_spaces_eligibility(
        "did:plc:alice",
        "https://pds.catbird.blue",
        &missing_scopes,
        transport.as_ref(),
    )
    .unwrap();
    assert!(!s400_missing.eligible);
    assert!(matches!(
        s400_missing.reason,
        SpacesUnavailableReason::MissingOAuthScopes { .. }
    ));
    assert!(s400_missing.bluesky_dms_available);

    let s401 = probe_and_check_spaces_eligibility(
        "did:plc:alice",
        "https://pds.catbird.blue",
        &all_scopes,
        transport.as_ref(),
    )
    .unwrap();
    assert!(s401.eligible);
    assert_eq!(s401.reason, SpacesUnavailableReason::Available);
    assert!(s401.bluesky_dms_available);

    let s401_missing = probe_and_check_spaces_eligibility(
        "did:plc:alice",
        "https://pds.catbird.blue",
        &missing_scopes,
        transport.as_ref(),
    )
    .unwrap();
    assert!(!s401_missing.eligible);
    assert!(matches!(
        s401_missing.reason,
        SpacesUnavailableReason::MissingOAuthScopes { .. }
    ));

    for label in [
        "404",
        "501",
        "400-XRPCNotSupported",
        "400-MethodNotImplemented",
    ] {
        let status = probe_and_check_spaces_eligibility(
            "did:plc:alice",
            "https://pds.catbird.blue",
            &all_scopes,
            transport.as_ref(),
        )
        .unwrap();
        assert!(!status.eligible, "{label} must be ineligible");
        assert_eq!(
            status.reason,
            SpacesUnavailableReason::PdsDoesNotSupportSpaces,
            "{label} must map to PdsDoesNotSupportSpaces"
        );
        assert!(status.bluesky_dms_available);
    }

    for expected_status in [500u16, 502, 503, 504] {
        let err = probe_and_check_spaces_eligibility(
            "did:plc:alice",
            "https://pds.catbird.blue",
            &all_scopes,
            transport.as_ref(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                MLSError::Transport {
                    status: Some(code),
                    retryable: true,
                    ..
                } if code == expected_status
            ),
            "HTTP {expected_status} must map to retryable Transport error, got {err:?}"
        );
    }

    let exact_64k = probe_and_check_spaces_eligibility(
        "did:plc:alice",
        "https://pds.catbird.blue",
        &all_scopes,
        transport.as_ref(),
    )
    .unwrap();
    assert!(exact_64k.eligible);

    let over_64k = probe_and_check_spaces_eligibility(
        "did:plc:alice",
        "https://pds.catbird.blue",
        &all_scopes,
        transport.as_ref(),
    )
    .unwrap_err();
    assert!(
        matches!(over_64k, MLSError::Cryptography(ref msg) if msg.contains("byte limit")),
        "expected 64 KiB byte limit error, got {over_64k:?}"
    );

    let timeout_err = probe_and_check_spaces_eligibility(
        "did:plc:alice",
        "https://pds.catbird.blue",
        &all_scopes,
        transport.as_ref(),
    )
    .unwrap_err();
    assert!(
        matches!(timeout_err, MLSError::Internal(ref msg) if msg.contains("deadline has elapsed")),
        "expected timeout error, got {timeout_err:?}"
    );

    // Every probe request must be an anonymous GET to /xrpc/com.atproto.space.getSpace.
    let recorded = inner.requests.lock().unwrap();
    assert_eq!(recorded.len(), 15);
    for req in recorded.iter() {
        assert_eq!(req.method, "GET");
        assert_eq!(
            req.url,
            "https://pds.catbird.blue/xrpc/com.atproto.space.getSpace"
        );
        assert!(req.headers.is_empty(), "probe must not attach auth/cookies");
        assert!(req.body.is_none());
    }
}

#[test]
fn spaces_probe_cache_and_retry_behavior_with_request_public_transport() {
    use catbird_mls::client::spaces_gate::{
        SpacesUnavailableReason, REQUIRED_LABYRINTH_OAUTH_SCOPES,
    };
    use catbird_mls::client::traits::PlatformKeyStore;
    use catbird_mls::client::{CatbirdMlsClient, CatbirdMlsClientConfig};
    use catbird_mls::sim_hooks::{FixedStepClock, OsSimEntropy, SimClientHooks};
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;

    struct MemoryKeyStore {
        db_keys: Mutex<HashMap<String, Vec<u8>>>,
        signers: Mutex<HashMap<String, Vec<u8>>>,
        dpop: Mutex<HashMap<String, String>>,
    }

    impl MemoryKeyStore {
        fn new() -> Self {
            Self {
                db_keys: Mutex::new(HashMap::new()),
                signers: Mutex::new(HashMap::new()),
                dpop: Mutex::new(HashMap::new()),
            }
        }
    }

    impl PlatformKeyStore for MemoryKeyStore {
        fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
            Ok(self
                .db_keys
                .lock()
                .unwrap()
                .entry(account_did_hash)
                .or_insert_with(|| vec![0x42u8; 32])
                .clone())
        }

        fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
            Ok(self.signers.lock().unwrap().get(&key_id).cloned())
        }

        fn store_signature_keypair(&self, key_id: String, bytes: Vec<u8>) -> Result<(), MLSError> {
            self.signers.lock().unwrap().insert(key_id, bytes);
            Ok(())
        }

        fn delete_account_keys(&self, account_did_hash: String) -> Result<(), MLSError> {
            self.db_keys.lock().unwrap().remove(&account_did_hash);
            Ok(())
        }

        fn load_cached_chat_dpop_token(
            &self,
            account_did_hash: String,
        ) -> Result<Option<String>, MLSError> {
            Ok(self.dpop.lock().unwrap().get(&account_did_hash).cloned())
        }

        fn store_cached_chat_dpop_token(
            &self,
            account_did_hash: String,
            token: String,
            _expires_at_ms: i64,
        ) -> Result<(), MLSError> {
            self.dpop.lock().unwrap().insert(account_did_hash, token);
            Ok(())
        }
    }

    struct SequencedProbeTransport {
        responses: Mutex<VecDeque<Result<PlatformHttpResponse, MLSError>>>,
        probes: AtomicUsize,
    }

    impl SequencedProbeTransport {
        fn new(responses: Vec<Result<PlatformHttpResponse, MLSError>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                probes: AtomicUsize::new(0),
            }
        }
    }

    impl PlatformTransport for SequencedProbeTransport {
        fn execute_http(
            &self,
            request: PlatformHttpRequest,
        ) -> Result<PlatformHttpResponse, MLSError> {
            assert_eq!(request.method, "GET");
            assert_eq!(
                request.url,
                "https://pds.catbird.blue/xrpc/com.atproto.space.getSpace"
            );
            assert!(request.headers.is_empty());
            self.probes.fetch_add(1, Ordering::SeqCst);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted probe response")
        }

        fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
            Ok(())
        }

        fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
            Ok(())
        }
    }

    let all_scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let clock = Arc::new(FixedStepClock::new(1_700_000_000_000, 0));
    let hooks = SimClientHooks::new(clock.clone(), Arc::new(OsSimEntropy));

    let inner = Arc::new(SequencedProbeTransport::new(vec![
        // 1. Timeout: must error and NOT be cached.
        Err(MLSError::Internal(
            "anonymous public HTTP request: deadline has elapsed".to_string(),
        )),
        // 2. 404 unsupported: must map to PdsDoesNotSupportSpaces and NOT be cached.
        Ok(PlatformHttpResponse {
            status: 404,
            headers: vec![],
            body: br#"{"error":"XRPCNotSupported"}"#.to_vec(),
        }),
        // 3. 501 unsupported: must map to PdsDoesNotSupportSpaces and NOT be cached.
        Ok(PlatformHttpResponse {
            status: 501,
            headers: vec![],
            body: br#"{"error":"MethodNotImplemented"}"#.to_vec(),
        }),
        // 4. Oversized (> 64 KiB): must error and NOT be cached.
        Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: vec![b'x'; 64 * 1024 + 1],
        }),
        // 5. 400 InvalidRequest: must map to Available and BE cached for 5 minutes.
        Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: br#"{"error":"InvalidRequest"}"#.to_vec(),
        }),
        // 6. After 5-minute TTL expires, 401 AuthMissing: must map to Available and BE cached.
        Ok(PlatformHttpResponse {
            status: 401,
            headers: vec![],
            body: br#"{"error":"AuthMissing"}"#.to_vec(),
        }),
    ]));

    let dir = tempfile::tempdir().unwrap();
    let client = CatbirdMlsClient::open_with_hooks(
        CatbirdMlsClientConfig {
            storage_root: dir.path().display().to_string(),
            account_did: "did:plc:alice0000000000000000000".to_string(),
            device_id: "11111111-1111-4111-8111-111111111111".to_string(),
            home_ds_did: "did:web:chat.catbird.blue".to_string(),
            home_ds_endpoint: "https://chat.catbird.blue".to_string(),
            pds_endpoint: "https://pds.catbird.blue".to_string(),
        },
        Arc::new(MemoryKeyStore::new()),
        in_memory_public_reads(inner.clone()),
        None,
        hooks,
    )
    .expect("open CatbirdMlsClient");

    // 1. Timeout propagates and is not cached -> next call immediately retries.
    let err = client.check_spaces_eligibility(&all_scopes).unwrap_err();
    assert!(matches!(err, MLSError::Internal(ref msg) if msg.contains("deadline has elapsed")));
    assert_eq!(inner.probes.load(Ordering::SeqCst), 1);

    // 2. 404 unsupported -> PdsDoesNotSupportSpaces, not cached -> next call retries.
    let s404 = client.check_spaces_eligibility(&all_scopes).unwrap();
    assert!(!s404.eligible);
    assert_eq!(
        s404.reason,
        SpacesUnavailableReason::PdsDoesNotSupportSpaces
    );
    assert!(s404.bluesky_dms_available);
    assert_eq!(inner.probes.load(Ordering::SeqCst), 2);

    // 3. 501 unsupported -> PdsDoesNotSupportSpaces, not cached -> next call retries.
    let s501 = client.check_spaces_eligibility(&all_scopes).unwrap();
    assert!(!s501.eligible);
    assert_eq!(
        s501.reason,
        SpacesUnavailableReason::PdsDoesNotSupportSpaces
    );
    assert_eq!(inner.probes.load(Ordering::SeqCst), 3);

    // 4. Oversized > 64 KiB -> Cryptography byte-limit error, not cached -> next call retries.
    let over = client.check_spaces_eligibility(&all_scopes).unwrap_err();
    assert!(matches!(over, MLSError::Cryptography(ref msg) if msg.contains("byte limit")));
    assert_eq!(inner.probes.load(Ordering::SeqCst), 4);

    // 5. 400 InvalidRequest -> eligible, cached for 5 minutes.
    let s400 = client.check_spaces_eligibility(&all_scopes).unwrap();
    assert!(s400.eligible);
    assert_eq!(s400.reason, SpacesUnavailableReason::Available);
    assert_eq!(inner.probes.load(Ordering::SeqCst), 5);

    // Repeated checks (including scope re-evaluation) reuse the cached positive probe.
    let cached_ok = client.check_spaces_eligibility(&all_scopes).unwrap();
    assert!(cached_ok.eligible);
    let cached_missing = client.check_spaces_eligibility(&[]).unwrap();
    assert!(!cached_missing.eligible);
    assert!(matches!(
        cached_missing.reason,
        SpacesUnavailableReason::MissingOAuthScopes { .. }
    ));
    assert_eq!(inner.probes.load(Ordering::SeqCst), 5);

    // 6. Advance past 5-minute positive TTL -> re-probes and caches 401 AuthMissing.
    clock.advance_ms(5 * 60 * 1000 + 1);
    let s401 = client.check_spaces_eligibility(&all_scopes).unwrap();
    assert!(s401.eligible);
    assert_eq!(s401.reason, SpacesUnavailableReason::Available);
    assert_eq!(inner.probes.load(Ordering::SeqCst), 6);

    let cached_401 = client.check_spaces_eligibility(&all_scopes).unwrap();
    assert!(cached_401.eligible);
    assert_eq!(inner.probes.load(Ordering::SeqCst), 6);
}

#[test]
fn catbird_mls_client_spaces_probe_503_propagates_retryable_transport_without_event() {
    use catbird_mls::client::spaces_gate::{
        SpacesUnavailableReason, REQUIRED_LABYRINTH_OAUTH_SCOPES,
    };
    use catbird_mls::client::traits::{
        PlatformChangeEvent, PlatformChangeObserver, PlatformKeyStore,
    };
    use catbird_mls::client::{CatbirdMlsClient, CatbirdMlsClientConfig};
    use catbird_mls::sim_hooks::{FixedStepClock, OsSimEntropy, SimClientHooks};
    use catbird_mls::MlsFfiError;
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;

    struct MemoryKeyStore {
        db_keys: Mutex<HashMap<String, Vec<u8>>>,
        signers: Mutex<HashMap<String, Vec<u8>>>,
        dpop: Mutex<HashMap<String, String>>,
    }

    impl MemoryKeyStore {
        fn new() -> Self {
            Self {
                db_keys: Mutex::new(HashMap::new()),
                signers: Mutex::new(HashMap::new()),
                dpop: Mutex::new(HashMap::new()),
            }
        }
    }

    impl PlatformKeyStore for MemoryKeyStore {
        fn load_or_create_db_key(&self, account_did_hash: String) -> Result<Vec<u8>, MLSError> {
            Ok(self
                .db_keys
                .lock()
                .unwrap()
                .entry(account_did_hash)
                .or_insert_with(|| vec![0x42u8; 32])
                .clone())
        }

        fn load_signature_keypair(&self, key_id: String) -> Result<Option<Vec<u8>>, MLSError> {
            Ok(self.signers.lock().unwrap().get(&key_id).cloned())
        }

        fn store_signature_keypair(&self, key_id: String, bytes: Vec<u8>) -> Result<(), MLSError> {
            self.signers.lock().unwrap().insert(key_id, bytes);
            Ok(())
        }

        fn delete_account_keys(&self, account_did_hash: String) -> Result<(), MLSError> {
            self.db_keys.lock().unwrap().remove(&account_did_hash);
            Ok(())
        }

        fn load_cached_chat_dpop_token(
            &self,
            account_did_hash: String,
        ) -> Result<Option<String>, MLSError> {
            Ok(self.dpop.lock().unwrap().get(&account_did_hash).cloned())
        }

        fn store_cached_chat_dpop_token(
            &self,
            account_did_hash: String,
            token: String,
            _expires_at_ms: i64,
        ) -> Result<(), MLSError> {
            self.dpop.lock().unwrap().insert(account_did_hash, token);
            Ok(())
        }
    }

    struct SequencedProbeTransport {
        responses: Mutex<VecDeque<Result<PlatformHttpResponse, MLSError>>>,
        probes: AtomicUsize,
    }

    impl SequencedProbeTransport {
        fn new(responses: Vec<Result<PlatformHttpResponse, MLSError>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                probes: AtomicUsize::new(0),
            }
        }
    }

    impl PlatformTransport for SequencedProbeTransport {
        fn execute_http(&self, _: PlatformHttpRequest) -> Result<PlatformHttpResponse, MLSError> {
            self.probes.fetch_add(1, Ordering::SeqCst);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted probe response")
        }

        fn connect_realtime_stream(&self, _: String, _: Option<i64>) -> Result<(), MLSError> {
            Ok(())
        }

        fn disconnect_realtime_stream(&self) -> Result<(), MLSError> {
            Ok(())
        }
    }

    struct RecordingObserver(Mutex<Vec<PlatformChangeEvent>>);

    impl PlatformChangeObserver for RecordingObserver {
        fn on_change(&self, event: PlatformChangeEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    let all_scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let clock = Arc::new(FixedStepClock::new(1_700_000_000_000, 0));
    let hooks = SimClientHooks::new(clock, Arc::new(OsSimEntropy));
    let observer = Arc::new(RecordingObserver(Mutex::new(Vec::new())));

    let http_503 = || {
        Ok(PlatformHttpResponse {
            status: 503,
            headers: vec![],
            body: br#"{"error":"UpstreamUnavailable"}"#.to_vec(),
        })
    };

    let inner = Arc::new(SequencedProbeTransport::new(vec![
        // 1. check_spaces_eligibility -> 503 Transport error, no event, not cached
        http_503(),
        // 2. enroll_device -> 503 Transport error (not InsufficientPermissions), no event
        http_503(),
        // 3. ffi_check_spaces_eligibility -> MlsFfiError::Transport(503, retryable: true), no event
        http_503(),
        // 4. ffi_enroll_device -> MlsFfiError::Transport(503, retryable: true), no event
        http_503(),
        // 5. Recovery: healthy 400 response succeeds and emits SpacesEligibilityChanged { eligible: true }
        Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: br#"{"error":"InvalidRequest"}"#.to_vec(),
        }),
    ]));

    let dir = tempfile::tempdir().unwrap();
    let client = CatbirdMlsClient::open_with_hooks(
        CatbirdMlsClientConfig {
            storage_root: dir.path().display().to_string(),
            account_did: "did:plc:alice0000000000000000000".to_string(),
            device_id: "11111111-1111-4111-8111-111111111111".to_string(),
            home_ds_did: "did:web:chat.catbird.blue".to_string(),
            home_ds_endpoint: "https://chat.catbird.blue".to_string(),
            pds_endpoint: "https://pds.catbird.blue".to_string(),
        },
        Arc::new(MemoryKeyStore::new()),
        in_memory_public_reads(inner.clone()),
        Some(observer.clone()),
        hooks,
    )
    .expect("open CatbirdMlsClient");

    let check_err = client.check_spaces_eligibility(&all_scopes).unwrap_err();
    assert!(
        matches!(
            check_err,
            MLSError::Transport {
                status: Some(503),
                retryable: true,
                ..
            }
        ),
        "expected retryable 503 Transport error from check_spaces_eligibility, got {check_err:?}"
    );
    assert_eq!(inner.probes.load(Ordering::SeqCst), 1);

    let enroll_err = client.enroll_device(&all_scopes).unwrap_err();
    assert!(
        matches!(
            enroll_err,
            MLSError::Transport {
                status: Some(503),
                retryable: true,
                ..
            }
        ),
        "expected retryable 503 Transport error from enroll_device, got {enroll_err:?}"
    );
    assert_eq!(inner.probes.load(Ordering::SeqCst), 2);

    let ffi_check_err = client
        .ffi_check_spaces_eligibility(all_scopes.clone())
        .unwrap_err();
    assert!(
        matches!(
            ffi_check_err,
            MlsFfiError::Transport {
                status: Some(503),
                retryable: true,
                ..
            }
        ),
        "expected retryable 503 MlsFfiError::Transport from ffi_check_spaces_eligibility, got {ffi_check_err:?}"
    );
    assert_eq!(inner.probes.load(Ordering::SeqCst), 3);

    let ffi_enroll_err = client.ffi_enroll_device(all_scopes.clone()).unwrap_err();
    assert!(
        matches!(
            ffi_enroll_err,
            MlsFfiError::Transport {
                status: Some(503),
                retryable: true,
                ..
            }
        ),
        "expected retryable 503 MlsFfiError::Transport from ffi_enroll_device, got {ffi_enroll_err:?}"
    );
    assert_eq!(inner.probes.load(Ordering::SeqCst), 4);

    // None of the 503 failures may emit SpacesEligibilityChanged.
    assert!(
        !observer
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, PlatformChangeEvent::SpacesEligibilityChanged { .. })),
        "transient 503 probe must not emit SpacesEligibilityChanged"
    );

    // Once the PDS recovers, eligibility succeeds and emits SpacesEligibilityChanged { eligible: true }.
    let recovered = client.check_spaces_eligibility(&all_scopes).unwrap();
    assert!(recovered.eligible);
    assert_eq!(recovered.reason, SpacesUnavailableReason::Available);
    assert_eq!(inner.probes.load(Ordering::SeqCst), 5);
    assert!(observer.0.lock().unwrap().iter().any(|event| matches!(
        event,
        PlatformChangeEvent::SpacesEligibilityChanged { eligible: true }
    )));
}
