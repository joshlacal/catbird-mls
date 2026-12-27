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
    assert_eq!(inner.calls.load(Ordering::SeqCst), 3);
}
