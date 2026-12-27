//! Anonymous native HTTP for federation. No account cookies, proxy or transport callback
//! participate in a public fetch. The validated addresses are the connector's only answers.

use std::{
    net::SocketAddr,
    sync::{Arc, LazyLock},
    time::Duration,
};

use super::{PlatformHttpRequest, PlatformHttpResponse, PlatformTransport};
use crate::MLSError;

fn invalid_response(reason: &str) -> MLSError {
    MLSError::Cryptography(format!("public repository GET: {reason}"))
}

fn network_error(reason: impl std::fmt::Display) -> MLSError {
    MLSError::Internal(format!("public repository GET: {reason}"))
}

/// This resolver supplies the socket addresses to the connector. There is no second lookup
/// or fallback resolver between the policy check and the TCP connection.
struct PublicDns;

fn approved_addresses(
    host: &str,
    addresses: Vec<SocketAddr>,
) -> Result<reqwest::dns::Addrs, petrel::net::policy::PolicyError> {
    let ips: Vec<_> = addresses.iter().map(SocketAddr::ip).collect();
    petrel::net::policy::validate_resolved_addresses(host, &ips)?;
    Ok(Box::new(addresses.into_iter()))
}
impl reqwest::dns::Resolve for PublicDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let host = name.as_str();
            let fqdn = format!("{host}.");
            let addresses = tokio::net::lookup_host((fqdn.as_str(), 0)).await?.collect();
            Ok(approved_addresses(host, addresses)?)
        })
    }
}

static PUBLIC_CLIENT: LazyLock<Result<reqwest::Client, String>> = LazyLock::new(|| {
    // Reuse TLS/HTTP2 connections across public CAR and record reads while keeping
    // the SSRF-checked DNS resolver and hostname SNI/cert verification intact.
    reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .dns_resolver(Arc::new(PublicDns))
        .build()
        .map_err(|e| e.to_string())
});

fn public_client() -> Result<&'static reqwest::Client, MLSError> {
    PUBLIC_CLIENT.as_ref().map_err(network_error)
}

/// Pauses before the second and third attempt of a public GET whose request never got a
/// response (a dropped or refused connection or HTTP/2 stream). Every public read is an
/// idempotent GET, so repeating it is safe. HTTP statuses are answers and are not retried.
const SEND_RETRY_DELAYS: [Duration; 2] = [Duration::from_millis(200), Duration::from_millis(800)];

async fn native_get(url: reqwest::Url, limit: usize) -> Result<PlatformHttpResponse, MLSError> {
    let client = public_client()?;
    let response = retry_unanswered(&SEND_RETRY_DELAYS, || {
        client
            .get(url.clone())
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .header(reqwest::header::CACHE_CONTROL, "no-cache")
            .send()
    })
    .await?;
    read_public_response(response, limit).await
}

/// Run `send` once, then once more after each delay while the request got no response.
/// A builder or redirect error is a fault in the request itself and is returned at once.
async fn retry_unanswered<T, F, Fut>(delays: &[Duration], mut send: F) -> Result<T, MLSError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, reqwest::Error>>,
{
    let mut delays = delays.iter();
    loop {
        match send().await {
            Ok(response) => return Ok(response),
            Err(error) if error.is_builder() || error.is_redirect() => {
                return Err(network_error(error))
            }
            Err(error) => match delays.next() {
                Some(delay) => tokio::time::sleep(*delay).await,
                None => return Err(network_error(error)),
            },
        }
    }
}

async fn read_public_response(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<PlatformHttpResponse, MLSError> {
    let status = response.status().as_u16();
    if (300..400).contains(&status) {
        return Ok(PlatformHttpResponse {
            status,
            headers: vec![],
            body: vec![],
        });
    }
    if response
        .headers()
        .get_all(reqwest::header::CONTENT_ENCODING)
        .iter()
        .any(|encoding| !encoding.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(invalid_response("unexpected content encoding"));
    }
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(invalid_response("response exceeds byte limit"));
    }
    let mut body = Vec::new();
    while let Some(bytes) = response.chunk().await.map_err(network_error)? {
        if bytes.len() > limit - body.len() {
            return Err(invalid_response("response exceeds byte limit"));
        }
        body.extend_from_slice(&bytes);
    }
    Ok(PlatformHttpResponse {
        status,
        headers: vec![],
        body,
    })
}

/// Parse `url` and refuse anything but a plain public HTTPS destination.
fn public_destination(url: &str) -> Result<reqwest::Url, MLSError> {
    let parsed = reqwest::Url::parse(url).map_err(network_error)?;
    if parsed.scheme() != "https"
        || parsed.port_or_known_default().is_none_or(|port| port == 0)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || !super::super::did_url::public_dns_host(parsed.host_str().unwrap_or_default())
    {
        return Err(invalid_response("invalid public HTTPS destination"));
    }
    Ok(parsed)
}

/// Most public GETs of one batch in flight at once. Every read of a batch runs on one
/// runtime, so the reads share its pooled TLS connections instead of opening one each.
const BATCH_CONCURRENCY: usize = 8;

async fn native_get_bounded(
    url: reqwest::Url,
    limit: usize,
) -> Result<PlatformHttpResponse, MLSError> {
    tokio::time::timeout(Duration::from_secs(30), native_get(url, limit))
        .await
        .map_err(network_error)?
}

async fn native_get_many(
    urls: Vec<reqwest::Url>,
    limit: usize,
) -> Vec<Result<PlatformHttpResponse, MLSError>> {
    let mut results: Vec<Option<Result<PlatformHttpResponse, MLSError>>> =
        (0..urls.len()).map(|_| None).collect();
    let mut pending = urls.into_iter().enumerate();
    let mut in_flight = tokio::task::JoinSet::new();
    loop {
        while in_flight.len() < BATCH_CONCURRENCY {
            let Some((index, url)) = pending.next() else {
                break;
            };
            in_flight.spawn(async move { (index, native_get_bounded(url, limit).await) });
        }
        let Some(joined) = in_flight.join_next().await else {
            break;
        };
        match joined {
            Ok((index, result)) => results[index] = Some(result),
            Err(error) => {
                in_flight.abort_all();
                let reason = format!("batched read task failed: {error}");
                return results
                    .into_iter()
                    .map(|slot| slot.unwrap_or_else(|| Err(network_error(&reason))))
                    .collect();
            }
        }
    }
    results
        .into_iter()
        .map(|slot| slot.unwrap_or_else(|| Err(network_error("batched read not run"))))
        .collect()
}

/// Whether every public read, single or batched, is answered by the caller's transport
/// instead of `native_get`. Unit tests use in-process callbacks. Integration fixtures
/// explicitly install their in-memory reader when linking the ordinary SDK build. The
/// `fixture-public-reads` Cargo feature is the build-time equivalent for host-language test
/// harnesses (the Swift nightly FFI suite) that cannot call `in_memory_public_reads`; it is
/// never a default or release feature, so shipped binaries always use `native_get`.
const TRANSPORT_ANSWERS_PUBLIC_READS: bool = cfg!(any(test, feature = "fixture-public-reads"));

impl dyn PlatformTransport + '_ {
    pub(crate) fn get_public(
        &self,
        url: &str,
        limit: usize,
    ) -> Result<PlatformHttpResponse, MLSError> {
        let parsed = public_destination(url)?;
        if let Some(fixture) = (self as &dyn std::any::Any).downcast_ref::<InMemoryPublicReads>() {
            return fixture_get(fixture.0.as_ref(), url, limit);
        }
        if TRANSPORT_ANSWERS_PUBLIC_READS {
            return fixture_get(self, url, limit);
        }
        crate::async_runtime::block_on(native_get_bounded(parsed, limit))
    }

    /// Run several public GETs together and return their answers in the order given.
    ///
    /// Each read is checked and bounded exactly as [`Self::get_public`] checks one, but
    /// the batch runs on one runtime with up to [`BATCH_CONCURRENCY`] requests in flight,
    /// so it opens one TLS connection per host instead of one per read. A URL that fails
    /// the destination check yields its own error and does not stop the others.
    pub(crate) fn get_public_many(
        &self,
        urls: &[String],
        limit: usize,
    ) -> Vec<Result<PlatformHttpResponse, MLSError>> {
        let fixture = (self as &dyn std::any::Any).downcast_ref::<InMemoryPublicReads>();
        if fixture.is_some() || TRANSPORT_ANSWERS_PUBLIC_READS {
            let transport: &dyn PlatformTransport = match fixture {
                Some(fixture) => fixture.0.as_ref(),
                None => self,
            };
            return urls
                .iter()
                .map(|url| {
                    public_destination(url)?;
                    fixture_get(transport, url, limit)
                })
                .collect();
        }
        let parsed: Vec<Result<reqwest::Url, MLSError>> =
            urls.iter().map(|url| public_destination(url)).collect();
        let valid: Vec<reqwest::Url> = parsed
            .iter()
            .filter_map(|p| p.as_ref().ok().cloned())
            .collect();
        let mut fetched = if valid.is_empty() {
            Vec::new()
        } else {
            crate::async_runtime::block_on(native_get_many(valid, limit))
        }
        .into_iter();
        parsed
            .into_iter()
            .map(|p| match p {
                Ok(_) => fetched
                    .next()
                    .unwrap_or_else(|| Err(network_error("batched read missing"))),
                Err(error) => Err(error),
            })
            .collect()
    }
}

fn fixture_get(
    transport: &dyn PlatformTransport,
    url: &str,
    limit: usize,
) -> Result<PlatformHttpResponse, MLSError> {
    let response = transport.execute_http(PlatformHttpRequest {
        method: "GET".into(),
        url: url.into(),
        headers: vec![],
        body: None,
    })?;
    if response.body.len() > limit {
        return Err(invalid_response("response exceeds byte limit"));
    }
    Ok(response)
}

/// Route public reads through an explicitly supplied in-memory Rust test backend.
/// This simulation adapter is never selected by a URL, build profile or foreign callback.
#[doc(hidden)]
pub fn in_memory_public_reads(transport: Arc<dyn PlatformTransport>) -> Arc<dyn PlatformTransport> {
    Arc::new(InMemoryPublicReads(transport))
}
struct InMemoryPublicReads(Arc<dyn PlatformTransport>);
impl PlatformTransport for InMemoryPublicReads {
    fn execute_http(
        &self,
        request: PlatformHttpRequest,
    ) -> Result<PlatformHttpResponse, crate::error::PlatformCallbackError> {
        self.0.execute_http(request)
    }
    fn connect_realtime_stream(
        &self,
        home_ds_endpoint: String,
        cursor_seq: Option<i64>,
    ) -> Result<(), crate::error::PlatformCallbackError> {
        self.0.connect_realtime_stream(home_ds_endpoint, cursor_seq)
    }
    fn disconnect_realtime_stream(&self) -> Result<(), crate::error::PlatformCallbackError> {
        self.0.disconnect_realtime_stream()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn bounded_response_and_redirect_handling() {
        fn reply(status: u16, encoding: Option<&str>) -> reqwest::Response {
            let mut response = http::Response::builder().status(status);
            if let Some(encoding) = encoding {
                response = response.header("content-encoding", encoding);
            }
            response.body("test").unwrap().into()
        }
        assert_eq!(
            read_public_response(reply(200, None), 4)
                .await
                .unwrap()
                .body,
            b"test"
        );
        assert!(read_public_response(reply(200, None), 3).await.is_err());
        assert!(read_public_response(reply(200, Some("gzip")), 10)
            .await
            .is_err());
        let redirect = read_public_response(reply(302, None), 0).await.unwrap();
        assert_eq!(redirect.status, 302);
        assert!(redirect.body.is_empty());
    }

    #[tokio::test]
    async fn an_unanswered_request_is_retried_until_the_delays_run_out() {
        // Port 9 on loopback refuses the connection: a request that never got a response.
        let unanswered = || async {
            reqwest::Client::new()
                .get("http://127.0.0.1:9/")
                .send()
                .await
                .map(|_| ())
        };
        let attempts = std::cell::Cell::new(0);
        let delays = [Duration::from_millis(1), Duration::from_millis(1)];
        let error = retry_unanswered(&delays, || {
            attempts.set(attempts.get() + 1);
            unanswered()
        })
        .await
        .unwrap_err();
        assert_eq!(attempts.get(), 3);
        assert!(
            matches!(error, MLSError::Internal(message) if message.starts_with("public repository GET"))
        );

        let attempts = std::cell::Cell::new(0);
        let answered = retry_unanswered(&delays, || {
            attempts.set(attempts.get() + 1);
            let first = attempts.get() == 1;
            async move {
                if first {
                    unanswered().await.map(|_| 0)
                } else {
                    Ok(200)
                }
            }
        })
        .await
        .unwrap();
        assert_eq!((answered, attempts.get()), (200, 2));
    }

    #[tokio::test]
    async fn a_malformed_request_is_not_retried() {
        let attempts = std::cell::Cell::new(0);
        let delays = [Duration::from_millis(1), Duration::from_millis(1)];
        let result = retry_unanswered(&delays, || {
            attempts.set(attempts.get() + 1);
            async {
                reqwest::Client::new()
                    .get("not a url")
                    .send()
                    .await
                    .map(|_| ())
            }
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts.get(), 1);
    }

    #[test]
    fn public_client_is_reused_across_calls() {
        let first = public_client().unwrap() as *const reqwest::Client;
        let second = public_client().unwrap() as *const reqwest::Client;
        assert_eq!(first, second);
    }

    #[test]
    fn only_complete_public_address_sets_reach_the_connector() {
        let approved: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:10.0.0.1]:443".parse().unwrap();
        assert!(approved_addresses("peer.example.org", vec![]).is_err());
        assert!(approved_addresses("peer.example.org", vec![approved, local]).is_err());
        assert!(approved_addresses("peer.example.org", vec![mapped]).is_err());
        assert_eq!(
            approved_addresses("peer.example.org", vec![approved])
                .unwrap()
                .collect::<Vec<_>>(),
            [approved]
        );
    }

    #[test]
    fn a_batch_answers_in_order_and_refuses_bad_destinations_one_by_one() {
        struct Echo;
        impl PlatformTransport for Echo {
            fn execute_http(
                &self,
                request: PlatformHttpRequest,
            ) -> Result<PlatformHttpResponse, crate::error::PlatformCallbackError> {
                Ok(PlatformHttpResponse {
                    status: 200,
                    headers: vec![],
                    body: request.url.into_bytes(),
                })
            }
            fn connect_realtime_stream(
                &self,
                _: String,
                _: Option<i64>,
            ) -> Result<(), crate::error::PlatformCallbackError> {
                Ok(())
            }
            fn disconnect_realtime_stream(&self) -> Result<(), crate::error::PlatformCallbackError> {
                Ok(())
            }
        }
        let urls = [
            "https://pds.example.com/a".to_owned(),
            "http://pds.example.com/insecure".to_owned(),
            "https://pds.example.com/b".to_owned(),
        ];
        let transport: &dyn PlatformTransport = &Echo;
        let answers = transport.get_public_many(&urls, 1024);
        assert_eq!(answers.len(), 3);
        assert_eq!(answers[0].as_ref().unwrap().body, urls[0].as_bytes());
        assert!(answers[1].is_err(), "a plain-HTTP destination is refused");
        assert_eq!(answers[2].as_ref().unwrap().body, urls[2].as_bytes());
        assert!(transport.get_public_many(&[], 1024).is_empty());
    }
}
