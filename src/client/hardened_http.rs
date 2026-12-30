//! Shared SSRF-hardened native HTTP primitives.
//!
//! Centralizes the SSRF-checked DNS resolver ([`PublicDns`]), hardened [`reqwest::Client`]
//! construction, destination URL validation, and bounded chunked response body reading so
//! both anonymous public reads (`src/client/public_read.rs`) and authenticated decoupled
//! Labyrinth clients (`src/labyrinth/decoupled.rs`) enforce the same network safety policy.

use std::{
    fmt,
    net::SocketAddr,
    sync::{Arc, LazyLock},
    time::Duration,
};

/// Default TCP + TLS connect timeout enforced on the shared hardened client.
pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default idle timeout for pooled sockets on the shared hardened client so mobile
/// networks release inactive connections cleanly before carrier NAT drops them.
pub(crate) const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of idle pooled connections retained per host on the shared hardened client.
pub(crate) const DEFAULT_POOL_MAX_IDLE_PER_HOST: usize = 4;

/// Default end-to-end request timeout (connect + headers + body) for decoupled HTTP calls.
#[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
pub(crate) const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default response body cap for decoupled HTTP calls (16 MiB, matching `MAX_SPACE_XRPC_RESPONSE_BYTES`).
#[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
pub(crate) const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// This resolver supplies the socket addresses to the connector. There is no second lookup
/// or fallback resolver between the policy check and the TCP connection.
pub(crate) struct PublicDns;

pub(crate) fn approved_addresses(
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

/// Build an SSRF-hardened [`reqwest::Client`] enforcing Rustls TLS, HTTPS-only, no proxies,
/// disabled redirects, connect timeout, bounded idle connection pooling, no automatic
/// decompression, and [`PublicDns`].
pub(crate) fn build_hardened_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .pool_idle_timeout(DEFAULT_POOL_IDLE_TIMEOUT)
        .pool_max_idle_per_host(DEFAULT_POOL_MAX_IDLE_PER_HOST)
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .dns_resolver(Arc::new(PublicDns))
        .build()
}

static HARDENED_CLIENT: LazyLock<Result<reqwest::Client, String>> =
    LazyLock::new(|| build_hardened_client().map_err(|e| e.to_string()));

/// Return the shared SSRF-hardened [`reqwest::Client`], reusing TLS/HTTP2 pools across calls.
pub(crate) fn hardened_client() -> Result<&'static reqwest::Client, String> {
    HARDENED_CLIENT.as_ref().map_err(Clone::clone)
}

/// Parse `url` and refuse anything but a plain public HTTPS destination.
pub(crate) fn validate_public_https_url(url: &str) -> Result<reqwest::Url, String> {
    if url.bytes().any(|b| b.is_ascii_control()) {
        return Err("invalid public HTTPS destination".to_owned());
    }
    let parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
    if parsed.scheme() != "https"
        || parsed.port_or_known_default().is_none_or(|port| port == 0)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || !crate::client::did_url::public_dns_host(parsed.host_str().unwrap_or_default())
    {
        return Err("invalid public HTTPS destination".to_owned());
    }
    Ok(parsed)
}

/// Validate a request URL for decoupled Labyrinth HTTP clients using
/// [`crate::client::did_url::validated_public_endpoint`] on its origin while permitting
/// XRPC query parameters and rejecting control bytes, backslashes in the base URL,
/// userinfo, and fragments.
#[cfg_attr(not(feature = "labyrinth"), allow(dead_code))]
pub(crate) fn validate_decoupled_request_url(url: &str) -> Result<reqwest::Url, String> {
    if url.bytes().any(|b| b.is_ascii_control()) {
        return Err("invalid public HTTPS destination".to_owned());
    }
    if url
        .split('?')
        .next()
        .is_some_and(|base| base.contains('\\'))
    {
        return Err("invalid public HTTPS destination".to_owned());
    }
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("invalid request URL: {e}"))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || parsed.port_or_known_default().is_none_or(|port| port == 0)
    {
        return Err("invalid public HTTPS destination".to_owned());
    }
    let Some(host) = parsed.host_str() else {
        return Err("invalid public HTTPS destination".to_owned());
    };
    let origin = match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };
    if crate::client::did_url::validated_public_endpoint(&origin).is_none() {
        return Err("invalid public HTTPS destination".to_owned());
    }
    Ok(parsed)
}

/// Error returned by [`read_bounded_body`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BoundedReadError {
    UnexpectedContentEncoding,
    ExceedsByteLimit,
    Network(String),
}

impl fmt::Display for BoundedReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedContentEncoding => write!(f, "unexpected content encoding"),
            Self::ExceedsByteLimit => write!(f, "response exceeds byte limit"),
            Self::Network(msg) => write!(f, "{msg}"),
        }
    }
}

/// Stream a [`reqwest::Response`] body in chunks up to `limit` bytes, aborting immediately
/// if `Content-Length` or the cumulative streamed size exceeds `limit`.
pub(crate) async fn read_bounded_body(
    response: &mut reqwest::Response,
    limit: usize,
    reject_non_identity_encoding: bool,
) -> Result<Vec<u8>, BoundedReadError> {
    if reject_non_identity_encoding
        && response
            .headers()
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter()
            .any(|encoding| !encoding.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(BoundedReadError::UnexpectedContentEncoding);
    }
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(BoundedReadError::ExceedsByteLimit);
    }
    let mut body = Vec::new();
    while let Some(bytes) = response
        .chunk()
        .await
        .map_err(|e| BoundedReadError::Network(e.without_url().to_string()))?
    {
        if bytes.len() > limit - body.len() {
            return Err(BoundedReadError::ExceedsByteLimit);
        }
        body.extend_from_slice(&bytes);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardened_client_is_reused_across_calls() {
        let first = hardened_client().unwrap() as *const reqwest::Client;
        let second = hardened_client().unwrap() as *const reqwest::Client;
        assert_eq!(first, second);
    }

    #[test]
    fn public_dns_blocks_non_public_and_mixed_address_sets() {
        let approved: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert!(approved_addresses("peer.example.org", vec![]).is_err());
        assert_eq!(
            approved_addresses("peer.example.org", vec![approved])
                .unwrap()
                .collect::<Vec<_>>(),
            [approved]
        );
        for blocked in [
            "127.0.0.1:443",
            "[::1]:443",
            "10.0.0.1:443",
            "172.16.0.1:443",
            "192.168.1.1:443",
            "169.254.169.254:443",
            "[fe80::1]:443",
            "[::ffff:10.0.0.1]:443",
            "[::ffff:169.254.169.254]:443",
        ] {
            let addr: SocketAddr = blocked.parse().unwrap();
            assert!(
                approved_addresses("peer.example.org", vec![addr]).is_err(),
                "{blocked} must fail closed"
            );
            assert!(
                approved_addresses("peer.example.org", vec![approved, addr]).is_err(),
                "mixed set with {blocked} must fail closed"
            );
        }
    }

    #[test]
    fn validate_decoupled_request_url_allows_public_https_with_query_and_rejects_ssrf() {
        assert!(validate_decoupled_request_url(
            "https://witness.example.com/xrpc/blue.catbird.partridge.getCustodianBinding?did=did%3Aplc%3Aalice"
        )
        .is_ok());
        assert!(validate_decoupled_request_url(
            "https://spacesd.example.com:8443/xrpc/com.atproto.space.getRecord?space=s1"
        )
        .is_ok());

        for bad in [
            "http://witness.example.com/xrpc/foo",
            "https://127.0.0.1/xrpc/foo",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/xrpc/foo",
            "https://[::1]/xrpc/foo",
            "https://db.internal/xrpc/foo",
            "https://service.local/xrpc/foo",
            "https://singlelabel/xrpc/foo",
            "https://user:pass@witness.example.com/xrpc/foo",
            "https://witness.example.com/xrpc/foo#frag",
            "https://witness.example.com/xrpc/foo\r\n",
            "https://witness.example.com:0/xrpc/foo",
        ] {
            assert!(
                validate_decoupled_request_url(bad).is_err(),
                "must reject {bad}"
            );
        }
    }

    #[tokio::test]
    async fn read_bounded_body_enforces_limit_and_encoding() {
        let mut ok_resp: reqwest::Response = http::Response::builder()
            .status(200)
            .body("hello")
            .unwrap()
            .into();
        assert_eq!(
            read_bounded_body(&mut ok_resp, 5, true).await.unwrap(),
            b"hello"
        );

        let mut oversized: reqwest::Response = http::Response::builder()
            .status(200)
            .body("hello!")
            .unwrap()
            .into();
        assert_eq!(
            read_bounded_body(&mut oversized, 5, true).await,
            Err(BoundedReadError::ExceedsByteLimit)
        );

        let mut encoded: reqwest::Response = http::Response::builder()
            .status(200)
            .header("content-encoding", "gzip")
            .body("abc")
            .unwrap()
            .into();
        assert_eq!(
            read_bounded_body(&mut encoded, 10, true).await,
            Err(BoundedReadError::UnexpectedContentEncoding)
        );
    }
}
