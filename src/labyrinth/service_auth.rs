//! AT Protocol service tokens for the standalone Labyrinth services.
//!
//! `#labyrinth_recovery` and `#labyrinth_witness` identify an account only by a token signed with
//! that account's `#atproto` key. This client does not hold that key. The account's PDS does, and
//! signs a token for one service and one method through `com.atproto.server.getServiceAuth`.

use std::sync::Arc;

use atproto_spaces::tokens::MAX_COMPACT_JWT_BYTES;
use labyrinth::{Error, Result};
use serde::Deserialize;

use crate::client::traits::{PlatformHttpRequest, PlatformTransport};
use crate::orchestrator::canonical_transport::encode_query;

const GET_SERVICE_AUTH_NSID: &str = "com.atproto.server.getServiceAuth";

/// Obtains service tokens from the signed-in account's PDS.
///
/// The request carries no `Authorization` header: the host's [`PlatformTransport`] adds the
/// account's session, as it does for `com.atproto.space.getDelegationToken`. The token's issuer is
/// therefore always the signed-in account.
pub struct PdsServiceAuth {
    transport: Arc<dyn PlatformTransport>,
    pds_endpoint: String,
}

impl PdsServiceAuth {
    pub fn new(transport: Arc<dyn PlatformTransport>, pds_endpoint: impl Into<String>) -> Self {
        Self {
            transport,
            pds_endpoint: pds_endpoint.into().trim_end_matches('/').to_owned(),
        }
    }

    /// The `Authorization` header for one request to `method` on the service `audience`.
    ///
    /// Asks the PDS for a new token every time, because the services accept each token once. On an
    /// error the caller must not send its request. Errors never contain the PDS response body.
    pub(super) fn authorization(&self, audience: &str, method: &str) -> Result<(String, String)> {
        #[derive(Deserialize)]
        struct Output {
            token: String,
        }

        let failed = |reason: String| {
            Error::Backend(format!(
                "service token for {method} on {audience}: {reason}"
            ))
        };
        let response = self
            .transport
            .execute_http(PlatformHttpRequest {
                method: "GET".into(),
                url: format!(
                    "{}/xrpc/{GET_SERVICE_AUTH_NSID}?aud={}&lxm={}",
                    self.pds_endpoint,
                    encode_query(audience),
                    encode_query(method)
                ),
                headers: Vec::new(),
                body: None,
            })
            .map_err(|error| failed(error.to_string()))?;
        if !(200..300).contains(&response.status) {
            return Err(failed(format!("PDS returned HTTP {}", response.status)));
        }
        let token = serde_json::from_slice::<Output>(&response.body)
            .map(|output| output.token)
            .map_err(|_| failed("PDS returned no token".into()))?;
        let is_compact_jwt = token.len() <= MAX_COMPACT_JWT_BYTES
            && token.split('.').count() == 3
            && token.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            });
        if !is_compact_jwt {
            return Err(failed("PDS returned a malformed token".into()));
        }
        Ok(("authorization".into(), format!("Bearer {token}")))
    }
}
