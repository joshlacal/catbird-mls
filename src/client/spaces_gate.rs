//! Spaces-required eligibility gate (`Spec §2`, `Spec §5 I15`, `Spec §6.7`).
//!
//! Before enrollment, verifies that:
//! 1. The user's PDS advertises/supports `com.atproto.space.*`, AND
//! 2. The active OAuth session grants all required Labyrinth Space, repo, and blob scopes.
//!
//! When unavailable, Catbird MLS chat displays a clear explanation while Unified Chat
//! continues serving standard Bluesky DMs (`bluesky_dms_available == true`).

use serde::{Deserialize, Serialize};

#[cfg(not(target_arch = "wasm32"))]
use crate::error::MLSError;

/// OAuth requests explicitly state delegation read, record verbs, and declared collections.
pub const REQUIRED_LABYRINTH_OAUTH_SCOPES: &[&str; 7] = &[
    "atproto",
    "blob:*/*",
    "repo:blue.catbird.partridge.mailboxKeys",
    "repo:blue.catbird.chat.device?action=create",
    "repo:blue.catbird.chat.deviceRevocation?action=create",
    "space:blue.catbird.partridge.mailbox?action=create&action=delete&action=read&action=update&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.circleOwnerState&collection=blue.catbird.partridge.device&collection=blue.catbird.partridge.epoch&collection=blue.catbird.partridge.epochMember&collection=blue.catbird.partridge.inviteLinkSecret&collection=blue.catbird.partridge.otcSession&collection=blue.catbird.partridge.ownerBatch&collection=blue.catbird.partridge.readState&collection=blue.catbird.partridge.virtualDevice&manage=create&manage=delete",
    "space:blue.catbird.partridge.conversation?action=create&action=delete&action=read&action=update&authority=*&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.authorRedaction&collection=blue.catbird.partridge.batch&collection=blue.catbird.partridge.mek",
];

/// Reason why MLS chat over ATProto Spaces is available or unavailable (`I15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Enum))]
pub enum SpacesUnavailableReason {
    Available,
    PdsDoesNotSupportSpaces,
    MissingOAuthScopes { missing_scopes: Vec<String> },
}

/// Input parameters for evaluating `I15` Spaces eligibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct SpacesEligibilityInput {
    pub account_did: String,
    pub pds_endpoint: String,
    pub pds_supports_spaces: bool,
    pub granted_oauth_scopes: Vec<String>,
}

/// Output of `I15` Spaces eligibility verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(uniffi::Record))]
pub struct SpacesEligibilityStatus {
    pub eligible: bool,
    pub reason: SpacesUnavailableReason,
    /// Standard Bluesky DMs remain active even when MLS Spaces chat is unavailable (`Spec §2`).
    pub bluesky_dms_available: bool,
    pub user_message: String,
}

// Static scope coverage is not a credential authorization result. Returned scope
// strings cannot prove the issuer retained original explicit-action provenance.
fn repo_scope_granted(granted_scopes: &[String], required: &str) -> bool {
    let (req_base, req_query) = match required.split_once('?') {
        Some((base, query)) => (base, Some(query)),
        None => (required, None),
    };
    let req_nsid = match req_base.strip_prefix("repo:") {
        Some(nsid) if !nsid.is_empty() => nsid,
        _ => return false,
    };
    let req_actions: Vec<&str> = match req_query {
        Some(q) => {
            let mut actions = Vec::new();
            for pair in q.split('&') {
                let Some(("action", val)) = pair.split_once('=') else {
                    return false;
                };
                if !matches!(val, "create" | "update" | "delete") {
                    return false;
                }
                actions.push(val);
            }
            if actions.is_empty() {
                return false;
            }
            actions
        }
        None => vec!["create", "update", "delete"],
    };

    granted_scopes.iter().any(|grant| {
        let grant = grant.trim();
        let (grant_base, grant_query) = match grant.split_once('?') {
            Some((base, query)) => (base, Some(query)),
            None => (grant, None),
        };
        let mut granted_collections = Vec::new();
        match grant_base.strip_prefix("repo:") {
            Some("") => {}
            Some(col) => granted_collections.push(col),
            None => return false,
        }
        let mut granted_actions = Vec::new();
        if let Some(q) = grant_query {
            for pair in q.split('&') {
                let Some((k, v)) = pair.split_once('=') else {
                    return false;
                };
                if v.is_empty() {
                    return false;
                }
                match k {
                    "action" if matches!(v, "create" | "update" | "delete") => {
                        granted_actions.push(v);
                    }
                    "collection"
                        if v == "*"
                            || v.bytes()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')) =>
                    {
                        granted_collections.push(v);
                    }
                    _ => return false,
                }
            }
        }
        if granted_collections.is_empty() {
            return false;
        }
        let collection_matches =
            granted_collections.contains(&"*") || granted_collections.contains(&req_nsid);
        if !collection_matches {
            return false;
        }
        if granted_actions.is_empty() {
            // Unparameterized `repo:<nsid>` or `repo:*` grants create, update, and delete.
            true
        } else {
            req_actions.iter().all(|req| granted_actions.contains(req))
        }
    })
}

/// The `action` set a `space:` grant holds when it states none (upstream
/// `SPACE_DEFAULT_ACTIONS`).
const SPACE_DEFAULT_ACTIONS: &[&str] = &["read", "create", "update", "delete"];

/// `application/x-www-form-urlencoded` value decoding. `None` on a malformed
/// escape or non-UTF-8 result.
fn decode_scope_value(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn scope_granted(granted_scopes: &[String], required: &str, account_did: &str) -> bool {
    if required.starts_with("repo:") {
        return repo_scope_granted(granted_scopes, required);
    }
    let Some((family, required_query)) = required
        .split_once('?')
        .filter(|(family, _)| family.starts_with("space:"))
    else {
        return granted_scopes.iter().any(|grant| {
            let grant = grant.trim();
            grant == required || grant == "transition:generic" && required == "atproto"
        });
    };
    let required: Vec<_> = required_query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .collect();
    granted_scopes.iter().any(|grant| {
        let Some((granted_family, query)) = grant.trim().split_once('?') else {
            return false;
        };
        if granted_family != family {
            return false;
        }
        let mut decoded = Vec::new();
        for pair in query.split('&') {
            let Some((key, raw)) = pair.split_once('=') else {
                return false;
            };
            // Authorization servers return grants in canonical form, which
            // form-encodes values (`authority=did%3Aplc%3A…`).
            let Some(value) = decode_scope_value(raw) else {
                return false;
            };
            decoded.push((key, value));
        }
        // Canonical form also omits a parameter equal to its default, so a
        // stated `action=read&action=create&action=update&action=delete`
        // comes back with no `action` at all. Retired grants still fail: they
        // name no collections.
        if !decoded.iter().any(|(key, _)| *key == "action") {
            for action in SPACE_DEFAULT_ACTIONS {
                decoded.push(("action", (*action).to_string()));
            }
        }
        let mut params = Vec::new();
        let mut authority = None;
        let mut skey = None;
        for (key, value) in &decoded {
            let (key, value) = (*key, value.as_str());
            if value.is_empty() {
                return false;
            }
            match key {
                "authority" if authority.is_none() => authority = Some(value),
                "skey" if skey.is_none() => skey = Some(value),
                "collection"
                    if value == "*"
                        || value
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')) => {}
                "action"
                    if matches!(value, "read" | "read_self" | "create" | "update" | "delete") => {}
                "manage" if matches!(value, "create" | "update" | "delete") => {}
                _ => return false,
            }
            params.push((key, value));
        }
        let authority = authority.unwrap_or("self");
        let any_authority = required.contains(&("authority", "*"));
        let authority_matches = if any_authority {
            authority == "*"
        } else {
            authority == "self" || authority == account_did || authority == "*"
        };
        if !authority_matches {
            return false;
        }
        let personal = family == "space:blue.catbird.partridge.mailbox";
        if skey.is_some_and(|key| key != "*" && !(personal && key == "self")) {
            return false;
        }
        required.iter().all(|&(key, value)| {
            key == "authority"
                || params.contains(&(key, value))
                || key == "collection" && params.contains(&("collection", "*"))
        })
    })
}

/// Pure deterministic evaluation of `I15` Spaces capability + OAuth scope requirements.
pub fn evaluate_spaces_eligibility(input: &SpacesEligibilityInput) -> SpacesEligibilityStatus {
    if !input.pds_supports_spaces {
        return SpacesEligibilityStatus {
            eligible: false,
            reason: SpacesUnavailableReason::PdsDoesNotSupportSpaces,
            bluesky_dms_available: true,
            user_message:
                "Your server does not support encrypted chat yet. Standard Bluesky DMs remain available."
                    .to_string(),
        };
    }

    let missing_scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
        .iter()
        .filter(|req| !scope_granted(&input.granted_oauth_scopes, req, &input.account_did))
        .map(|s| (*s).to_string())
        .collect();

    if !missing_scopes.is_empty() {
        return SpacesEligibilityStatus {
            eligible: false,
            reason: SpacesUnavailableReason::MissingOAuthScopes { missing_scopes },
            bluesky_dms_available: true,
            user_message:
                "Please sign in again to grant the permissions needed for encrypted chat. Standard Bluesky DMs remain available."
                    .to_string(),
        };
    }

    SpacesEligibilityStatus {
        eligible: true,
        reason: SpacesUnavailableReason::Available,
        bluesky_dms_available: true,
        user_message: "Encrypted chat is available on this account.".to_string(),
    }
}

/// Probe `pds_endpoint` for `com.atproto.space.*` support via [`super::traits::PlatformTransport`]
/// and evaluate full `I15` eligibility.
#[cfg(not(target_arch = "wasm32"))]
pub fn probe_and_check_spaces_eligibility(
    account_did: &str,
    pds_endpoint: &str,
    granted_oauth_scopes: &[String],
    transport: &dyn super::traits::PlatformTransport,
) -> Result<SpacesEligibilityStatus, MLSError> {
    let pds_supports_spaces = probe_pds_supports_spaces(pds_endpoint, transport)?;
    Ok(evaluate_spaces_with_probe(
        account_did,
        pds_endpoint,
        granted_oauth_scopes,
        pds_supports_spaces,
    ))
}

/// Normalized PDS endpoint (no trailing slash) after the shared public HTTPS URL check.
/// Plaintext loopback is strictly gated behind `cfg(any(test, feature = "fixture-public-reads"))`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn validated_pds_endpoint(pds_endpoint: &str) -> Result<String, MLSError> {
    super::did_url::validated_public_endpoint(pds_endpoint)
        .ok_or_else(|| MLSError::invalid_input("invalid PDS endpoint URL"))
}

/// Maximum response bytes accepted from an unauthenticated Spaces capability probe.
#[cfg(not(target_arch = "wasm32"))]
const MAX_SPACES_PROBE_RESPONSE_BYTES: usize = 64 * 1024;

/// Request timeout for an unauthenticated Spaces capability probe.
#[cfg(not(target_arch = "wasm32"))]
const SPACES_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// One unauthenticated `getSpace` round trip: whether the PDS implements `com.atproto.space.*`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn probe_pds_supports_spaces(
    pds_endpoint: &str,
    transport: &dyn super::traits::PlatformTransport,
) -> Result<bool, MLSError> {
    let trimmed_pds = validated_pds_endpoint(pds_endpoint)?;
    let probe_url = format!("{trimmed_pds}/xrpc/com.atproto.space.getSpace");
    let response = transport.request_public(
        super::traits::PlatformHttpRequest {
            method: "GET".to_string(),
            url: probe_url,
            headers: Vec::new(),
            body: None,
        },
        MAX_SPACES_PROBE_RESPONSE_BYTES,
        SPACES_PROBE_TIMEOUT,
    )?;

    // On an ATProto PDS implementing `com.atproto.space.*`, calling `getSpace` without params
    // returns 400 InvalidRequest / 401 AuthMissing (or 200), whereas a PDS without Spaces
    // returns 404 / 501 or an XRPCNotSupported / MethodNotImplemented error payload.
    // Other 5xx responses (e.g. 500, 502, 503, 504) indicate a transient PDS outage and must
    // surface as a retryable transport error rather than a false unsupported-server result.
    let error = serde_json::from_slice::<serde_json::Value>(&response.body).ok();
    let not_implemented = matches!(response.status, 404 | 501)
        || matches!(
            error.as_ref().and_then(|value| value["error"].as_str()),
            Some("XRPCNotSupported" | "MethodNotImplemented")
        );
    if not_implemented {
        return Ok(false);
    }
    if response.status >= 500 {
        return Err(MLSError::Transport {
            status: Some(response.status),
            retryable: true,
            message: format!(
                "PDS Spaces capability probe returned HTTP {} (transient server error)",
                response.status
            ),
            retry_after_secs: crate::orchestrator::canonical_transport::retry_after_secs(
                response.header("retry-after"),
            ),
            protocol_code: None,
        });
    }
    Ok(true)
}

/// Full `I15` evaluation from a (possibly cached) PDS probe result. Scopes are always
/// re-evaluated, so a scope upgrade takes effect without a new probe.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn evaluate_spaces_with_probe(
    account_did: &str,
    pds_endpoint: &str,
    granted_oauth_scopes: &[String],
    pds_supports_spaces: bool,
) -> SpacesEligibilityStatus {
    evaluate_spaces_eligibility(&SpacesEligibilityInput {
        account_did: account_did.to_string(),
        pds_endpoint: pds_endpoint.trim_end_matches('/').to_string(),
        pds_supports_spaces,
        granted_oauth_scopes: granted_oauth_scopes.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegation_scope_gate_requires_explicit_actions_and_collection_coverage() {
        let did = "did:plc:scopeuser";
        for required in &REQUIRED_LABYRINTH_OAUTH_SCOPES[5..] {
            assert!(scope_granted(&[required.to_string()], required, did));
            let (family, query) = required.split_once('?').unwrap();
            let mut pairs: Vec<_> = query.split('&').collect();
            pairs.reverse();
            let reordered = format!("{family}?{}", pairs.join("&"));
            assert!(scope_granted(&[reordered], required, did));
            let no_read = required.replace("&action=read", "");
            assert!(!scope_granted(&[no_read], required, did));
            let no_collections = format!(
                "{family}?{}",
                query
                    .split('&')
                    .filter(|pair| !pair.starts_with("collection="))
                    .collect::<Vec<_>>()
                    .join("&")
            );
            assert!(!scope_granted(&[no_collections], required, did));
            let duplicate_authority = format!("{required}&authority=did:plc:other&authority=*");
            assert!(!scope_granted(&[duplicate_authority], required, did));
        }
        for legacy in [
            "space:blue.catbird.partridge.mailbox?manage=create&manage=delete",
            "space:blue.catbird.partridge.conversation?authority=*",
        ] {
            assert!(!REQUIRED_LABYRINTH_OAUTH_SCOPES[5..]
                .iter()
                .any(|required| scope_granted(&[legacy.into()], required, did)));
        }

        // A server's canonical grant: `self` resolved to the form-encoded DID
        // and the default `action` set omitted (Swan / upstream `format`).
        let mailbox = REQUIRED_LABYRINTH_OAUTH_SCOPES[5];
        assert!(
            mailbox.contains("collection=blue.catbird.partridge.inviteLinkSecret"),
            "3a: mailbox scope must require blue.catbird.partridge.inviteLinkSecret"
        );
        let without_invite_link_secret =
            mailbox.replace("&collection=blue.catbird.partridge.inviteLinkSecret", "");
        assert!(
            !scope_granted(&[without_invite_link_secret], mailbox, did),
            "grant missing blue.catbird.partridge.inviteLinkSecret must be rejected"
        );
        let (family, query) = mailbox.split_once('?').unwrap();
        let canonical = format!(
            "{family}?authority=did%3Aplc%3Ascopeuser&{}",
            query
                .split('&')
                .filter(|pair| !pair.starts_with("action="))
                .collect::<Vec<_>>()
                .join("&")
        );
        assert!(scope_granted(
            std::slice::from_ref(&canonical),
            mailbox,
            did
        ));
        let other_account = canonical.replace("scopeuser", "someoneelse");
        assert!(!scope_granted(&[other_account], mailbox, did));
        assert!(!scope_granted(
            &[canonical.replace("did%3A", "did%3")],
            mailbox,
            did
        ));
        let eligibility = evaluate_spaces_eligibility(&SpacesEligibilityInput {
            account_did: did.into(),
            pds_endpoint: "https://pds.example".into(),
            pds_supports_spaces: true,
            granted_oauth_scopes: REQUIRED_LABYRINTH_OAUTH_SCOPES
                .iter()
                .map(|s| {
                    if *s == mailbox {
                        canonical.clone()
                    } else {
                        (*s).into()
                    }
                })
                .collect(),
        });
        assert!(eligibility.eligible, "{}", eligibility.user_message);

        // Verify repo scope rules & subsumption (`Y-6` / `D-12`):
        // `mailboxKeys` requires full CRUD (`putRecord` updates on epoch rotation),
        // while `chat.device` and `chat.deviceRevocation` are create-only (`?action=create`).
        let mailbox_req = REQUIRED_LABYRINTH_OAUTH_SCOPES[2];
        assert_eq!(mailbox_req, "repo:blue.catbird.partridge.mailboxKeys");
        assert!(scope_granted(&[mailbox_req.to_string()], mailbox_req, did));
        assert!(scope_granted(&["repo:*".to_string()], mailbox_req, did));
        assert!(
            !scope_granted(
                &["repo:blue.catbird.partridge.mailboxKeys?action=create".to_string()],
                mailbox_req,
                did
            ),
            "create-only scope must not satisfy full mailboxKeys rotation requirement"
        );

        let device_req = REQUIRED_LABYRINTH_OAUTH_SCOPES[3];
        assert_eq!(device_req, "repo:blue.catbird.chat.device?action=create");
        assert!(scope_granted(&[device_req.to_string()], device_req, did));
        assert!(scope_granted(
            &["repo:blue.catbird.chat.device".to_string()],
            device_req,
            did
        ));
        assert!(
            !scope_granted(
                &["repo:blue.catbird.chat.device?action=delete".to_string()],
                device_req,
                did
            ),
            "delete-only scope must not satisfy create requirement"
        );

        let rev_req = REQUIRED_LABYRINTH_OAUTH_SCOPES[4];
        assert_eq!(
            rev_req,
            "repo:blue.catbird.chat.deviceRevocation?action=create"
        );
        assert!(scope_granted(&[rev_req.to_string()], rev_req, did));
        assert!(scope_granted(
            &["repo:blue.catbird.chat.deviceRevocation".to_string()],
            rev_req,
            did
        ));
        assert!(
            !scope_granted(
                &["repo:blue.catbird.chat.deviceRevocation?action=delete".to_string()],
                rev_req,
                did
            ),
            "delete-only scope must not satisfy create requirement"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn validated_pds_endpoint_rejects_ip_literals_reserved_hosts_and_malformed_urls() {
        assert_eq!(
            validated_pds_endpoint("https://PDS.Example.org:443/").unwrap(),
            "https://pds.example.org"
        );
        for bad in [
            "http://pds.example.org",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://[::1]",
            "https://pds.local",
            "https://pds.internal",
            "https://singlelabel",
            "https://user@pds.example.org",
            "https://pds.example.org/?q=1",
            "https://pds.example.org/#frag",
            "https://pds.example.org/\r\n",
        ] {
            assert!(
                validated_pds_endpoint(bad).is_err(),
                "{bad} must be rejected"
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn spaces_probe_constants_and_outcome_mapping_via_request_public() {
        use crate::client::traits::{PlatformHttpRequest, PlatformHttpResponse, PlatformTransport};
        use std::sync::Mutex;

        assert_eq!(MAX_SPACES_PROBE_RESPONSE_BYTES, 64 * 1024);
        assert_eq!(SPACES_PROBE_TIMEOUT, std::time::Duration::from_secs(15));

        struct ScriptedProbeTransport {
            next: Mutex<Option<Result<PlatformHttpResponse, MLSError>>>,
            last_request: Mutex<Option<PlatformHttpRequest>>,
        }

        impl ScriptedProbeTransport {
            fn new(response: Result<PlatformHttpResponse, MLSError>) -> Self {
                Self {
                    next: Mutex::new(Some(response)),
                    last_request: Mutex::new(None),
                }
            }

            fn set(&self, response: Result<PlatformHttpResponse, MLSError>) {
                *self.next.lock().unwrap() = Some(response);
            }
        }

        impl PlatformTransport for ScriptedProbeTransport {
            fn execute_http(
                &self,
                request: PlatformHttpRequest,
            ) -> Result<PlatformHttpResponse, MLSError> {
                *self.last_request.lock().unwrap() = Some(request);
                self.next.lock().unwrap().take().expect("scripted response")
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

        // 400 InvalidRequest -> supported (anonymous GET, no headers/body).
        let transport = ScriptedProbeTransport::new(Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: br#"{"error":"InvalidRequest","message":"missing space"}"#.to_vec(),
        }));
        let status_400 = probe_and_check_spaces_eligibility(
            "did:plc:alice",
            "https://pds.example.org/",
            &all_scopes,
            &transport,
        )
        .unwrap();
        assert!(status_400.eligible);
        assert_eq!(status_400.reason, SpacesUnavailableReason::Available);
        assert!(status_400.bluesky_dms_available);
        let req = transport.last_request.lock().unwrap().clone().unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(
            req.url,
            "https://pds.example.org/xrpc/com.atproto.space.getSpace"
        );
        assert!(req.headers.is_empty());
        assert!(req.body.is_none());

        // 401 AuthMissing -> supported.
        transport.set(Ok(PlatformHttpResponse {
            status: 401,
            headers: vec![],
            body: br#"{"error":"AuthMissing","message":"Authentication Required"}"#.to_vec(),
        }));
        let status_401 = probe_and_check_spaces_eligibility(
            "did:plc:alice",
            "https://pds.example.org",
            &all_scopes,
            &transport,
        )
        .unwrap();
        assert!(status_401.eligible);
        assert_eq!(status_401.reason, SpacesUnavailableReason::Available);

        // Unsupported endpoints (404, 501, XRPCNotSupported, MethodNotImplemented) -> PdsDoesNotSupportSpaces.
        for (status, body) in [
            (404u16, br#"{"error":"XRPCNotSupported"}"#.as_slice()),
            (501u16, br#"{"error":"MethodNotImplemented"}"#.as_slice()),
            (400u16, br#"{"error":"XRPCNotSupported"}"#.as_slice()),
            (400u16, br#"{"error":"MethodNotImplemented"}"#.as_slice()),
        ] {
            transport.set(Ok(PlatformHttpResponse {
                status,
                headers: vec![],
                body: body.to_vec(),
            }));
            let unsupported = probe_and_check_spaces_eligibility(
                "did:plc:alice",
                "https://pds.example.org",
                &all_scopes,
                &transport,
            )
            .unwrap();
            assert!(!unsupported.eligible, "status {status} must be ineligible");
            assert_eq!(
                unsupported.reason,
                SpacesUnavailableReason::PdsDoesNotSupportSpaces
            );
            assert!(unsupported.bluesky_dms_available);
        }

        // Transient PDS 5xx outages (500, 502, 503, 504) -> retryable Transport error.
        for (status, body) in [
            (500u16, br#"{"error":"InternalServerError"}"#.as_slice()),
            (502u16, b"Bad Gateway".as_slice()),
            (503u16, br#"{"error":"UpstreamUnavailable"}"#.as_slice()),
            (504u16, b"Gateway Timeout".as_slice()),
        ] {
            transport.set(Ok(PlatformHttpResponse {
                status,
                headers: vec![],
                body: body.to_vec(),
            }));
            let err = probe_and_check_spaces_eligibility(
                "did:plc:alice",
                "https://pds.example.org",
                &all_scopes,
                &transport,
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    MLSError::Transport {
                        status: Some(code),
                        retryable: true,
                        ..
                    } if code == status
                ),
                "expected retryable Transport error for HTTP {status}, got {err:?}"
            );
        }

        // Exact 64 KiB body is accepted; 64 KiB + 1 fails closed.
        transport.set(Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: vec![b' '; MAX_SPACES_PROBE_RESPONSE_BYTES],
        }));
        assert!(probe_pds_supports_spaces("https://pds.example.org", &transport).unwrap());

        transport.set(Ok(PlatformHttpResponse {
            status: 400,
            headers: vec![],
            body: vec![b' '; MAX_SPACES_PROBE_RESPONSE_BYTES + 1],
        }));
        let oversized_err =
            probe_pds_supports_spaces("https://pds.example.org", &transport).unwrap_err();
        assert!(
            matches!(oversized_err, MLSError::Cryptography(ref msg) if msg.contains("byte limit")),
            "expected byte limit error, got {oversized_err:?}"
        );

        // Timeout propagates as Err(MLSError::Internal) instead of mapping to PdsDoesNotSupportSpaces.
        transport.set(Err(MLSError::Internal(
            "anonymous public HTTP request: deadline has elapsed".to_string(),
        )));
        let timeout_err = probe_and_check_spaces_eligibility(
            "did:plc:alice",
            "https://pds.example.org",
            &all_scopes,
            &transport,
        )
        .unwrap_err();
        assert!(
            matches!(timeout_err, MLSError::Internal(ref msg) if msg.contains("deadline has elapsed")),
            "expected timeout error, got {timeout_err:?}"
        );
    }

    #[test]
    fn evaluate_spaces_eligibility_user_messages_are_concise_and_free_of_protocol_jargon() {
        let all_scopes: Vec<String> = REQUIRED_LABYRINTH_OAUTH_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        let missing = evaluate_spaces_eligibility(&SpacesEligibilityInput {
            account_did: "did:plc:alice".to_string(),
            pds_endpoint: "https://pds.example.org".to_string(),
            pds_supports_spaces: true,
            granted_oauth_scopes: Vec::new(),
        });
        assert!(!missing.eligible);
        assert!(missing.bluesky_dms_available);
        assert_eq!(
            missing.reason,
            SpacesUnavailableReason::MissingOAuthScopes {
                missing_scopes: all_scopes.clone(),
            }
        );

        let unsupported = evaluate_spaces_eligibility(&SpacesEligibilityInput {
            account_did: "did:plc:alice".to_string(),
            pds_endpoint: "https://pds.example.org".to_string(),
            pds_supports_spaces: false,
            granted_oauth_scopes: all_scopes.clone(),
        });
        assert!(!unsupported.eligible);
        assert!(unsupported.bluesky_dms_available);
        assert_eq!(
            unsupported.reason,
            SpacesUnavailableReason::PdsDoesNotSupportSpaces
        );

        let available = evaluate_spaces_eligibility(&SpacesEligibilityInput {
            account_did: "did:plc:alice".to_string(),
            pds_endpoint: "https://pds.example.org".to_string(),
            pds_supports_spaces: true,
            granted_oauth_scopes: all_scopes,
        });
        assert!(available.eligible);
        assert!(available.bluesky_dms_available);
        assert_eq!(available.reason, SpacesUnavailableReason::Available);

        for msg in [
            &missing.user_message,
            &unsupported.user_message,
            &available.user_message,
        ] {
            assert!(!msg.is_empty());
            assert!(
                msg.len() <= 160,
                "user_message should be concise, got ({} chars): {msg}",
                msg.len()
            );
            for forbidden in [
                "space:",
                "repo:",
                "com.atproto.space",
                "credential",
                "archive",
            ] {
                assert!(
                    !msg.contains(forbidden),
                    "user_message must not contain `{forbidden}`: {msg}"
                );
            }
        }
    }
}
