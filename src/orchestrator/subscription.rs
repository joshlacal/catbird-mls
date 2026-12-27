//! Canonical subscription ticket and event frame processing.
//!
//! Provides:
//! - Exact authenticated inventory sync under one inventory session -> `AppliedInventoryFence`
//! - Subscription ticket preparation via `blue.catbird.chat.getSubscriptionTicket`
//! - Event frame decode, CAS cursor persistence, and message/state dispatch

use std::collections::HashSet;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};

#[cfg(test)]
use super::canonical_transport::{CanonicalOperation, PreparedRequest};
use super::{
    error::{OrchestratorError, Result},
    types::Message,
};
use crate::error::MLSError;

pub const MAX_PAGE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_PAGES: usize = 100;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

fn invalid(message: impl std::fmt::Display) -> OrchestratorError {
    OrchestratorError::Api(format!("Subscription: {message}"))
}

fn fresh(value: &str) -> Result<()> {
    let expiry = chrono::DateTime::parse_from_rfc3339(value).map_err(invalid)?;
    if expiry <= chrono::Utc::now() {
        return Err(invalid("snapshot expired"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Scope {
    pub supported_protocol_versions: Vec<String>,
    #[serde(deserialize_with = "scope_digest")]
    pub scope_digest: String,
}

fn scope_digest<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Bytes {
        #[serde(rename = "$bytes")]
        bytes: String,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Wire {
        Text(String),
        Bytes(Bytes),
    }
    Ok(match Wire::deserialize(deserializer)? {
        Wire::Text(value) => value,
        Wire::Bytes(value) => value.bytes,
    })
}

impl Scope {
    pub fn validate(&self) -> Result<()> {
        let bytes = STANDARD.decode(&self.scope_digest).map_err(invalid)?;
        if self.supported_protocol_versions != ["1", "2"]
            || bytes.len() != 32
            || STANDARD.encode(&bytes) != self.scope_digest
        {
            return Err(invalid("missing or changed protocol scope"));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Page {
    pub items: Vec<serde_json::Value>,
    pub inventory_session_id: String,
    pub snapshot_event_cursor: String,
    pub snapshot_expires_at: String,
    pub has_more: bool,
    pub next_page_cursor: Option<String>,
    pub inventory_scope: Scope,
}

#[derive(Default)]
pub(crate) struct Traversal {
    cursors: HashSet<String>,
    pages: usize,
    total_bytes: usize,
}

impl Traversal {
    pub(crate) fn observe(
        &mut self,
        raw: &[u8],
        expected: Option<(&str, &str, &str, &str)>,
    ) -> Result<Page> {
        if raw.is_empty() || raw.len() > MAX_PAGE_BYTES {
            return Err(invalid("page byte bound"));
        }
        let page: Page = serde_json::from_slice(raw).map_err(invalid)?;
        page.inventory_scope.validate()?;
        if !(32..=512).contains(&page.inventory_session_id.len())
            || page.snapshot_event_cursor.is_empty()
            || page.snapshot_event_cursor.len() > 512
            || page.items.len() > 100
        {
            return Err(invalid("invalid page envelope"));
        }
        fresh(&page.snapshot_expires_at)?;
        if let Some((session, cursor, expiry, scope)) = expected {
            if (
                page.inventory_session_id.as_str(),
                page.snapshot_event_cursor.as_str(),
                page.snapshot_expires_at.as_str(),
                page.inventory_scope.scope_digest.as_str(),
            ) != (session, cursor, expiry, scope)
            {
                return Err(invalid("session, event cursor, expiry or scope changed"));
            }
        }
        self.pages += 1;
        self.total_bytes += raw.len();
        if self.pages > MAX_PAGES || self.total_bytes > MAX_TOTAL_BYTES {
            return Err(invalid("pagination bound"));
        }
        match (page.has_more, page.next_page_cursor.as_deref()) {
            (false, None) => {}
            (true, Some(cursor))
                if !cursor.is_empty()
                    && cursor.len() <= 512
                    && self.pages < MAX_PAGES
                    && self.cursors.insert(cursor.to_owned()) => {}
            _ => return Err(invalid("inconsistent or repeated pagination cursor")),
        }
        Ok(page)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubscriptionTicket {
    pub endpoint: String,
    pub ticket: String,
    pub inventory_session_id: String,
    pub event_cursor: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CursorFence {
    pub owner: String,
    pub actor: String,
    pub generation: i64,
    pub session: String,
    pub connection: String,
    pub cursor: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SubscriptionDispatchOutcome {
    Typing {
        conversation_id: String,
        sender_did: String,
        is_typing: bool,
    },
    MessageAvailable {
        conversation_id: String,
        target_seq: u64,
        messages: Vec<Message>,
        cursor: String,
    },
    Watermark {
        issued_at: String,
        cursor: String,
    },
    AccessEnded {
        user_did: String,
        device_id: String,
        cursor: String,
    },
    OtherEvent {
        event_type: String,
        conversation_id: Option<String>,
        cursor: String,
    },
}

pub(crate) fn checked_id(id: &str) -> std::result::Result<(), MLSError> {
    if id.is_empty() || id.len() > 512 {
        return Err(MLSError::invalid_input("Invalid request value identifier"));
    }
    Ok(())
}

pub(crate) fn checked_namespace(namespace: &str) -> std::result::Result<(), MLSError> {
    if namespace.is_empty() || namespace.len() > 128 {
        return Err(MLSError::invalid_input("Invalid request value namespace"));
    }
    Ok(())
}

#[cfg(test)]
fn query(
    operation: CanonicalOperation,
    actor: &str,
    session: Option<&str>,
    cursor: Option<&str>,
) -> PreparedRequest {
    let nsid = match operation {
        CanonicalOperation::GetConversations => "getConversations",
        CanonicalOperation::GetPendingWelcomes => "getPendingWelcomes",
        _ => "getLeafRecoveryInbox",
    };
    let mut path = format!("/xrpc/blue.catbird.chat.{nsid}?actorDeviceId=");
    push_query_value(&mut path, actor);
    path.push_str("&limit=100&supportedProtocolVersions=1&supportedProtocolVersions=2");
    if let Some(session) = session {
        path.push_str("&inventorySessionId=");
        push_query_value(&mut path, session);
    }
    if let Some(cursor) = cursor {
        path.push_str("&pageCursor=");
        push_query_value(&mut path, cursor);
    }
    PreparedRequest {
        operation,
        method: "GET".into(),
        path,
        body: None,
    }
}

/// Percent-encode everything outside the RFC 3986 unreserved set.
#[cfg(test)]
fn push_query_value(out: &mut String, value: &str) {
    use std::fmt::Write as _;
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

/// The only admitted subscription endpoint: the production service on its
/// default port, with no userinfo, query, or fragment.
#[cfg(test)]
fn validate_endpoint(endpoint: &str) -> Result<()> {
    const PATH: &str = "/xrpc/blue.catbird.chat.subscribeEvents";
    let authority = endpoint
        .strip_prefix("wss://")
        .and_then(|rest| rest.strip_suffix(PATH))
        .ok_or_else(|| {
            invalid(
                "Endpoint must be wss://chat.catbird.blue/xrpc/blue.catbird.chat.subscribeEvents",
            )
        })?;
    if !matches!(authority, "chat.catbird.blue" | "chat.catbird.blue:443") {
        return Err(invalid(format!("Invalid endpoint authority: {authority}")));
    }
    Ok(())
}

/// Decode one `subscriptionMessage` frame under the strict canonical schema:
/// duplicate keys, unknown fields, and unknown union variants are rejected
/// before any state or cursor is touched.
pub fn decode_subscription_frame(raw: &str) -> Result<serde_json::Value> {
    if raw.len() > MAX_FRAME_BYTES {
        return Err(invalid("Subscription frame exceeds bound"));
    }
    super::canonical_transport::validate_read_shape("subscriptionMessage", raw.as_bytes())
        .map_err(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) struct NoopKeychain;
    #[async_trait::async_trait]
    impl crate::KeychainAccess for NoopKeychain {
        async fn read(&self, _key: String) -> std::result::Result<Option<Vec<u8>>, MLSError> {
            Ok(None)
        }
        async fn write(&self, _key: String, _data: Vec<u8>) -> std::result::Result<(), MLSError> {
            Ok(())
        }
        async fn delete(&self, _key: String) -> std::result::Result<(), MLSError> {
            Ok(())
        }
    }

    #[test]
    fn subscription_frame_decode_and_cursor_validation() {
        let valid_watermark = serde_json::json!({
            "$type": "blue.catbird.chat.defs#eventEnvelope",
            "previousCursor": "c1",
            "cursor": "c2",
            "createdAt": "2026-09-23T00:00:00.000Z",
            "payload": {
                "$type": "blue.catbird.chat.defs#watermarkEvent",
                "issuedAt": "2026-09-23T00:00:00.000Z"
            }
        });
        let raw = serde_json::to_string(&valid_watermark).unwrap();
        let decoded = decode_subscription_frame(&raw).unwrap();
        assert_eq!(decoded["previousCursor"], "c1");
        assert_eq!(decoded["cursor"], "c2");

        // Canonical typing event decode
        let raw_typing = typing_frame("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa");
        let decoded_typing = decode_subscription_frame(&raw_typing).unwrap();
        assert_eq!(
            decoded_typing["$type"],
            "blue.catbird.chat.defs#typingEvent"
        );

        // subscriptionMessage is the union itself, never a wrapper variant
        let wrapped = serde_json::json!({
            "$type": "blue.catbird.chat.defs#subscriptionMessage",
            "payload": valid_watermark
        });
        assert!(decode_subscription_frame(&serde_json::to_string(&wrapped).unwrap()).is_err());

        // Unknown frame $type rejected
        let invalid_type = serde_json::json!({
            "$type": "blue.catbird.chat.defs#unknownFutureEvent",
            "data": 123
        });
        assert!(decode_subscription_frame(&serde_json::to_string(&invalid_type).unwrap()).is_err());

        // Unknown payload variant, unknown field, and duplicate key rejected
        let unknown_payload = raw.replace("#watermarkEvent", "#unknownEvent");
        assert!(decode_subscription_frame(&unknown_payload).is_err());
        let unknown_field = raw.replace(r#""cursor":"c2""#, r#""cursor":"c2","extra":"x""#);
        assert_ne!(unknown_field, raw);
        assert!(decode_subscription_frame(&unknown_field).is_err());
        let duplicate_key = raw.replace(r#""cursor":"c2""#, r#""cursor":"c2","cursor":"c9""#);
        assert_ne!(duplicate_key, raw);
        assert!(decode_subscription_frame(&duplicate_key).is_err());

        // Oversized frame rejected
        let huge = "x".repeat(MAX_FRAME_BYTES + 1);
        assert!(decode_subscription_frame(&huge).is_err());
    }

    #[test]
    fn scope_validation_rejects_altered_digest_or_versions() {
        let valid = Scope {
            supported_protocol_versions: vec!["1".into(), "2".into()],
            scope_digest: STANDARD.encode([9u8; 32]),
        };
        assert!(valid.validate().is_ok());

        let invalid_versions = Scope {
            supported_protocol_versions: vec!["1".into()],
            scope_digest: STANDARD.encode([9u8; 32]),
        };
        assert!(invalid_versions.validate().is_err());

        let invalid_digest = Scope {
            supported_protocol_versions: vec!["1".into(), "2".into()],
            scope_digest: "not-base64".into(),
        };
        assert!(invalid_digest.validate().is_err());
    }

    #[test]
    fn cursor_fence_serialization_round_trip() {
        let fence = CursorFence {
            owner: "did:plc:alice".into(),
            actor: "00000000-0000-4000-8000-000000000001".into(),
            generation: 3,
            session: "session-xyz".into(),
            connection: "conn-123".into(),
            cursor: "cursor-abc".into(),
        };
        let bytes = serde_json::to_vec(&fence).unwrap();
        let restored: CursorFence = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(fence, restored);
    }

    #[test]
    fn validate_endpoint_scenarios() {
        assert!(validate_endpoint(
            "wss://chat.catbird.blue/xrpc/blue.catbird.chat.subscribeEvents"
        )
        .is_ok());
        assert!(validate_endpoint(
            "wss://chat.catbird.blue:443/xrpc/blue.catbird.chat.subscribeEvents"
        )
        .is_ok());

        // Fixture hosts and non-default ports are not admitted
        assert!(validate_endpoint(
            "wss://chat.example.test/xrpc/blue.catbird.chat.subscribeEvents"
        )
        .is_err());
        assert!(
            validate_endpoint("wss://127.0.0.1:443/xrpc/blue.catbird.chat.subscribeEvents")
                .is_err()
        );
        assert!(
            validate_endpoint("wss://localhost/xrpc/blue.catbird.chat.subscribeEvents").is_err()
        );
        assert!(validate_endpoint(
            "wss://chat.catbird.blue:8443/xrpc/blue.catbird.chat.subscribeEvents"
        )
        .is_err());

        // Query and fragment rejected
        assert!(validate_endpoint(
            "wss://chat.catbird.blue/xrpc/blue.catbird.chat.subscribeEvents?x=1"
        )
        .is_err());
        assert!(validate_endpoint(
            "wss://chat.catbird.blue/xrpc/blue.catbird.chat.subscribeEvents#f"
        )
        .is_err());

        // Scheme must be wss
        assert!(
            validate_endpoint("ws://chat.catbird.blue/xrpc/blue.catbird.chat.subscribeEvents")
                .is_err()
        );
        assert!(validate_endpoint(
            "https://chat.catbird.blue/xrpc/blue.catbird.chat.subscribeEvents"
        )
        .is_err());

        // Host must be authorized
        assert!(validate_endpoint(
            "wss://evil.attacker.com/xrpc/blue.catbird.chat.subscribeEvents"
        )
        .is_err());

        // Credentials rejected
        assert!(validate_endpoint(
            "wss://user:pass@chat.catbird.blue/xrpc/blue.catbird.chat.subscribeEvents"
        )
        .is_err());
        assert!(validate_endpoint(
            "wss://evil.test@chat.catbird.blue/xrpc/blue.catbird.chat.subscribeEvents"
        )
        .is_err());

        // Path must be exact
        assert!(validate_endpoint("wss://chat.catbird.blue/xrpc/other.endpoint").is_err());
        assert!(validate_endpoint("wss://chat.catbird.blue/").is_err());
    }

    #[test]
    fn inventory_query_percent_encodes_untrusted_values() {
        let path = query(
            CanonicalOperation::GetConversations,
            "actor/1",
            Some("session&other"),
            Some("page cursor=+"),
        )
        .path;
        assert!(path.contains("?actorDeviceId=actor%2F1&limit=100&"));
        assert!(path.contains("&inventorySessionId=session%26other"));
        assert!(path.ends_with("&pageCursor=page%20cursor%3D%2B"));
    }

    fn typing_frame(actor_did: &str) -> String {
        serde_json::json!({
            "$type": "blue.catbird.chat.defs#typingEvent",
            "typingId": "00000000-0000-4000-8000-00000000000a",
            "conversationId": "00000000-0000-4000-8000-00000000000b",
            "actorDid": actor_did,
            "actorDeviceId": "00000000-0000-4000-8000-00000000000c",
            "isTyping": true,
            "expiresAt": "2026-09-23T00:00:05.000Z"
        })
        .to_string()
    }
}
