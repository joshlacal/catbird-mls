# Platform traits

The app implements these UniFFI callback traits. The client calls them synchronously from its own threads.

## `PlatformKeyStore`

| Method | Contract |
|---|---|
| `load_or_create_db_key(account_did_hash)` | Return exactly 32 bytes, the same every time for this account; create and store them on first use. This key encrypts the whole database. |
| `load_signature_keypair(key_id)` / `store_signature_keypair(key_id, bytes)` | Store the device's signing key pair under `key_id` |
| `delete_account_keys(account_did_hash)` | Delete everything stored for the account (sign-out and deletion) |
| `load_cached_chat_dpop_token` / `store_cached_chat_dpop_token` | Cache a short-lived service token so the push extension can fetch without refreshing OAuth |

Use storage that the push extension can read (on iOS, a Keychain access group shared with the extension), and an accessibility class that allows reads while the device is locked after first unlock, or push previews will fail.

## `PlatformTransport`

| Method | Contract |
|---|---|
| `execute_http(request)` | Perform the HTTP request against the home delivery service or the PDS, authenticated as the account, and return status, headers and body. **Pass every header through unchanged**, in both directions. Space reads depend on `Atproto-Space-Credential` and `Atproto-Space-Mac`. |
| `connect_realtime_stream(home_ds_endpoint, cursor_seq)` | Start or reconnect the single WebSocket event stream to the home delivery service. The app runs `sync()` when it reports new entries. |
| `disconnect_realtime_stream()` | Close it |

### Anonymous public reads and the Spaces capability probe

In production builds, unauthenticated federation requests—including the PDS Spaces capability probe (`GET {pds_endpoint}/xrpc/com.atproto.space.getSpace`, bounded to **64 KiB** and a **15-second** timeout), QR rendezvous relay calls, witness queries, and public repository reads—are executed directly by the Rust SDK's shared SSRF-hardened HTTP client (`request_public` / `get_public`: HTTPS-only, `PublicDns` IP validation, no proxies, no redirects, no account cookies or OAuth headers). They **never invoke `PlatformTransport::execute_http`** in release builds.

Native callers switching over from older SDK versions where the Spaces probe went through `PlatformTransport::execute_http`:

- **Production apps (Swift / Kotlin / Rust):** Keep calling `client.check_spaces_eligibility(scopes)` (or `probe_and_check_spaces_eligibility`) with no API signature change. Remove any `execute_http` special-casing for unauthenticated `com.atproto.space.getSpace` probes (such as stripping `Authorization` headers or suppressing `401` service-auth retries), and ensure `config.pds_endpoint` is a public HTTPS origin that responds with an `identity`-encoded body within 64 KiB and 15 seconds.
- **Rust integration test harnesses:** Wrap mock `PlatformTransport` instances in `catbird_mls::client::traits::in_memory_public_reads(transport)` so `request_public` routes to the mock `execute_http` while still enforcing the 64 KiB cap and anonymous-header checks.
- **Swift / host-language FFI test suites:** Build the test framework with `--features fixture-public-reads` (or `--cfg catbird_mls_xctest_fixture` for `CatbirdMlsClient::open`, which wraps the transport in `in_memory_public_reads`) when testing against local loopback PDS fixtures. Never enable `fixture-public-reads` in release builds.

## `PlatformChangeObserver`

`on_change(event)` receives `ConversationsUpdated`, `MessagesUpdated { conversation_id }`, `RequestsUpdated`, `GroupMetadataUpdated { conversation_id }`, `InviteLinksUpdated { conversation_id }`, `JoinRequestsUpdated { conversation_id, kind, join_request_id }`, `SpacesEligibilityChanged { eligible }`, `LabyrinthStatusChanged { epoch_seq }`, `Backgrounded` and `Resumed`. Dispatch to the UI thread yourself.

## For the push extension

`process_push_notification` takes two smaller traits:

- `PushKeystore`: `load_db_key`, `load_signature_keypair`, `load_cached_chat_dpop_token`, read-only.
- `PushFetchTransport` (optional): `fetch_missing_entries(canonical_query, read_headers, token)` and `get_authorized_device_keys(did, token)`. The SDK signs the exact getEntries query with the enrolled device. The extension sends that query unchanged to its configured delivery service with the supplied proof headers and cached authorization. Without a transport, the extension can only use the inline ciphertext.
