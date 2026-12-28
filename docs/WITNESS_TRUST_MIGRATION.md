# Migration Note: Strict Witness DID Key Resolution and Fail-Closed Verification (`1cb456e7`)

> **Review gate:** Commit `1cb456e7` changes the `#labyrinth_witness` trust policy by removing fail-open signature verification, deriving witness `did:web` identities from validated `#labyrinth_witness` service endpoints, and resolving witness Ed25519 keys strictly from the witness DID document. **This trust policy change requires independent review before merge.**

## Summary of Changes

1. **Required verifying key on `WitnessDirectoryClient` constructors (breaking Rust API):**
   - `WitnessDirectoryClient::new` and `WitnessDirectoryClient::with_transport` now take `witness_verifying_key: [u8; 32]` instead of `Option<[u8; 32]>`.
   - Passing `None` to skip Ed25519 signature verification is no longer possible; `verify_epoch_witness_sig` and `parse_witnessed_custodian_response` unconditionally enforce `EdVerifyingKey::verify_strict`.
   - Any untrusted `witnessVerifyingKey` field embedded inside witness JSON responses is ignored.
2. **Multi-key witness operation requires the witness DID document:**
   - Callers operating against a witness that rotates keys or exposes multiple Ed25519 verification methods (for example `#labyrinth-witness-1` and `#labyrinth-witness-2`) must attach the strictly resolved witness DID document via `WitnessDirectoryClient::with_witness_did_document(did_doc_bytes)`.
   - When a response includes `witnessKeyId` (such as `did:web:witness.example.com#labyrinth-witness-2`), `WitnessDirectoryClient` validates that the DID prefix (if present) matches `witness_did` and resolves that exact fragment from the attached DID document.
   - If `.with_witness_did_document(...)` is omitted, `WitnessDirectoryClient` verifies strictly against the single constructor `witness_verifying_key` and fails closed (`Error::BadSignature`) on responses signed by any rotated key.
3. **Fail-closed custodian binding verification (`src/labyrinth/recovery_shares.rs`):**
   - `verify_witnessed_custodian_binding` fails closed (`Error::BadPublicKey` / `Error::BadSignature`) whenever `witness_verifying_key` is `None` or `witness_signature` is empty or invalid.
   - `verify_and_pin_custodian_binding` only relaxes first-pin `RecoveryCustodianBinding::validate_transition` checks when a witness Ed25519 signature has been strictly verified against a trusted key.
4. **Strict endpoint validation and `did:web` derivation in `CatbirdMlsClient` (`src/client/native_archive.rs`):**
   - `ensure_recovery_share_home_service_pin` validates `#labyrinth_witness` `serviceEndpoint` via `validate_witness_endpoint` before any network request.
   - The witness `did:web` identifier is derived from the validated endpoint URL rather than hardcoded as `"did:web:labyrinth-witness"`.
   - The witness DID document is fetched via `resolve_did_document_strict` (never via an account PDS), its Ed25519 key is extracted via `parse_did_doc_ed25519_key` (preferring `#labyrinth-witness-1`, falling back to the first Ed25519 key), and the full DID document bytes are attached via `.with_witness_did_document(...)`.

---

## Migrating Rust Consumers of `WitnessDirectoryClient`

### Single-key witness (pinned key)

```rust
// Before 1cb456e7
let witness = WitnessDirectoryClient::with_transport(
    owner_did,
    witness_did,
    witness_endpoint,
    Some(witness_vk), // or None (removed)
    http,
    auth,
);

// After 1cb456e7
let witness = WitnessDirectoryClient::with_transport(
    owner_did,
    witness_did,
    witness_endpoint,
    witness_vk, // required [u8; 32]
    http,
    auth,
);
```

### Multi-key witness (key rotation / `witnessKeyId`)

Resolve the witness `did:web` document directly from the witness host (never through an account PDS), extract the default Ed25519 verifying key, and attach the raw DID document bytes:

```rust
use catbird_mls::labyrinth::decoupled::{
    parse_did_doc_ed25519_key, WitnessDirectoryClient,
};

let default_vk = parse_did_doc_ed25519_key(
    &witness_did_doc_bytes,
    Some(&witness_did),
    Some("#labyrinth-witness-1"),
)
.or_else(|_| {
    parse_did_doc_ed25519_key(&witness_did_doc_bytes, Some(&witness_did), None)
})?;

let witness = WitnessDirectoryClient::with_transport(
    owner_did,
    witness_did,
    witness_endpoint,
    default_vk,
    http,
    auth,
)
.with_witness_did_document(witness_did_doc_bytes);
```

`WitnessDirectoryClient::new(owner_did, witness_did, endpoint, default_vk, auth).with_witness_did_document(witness_did_doc_bytes)` follows the same pattern when using the default HTTP transport.

---

## Supported Transition for Existing Stores and Client Configurations

### 1. Existing SQLCipher Stores (`native.placements` & `account_meta`)

- **No database wipe or schema version bump is required.** `account_meta.local_state_format_version` and the persisted `RecoveryCustodianBinding` pin format in `native.placements` (`labyrinth::recovery_shares::custodian_pin_key(did)`) are unchanged.
- **Accounts that already have a pinned `RecoveryCustodianBinding`** (whether a legacy self-signed generation-1 home-DS pin, a standalone `#labyrinth_recovery` generation-1 pin, or a previously witnessed generation-N pin):
  - Reopening the existing store with `CatbirdMlsClient::open` preserves the existing pin verbatim. `ensure_recovery_share_home_service_pin` short-circuits when a valid local pin is already stored and does not overwrite or weaken it.
  - Subsequent custodian rotations (`share_generation = prev + 1`, `prev_custodian_did = Some(prev.custodian_did)`) continue seamlessly on the existing store via `verify_and_pin_custodian_binding` / `rotate_recovery_custodian`. Any witness co-signature supplied during rotation is strictly verified against the resolved witness key(s), while monotonic generation and `prev_custodian_did` chain checks remain enforced.
- **Existing configured accounts without a local custodian pin yet:**
  - **With `#labyrinth_witness` in the account DID document:**
    - The endpoint must satisfy `validate_witness_endpoint` (public `https://` host; plaintext loopback is only accepted under test/fixture builds). Legacy dev/staging DID documents pointing `#labyrinth_witness` at `http://`, IP literals, `.local`/`.internal`, or single-label hosts will fail closed with `MLSError::InvalidInput` in production builds and must be updated to a public HTTPS URL.
    - When the witness `did:web` document is reachable and contains an Ed25519 verification method, `ensure_recovery_share_home_service_pin` verifies the witness co-signature strictly (supporting multi-key `witnessKeyId` rotation) and fails closed with `MLSError::Cryptography` on forged or mismatched signatures.
    - When the witness `did:web` document is unreachable or contains no Ed25519 key, the witness is treated as untrusted (no witness HTTP call is made and no unverified witness binding is passed to `verify_and_pin_custodian_binding`), and the client falls back to pinning a self-signed generation-1 binding for `#labyrinth_recovery` (or the proven `home_ds_did`).
  - **Without `#labyrinth_witness` (legacy home-DS-only or `#labyrinth_recovery`-only accounts):**
    - Behavior is unchanged: `ensure_recovery_share_home_service_pin` pins a self-signed generation-1 binding to `#labyrinth_recovery` or the proven `home_ds_did`.

### 2. Client Configurations & Witness Deployments

- **`CatbirdMlsClientConfig` (Rust & UniFFI):** No configuration fields were added, removed, or renamed. Existing app configurations reopen existing stores without migration code.
- **Witness service deployments:**
  - Serve the witness `did:web` document at the validated `#labyrinth_witness` HTTPS host (`/.well-known/did.json` or path `did.json`).
  - Publish at least one Ed25519 `Multikey` verification method (conventionally `#labyrinth-witness-1`).
  - During key rotation, keep both old and new Ed25519 verification methods published in the witness DID document and return `witnessKeyId` (`did:web:<host>#<fragment>`) on signed epoch head and custodian binding responses.

---

## Consumer Compatibility Verification

The transition paths above are exercised directly by:
- `client::native_archive::tests::existing_configured_account_compatibility_across_store_reopen_and_multi_key_witness` (reopening an existing configured `CatbirdMlsClient` SQLCipher store with a pre-existing custodian pin and rotating gen-1 -> gen-2 under multi-key witness verification, plus upgrading an existing unpinned configured account through `ensure_recovery_share_home_service_pin`, while keeping all fail-closed signature, key, endpoint, and chain checks in place).
- `tests/labyrinth_stale_epoch_binding.rs` (`existing_store_consumer_compatibility_single_and_multi_key_witness_rotation`: exercises `WitnessDirectoryClient::with_transport` and `.with_witness_did_document(...)` across single-key and rotated multi-key witness responses on an existing pinned store).
- `tests/labyrinth_service_auth.rs` and `tests/labyrinth_decoupling_survival.rs` (end-to-end checks against live `labyrinth-witness` / `labyrinth-recovery` services).
