# catbird-mls

Shared Rust client engine behind Catbird's end-to-end encrypted 1:1 and group chat plus encrypted Circles on the AT Protocol. One crate drives iOS, iPadOS, macOS (`CatbirdMLSCore` + Notification Service Extension), Android (`mlsffi` via UniFFI), browser WebAssembly (`catbird-mls-web`), Tauri desktop (`catmos`), terminal CLI/TUI (`catmos-cli`), and headless bots (`BIRDaemon`).

## Capabilities

- **Post-quantum MLS (`0x0010`):** OpenMLS `=0.10.0-rc.1` (`rev = "8724162888dc9d9d71d84e997286cadfb1084d83"`, `draft-ietf-mls-pq-ciphersuites`) with hybrid ciphersuite `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (`0x0010`, combining `ML-KEM-768` and `X25519`, superseding historical `0x004D` X-Wing), staged Commits, and signed `I13` sequencer receipts.
- **Workstream D rollback & erasure hardening (`#86`):** MLS private leaf extension `0xFF02` (`PartridgeEpochFloorExt`) binding leaf capabilities to Partridge epoch floors against directory rollback, v6 MLS-bound `AES-256-DNDK-GCM` archive AAD (`verify_loaded_message_mls_binding`), and explicit Hard Shred (`PartridgeHardShredReport`).
- **Workstream C delivery & sequencer resilience (`#85`):** Admin-signed `generation+1` sequencer migration and equivocation alerts (`ResetSequencerMigration`, `SequencerEquivocationAlert`, P2-5a), archived encrypted control-seq markers with `missing_receipt_seqs` gap reporting (P2-6), and epoch-scoped `SequencerReceiptKeyBinding` (`CB-44`) for offline `I13` (`{sequencerDid}#mls-receipt-N`) receipt verification.
- **5-plane decoupled Partridge history backup (`CB-44`–`CB-48`, `blue.catbird.partridge.*`):** the delivery server still exposes compatibility routes. Encrypted archives live in owner-authority AT Protocol Space shards (`at:space/{writerDid}/blue.catbird.partridge.conversation/{id}-{gen}`) hosted on member PDSes or `#atproto_spaces` (`atproto-spacesd`) using deterministic Ed25519 `catbird-space-read-cap+jwt` grants, paired with `#labyrinth_witness` (`labyrinth-witness` epoch/custodian transparency) and `#labyrinth_recovery` (`labyrinth-recovery` v3 hybrid-PQ share custody via `RecoveryCustodianBinding`), 40-character `GF(32)` recovery codes, Passkey PRF, 6-digit `CPace + ML-KEM-768` OTC pairing, and post-OAuth stateless QR Partridge handoff (`qr_rendezvous`).
- **Zero-trust encrypted group invite links & Circles:** Fragment-isolated 32-byte `inviteSecret` links (`create_invite_link`, `preview_invite_link`, `redeem_invite_link`, `resolve_join_request`, `withdraw_join_request`, `revoke_invite_link`) without MLS external commits (`I3`), plus encrypted private Circles feeds (`src/circles/`) and Petrel Rust AT Protocol types (`petrel`, `petrel-core`, `petrel-api`, `petrel-catbird`, replacing `jacquard`).
- **Single encrypted local database:** Per-account `SQLCipher` storage on native platforms (`sqlite3mc` over OPFS in `catbird-mls-web`) with `openmls_kv` CBOR codec v2 and cross-process `PRAGMA data_version` coordination (`I7`, `I9`–`I12`) for iOS Notification Service Extensions.
- **Formal & adversarial verification:** Kani CBMC proofs on production kernels (`src/kani_proofs.rs`), Miri strict-provenance checks, `TornWriteVfs` SQLCipher WAL power-loss torture (`torn_write_sqlcipher_durability`), Shuttle concurrency exploration (`shuttle_sync_and_circles_cas`), Quint `tests/quint/chat_delivery.qnt` TLC + ITF replay, `cargo-mutants`, `cargo-fuzz` `0x0010` targets, `dudect` constant-time Welch t-tests, and `pq_0x0010` test vectors.

## Build Quickstart

Native builds compile `audiopus_sys` (`libopus`) via CMake alongside bundled SQLCipher; on CMake 4.x ensure `CMAKE_POLICY_VERSION_MINIMUM=3.5` is set (configured in `.cargo/config.toml` and CI workflows):

```bash
CMAKE_POLICY_VERSION_MINIMUM=3.5 cargo build
CMAKE_POLICY_VERSION_MINIMUM=3.5 cargo test --release
```

## Pre-commit Hooks

Install [`lefthook`](https://github.com/evilmartians/lefthook) and enable the repository hooks (`lefthook.yml`) to run merge-conflict, `cargo fmt --all -- --check`, and `cargo clippy --locked --all-targets -- -D warnings` checks on staged Rust changes:

```bash
brew install lefthook
# or: go install github.com/evilmartians/lefthook@latest

lefthook install
```

## Documentation

- [Agent & engineering guidelines](AGENTS.md) and [detailed client/archive reference](CLAUDE.md).
- [Developer book](docs/book/src/SUMMARY.md) with [build prerequisites](docs/book/src/guide/building.md) and a [client integration guide](docs/book/src/guide/integrating.md).
- [Integration & verification test guide](tests/README.md).
- [Catbird documentation hub](https://docs.catbird.blue/mls/07-catbird-mls) for the messaging stack.
- Rust API reference (rustdoc, rebuilt from `main`): <https://joshlacal.github.io/catbird-mls/> (start at `catbird_mls`).
- Android JNI build workflow: [ANDROID_BUILD_GUIDE.md](ANDROID_BUILD_GUIDE.md).
