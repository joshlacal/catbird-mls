# AGENTS.md (`catbird-mls`)

Engineering and coding-agent guidelines for `catbird-mls`. `CLAUDE.md` imports this file (`@AGENTS.md`). Deep architectural details, retry journals, and sync state machines live in [docs/ARCHITECTURE_REFERENCE.md](docs/ARCHITECTURE_REFERENCE.md).

## Core Stack & Sibling Layout

- **MLS Engine:** OpenMLS `=0.10.0-rc.1` (`rev = "8724162888dc9d9d71d84e997286cadfb1084d83"`), hybrid post-quantum ciphersuite `0x0010` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`, superseding historical `0x004D` X-Wing). Do not alter the OpenMLS revision pin without coordinated cross-repo qualification.
- **Toolchain:** Rust `1.88+` (required by edition-2024 sibling `labyrinth` workspace crates). On CMake 4.x hosts, export `CMAKE_POLICY_VERSION_MINIMUM=3.5` (also set in `.cargo/config.toml`) so `audiopus_sys` builds cleanly on non-WASM targets.
- **AT Protocol & Sibling Path Dependencies:** `jacquard` is fully retired. Cargo resolves four sibling checkouts beside `catbird-mls/`:
  - `../Petrel` (`rust/petrel`, `rust/petrel-core`, `rust/petrel-api`)
  - `../PetrelCatbird` (`rust/petrel-catbird`)
  - `../catbird-atproto` (`atproto-spaces`)
  - `../labyrinth` (`labyrinth` + `labyrinth-protocol`; wire/lexicon namespace is **`blue.catbird.partridge.*`**)

## Architectural Invariants (`main`)

- **5-Plane `mls-ds` Decoupling (`CB-44`–`CB-48`, `#83`):** The target separates delivery, Space hosting, epoch witnessing and share custody. Keep the verified home-service fallback in `src/client/native_archive.rs` compatible with servers that still expose Partridge routes.
  - Conversation archives write to owner-authority shards (`at:space/{writerDid}/blue.catbird.partridge.conversation/{conversationId}-{generation}`) on each writer's PDS or `#atproto_spaces` sidecar (`atproto-spacesd`), read via deterministic Ed25519 `catbird-space-read-cap+jwt` grants (`CB-45`, `CB-46`).
  - Peer and own epoch heads cross-check public PDS `blue.catbird.partridge.mailboxKeys` records against standalone `#labyrinth_witness` (`labyrinth-witness`, `CB-47`).
  - Erasable v3 recovery shares live on standalone `#labyrinth_recovery` (`labyrinth-recovery`), authenticated by witnessed `RecoveryCustodianBinding` (`CB-48`), never pinned to `#mls_ds`.
  - Epoch-scoped `SequencerReceiptKeyBinding` and `MemberDeviceKeyBinding` archives (`CB-44`) verify historical `I13` receipts and `[CB-27]` sender attestations offline across key rotations and sequencer migrations.
- **Partridge Cutover (`#84`):** Active backup/recovery lexicons, OAuth scopes (`REQUIRED_LABYRINTH_OAUTH_SCOPES`), and XRPC endpoints use `blue.catbird.partridge.*`, including post-OAuth stateless QR Partridge handoff (`src/client/qr_rendezvous.rs`) and dual-proof recovery (`recoveryChainProof` anchored against local pin or trusted MLS leaf).
- **Workstream C Resilience (`#85`):** Supports admin-signed `generation+1` sequencer migration and equivocation alerts (`src/client/sequencer_migration.rs`, P2-5a), archived encrypted control-seq markers + `missing_receipt_seqs` in `HistoryPage` (P2-6), NSE inline-commit deferral, 1:1 coordinator pinning, and zero-leaf reset recovery.
- **Workstream D Hardening (`#86`):** Enforces private MLS leaf extension `0xFF02` (`PARTRIDGE_EPOCH_FLOOR_EXTENSION_TYPE` / `PartridgeEpochFloorExt` in `src/client/partridge_leaf_ext.rs`) as an MLS-tree-authenticated Partridge epoch rollback floor, v6 MLS-bound `AES-256-DNDK-GCM` archive AAD (`verify_loaded_message_mls_binding`), and explicit Hard Shred (`PartridgeHardShredReport`).
- **Circle Key Recipients:** Only accounts in the owner's confirmed member list (`src/labyrinth/session/circle_roster.rs`, rules in `labyrinth`) receive a Circle key or a story. No exported function may accept a recipient list; a server's list is always `server_member_dids`, which narrows and never widens. Every wrap, story and change starts from a fresh verified read, and a failed read is an error, never an empty list.
- **Database & Concurrency Rules:** Never perform network I/O inside a SQLCipher write transaction (`I6`). Reconcile `PRAGMA data_version` inside `BEGIN IMMEDIATE` for NSE/host coordination (`I7`), checkpoint/close before suspension (`I9`), and catch panics at every UniFFI entry point (`std::panic::catch_unwind`).

## Source Map & Core Journals

Full per-file breakdown and protocol rules: [docs/ARCHITECTURE_REFERENCE.md](docs/ARCHITECTURE_REFERENCE.md).

| Module | Role |
|--------|------|
| `src/client/` | `CatbirdMlsClient` (UniFFI object): `live_plane.rs` (sends, mutations, C33 direct requests, close), `live_sync.rs` (ordered `getEntries`, `I4`/`I13` receipt checks, migration, C33 import), `native_archive.rs` & `native_archive_space.rs` (Partridge v6 MLS-bound AAD, PoP/KEM/MAC/CID Space reads, Hard Shred), `partridge_leaf_ext.rs` (`0xFF02` rollback floor), `sequencer_migration.rs` (P2-5a), `qr_rendezvous.rs` (post-OAuth QR handoff) |
| `src/labyrinth/` | 5-plane decoupled `LabyrinthSession`, `CompositeDirectory` (PDS + `#labyrinth_witness`), `#labyrinth_recovery` share custody (`RecoveryCustodianBinding`), `#atproto_spaces` shard transports (`CB-44`–`CB-48`), and `session/circle_roster.rs` |
| `src/circles/` | Encrypted Circles (`blue.catbird.circle.*`) cryptography, records, and `CircleOwnerState` integration |
| `src/push/processor.rs` | Shared-DB iOS NSE / Android FCM background push decryptor (`OpenMode::PushExtension`) |
| `src/ffi/` | `uniffi_exports.rs`, `circles_ffi.rs` (`std::panic::catch_unwind` at every UniFFI boundary) |
| `src/mls_context.rs` | `MLSContext` SQLCipher connection + OpenMLS `MlsGroup` cache, `epoch_storage.rs`, `metadata.rs` (component `0x8001`) |
| `src/orchestrator/` | Platform-agnostic `MLSOrchestrator<S,A,C,M>` traits, `constants.rs` (spec §10 SSOT), sync/recovery/ordering |
| `src/blob_crypto.rs`, `voice.rs` | AES-256-GCM attachment crypto and Opus/OGG voice DSP (`audiopus_sys`) |

- **Pre-HTTP Send, Creation & Transition Journals:** Every application send reserves `sendCounter`, advances the OpenMLS sender ratchet, and writes an immutable `pending_ops` journal in one storage transaction before HTTP (`StaleSend` re-encrypts at most once at a fresh counter; refused bytes are never resubmitted). Group creation and Commit-bearing transitions journal staged MLS batches and signed bytes before HTTP so timeouts/restarts replay or reconcile idempotently against `mls-ds`.
- **Cursor Rule:** `sync()` advances `last_seq` or acknowledges an entry only after verifying its `I13` receipt under the exact `kid` it names, original-sender attestation, and active-roster membership (own echoes recover plaintext from the `pending_ops` journal after exact ciphertext + receipt match).

## Build, Lint & Verification Commands

### Pre-commit Hooks

Install [`lefthook`](https://github.com/evilmartians/lefthook) and activate the repo hooks (`lefthook.yml`) to run merge-conflict, `cargo fmt --all -- --check`, and `cargo clippy --locked --all-targets -- -D warnings` checks locally on staged `.rs` changes:

```bash
brew install lefthook
# or: go install github.com/evilmartians/lefthook@latest

lefthook install
```

```bash
# Tier-1 build, lint, and unit/property suites
export CMAKE_POLICY_VERSION_MINIMUM=3.5
cargo fmt --all -- --check
cargo clippy --lib -- -D warnings
cargo clippy --all-targets -- -D warnings
cargo test --lib \
  --test proptest_mls_group_sqlcipher_state_machine \
  --test mutants_wire_and_circles_killers \
  --test migration_and_mixed_version_proptest \
  --test secret_hygiene_and_dudect

# Simulation, TornWriteVfs SQLCipher WAL durability, and Shuttle concurrency
cargo test --release --features sim --test client_live_chat_data_plane
cargo test --release --features sim --test two_process_data_version_and_background
cargo test --release --features sim --test push_processor_memory_and_gap
cargo test --release --features sim --test torn_write_sqlcipher_durability
cargo test --release --features shuttle --test shuttle_sync_and_circles_cas

# Quint delivery model replay & TLC exhaustive check
python3 scripts/quint-chat.py replay tests/quint/reconciled-retry.itf.json
npx --yes --package=@informalsystems/quint@0.33.1 quint verify tests/quint/chat_delivery.qnt --backend=tlc --invariant=allInvariants

# Browser WASM check (excludes SQLCipher, tokio rt-multi-thread, audiopus_sys, UniFFI)
cargo check --target wasm32-unknown-unknown --no-default-features --features labyrinth
```

### Tier-2 Deep Verification (`.github/workflows/verification-deep.yml`)

- **Kani CBMC (`0.68.0`):** `cargo kani -Z unstable-options -Z stubbing --harness-timeout 600s --lib --cbmc-args --object-bits 16` (verifies production kernels in `src/kani_proofs.rs`, including `openmls_kv` codec v2, `I13` receipts, SQLCipher 96-hex key/salt derivation, and counter overflow bounds).
- **Miri (`nightly-2026-08-21`):** `MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-symbolic-alignment-check -Zmiri-preemption-rate=0.05 -Zmiri-disable-isolation -Zmiri-many-seeds=0..16"` across `send_counter`, `circles::{keys,records,post}`, `ffi::circles_ffi`, `openmls_kv`, and `kani_proofs::tests`.
- **`cargo-fuzz` (`fuzz/`):** `circle_wire_in`, `owner_state_crdt_cbor`, `join_add_wire_canonical`, `mls_commit_welcome_0x0010` (plus `mls_message_in`, `key_package_in`, `welcome_open`, `labyrinth_frame`, `dag_cbor_canonical`).
- **`cargo-mutants` & `dudect`:** Zero missed/timeout mutants (`cargo mutants --in-place`) and constant-time Welch t-tests (`CATBIRD_RUN_DUDECT_CI=1 cargo test --release --locked --test secret_hygiene_and_dudect -- --test-threads=1`).

## FFI Regeneration

Whenever UniFFI-exported signatures or types change:
- **Apple (`CatbirdMLSCore`):** Run `CMAKE_POLICY_VERSION_MINIMUM=3.5 ./Scripts/rebuild-ffi.sh` from `CatbirdMLSCore` (inside `ctl run --slot xcode` in shared workspaces) and regenerate `DevelopmentIntegration/spaces-apple-artifact-manifest.json`.
- **Android:** Run `./build-android.sh` (see [ANDROID_BUILD_GUIDE.md](ANDROID_BUILD_GUIDE.md)).
- **Web (`catbird-mls-web`):** Re-sync contract vectors via `python3 scripts/sync-chat-artifacts.py --core-revision <sha>` and rebuild `./build.sh`.
