# catbird-mls integration tests

Integration targets for `catbird-mls`. Run them from the repository root.

The crate pins OpenMLS `=0.10.0-rc.1` (rev `8724162888dc9d9d71d84e997286cadfb1084d83`, suite `0x0010` `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`). It also depends on the sibling `labyrinth` crate through the default `labyrinth` feature, so the toolchain must build edition-2024 crates (Rust 1.85 or later).

## Client and archive contract targets

The archive contract these targets pin is described in `CLAUDE.md`, under "Native archive contract". The commands below match the ones the Task 4 report used. Nothing was run for this README update.

| Target | Covers | Command |
|---|---|---|
| `client_live_chat_data_plane` | Live sends, ordered sync, `I4`/`I13` verification, C33, and the C33 creation and acceptance retry journals (`Retry-After`, exact replay) | `cargo test --features sim --test client_live_chat_data_plane` |
| `two_process_data_version_and_background` | App and NSE on one database: `PRAGMA data_version` reconciliation (`I7`) and backgrounding (`I9`) | `cargo test --features sim --test two_process_data_version_and_background` |
| `determinism_seams_test` | Deterministic clock and entropy seams | `cargo test --features sim --test determinism_seams_test` |
| `client_labyrinth_fault_lines` | The **test-only** offline Space archive harness (`open_offline_archive_for_test`), not the production archive | `cargo test --features sim --test client_labyrinth_fault_lines` |
| `push_processor_memory_and_gap` | The NSE/FCM push processor | `cargo test --features sim --test push_processor_memory_and_gap` |

`client_labyrinth_fault_lines` and `push_processor_memory_and_gap` declare `required-features = ["sim"]` in `Cargo.toml`.

## Quint delivery and retry stress tests

The [delivery model](quint/chat_delivery.qnt) describes what two members of an established group should see when sends, lost replies, restarts and syncs interleave. A service can accept a message even if its reply never reaches the sender. Retrying its ID must still yield one sequenced message, and a confirmed transcript must survive reopening the database. These properties come from the SDK's send-order and cursor contracts in [CLAUDE.md](../CLAUDE.md).

The replay driver calls the public native client against the in-process delivery-service fixture. Each client uses OpenMLS and its own SQLCipher store. After each action the driver checks the service log and both local transcripts, including the IDs, senders, order and plaintext. A final sync must deliver the full transcript to both clients and clear the send journals. The schedules cover one established conversation, two members and up to twelve messages. They simulate losing a service reply and reopening a client between calls. OS power loss, production networking and concurrent threads have separate failure modes.

From a checkout with the SDK's usual sibling dependencies, Python 3, Cargo and npm, run a short campaign or replay an individual failure. The campaign command uses pinned Quint 0.33.1 via `npx`, saves every schedule in Informal Trace Format (ITF), and prints the run directory before starting. Supply a new directory for each run. A replay of a saved file needs only Python and the Rust toolchain.

```sh
python3 scripts/quint-chat.py run --seed 0x20261210 --traces 8 --steps 20 --out /tmp/mls-chat-smoke
python3 scripts/quint-chat.py replay /tmp/mls-chat-smoke/schedule-1.itf.json
python3 scripts/quint-chat.py replay tests/quint/reconciled-retry.itf.json
```

Increase `--traces` for a longer campaign and omit `--seed` to explore a new schedule set. Use `--generate-only` to produce schedules for another machine. The runner records the seed, Quint version, backend and generated action counts in `campaign.json`. It also replays four fixed scenarios, so every campaign exercises lost replies followed by retry both before and after the sender has synchronized. Two checked-in traces also run in the ordinary `client_live_chat_data_plane` target. On this development machine the runner acquires a Cargo slot through `ctl`.

To check every reachable state of the bounded model, run Quint's TLC backend with Java installed. The finite model has 23,556 distinct reachable states with the current bounds. The native SDK replay samples concrete executions separately.

```sh
npx --yes --package=@informalsystems/quint@0.33.1 quint verify tests/quint/chat_delivery.qnt --backend=tlc --invariant=allInvariants
```

For agent-authored tests, derive a new property from the client contract, add a model scenario that reaches it, and compare the real client state after the relevant action. Keep the failing ITF file and identify the first divergent action before changing the code. Include a deliberately wrong outcome that the assertion must detect. Here the model checks a service that accepts a retry twice, and the Rust test checks that an inflated accepted count fails at the sequencer assertion. These choices follow the 2026 work on deriving properties from requirements and testing their strength with incorrect implementations. [Spec-Driven PBT](https://arxiv.org/abs/2611.15920v2) · [PROBE, ACL Findings 2026](https://aclanthology.org/2026.findings-acl.683/) · [Quint model-based testing](https://quint.sh/docs/model-based-testing)

The production archive's verified restore, witness copies, account-deletion hiding and Space read checks are covered by in-crate unit tests:

```bash
cargo test --lib native_restore_tests
cargo test --lib native_archive_space_auth
```

## Historical OpenMLS diagnostics

`two_user_messaging_test.rs`, `persistence_repro.rs` and `member_removal_test.rs` date from the OpenMLS 0.7.1 era, when they isolated a `SecretReuseError`. They use `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` with `OpenMlsRustCrypto` in-memory storage, not the production X-Wing suite. Their earlier "all tests pass on OpenMLS 0.7.1" results were not re-run against the current pin.

```bash
cargo test --test two_user_messaging_test -- --nocapture
cargo test --test persistence_repro -- --nocapture
cargo test --test member_removal_test -- --nocapture
```

## Debugging

- Tests use `env_logger`, so `RUST_LOG=debug cargo test --test <target> -- --nocapture` prints detailed logs.
- Add `-- --test-threads=1` for deterministic output ordering.
- `cargo test --release` keeps the post-quantum key-package and SQLCipher-heavy targets fast.
