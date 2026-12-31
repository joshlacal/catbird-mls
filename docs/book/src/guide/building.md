# Building

## Prerequisites

- **Rust.** Rust `1.88` or newer is required (`labyrinth` workspace crates use `edition = "2024"`). The Apple release workflow pins Rust 1.97.1. The documentation workflows use stable Rust.
- **Sibling checkouts.** Cargo resolves crates from four sibling repositories (`jacquard` is fully retired in favor of Petrel Rust). Keep the directory names shown here.

  ```text
  workspace/
  ├── Petrel/            # rust/petrel, petrel-api and petrel-core
  ├── PetrelCatbird/     # rust/petrel-catbird
  ├── catbird-atproto/   # atproto-spaces (and atproto-spacesd)
  ├── labyrinth/         # labyrinth, labyrinth-protocol, labyrinth-witness, labyrinth-recovery
  └── catbird-mls/
  ```

  For an Apple release, use the Rust source revisions recorded in CatbirdMLSCore’s `Scripts/ffi-release-inputs.json`, including the `Petrel-rust` and `PetrelCatbird-rust` entries. `labyrinth` is an optional dependency (`default = ["labyrinth"]`), while `labyrinth-protocol` is always resolved from `../labyrinth/labyrinth-protocol`.
- **Git dependencies.** Cargo fetches the OpenMLS `0.10.0-rc.1` fork (`0x0010` `MLKEM768X25519`) pinned by revision in `Cargo.toml`. If Cargo's built-in git client stalls, set `CARGO_NET_GIT_FETCH_WITH_CLI=true`.
- **C toolchain and CMake.** SQLCipher is compiled from source (`rusqlite` with `bundled-sqlcipher`; Android uses `bundled-sqlcipher-vendored-openssl`), and `libopus` (`audiopus_sys`) is built statically through CMake for voice messages on non-WASM targets. `.cargo/config.toml` sets `CMAKE_POLICY_VERSION_MINIMUM=3.5` for CMake 4.x compatibility; pass `CMAKE_POLICY_VERSION_MINIMUM=3.5` explicitly in scripts or subshells that bypass `.cargo/config.toml`. On Linux you also need OpenSSL headers and `pkg-config`.

## Host build and tests

```bash
export CMAKE_POLICY_VERSION_MINIMUM=3.5
cargo build
cargo test --release            # release keeps the post-quantum and SQLCipher tests fast
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

Enable deterministic simulation (`sim`) or Shuttle concurrency schedule exploration (`shuttle`) for adversarial targets:

```bash
cargo test --release --features sim --test client_live_chat_data_plane
cargo test --release --features sim --test torn_write_sqlcipher_durability
cargo test --release --features shuttle --test shuttle_sync_and_circles_cas
```

`.github/workflows/verification-deep.yml` runs Tier-2 verification: Kani CBMC `0.68.0` library proofs (`src/kani_proofs.rs`), Miri strict-provenance checks, `cargo-mutants` (0 survivors), `cargo-fuzz` (`0x0010` & CRDT targets), `PROPTEST_CASES=2000` state-machine/migration runs, ASan/UBSan + `leaks`, and release `dudect` Welch t-tests. The test inventory in `tests/README.md` lists all integration targets; older tests marked with `required-features = ["legacy-orchestrator"]` exercise the previous client.

## Feature flags

| Feature | Effect |
|---|---|
| `labyrinth` (default) | History backup (`blue.catbird.partridge.*`), Circles crypto, and their FFI methods. Production apps always build with it. |
| `browser` | Enables `labyrinth` for the `wasm32` web build. |
| `legacy-orchestrator` | Deprecated. Compiles the previous client (`orchestrator`, `engine`) and its tests; retained until downstream consumers (`BIRDaemon`, `mls-ds` #198) migrate off it. Not used by production apps. |
| `fork-resolution` | Legacy fork recovery by re-adding. |
| `test-utils`, `e2e-aad` | Test harnesses and `pq_0x0010` vector generators. Never shipped. |
| `fixture-public-reads` | Routes `get_public` / `request_public` (including the Spaces capability probe) through `PlatformTransport::execute_http` and permits plaintext loopback endpoints for host-language FFI test suites. Never shipped. |
| `sim`, `plant_*` | Deterministic simulation, `TornWriteVfs` WAL fault injection, and planted-bug tests. Never shipped. |
| `shuttle` | Deterministic concurrency schedule exploration via Shuttle (`0.8.1`). Never shipped. |

Avoid `--all-features` outside CI lint jobs: it turns on the simulation, Shuttle, and planted-bug features.

## Apple: XCFramework

`create-xcframework.sh` is the build the releases use. It requires macOS with Xcode.

```bash
CMAKE_POLICY_VERSION_MINIMUM=3.5 ./create-xcframework.sh
```

It builds seven targets (iOS device, iOS simulator on Apple silicon and Intel, Mac Catalyst on both, macOS on both) with `--locked --release`, generates the Swift bindings with UniFFI, and packages four slices into `CatbirdMLSFFI.xcframework`: iOS, iOS simulator, Mac Catalyst and macOS. Deployment targets are iOS 18 and macOS 15. Features come from `CATBIRD_MLS_FEATURES` (default `labyrinth`). The Swift bindings are `CatbirdMLS.swift`, `CatbirdMLSFFI.h` and its module map.

To ship or test locally in `CatbirdMLSCore`, see [The Swift package](swift-package.md).

## Android

```bash
export ANDROID_NDK_HOME=/path/to/ndk
CMAKE_POLICY_VERSION_MINIMUM=3.5 ./build-android.sh
```

It builds `arm64-v8a`, `armeabi-v7a`, `x86` and `x86_64` (API 21 linkers, 16 KiB page alignment), generates Kotlin bindings (package `blue.catbird.mls`), and writes an `mlsffi` Android module to `build/android/`, synced by default into `../android/Catbird/mlsffi`. Without `ANDROID_NDK_HOME` or `ANDROID_NDK_ROOT` it looks under the macOS default SDK path. `ANDROID_BUILD_GUIDE.md` has details.

## Web

```bash
cargo build --target wasm32-unknown-unknown --no-default-features --features browser
```

The FFI layer, SQLCipher, the voice codec (`audiopus_sys`) and the legacy engine are left out on `wasm32`. The JavaScript-facing wrapper, `WasmMlsClient`, lives in the separate `catbird-mls-web` repository, which supplies the encrypted OPFS SQLite VFS driver.

## API documentation

```bash
cargo doc --no-deps --open
```

The published copy is under [API reference](../reference/api.md).

## This book

```bash
cargo install mdbook --version 0.4.52 --locked
mdbook serve docs/book
```
