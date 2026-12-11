# Building

## Prerequisites

- **Rust.** The Apple release workflow pins Rust 1.97.1. The documentation workflows use stable Rust.
- **Sibling checkouts.** Cargo resolves crates from four sibling repositories. Keep the directory names shown here.

  ```text
  workspace/
  ├── Petrel/            # rust/petrel, petrel-api and petrel-core
  ├── PetrelCatbird/     # rust/petrel-catbird
  ├── catbird-atproto/   # atproto-spaces
  ├── labyrinth/         # also provides labyrinth-protocol
  └── catbird-mls/
  ```

  For an Apple release, use the Rust source revisions recorded in CatbirdMLSCore’s `Scripts/ffi-release-inputs.json`, including the `Petrel-rust` and `PetrelCatbird-rust` entries. Labyrinth is an optional dependency, but Cargo resolves its path even when the feature is off, so it must be present.
- **Git dependencies.** Cargo fetches the OpenMLS fork pinned by revision in `Cargo.toml`. If Cargo's built-in git client stalls, set `CARGO_NET_GIT_FETCH_WITH_CLI=true`.
- **C toolchain and CMake.** SQLCipher is compiled from source (`rusqlite` with `bundled-sqlcipher`; Android uses its vendored OpenSSL), and libopus is built statically through CMake for voice messages. `.cargo/config.toml` sets `CMAKE_POLICY_VERSION_MINIMUM=3.5` for it. On Linux you also need OpenSSL headers and `pkg-config`.

## Host build and tests

```bash
cargo build
cargo test --release            # release keeps the post-quantum and SQLCipher tests fast
cargo fmt --check
cargo clippy --all-targets
```

Enable deterministic simulation to exercise the live chat test harness.

```bash
cargo test --release --features sim --test client_live_chat_data_plane
```

The test inventory in `tests/README.md` lists the current client targets. Older tests marked with `required-features = ["legacy-orchestrator"]` in the manifest exercise the previous client.

## Feature flags

| Feature | Effect |
|---|---|
| `labyrinth` (default) | History backup, circles and their FFI methods. The apps always build with it. |
| `browser` | Same as `labyrinth`; for the web build. |
| `legacy-orchestrator` | Compiles the previous client (`orchestrator`, `engine`). Not used by the apps. |
| `fork-resolution` | Legacy fork recovery by re-adding. |
| `echo-bot` | The `echo-bot` test binary (implies `legacy-orchestrator`). |
| `test-utils`, `e2e-aad` | Test harnesses. Never shipped. |
| `sim`, `plant_*` | Deterministic simulation and planted-bug tests. Never shipped. |

Avoid `--all-features` outside CI lint jobs: it turns on the simulation and planted-bug features.

## Apple: XCFramework

`create-xcframework.sh` is the build the releases use. It requires macOS with Xcode.

```bash
CMAKE_POLICY_VERSION_MINIMUM=3.5 ./create-xcframework.sh
```

It builds seven targets (iOS device, iOS simulator on Apple silicon and Intel, Mac Catalyst on both, macOS on both) with `--locked --release`, generates the Swift bindings with UniFFI, and packages four slices into `CatbirdMLSFFI.xcframework`: iOS, iOS simulator, Mac Catalyst and macOS. Deployment targets are iOS 18 and macOS 15. Features come from `CATBIRD_MLS_FEATURES` (default `labyrinth`). The Swift bindings are `CatbirdMLS.swift`, `CatbirdMLSFFI.h` and its module map.

To ship it, see [The Swift package](swift-package.md).

## Android

```bash
export ANDROID_NDK_HOME=/path/to/ndk
./build-android.sh
```

It builds `arm64-v8a`, `armeabi-v7a`, `x86` and `x86_64` (API 21 linkers, 16 KiB page alignment), generates Kotlin bindings (package `blue.catbird.mls`), and writes an `mlsffi` Android module to `build/android/`, synced by default into `../android/Catbird/mlsffi`. Without `ANDROID_NDK_HOME` or `ANDROID_NDK_ROOT` it looks under the macOS default SDK path. `ANDROID_BUILD_GUIDE.md` has details.

## Web

```bash
cargo build --target wasm32-unknown-unknown --features browser
```

The FFI layer, the voice codec and the legacy engine are left out on `wasm32`. The JavaScript-facing wrapper, `WasmMlsClient`, lives in the separate `catbird-mls-web` repository, which also supplies the SQLite driver.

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
