# Self-Hosted CI Runners (Optional Opt-In)

All default CI, scheduled verification, and Apple FFI runs continue to use GitHub-hosted platform runners (`ubuntu-24.04` for Linux jobs and `macos-15` for macOS/Xcode jobs). Ordinary contributors and PRs do **not** need a self-hosted runner.

When you want to run heavy compilation, tests, or verification locally, you must satisfy **all** of the following explicit opt-in guards (otherwise every job stays on its GitHub-hosted platform default):

1. Repository variable `ENABLE_SELF_HOSTED_RUNNERS` is explicitly set to `true` (`vars.ENABLE_SELF_HOSTED_RUNNERS == 'true'`).
2. The workflow is triggered manually via `workflow_dispatch` on `joshlacal/catbird-mls` targeting `refs/heads/main` (`github.ref == 'refs/heads/main'`).
3. The platform-specific boolean input (`use_self_hosted_linux` or `use_self_hosted_macos`, both defaulted to `false`) is explicitly set to `true` for that dispatch.

## Platform-Qualified Opt-In Matrix

| Workflow | Default Runner(s) | `workflow_dispatch` Opt-In Input | Self-Hosted Runner Labels | Jobs Affected |
| --- | --- | --- | --- | --- |
| `.github/workflows/ci.yml` | `ubuntu-24.04` | `use_self_hosted_linux` (`false`) | `["self-hosted", "linux"]` | `fmt-clippy`, `unit-and-core-tests`, `integration-tests`, `sim-and-shuttle` (`changes` and `rust` always stay on `ubuntu-24.04`) |
| `.github/workflows/verification-deep.yml` | `ubuntu-24.04` / `macos-15` (including daily `schedule`) | `use_self_hosted_linux` (`false`) | `["self-hosted", "linux"]` | `kani`, `miri`, `mutants`, `fuzz`, `proptest-deep` |
| `.github/workflows/verification-deep.yml` | `macos-15` (including daily `schedule`) | `use_self_hosted_macos` (`false`) | `["self-hosted", "macOS", "ARM64"]` | `sanitizers-and-dudect-macos` |
| `.github/workflows/apple-ffi-verify.yml` | `macos-15` | `use_self_hosted_macos` (`false`) | `["self-hosted", "macOS"]` | `build-and-verify-apple` |

- `push`, `pull_request`, `schedule`, non-`main` refs, forks, and default `workflow_dispatch` runs (or any dispatch when `vars.ENABLE_SELF_HOSTED_RUNNERS` is unset or not `'true'`) always use GitHub-hosted runners (`ubuntu-24.04` / `macos-15`).
- The labels `self-hosted`, `linux`, `macOS`, and `ARM64` are standard built-in labels automatically applied by the GitHub Actions runner for its host OS and architecture; no custom runner labels are required, and self-hosted execution remains disabled until a maintainer explicitly sets `vars.ENABLE_SELF_HOSTED_RUNNERS=true`.
- Other workflows (`workflow-lint.yml`, `security-audit.yml`, `mutants-pr-diff.yml`, `docs-pages.yml`, `sibling-repin.yml`, `claude-code-review.yml`, and `claude.yml`) remain strictly on GitHub-hosted runners.

## Required Local Tools

Install the prerequisites matching the platform runner you opt into:

### Linux Runner (`["self-hosted", "linux"]`)
- **Rust toolchain (`rustup`)**: Workflows run `rustup install` using `rust-toolchain.toml` (plus `wasm32-unknown-unknown` for `fmt-clippy`).
- **Native build dependencies**: `cmake`, `pkg-config`, OpenSSL headers (`libssl-dev`), and `python3`.
- **Verification tools (for `verification-deep.yml`)**: nightly Rust with `miri`/`rust-src`, `kani-verifier`, `cargo-fuzz`, and `cargo-mutants` (some installed via `taiki-e/install-action` or `cargo install`).

### macOS Runner (`["self-hosted", "macOS"]` / `["self-hosted", "macOS", "ARM64"]`)
- **Xcode & Swift**: Full Xcode toolchain (`xcodebuild`, `swiftc`, `ditto`, `shasum`, and `leaks`).
- **Rust toolchain (`rustup`)**: Workflows run `rustup install` using `rust-toolchain.toml` (and Apple cross-compilation targets for `create-xcframework.sh`).
- **Homebrew LLVM (for `sanitizers-and-dudect-macos` on Apple Silicon)**: `brew install llvm` at `/opt/homebrew/opt/llvm/bin`, plus `cmake`, `pkg-config`, and `python3`.

## Local Machine Protections

- System package installation steps (`sudo apt-get` in `setup-build-env` and `verification-deep.yml`, and `brew install llvm` in `sanitizers-and-dudect-macos`) are gated behind `if: runner.environment == 'github-hosted'` so opt-in self-hosted runs never mutate system packages.
- `Swatinem/rust-cache` is gated behind `if: runner.environment == 'github-hosted'`, keeping local `~/.cargo` caches intact.
