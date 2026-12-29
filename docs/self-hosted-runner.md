# Self-Hosted CI Runner

Heavy Rust compilation, test, verification, and Apple FFI build jobs in this repository run on a self-hosted GitHub Actions runner instead of GitHub-hosted cloud runners.

## Expected Runner Label

- **Label:** `self-hosted` (the default label applied automatically when registering a GitHub Actions runner).
- **Workflows using `self-hosted`:**
  - `.github/workflows/ci.yml` (`fmt-clippy`, `unit-and-core-tests`, `integration-tests`, `sim-and-shuttle`, `rust`, `mutants-pr-diff`)
  - `.github/workflows/verification-deep.yml` (manual `workflow_dispatch`; daily `schedule` is disabled)
  - `.github/workflows/apple-ffi-verify.yml` (manual `workflow_dispatch`)
- **Workflows remaining on GitHub-hosted runners:**
  - `workflow-lint.yml`, `security-audit.yml`, `docs-pages.yml`, `archive-policy.yml`, `sibling-repin.yml`, `claude-code-review.yml`, and `claude.yml`.

## Required Local Tools

Install these tools on the machine hosting the runner:

- **Rust toolchain (`rustup`)**: Workflows run `rustup install` using `rust-toolchain.toml` (plus `wasm32-unknown-unknown` for `fmt-clippy`).
- **`cargo-nextest`**: Required for unit, core, integration, `sim`, and `shuttle` test suites (also installable via `taiki-e/install-action` on `PATH`).
- **Native build dependencies**: `cmake`, `pkg-config`, OpenSSL headers (`libssl-dev` on Debian/Ubuntu or `openssl` via Homebrew on macOS), and `python3`.
- **Optional (for `apple-ffi-verify.yml` and macOS deep verification)**: macOS with Xcode / `swiftc`, Homebrew `llvm` (`/opt/homebrew/opt/llvm/bin`), and `leaks`.
- **Optional (for `verification-deep.yml` / `mutants-pr-diff`)**: `cargo-mutants`, `kani-verifier`, `cargo-fuzz`, and nightly Rust with `miri`/`rust-src`.

## Local Machine Protections

- System package installation steps (`sudo apt-get`, `brew install`) are gated behind `if: runner.environment == 'github-hosted'` so CI never modifies system packages on your machine.
- `Swatinem/rust-cache` is gated behind `if: runner.environment == 'github-hosted'`, keeping your local `~/.cargo` cache untouched and fast.
- Scheduled runs on `verification-deep.yml` are disabled; trigger deep verification manually with `workflow_dispatch` when desired.

## Registering the Runner

1. Open **Settings → Actions → Runners → New self-hosted runner** in `joshlacal/catbird-mls`.
2. Download and unpack the GitHub Actions runner package for your OS/architecture.
3. Configure the runner (the `self-hosted` label is added automatically):
   ```bash
   ./config.sh --url https://github.com/joshlacal/catbird-mls --token <REGISTRATION_TOKEN>
   ```
4. Start the runner interactively or install it as a background service:
   ```bash
   ./run.sh
   # Or as a service:
   ./svc.sh install && ./svc.sh start
   ```
