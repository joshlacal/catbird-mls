#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_info() {
  echo -e "${GREEN}$1${NC}"
}

log_warn() {
  echo -e "${YELLOW}$1${NC}"
}

log_error() {
  echo -e "${RED}$1${NC}" >&2
}

usage() {
  cat <<'EOF'
Build catbird-mls for Android and sync the generated UniFFI artifacts.

Usage:
  ./build-android.sh [--android-module-dir <path>] [--output-dir <path>] [--no-sync-android-module]

Options:
  --android-module-dir <path>  Sync generated Kotlin + jniLibs into this Android module.
  --output-dir <path>          Override the staging directory root (default: build/android).
  --no-sync-android-module     Build and stage artifacts without syncing them into android/Catbird/mlsffi.
  --help                       Show this help text.

By default the script auto-detects the latest Android NDK in ~/Library/Android/sdk/ndk
and, when present, syncs artifacts into ../android/Catbird/mlsffi.
EOF
}

OUTPUT_ROOT="$SCRIPT_DIR/build/android"
DEFAULT_ANDROID_MODULE_DIR="$SCRIPT_DIR/../android/Catbird/mlsffi"
ANDROID_MODULE_DIR=""
SYNC_TO_ANDROID_MODULE="auto"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --android-module-dir)
      ANDROID_MODULE_DIR="$2"
      SYNC_TO_ANDROID_MODULE="yes"
      shift 2
      ;;
    --output-dir)
      OUTPUT_ROOT="$2"
      shift 2
      ;;
    --no-sync-android-module)
      SYNC_TO_ANDROID_MODULE="no"
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      log_error "Unknown argument: $1"
      usage
      exit 1
      ;;
  esac
done

if [[ -z "$ANDROID_MODULE_DIR" && "$SYNC_TO_ANDROID_MODULE" != "no" && -d "$DEFAULT_ANDROID_MODULE_DIR" ]]; then
  ANDROID_MODULE_DIR="$DEFAULT_ANDROID_MODULE_DIR"
fi

resolve_ndk_dir() {
  local direct_candidates=(
    "${ANDROID_NDK_HOME:-}"
    "${ANDROID_NDK_ROOT:-}"
  )
  local dir_candidates=(
    "${ANDROID_HOME:-$HOME/Library/Android/sdk}/ndk"
    "${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}/ndk"
  )

  local candidate
  for candidate in "${direct_candidates[@]}"; do
    if [[ -n "$candidate" && -d "$candidate/toolchains/llvm/prebuilt" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done

  for candidate in "${dir_candidates[@]}"; do
    if [[ -d "$candidate" ]]; then
      local latest
      latest="$(find "$candidate" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
      if [[ -n "$latest" && -d "$latest/toolchains/llvm/prebuilt" ]]; then
        printf '%s\n' "$latest"
        return 0
      fi
    fi
  done

  return 1
}

ANDROID_NDK_DIR="$(resolve_ndk_dir || true)"
if [[ -z "$ANDROID_NDK_DIR" ]]; then
  log_error "Unable to locate an Android NDK installation. Install the NDK via Android Studio or set ANDROID_NDK_HOME."
  exit 1
fi

TOOLCHAIN_DIR="$(find "$ANDROID_NDK_DIR/toolchains/llvm/prebuilt" -mindepth 1 -maxdepth 1 -type d | sort | head -n 1)"
if [[ -z "$TOOLCHAIN_DIR" ]]; then
  log_error "Unable to locate the NDK LLVM toolchain under $ANDROID_NDK_DIR"
  exit 1
fi

export ANDROID_NDK_HOME="$ANDROID_NDK_DIR"
export ANDROID_NDK_ROOT="$ANDROID_NDK_DIR"
export PATH="$TOOLCHAIN_DIR/bin:$PATH"

# Cargo features of the shipped library. Labyrinth history backup and voice
# (Opus) are on by default. Set CATBIRD_MLS_FEATURES="labyrinth" to omit
# libopus, or CATBIRD_MLS_FEATURES="" to build minimal.
CATBIRD_MLS_FEATURES="${CATBIRD_MLS_FEATURES-labyrinth,voice}"
CATBIRD_MLS_ANDROID_PROFILE="${CATBIRD_MLS_ANDROID_PROFILE:-release-android}"
FEATURE_ARGS=(--no-default-features)
if [ -n "$CATBIRD_MLS_FEATURES" ]; then
    FEATURE_ARGS+=(--features "$CATBIRD_MLS_FEATURES")
fi

log_info "Building catbird-mls for Android"
log_info "Using Android NDK: $ANDROID_NDK_DIR"
log_info "Using LLVM toolchain: $TOOLCHAIN_DIR"

ANDROID_TARGETS=(
  "aarch64-linux-android"
  "armv7-linux-androideabi"
  "i686-linux-android"
  "x86_64-linux-android"
)

# Receipt: capture every locked source and pipeline input before the build;
# finish-android re-captures and refuses to stamp outputs if any changed.
BUILD_INPUTS="$OUTPUT_ROOT/build-inputs.json"
PIPELINE_INPUT_ARGS=(
  --extra-input "android-ndk/source-properties=$ANDROID_NDK_DIR/source.properties"
  --extra-input "android-ndk/clang=$TOOLCHAIN_DIR/bin/clang"
  --extra-input "android-ndk/llvm-ar=$TOOLCHAIN_DIR/bin/llvm-ar"
  --extra-input "android-ndk/llvm-strip=$TOOLCHAIN_DIR/bin/llvm-strip"
)
if [[ -n "$ANDROID_MODULE_DIR" ]]; then
  for pipeline_file in regenerate.sh emit-contract-version.sh patch_clean_chat_bindings.py; do
    PIPELINE_INPUT_ARGS+=(--extra-input "android-module/$pipeline_file=$ANDROID_MODULE_DIR/$pipeline_file")
  done
fi
python3 scripts/native-artifact-manifest.py capture --features "$CATBIRD_MLS_FEATURES" \
  "${PIPELINE_INPUT_ARGS[@]}" --output "$BUILD_INPUTS"

log_warn "Checking Rust Android targets..."
for target in "${ANDROID_TARGETS[@]}"; do
  if ! rustup target list | grep -q "$target (installed)"; then
    log_warn "Installing $target..."
    rustup target add "$target"
  else
    log_info "✓ $target installed"
  fi
done

STAGING_DIR="$OUTPUT_ROOT/mlsffi"
KOTLIN_DIR="$STAGING_DIR/src/main/kotlin"
JNI_DIR="$STAGING_DIR/src/main/jniLibs"
VERSION_SCRIPT="$OUTPUT_ROOT/uniffi-exports.map"

# N41: in a fresh worktree/checkout build/android doesn't exist yet, and
# `find` on a missing directory aborts the script under `set -e`.
mkdir -p "$OUTPUT_ROOT"

find "$OUTPUT_ROOT" -mindepth 1 -maxdepth 1 -type d \
  \( -name "kotlin" -o -name "jniLibs" -o -name "*-kotlin" \) \
  -exec rm -rf {} +
rm -rf "$STAGING_DIR"
mkdir -p "$KOTLIN_DIR" \
  "$JNI_DIR/arm64-v8a" \
  "$JNI_DIR/armeabi-v7a" \
  "$JNI_DIR/x86" \
  "$JNI_DIR/x86_64"

cat > "$VERSION_SCRIPT" <<'EOF'
{
  global:
    uniffi_*;
    ffi_catbird_mls_*;
    UNIFFI_META_*;
  local:
    *;
};
EOF

cat > "$STAGING_DIR/src/main/AndroidManifest.xml" <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
</manifest>
EOF

build_for_target() {
  local target="$1"
  local abi="$2"
  local clang_triple="$3"
  local normalized_target="${target//-/_}"
  local upper_target
  upper_target="$(printf '%s' "$normalized_target" | tr '[:lower:]' '[:upper:]')"
  local linker="$TOOLCHAIN_DIR/bin/${clang_triple}-clang"
  local cxx="$TOOLCHAIN_DIR/bin/${clang_triple}-clang++"
  local ar="$TOOLCHAIN_DIR/bin/llvm-ar"
  local ranlib="$TOOLCHAIN_DIR/bin/llvm-ranlib"
  local source_path="target/$target/$CATBIRD_MLS_ANDROID_PROFILE/libcatbird_mls.so"
  local dest_path="$JNI_DIR/$abi/libcatbird_mls.so"

  if [[ ! -x "$linker" ]]; then
    log_error "Expected linker not found: $linker"
    exit 1
  fi

  # Rust omits the C driver's default libraries. The NDK's libatomic.a may
  # be an empty compatibility script; OpenSSL needs the actual compiler runtime.
  local compiler_runtime
  compiler_runtime="$("$linker" -print-libgcc-file-name)"
  if [[ ! -f "$compiler_runtime" ]]; then
    log_error "NDK compiler runtime not found for $target: $compiler_runtime"
    exit 1
  fi
  log_warn "Building for $target ($abi)..."
  env \
    "CC_${target}=$linker" \
    "CC_${normalized_target}=$linker" \
    "CXX_${target}=$cxx" \
    "CXX_${normalized_target}=$cxx" \
    "AR_${target}=$ar" \
    "AR_${normalized_target}=$ar" \
    "RANLIB_${target}=$ranlib" \
    "RANLIB_${normalized_target}=$ranlib" \
    "CARGO_TARGET_${upper_target}_LINKER=$linker" \
    cargo rustc --lib --crate-type cdylib --profile "$CATBIRD_MLS_ANDROID_PROFILE" --target "$target" ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"} \
      -- -C "link-arg=$compiler_runtime" \
      -C link-arg=-Wl,-z,defs \
      -C link-arg=-Wl,--gc-sections \
      -C link-arg=-Wl,--exclude-libs,ALL \
      -C "link-arg=-Wl,--version-script=$VERSION_SCRIPT"

  if [[ ! -f "$source_path" ]]; then
    log_error "Expected library not found: $source_path"
    exit 1
  fi

  cp "$source_path" "$dest_path"
  "$TOOLCHAIN_DIR/bin/llvm-strip" --strip-unneeded "$dest_path"
  log_info "✓ Copied and stripped $(basename "$source_path") to $abi"
}

build_for_target "aarch64-linux-android" "arm64-v8a" "aarch64-linux-android21"
build_for_target "armv7-linux-androideabi" "armeabi-v7a" "armv7a-linux-androideabi21"
build_for_target "i686-linux-android" "x86" "i686-linux-android21"
build_for_target "x86_64-linux-android" "x86_64" "x86_64-linux-android21"

log_warn "Generating Kotlin bindings..."
# uniffi-bindgen 0.28 reads .symtab (not .dynsym), while [profile.release-android]
# sets strip = "symbols". Build the matching host cdylib (same feature set) for metadata.
case "$(uname -s)" in
  Darwin) HOST_DYLIB="target/debug/libcatbird_mls.dylib" ;;
  *)      HOST_DYLIB="target/debug/libcatbird_mls.so" ;;
esac
cargo build --lib ${FEATURE_ARGS[@]+"${FEATURE_ARGS[@]}"}
cargo run --bin uniffi-bindgen -- generate \
  --library "$HOST_DYLIB" \
  --language kotlin \
  --config uniffi.toml \
  --out-dir "$KOTLIN_DIR"

KOTLIN_BINDINGS_FILE="$KOTLIN_DIR/blue/catbird/mls/catbird_mls.kt"
if [[ ! -s "$KOTLIN_BINDINGS_FILE" ]]; then
  log_error "Expected Kotlin bindings not generated: $KOTLIN_BINDINGS_FILE"
  exit 1
fi
python3 - "$KOTLIN_BINDINGS_FILE" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
original = path.read_text()
text = original

# Why this script exists:
# uniffi generates `class Generic(val `message`: String)` + an
# `override val message` getter on the same class. That's a Kotlin name
# collision — the constructor param declares a property `message`, the
# override declares another, and Throwable already has `message`. To make
# it compile we rename the constructor property from `message` to
# `errorMessage`, then update the converter to match.
#
# This collision hits structured exceptions with a message field. We need to
# patch BOTH the class body AND the FfiConverter for each exception type.
# A pure-global replace is wrong: classes whose Generic variant has NO
# override-getter collision (hypothetical) would get renamed needlessly.
# Scoped per-exception replace is the robust path.

def rescope(text, head, tail):
    """Replace `message` → `errorMessage` inside [head..tail) only. Returns new text."""
    start = text.find(head)
    if start == -1:
        # Not all exception types may be present in every regen — silently skip.
        return text
    end = text.find(tail, start)
    if end == -1:
        raise SystemExit(f"missing tail marker after {head!r}: {tail!r}")
    block = text[start:end]
    updated = block.replace('`message`', '`errorMessage`')
    return text[:start] + updated + text[end:]

# Apply to each sealed-exception class and its converter. Order matters —
# do the class body first (bounded by companion object), then the
# FfiConverterTypeXxxError (bounded by its closing brace or the next converter).
targets = [
    # (class_head_marker, class_tail_marker, converter_head_marker, converter_tail_marker)
    (
        'sealed class OrchestratorBridgeException: kotlin.Exception() {',
        '\n\n    companion object ErrorHandler',
        'public object FfiConverterTypeOrchestratorBridgeError',
        '\npublic object ',
    ),
    (
        'sealed class MlsFfiException: kotlin.Exception() {',
        '\n\n    companion object ErrorHandler',
        'public object FfiConverterTypeMlsFfiError',
        '\n}',
    ),
    (
        'sealed class PlatformCallbackException: kotlin.Exception() {',
        '\n\n    companion object ErrorHandler',
        'public object FfiConverterTypePlatformCallbackError',
        '\n}',
    ),
    (
        'sealed class MlsCommitException: kotlin.Exception() {',
        '\n\n    companion object ErrorHandler',
        'public object FfiConverterTypeMLSCommitError',
        '\npublic object ',
    ),
    (
        'sealed class CleanChatTransportFfiException: kotlin.Exception() {',
        '\n\n    companion object ErrorHandler',
        'public object FfiConverterTypeCleanChatTransportFfiError',
        '\npublic object ',
    ),
]

for class_head, class_tail, conv_head, conv_tail in targets:
    text = rescope(text, class_head, class_tail)
    text = rescope(text, conv_head, conv_tail)

if text != original:
    path.write_text(text)
PY
log_info "✓ Kotlin bindings generated under $KOTLIN_DIR"
log_info "✓ Patched exception message field names for Kotlin compatibility"
python3 scripts/native-artifact-manifest.py finish-android \
  --inputs "$BUILD_INPUTS" --root "$STAGING_DIR" --abis arm64-v8a armeabi-v7a x86 x86_64 \
  "${PIPELINE_INPUT_ARGS[@]}" --output "$STAGING_DIR/native-build-manifest.json"

if [[ "$SYNC_TO_ANDROID_MODULE" == "yes" || ( "$SYNC_TO_ANDROID_MODULE" == "auto" && -n "$ANDROID_MODULE_DIR" ) ]]; then
  if [[ -z "$ANDROID_MODULE_DIR" ]]; then
    log_error "Sync requested, but no Android module directory was provided."
    exit 1
  fi

  mkdir -p "$ANDROID_MODULE_DIR/src/main/kotlin" "$ANDROID_MODULE_DIR/src/main/jniLibs"
  rsync -a --delete "$KOTLIN_DIR/" "$ANDROID_MODULE_DIR/src/main/kotlin/"
  rsync -a --delete "$JNI_DIR/" "$ANDROID_MODULE_DIR/src/main/jniLibs/"
  cp "$STAGING_DIR/native-build-manifest.json" "$ANDROID_MODULE_DIR/native-build-manifest.json"
  log_info "✓ Synced generated artifacts into $ANDROID_MODULE_DIR"
else
  log_warn "Skipped syncing into android/Catbird/mlsffi"
fi

cat <<EOF

═══════════════════════════════════════════════════════════
✓ Android MLS artifacts are ready
═══════════════════════════════════════════════════════════
Staged artifacts: $STAGING_DIR
Kotlin package:   blue.catbird.mls
Native library:   libcatbird_mls.so
EOF

if [[ -n "$ANDROID_MODULE_DIR" && "$SYNC_TO_ANDROID_MODULE" != "no" ]]; then
  cat <<EOF
Synced module:    $ANDROID_MODULE_DIR
EOF
fi
