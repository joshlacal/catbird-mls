#!/usr/bin/env bash
# Check out pinned sibling repositories listed in .github/sibling-pins.json.
#
# Usage:
#   ./.github/scripts/checkout-siblings.sh [--dest DIR] <repo> [<repo> ...]
#   ./.github/scripts/checkout-siblings.sh [--dest DIR] --all
#
# Defaults:
#   --dest defaults to the parent directory of this repository (<repo-root>/..),
#   so siblings are placed adjacent to this repository whether checked out at "."
#   or at "<this-repo>/". Existing destination paths are never overwritten or
#   deleted; pass --dest <fresh-dir> to check out into a clean workspace.
#
# Environment:
#   SIBLING_GIT_BASE_URL  Base Git URL (default: https://github.com/joshlacal)
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
manifest="${root}/.github/sibling-pins.json"
dest="${root}/.."
base_url="${SIBLING_GIT_BASE_URL:-https://github.com/joshlacal}"
checkout_all=false
repos=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest)
      if [[ $# -lt 2 ]]; then
        echo "error: --dest requires an argument" >&2
        exit 2
      fi
      dest="$2"
      shift 2
      ;;
    --all)
      checkout_all=true
      shift
      ;;
    --)
      shift
      repos+=("$@")
      break
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
    *)
      repos+=("$1")
      shift
      ;;
  esac
done

if [[ ! -f "${manifest}" ]]; then
  echo "error: sibling pin manifest not found: ${manifest}" >&2
  exit 1
fi

if [[ "${checkout_all}" == "true" ]]; then
  if [[ ${#repos[@]} -gt 0 ]]; then
    echo "error: --all cannot be combined with explicit repository names" >&2
    exit 2
  fi
  if ! manifest_repos=$(python3 - "${manifest}" <<'PY'
import json, re, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
if not isinstance(data, dict) or not data:
    sys.exit("sibling-pins.json must be a non-empty JSON object")
keys = []
for key in sorted(data):
    if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", key):
        sys.exit(f"error: invalid sibling repository name: {key!r}")
    sha = data[key]
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        sys.exit(f"error: invalid 40-char lowercase hex SHA for '{key}': {sha!r}")
    keys.append(key)
for key in keys:
    print(key)
PY
  ); then
    exit 1
  fi
  while IFS= read -r repo; do
    [[ -n "${repo}" ]] && repos+=("${repo}")
  done <<< "${manifest_repos}"
fi

if [[ ${#repos[@]} -eq 0 ]]; then
  echo "usage: $0 [--dest DIR] [--all | <repo> ...]" >&2
  exit 2
fi

resolved_revs=()
for repo in "${repos[@]}"; do
  if [[ ! "${repo}" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "error: invalid sibling repository name: ${repo}" >&2
    exit 1
  fi
  rev=$(python3 - "${manifest}" "${repo}" <<'PY'
import json, re, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
repo = sys.argv[2]
if repo not in data:
    sys.exit(f"error: sibling '{repo}' is not pinned in {sys.argv[1]}")
sha = data[repo]
if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
    sys.exit(f"error: invalid 40-char lowercase hex SHA for '{repo}': {sha!r}")
print(sha)
PY
  )
  target="${dest}/${repo}"
  if [[ -e "${target}" || -L "${target}" ]]; then
    echo "error: destination already exists: ${target}; refusing to overwrite or delete existing sibling (pass --dest <fresh-dir> to use a separate workspace)" >&2
    exit 1
  fi
  resolved_revs+=("${rev}")
done

mkdir -p "${dest}"

for i in "${!repos[@]}"; do
  repo="${repos[$i]}"
  rev="${resolved_revs[$i]}"
  target="${dest}/${repo}"
  if [[ -e "${target}" || -L "${target}" ]]; then
    echo "error: destination already exists: ${target}; refusing to overwrite or delete existing sibling" >&2
    exit 1
  fi
  git init -q "${target}"
  git -C "${target}" fetch -q --depth 1 "${base_url}/${repo}.git" "${rev}"
  git -C "${target}" checkout -q --detach FETCH_HEAD
  echo "Checked out ${repo} @ ${rev:0:12} into ${target}"
done
