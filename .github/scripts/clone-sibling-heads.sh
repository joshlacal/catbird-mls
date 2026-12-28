#!/usr/bin/env bash
# Clone every sibling repository pinned in .github/sibling-pins.json at its
# current `main` HEAD, next to this checkout (or into --dest DIR), and publish
# a drift summary table. Existing destination paths are never overwritten or
# deleted; pass --dest <fresh-dir> to clone into a clean workspace.
#
# Usage:
#   ./.github/scripts/clone-sibling-heads.sh [--dest DIR] [--write-heads FILE] [--github-output FILE]
#
# Environment:
#   SIBLING_GIT_BASE_URL  Base Git URL (default: https://github.com/joshlacal)
#   GITHUB_STEP_SUMMARY   Markdown summary destination (default: /dev/stdout)
#   GITHUB_OUTPUT         Optional GitHub Actions step output file
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
manifest="${root}/.github/sibling-pins.json"
dest="${root}/.."
base_url="${SIBLING_GIT_BASE_URL:-https://github.com/joshlacal}"
summary="${GITHUB_STEP_SUMMARY:-/dev/stdout}"
github_output="${GITHUB_OUTPUT:-}"
write_heads=""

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
    --write-heads)
      if [[ $# -lt 2 ]]; then
        echo "error: --write-heads requires an argument" >&2
        exit 2
      fi
      write_heads="$2"
      shift 2
      ;;
    --github-output)
      if [[ $# -lt 2 ]]; then
        echo "error: --github-output requires an argument" >&2
        exit 2
      fi
      github_output="$2"
      shift 2
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "${manifest}" ]]; then
  echo "error: sibling pin manifest not found: ${manifest}" >&2
  exit 1
fi

if ! manifest_entries=$(python3 - "${manifest}" <<'PY'
import json, re, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
if not isinstance(data, dict) or not data:
    sys.exit("sibling-pins.json must be a non-empty JSON object")
entries = []
for repo in sorted(data):
    if not isinstance(repo, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", repo):
        sys.exit(f"invalid sibling repository name: {repo!r}")
    sha = data[repo]
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        sys.exit(f"invalid SHA for {repo!r}: {sha!r}")
    entries.append(f"{repo}\t{sha}")
for entry in entries:
    print(entry)
PY
); then
  exit 1
fi

pin_entries=()
while IFS= read -r entry; do
  [[ -n "${entry}" ]] && pin_entries+=("${entry}")
done <<< "${manifest_entries}"

if [[ ${#pin_entries[@]} -eq 0 ]]; then
  echo "error: no sibling pins found in ${manifest}" >&2
  exit 1
fi

for entry in "${pin_entries[@]}"; do
  IFS=$'\t' read -r repo _ <<<"${entry}"
  target="${dest}/${repo}"
  if [[ -e "${target}" || -L "${target}" ]]; then
    echo "error: destination already exists: ${target}; refusing to overwrite or delete existing sibling (pass --dest <fresh-dir> to use a separate workspace)" >&2
    exit 1
  fi
done

mkdir -p "${dest}"

{
  echo "### Sibling pins compared with main"
  echo
  echo "| Repository | Pinned in .github/sibling-pins.json | main today | Commits behind main |"
  echo "|---|---|---|---|"
} >>"${summary}"

tmp_pairs=$(mktemp)
trap 'rm -f "${tmp_pairs}"' EXIT

drift="false"

for entry in "${pin_entries[@]}"; do
  IFS=$'\t' read -r repo pinned <<<"${entry}"
  target="${dest}/${repo}"
  git clone --quiet --filter=blob:none "${base_url}/${repo}.git" "${target}"
  head=$(git -C "${target}" rev-parse refs/remotes/origin/main)
  git -C "${target}" checkout --quiet --detach "${head}"

  if [[ "${pinned}" == "${head}" ]]; then
    behind="0"
  elif git -C "${target}" merge-base --is-ancestor "${pinned}" "${head}" 2>/dev/null; then
    behind=$(git -C "${target}" rev-list --count "${pinned}..${head}")
    drift="true"
  else
    behind="diverged"
    drift="true"
  fi

  printf '| %s | `%s` | `%s` | %s |\n' "${repo}" "${pinned:0:12}" "${head:0:12}" "${behind}" >>"${summary}"
  printf '%s\t%s\n' "${repo}" "${head}" >>"${tmp_pairs}"
done

heads_json=$(python3 - "${tmp_pairs}" "${write_heads}" <<'PY'
import json, sys
heads = {}
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.rstrip("\n")
        if not line:
            continue
        repo, sha = line.split("\t", 1)
        heads[repo] = sha
if sys.argv[2]:
    with open(sys.argv[2], "w", encoding="utf-8") as out:
        json.dump(heads, out, indent=2, sort_keys=True)
        out.write("\n")
print(json.dumps(heads, sort_keys=True, separators=(",", ":")))
PY
)

if [[ -n "${github_output}" ]]; then
  {
    echo "drift=${drift}"
    echo "heads_json=${heads_json}"
  } >>"${github_output}"
fi
