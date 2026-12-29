#!/usr/bin/env python3
"""Idempotent GitHub Rulesets sync and drift-detection CLI.

Reads a committed repository ruleset JSON file (default:
`.github/rulesets/main-protection.json`) and synchronizes it with GitHub via
the Repository Rulesets REST API:

  - `--check`: Read-only drift audit. Exits 0 if the live ruleset matches the
    committed JSON, or exits 1 with a unified diff (or missing-ruleset error).
  - Default (apply): Creates the ruleset with `POST` if absent, updates it with
    `PUT` if drifted, or exits 0 with no write if already in sync.
  - `--remove-legacy-branch-protection`: After verifying the target ruleset is
    active on GitHub, removes legacy branch protection on `main` via
    `DELETE /repos/{owner}/{repo}/branches/main/protection` (treating HTTP 404
    as already removed).

Authentication:
  Reads a bearer token from `RULESET_SYNC_TOKEN`, `GITHUB_TOKEN`, or `--token`.
  Note that GitHub's default `GITHUB_TOKEN` cannot create or edit repository
  rulesets; apply mode requires a GitHub App installation token or fine-grained
  PAT with `Administration: Read and write` permission.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
from pathlib import Path
import sys
from typing import Any
import urllib.error
import urllib.parse
import urllib.request


API_VERSION = "2022-11-28"
DEFAULT_API_URL = "https://api.github.com"
DEFAULT_RULESET_FILE = Path(".github/rulesets/main-protection.json")
USER_AGENT = "catbird-ruleset-sync/1.0"


class GitHubApiError(RuntimeError):
    def __init__(self, method: str, url: str, status: int, body: str) -> None:
        super().__init__(f"{method} {url} failed with HTTP {status}: {body}")
        self.method = method
        self.url = url
        self.status = status
        self.body = body


class GitHubClient:
    def __init__(self, token: str, api_url: str = DEFAULT_API_URL) -> None:
        self.token = token
        self.api_url = api_url.rstrip("/")

    def request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[int, Any]:
        url = f"{self.api_url}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": USER_AGENT,
        }
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw) if raw.strip() else None
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            raise GitHubApiError(method, url, exc.code, raw) from exc

    def list_rulesets(self, repo: str) -> list[dict[str, Any]]:
        _, data = self.request("GET", f"/repos/{repo}/rulesets?includes_parents=false")
        if not isinstance(data, list):
            raise RuntimeError(f"Expected list from rulesets endpoint, got {type(data).__name__}")
        return data

    def get_ruleset(self, repo: str, ruleset_id: int) -> dict[str, Any]:
        _, data = self.request("GET", f"/repos/{repo}/rulesets/{ruleset_id}")
        if not isinstance(data, dict):
            raise RuntimeError(f"Expected object from ruleset endpoint, got {type(data).__name__}")
        return data

    def create_ruleset(self, repo: str, spec: dict[str, Any]) -> dict[str, Any]:
        _, data = self.request("POST", f"/repos/{repo}/rulesets", payload=spec)
        if not isinstance(data, dict):
            raise RuntimeError(f"Expected object from create ruleset, got {type(data).__name__}")
        return data

    def update_ruleset(self, repo: str, ruleset_id: int, spec: dict[str, Any]) -> dict[str, Any]:
        _, data = self.request("PUT", f"/repos/{repo}/rulesets/{ruleset_id}", payload=spec)
        if not isinstance(data, dict):
            raise RuntimeError(f"Expected object from update ruleset, got {type(data).__name__}")
        return data

    def delete_legacy_branch_protection(self, repo: str, branch: str = "main") -> bool:
        encoded_branch = urllib.parse.quote(branch, safe="")
        try:
            self.request("DELETE", f"/repos/{repo}/branches/{encoded_branch}/protection")
            return True
        except GitHubApiError as exc:
            if exc.status == 404:
                return False
            raise


def _normalize_status_check(entry: dict[str, Any]) -> dict[str, Any]:
    normalized = {"context": entry["context"]}
    if entry.get("integration_id") is not None:
        normalized["integration_id"] = entry["integration_id"]
    return normalized


def _normalize_rule(
    rule: dict[str, Any],
    desired_param_keys_by_type: dict[str, set[str]],
) -> dict[str, Any]:
    rule_type = rule["type"]
    out: dict[str, Any] = {"type": rule_type}
    params = rule.get("parameters")
    if isinstance(params, dict):
        desired_keys = desired_param_keys_by_type.get(rule_type)
        filtered_params: dict[str, Any] = {}
        keys = sorted(desired_keys) if desired_keys is not None else sorted(params.keys())
        for key in keys:
            if key not in params:
                continue
            val = params[key]
            if key == "required_status_checks" and isinstance(val, list):
                normalized_checks = [_normalize_status_check(item) for item in val]
                normalized_checks.sort(
                    key=lambda item: (item["context"], item.get("integration_id") or -1)
                )
                filtered_params[key] = normalized_checks
            else:
                filtered_params[key] = val
        if filtered_params:
            out["parameters"] = filtered_params
    return out


def normalize_ruleset(
    ruleset: dict[str, Any],
    *,
    reference_spec: dict[str, Any],
) -> dict[str, Any]:
    """Extract and canonicalize managed ruleset fields for drift comparison."""
    desired_param_keys_by_type: dict[str, set[str]] = {}
    for rule in reference_spec.get("rules", []):
        if isinstance(rule.get("parameters"), dict):
            desired_param_keys_by_type[rule["type"]] = set(rule["parameters"].keys())

    ref_name = (ruleset.get("conditions") or {}).get("ref_name") or {}
    conditions = {
        "ref_name": {
            "include": sorted(ref_name.get("include") or []),
            "exclude": sorted(ref_name.get("exclude") or []),
        }
    }

    rules = [
        _normalize_rule(rule, desired_param_keys_by_type)
        for rule in (ruleset.get("rules") or [])
    ]
    rules.sort(key=lambda r: r["type"])

    bypass_actors = sorted(
        (
            {
                "actor_id": actor.get("actor_id"),
                "actor_type": actor.get("actor_type"),
                "bypass_mode": actor.get("bypass_mode"),
            }
            for actor in (ruleset.get("bypass_actors") or [])
        ),
        key=lambda a: (
            str(a.get("actor_type") or ""),
            str(a.get("actor_id") or ""),
            str(a.get("bypass_mode") or ""),
        ),
    )

    return {
        "name": ruleset.get("name"),
        "target": ruleset.get("target"),
        "enforcement": ruleset.get("enforcement"),
        "conditions": conditions,
        "rules": rules,
        "bypass_actors": bypass_actors,
    }


def format_diff(desired: dict[str, Any], live: dict[str, Any]) -> str:
    desired_text = json.dumps(desired, indent=2, sort_keys=True) + "\n"
    live_text = json.dumps(live, indent=2, sort_keys=True) + "\n"
    return "".join(
        difflib.unified_diff(
            live_text.splitlines(keepends=True),
            desired_text.splitlines(keepends=True),
            fromfile="live (GitHub)",
            tofile="desired (.github/rulesets/main-protection.json)",
        )
    )


def find_ruleset_by_name(rulesets: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    matches = [rs for rs in rulesets if rs.get("name") == name]
    if len(matches) > 1:
        ids = [rs.get("id") for rs in matches]
        raise RuntimeError(f"Multiple rulesets named {name!r} found on GitHub (ids={ids})")
    return matches[0] if matches else None


def sync_ruleset(
    client: GitHubClient,
    repo: str,
    spec: dict[str, Any],
    *,
    check_only: bool = False,
    remove_legacy_branch_protection: bool = False,
    legacy_branch: str = "main",
) -> int:
    name = spec["name"]
    existing_summary = find_ruleset_by_name(client.list_rulesets(repo), name)
    desired_norm = normalize_ruleset(spec, reference_spec=spec)

    if existing_summary is None:
        if check_only:
            print(f"DRIFT: Ruleset {name!r} does not exist on {repo}.", file=sys.stderr)
            return 1
        created = client.create_ruleset(repo, spec)
        print(f"Created ruleset {name!r} on {repo} (id={created.get('id')}, enforcement={created.get('enforcement')}).")
        live_after = created
    else:
        ruleset_id = int(existing_summary["id"])
        live_full = client.get_ruleset(repo, ruleset_id)
        live_norm = normalize_ruleset(live_full, reference_spec=spec)
        diff = format_diff(desired_norm, live_norm)
        if not diff:
            print(f"OK: Ruleset {name!r} on {repo} (id={ruleset_id}) matches committed specification.")
            live_after = live_full
        elif check_only:
            print(f"DRIFT: Ruleset {name!r} on {repo} (id={ruleset_id}) differs from committed specification:", file=sys.stderr)
            print(diff, file=sys.stderr, end="")
            return 1
        else:
            updated = client.update_ruleset(repo, ruleset_id, spec)
            print(f"Updated ruleset {name!r} on {repo} (id={ruleset_id}):")
            print(diff, end="")
            live_after = updated

    if remove_legacy_branch_protection:
        if check_only:
            print("Skipping legacy branch protection removal in --check mode.")
        else:
            if live_after.get("enforcement") != "active":
                print(
                    f"Refusing to remove legacy branch protection on {repo}:{legacy_branch}: "
                    f"ruleset {name!r} enforcement is {live_after.get('enforcement')!r}, not 'active'.",
                    file=sys.stderr,
                )
                return 1
            removed = client.delete_legacy_branch_protection(repo, branch=legacy_branch)
            if removed:
                print(f"Removed legacy branch protection on {repo}:{legacy_branch}.")
            else:
                print(f"No legacy branch protection present on {repo}:{legacy_branch} (already clean).")

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", ""),
        help="GitHub repository in owner/name format (default: $GITHUB_REPOSITORY).",
    )
    parser.add_argument(
        "--ruleset-file",
        type=Path,
        default=DEFAULT_RULESET_FILE,
        help=f"Path to ruleset JSON specification (default: {DEFAULT_RULESET_FILE}).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Read-only drift detection mode; exit non-zero if live ruleset differs or is missing.",
    )
    parser.add_argument(
        "--remove-legacy-branch-protection",
        action="store_true",
        help="Delete legacy branch protection on --legacy-branch after verifying ruleset is active.",
    )
    parser.add_argument(
        "--legacy-branch",
        default="main",
        help="Branch name for --remove-legacy-branch-protection (default: main).",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("GITHUB_API_URL", DEFAULT_API_URL),
        help=f"GitHub REST API base URL (default: {DEFAULT_API_URL}).",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="GitHub bearer token (defaults to $RULESET_SYNC_TOKEN then $GITHUB_TOKEN).",
    )
    args = parser.parse_args(argv)

    if not args.repo or "/" not in args.repo:
        print("Error: --repo must be specified in 'owner/name' format (or set GITHUB_REPOSITORY).", file=sys.stderr)
        return 2

    token = args.token or os.environ.get("RULESET_SYNC_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        print(
            "Error: Missing GitHub token. Set RULESET_SYNC_TOKEN (or GITHUB_TOKEN for --check).",
            file=sys.stderr,
        )
        return 2

    if not args.ruleset_file.is_file():
        print(f"Error: Ruleset file not found: {args.ruleset_file}", file=sys.stderr)
        return 2

    spec = json.loads(args.ruleset_file.read_text(encoding="utf-8"))
    client = GitHubClient(token=token, api_url=args.api_url)
    try:
        return sync_ruleset(
            client,
            args.repo,
            spec,
            check_only=args.check,
            remove_legacy_branch_protection=args.remove_legacy_branch_protection,
            legacy_branch=args.legacy_branch,
        )
    except (GitHubApiError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
