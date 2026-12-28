#!/usr/bin/env python3
"""Validate .github/sibling-pins.json and verify workflows contain no hardcoded sibling SHAs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shlex
import sys


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
REV_ENV_RE = re.compile(
    r"^\s*([A-Z0-9_]+_REV)\s*:\s*[\"']?([0-9a-fA-F]{7,40})[\"']?\s*(?:#.*)?$",
    re.MULTILINE,
)
CHECKOUT_SIBLING_REPO_RE = re.compile(
    r"^\s*repository\s*:\s*[\"']?joshlacal/([A-Za-z0-9._-]+)[\"']?\s*(?:#.*)?$",
    re.MULTILINE,
)
INLINE_REF_SHA_RE = re.compile(
    r"^\s*ref\s*:\s*[\"']?([0-9a-fA-F]{40})[\"']?\s*(?:#.*)?$",
    re.MULTILINE,
)
DIRECT_GIT_CLONE_OR_FETCH_RE = re.compile(
    r"\bgit\b[^\n]*https://github\.com/joshlacal/([A-Za-z0-9._-]+?)(?:\.git)?(?:\s|[\"']|$)",
)
HELPER_CALL_RE = re.compile(
    r"(?:^|[;&|]\s*|\s)(?:\./(?:[A-Za-z0-9._-]+/)?)?\.github/scripts/checkout-siblings\.sh\b([^\n#]*)",
    re.MULTILINE,
)


def load_manifest(root: Path) -> tuple[dict[str, str], list[str]]:
    errors: list[str] = []
    manifest_path = root / ".github" / "sibling-pins.json"
    if not manifest_path.is_file():
        return {}, [f"Missing sibling pin manifest: {manifest_path}"]

    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return {}, [f"Invalid JSON in {manifest_path}: {exc}"]

    if not isinstance(data, dict) or not data:
        return {}, [f"{manifest_path} must be a non-empty JSON object"]

    pins: dict[str, str] = {}
    for repo, sha in data.items():
        if not isinstance(repo, str) or not REPO_NAME_RE.fullmatch(repo):
            errors.append(f"{manifest_path}: invalid sibling repository name {repo!r}")
            continue
        if not isinstance(sha, str) or not SHA_RE.fullmatch(sha):
            errors.append(
                f"{manifest_path}: sibling {repo!r} must map to a 40-char lowercase hex SHA, got {sha!r}"
            )
            continue
        pins[repo] = sha
    return pins, errors


def iter_workflow_and_action_files(root: Path) -> list[Path]:
    files: list[Path] = []
    workflows_dir = root / ".github" / "workflows"
    if workflows_dir.is_dir():
        files.extend(sorted(workflows_dir.glob("*.yml")))
        files.extend(sorted(workflows_dir.glob("*.yaml")))
    actions_dir = root / ".github" / "actions"
    if actions_dir.is_dir():
        files.extend(sorted(actions_dir.glob("**/action.yml")))
        files.extend(sorted(actions_dir.glob("**/action.yaml")))
    return files


def extract_helper_repos(arg_string: str) -> list[str]:
    try:
        tokens = shlex.split(arg_string)
    except ValueError:
        tokens = arg_string.split()

    repos: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("&&", "||", ";", "|"):
            break
        if tok == "--dest":
            i += 2
            continue
        if tok == "--all":
            i += 1
            continue
        if tok == "--":
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if "$" in tok:
            # Dynamic shell expansion (e.g. "${repos[@]}"); validated by shell script at runtime.
            i += 1
            continue
        repos.append(tok)
        i += 1
    return repos


def check_repo(root: Path) -> list[str]:
    pins, errors = load_manifest(root)
    if not pins:
        return errors

    files = iter_workflow_and_action_files(root)
    if not files:
        errors.append(f"No workflow files found under {root / '.github' / 'workflows'}")
        return errors

    for path in files:
        rel = path.relative_to(root)
        text = path.read_text(encoding="utf-8")

        for match in REV_ENV_RE.finditer(text):
            errors.append(
                f"{rel}: hardcoded sibling revision env var {match.group(1)}={match.group(2)}; "
                "use .github/sibling-pins.json instead"
            )

        for match in CHECKOUT_SIBLING_REPO_RE.finditer(text):
            errors.append(
                f"{rel}: inline checkout of joshlacal/{match.group(1)}; "
                "use .github/scripts/checkout-siblings.sh instead"
            )

        for match in INLINE_REF_SHA_RE.finditer(text):
            errors.append(
                f"{rel}: inline hardcoded commit ref {match.group(1)}; "
                "use .github/sibling-pins.json instead"
            )

        for match in DIRECT_GIT_CLONE_OR_FETCH_RE.finditer(text):
            repo_name = match.group(1)
            if repo_name == "jacquard":
                # Git URL mirror redirect for tangled.org/nonbinary.computer/jacquard, not a sibling pin.
                continue
            errors.append(
                f"{rel}: direct git clone/fetch of joshlacal/{repo_name}; "
                "use .github/scripts/checkout-siblings.sh or clone-sibling-heads.sh instead"
            )

        for match in HELPER_CALL_RE.finditer(text):
            requested = extract_helper_repos(match.group(1))
            for repo_name in requested:
                if repo_name not in pins:
                    errors.append(
                        f"{rel}: checkout-siblings.sh requests {repo_name!r}, "
                        "which is absent from .github/sibling-pins.json"
                    )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Repository root directory (defaults to two levels above this script)",
    )
    args = parser.parse_args()

    errors = check_repo(args.root.resolve())
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    pins, _ = load_manifest(args.root.resolve())
    print(
        f"OK: {len(pins)} sibling pins validated in .github/sibling-pins.json "
        f"({', '.join(sorted(pins))})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
