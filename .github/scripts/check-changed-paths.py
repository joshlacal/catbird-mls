#!/usr/bin/env python3
"""Evaluate GitHub Actions-style path globs against changed PR files.

Supports two mutually exclusive modes matching GitHub Actions `paths` and
`paths-ignore` triggers:

  - `--include PATTERN [...]`: outputs `code=true` if at least one changed file
    matches any PATTERN, otherwise `code=false`.
  - `--ignore PATTERN [...]`: outputs `code=true` if at least one changed file
    does NOT match any PATTERN, otherwise `code=false`.

When `--files` is not provided, changed files are discovered with:
  git diff --no-renames --name-only <base>...<head>
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a GitHub Actions-style POSIX path glob into a compiled regex.

    Handles:
      - `**/` matching zero or more directory segments
      - `/**` matching anything under a directory
      - `**` matching any characters including `/`
      - `*` matching any characters except `/`
      - `?` matching a single character except `/`
    """
    normalized = pattern.lstrip("/")
    i = 0
    n = len(normalized)
    parts: list[str] = ["^"]
    while i < n:
        if normalized.startswith("**/", i):
            parts.append("(?:.*/)?")
            i += 3
        elif normalized.startswith("/**", i) and i + 3 == n:
            parts.append("/.*")
            i += 3
        elif normalized.startswith("**", i):
            parts.append(".*")
            i += 2
        elif normalized[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif normalized[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(normalized[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def matches_any(path: str, patterns: list[re.Pattern[str]]) -> bool:
    normalized = path.lstrip("/")
    return any(regex.match(normalized) is not None for regex in patterns)


def evaluate_changed_files(
    files: list[str],
    *,
    include: list[str] | None = None,
    ignore: list[str] | None = None,
) -> tuple[bool, list[str]]:
    """Return `(code_changed, triggering_files)` for the given changed file list."""
    if bool(include) == bool(ignore):
        raise ValueError("Specify exactly one of include or ignore patterns")

    cleaned = [f.strip() for f in files if f.strip()]
    if include:
        compiled = [glob_to_regex(p) for p in include]
        matched = [f for f in cleaned if matches_any(f, compiled)]
        return (len(matched) > 0, matched)

    assert ignore is not None
    compiled = [glob_to_regex(p) for p in ignore]
    triggering = [f for f in cleaned if not matches_any(f, compiled)]
    return (len(triggering) > 0, triggering)


def git_changed_files(base: str, head: str = "HEAD", repo: Path | None = None) -> list[str]:
    cmd = ["git"]
    if repo is not None:
        cmd.extend(["-C", str(repo)])
    cmd.extend(["diff", "--no-renames", "--name-only", f"{base}...{head}"])
    result = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return [line for line in result.stdout.splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--include",
        action="append",
        dest="include",
        help="Path glob that triggers code checks (may be repeated).",
    )
    mode.add_argument(
        "--ignore",
        action="append",
        dest="ignore",
        help="Path glob to ignore (may be repeated).",
    )
    parser.add_argument(
        "--base",
        default="origin/main",
        help="Base git ref for three-dot diff (default: origin/main).",
    )
    parser.add_argument(
        "--head",
        default="HEAD",
        help="Head git ref for three-dot diff (default: HEAD).",
    )
    parser.add_argument(
        "--files",
        nargs="*",
        default=None,
        help="Explicit list of changed files (skips git diff; useful for testing).",
    )
    parser.add_argument(
        "--output-name",
        default="code",
        help="Output variable name written to --github-output (default: code).",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Path to GITHUB_OUTPUT file to append `<output-name>=true|false`.",
    )
    args = parser.parse_args(argv)

    files = args.files if args.files is not None else git_changed_files(args.base, args.head)
    code_changed, triggering = evaluate_changed_files(
        files,
        include=args.include,
        ignore=args.ignore,
    )
    flag = "true" if code_changed else "false"
    print(f"Changed files ({len(files)}): {files}")
    print(f"Triggering files ({len(triggering)}): {triggering}")
    print(f"{args.output_name}={flag}")

    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8") as fh:
            fh.write(f"{args.output_name}={flag}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
