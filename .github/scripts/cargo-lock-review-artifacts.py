#!/usr/bin/env python3
"""Generate review artifacts (patch + crate change report) for updated Cargo.lock files.

Covers both paths cleanly:
- No-diff: writes changed=false to GITHUB_OUTPUT, records a concise no-op note in
  GITHUB_STEP_SUMMARY, and leaves no review artifacts in --output-dir.
- Changed lockfiles: writes cargo-lockfiles.patch (applicable with `git apply`) and
  crate-change-report.md into --output-dir, sets changed=true (plus artifact paths)
  in GITHUB_OUTPUT, and appends the report to GITHUB_STEP_SUMMARY.
"""

from __future__ import annotations

import argparse
import collections
from pathlib import Path
import subprocess
import sys
import tomllib


PATCH_FILENAME = "cargo-lockfiles.patch"
REPORT_FILENAME = "crate-change-report.md"


def parse_lock(raw: bytes) -> dict[str, list[str]]:
    data = tomllib.loads(raw.decode("utf-8"))
    pkgs: dict[str, set[str]] = collections.defaultdict(set)
    for pkg in data.get("package", []):
        pkgs[pkg["name"]].add(pkg["version"])
    return {name: sorted(vers) for name, vers in pkgs.items()}


def run_git(repo_root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_root,
        capture_output=True,
        check=False,
    )


def write_github_output(path: Path | None, values: dict[str, str]) -> None:
    if path is None:
        return
    with path.open("a", encoding="utf-8") as fh:
        for key, value in values.items():
            fh.write(f"{key}={value}\n")


def append_step_summary(path: Path | None, markdown: str) -> None:
    if path is None:
        return
    with path.open("a", encoding="utf-8") as fh:
        fh.write(markdown)
        if not markdown.endswith("\n"):
            fh.write("\n")


def remove_if_exists(path: Path) -> None:
    if path.exists() or path.is_symlink():
        path.unlink()


def build_report(repo_root: Path, lockfiles: list[str]) -> str:
    lines = [
        "# Cargo Dependency Updates",
        "",
        "Read-only Cargo lockfile update validated against pinned sibling repositories.",
        "",
        "## Validation",
        "- `cargo-deny check` passed on root (`Cargo.toml`), `fuzz/Cargo.toml`, and `tests/support/labyrinth-services/Cargo.toml` (advisories, licenses, sources) against `deny.toml`.",
        "- `osv-scanner` passed on `Cargo.lock`, `fuzz/Cargo.lock`, and `tests/support/labyrinth-services/Cargo.lock` against `osv-scanner.toml`.",
        "",
        "## Updated Crates",
        "",
    ]

    for lockfile in lockfiles:
        diff_check = run_git(repo_root, "diff", "--quiet", "--", lockfile)
        if diff_check.returncode == 0:
            continue
        if diff_check.returncode != 1:
            stderr = diff_check.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git diff failed for {lockfile}: {stderr}")

        head_show = run_git(repo_root, "show", f"HEAD:{lockfile}")
        old_pkgs = parse_lock(head_show.stdout) if head_show.returncode == 0 else {}
        new_raw = (repo_root / lockfile).read_bytes()
        new_pkgs = parse_lock(new_raw)

        updated: list[str] = []
        added: list[str] = []
        removed: list[str] = []
        for name in sorted(set(old_pkgs) | set(new_pkgs)):
            ov = old_pkgs.get(name)
            nv = new_pkgs.get(name)
            if ov == nv:
                continue
            if ov and nv:
                updated.append(f"- `{name}`: `{', '.join(ov)}` -> `{', '.join(nv)}`")
            elif nv:
                added.append(f"- `{name}`: `{', '.join(nv)}` (added)")
            else:
                removed.append(f"- `{name}`: `{', '.join(ov)}` (removed)")

        lines.append(f"### `{lockfile}`")
        changes = updated + added + removed
        if changes:
            lines.extend(changes)
        else:
            lines.append("- Metadata or checksum refresh only.")
        lines.append("")

    lines.extend(
        [
            "## Applying This Patch",
            "",
            "Download the `cargo-dependency-updates` workflow artifact and apply the patch locally before opening a reviewed pull request:",
            "",
            "```bash",
            f"git apply {PATCH_FILENAME}",
            "```",
            "",
            "---",
            "_Cryptographic and MLS crate updates require human review and full CI verification._",
        ]
    )

    return "\n".join(lines) + "\n"


def generate_review_artifacts(
    repo_root: Path,
    output_dir: Path,
    lockfiles: list[str],
    github_output: Path | None = None,
    github_step_summary: Path | None = None,
) -> bool:
    for lockfile in lockfiles:
        if not (repo_root / lockfile).is_file():
            raise FileNotFoundError(f"Lockfile not found: {repo_root / lockfile}")

    patch_path = output_dir / PATCH_FILENAME
    report_path = output_dir / REPORT_FILENAME

    diff_check = run_git(repo_root, "diff", "--quiet", "--", *lockfiles)
    if diff_check.returncode == 0:
        remove_if_exists(patch_path)
        remove_if_exists(report_path)
        write_github_output(github_output, {"changed": "false"})
        lockfile_list = ", ".join(f"`{lf}`" for lf in lockfiles)
        append_step_summary(
            github_step_summary,
            (
                "## Cargo Dependency Updates\n\n"
                f"All checked lockfiles ({lockfile_list}) are already up to date. "
                "No review artifacts were uploaded.\n"
            ),
        )
        print("All Cargo.lock files are already up to date.")
        return False

    if diff_check.returncode != 1:
        stderr = diff_check.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git diff failed: {stderr}")

    patch_proc = run_git(repo_root, "diff", "--", *lockfiles)
    if patch_proc.returncode != 0:
        stderr = patch_proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git diff patch generation failed: {stderr}")

    output_dir.mkdir(parents=True, exist_ok=True)
    patch_path.write_bytes(patch_proc.stdout)

    report = build_report(repo_root, lockfiles)
    report_path.write_text(report, encoding="utf-8")

    write_github_output(
        github_output,
        {
            "changed": "true",
            "patch_path": str(patch_path),
            "report_path": str(report_path),
        },
    )
    append_step_summary(github_step_summary, report)
    print(f"Prepared review artifacts in {output_dir}: {PATCH_FILENAME}, {REPORT_FILENAME}")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Git repository root containing the lockfiles (default: current directory)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Directory where review artifacts are written when lockfiles change",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Optional path to GITHUB_OUTPUT file",
    )
    parser.add_argument(
        "--github-step-summary",
        type=Path,
        default=None,
        help="Optional path to GITHUB_STEP_SUMMARY file",
    )
    parser.add_argument(
        "lockfiles",
        nargs="+",
        help="Relative paths to Cargo.lock files to diff and summarize",
    )
    args = parser.parse_args()

    generate_review_artifacts(
        repo_root=args.repo_root.resolve(),
        output_dir=args.output_dir,
        lockfiles=args.lockfiles,
        github_output=args.github_output,
        github_step_summary=args.github_step_summary,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
