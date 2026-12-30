#!/usr/bin/env python3
"""Tests for .github/scripts/cargo-lock-review-artifacts.py and read-only workflow invariants.

Covers:
  1. No-diff path: sets changed=false, removes any stale artifacts, writes a no-op
     step summary, and produces no patch or report files.
  2. Changed-lockfile path: sets changed=true, writes an applicable git patch
     (verified via `git apply --check` and `git apply`) and a per-lockfile crate
     change report covering updated, added, removed, and metadata-only changes while
     omitting unchanged lockfiles.
  3. Static workflow and Dependabot invariants: read-only permissions, no private
     credentials or branch mutation/deletion, artifact upload gated on changed=true,
     and GitHub Actions Dependabot entry preserved without Cargo entries.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
HELPER = REPO_ROOT / ".github" / "scripts" / "cargo-lock-review-artifacts.py"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "cargo-dependency-updates.yml"
DEPENDABOT = REPO_ROOT / ".github" / "dependabot.yml"


def run_git(cwd: Path, *args: str) -> str:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def render_lockfile(packages: list[tuple[str, str, str]]) -> str:
    blocks = ["version = 4\n"]
    for name, version, checksum in packages:
        blocks.append(
            f'[[package]]\nname = "{name}"\nversion = "{version}"\nchecksum = "{checksum}"\n'
        )
    return "\n".join(blocks)


class CargoLockReviewArtifactsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="catbird-mls-lock-artifacts-")
        self.tmp_path = Path(self._tmp.name)
        self.repo = self.tmp_path / "repo"
        self.repo.mkdir()
        run_git(self.repo, "init", "-q", "-b", "main")

        self.lockfiles = [
            "Cargo.lock",
            "fuzz/Cargo.lock",
            "tests/support/labyrinth-services/Cargo.lock",
        ]
        (self.repo / "fuzz").mkdir(parents=True)
        (self.repo / "tests" / "support" / "labyrinth-services").mkdir(parents=True)

        (self.repo / "Cargo.lock").write_text(
            render_lockfile(
                [
                    ("alpha", "1.0.0", "aaa111"),
                    ("beta", "2.0.0", "bbb222"),
                ]
            ),
            encoding="utf-8",
        )
        (self.repo / "fuzz" / "Cargo.lock").write_text(
            render_lockfile([("fuzz-dep", "0.5.0", "ccc333")]),
            encoding="utf-8",
        )
        (self.repo / "tests" / "support" / "labyrinth-services" / "Cargo.lock").write_text(
            render_lockfile([("svc-dep", "3.1.0", "ddd444")]),
            encoding="utf-8",
        )

        run_git(self.repo, "add", *self.lockfiles)
        run_git(self.repo, "commit", "-q", "-m", "initial lockfiles")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_helper(
        self,
        output_dir: Path,
        github_output: Path,
        github_summary: Path,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(HELPER),
                "--repo-root",
                str(self.repo),
                "--output-dir",
                str(output_dir),
                "--github-output",
                str(github_output),
                "--github-step-summary",
                str(github_summary),
                *self.lockfiles,
            ],
            check=True,
            capture_output=True,
            text=True,
        )

    def test_no_diff_path_produces_no_artifacts_and_clears_stale_files(self) -> None:
        output_dir = self.tmp_path / "artifacts"
        output_dir.mkdir()
        stale_patch = output_dir / "cargo-lockfiles.patch"
        stale_report = output_dir / "crate-change-report.md"
        stale_patch.write_text("stale patch\n", encoding="utf-8")
        stale_report.write_text("stale report\n", encoding="utf-8")

        gh_output = self.tmp_path / "github_output.txt"
        gh_summary = self.tmp_path / "github_summary.md"

        proc = self.run_helper(output_dir, gh_output, gh_summary)
        self.assertIn("already up to date", proc.stdout)
        self.assertEqual(gh_output.read_text(encoding="utf-8").strip(), "changed=false")
        self.assertFalse(stale_patch.exists())
        self.assertFalse(stale_report.exists())

        summary_text = gh_summary.read_text(encoding="utf-8")
        self.assertIn("already up to date", summary_text)
        self.assertIn("No review artifacts were uploaded", summary_text)

    def test_changed_lockfile_path_generates_applicable_patch_and_report(self) -> None:
        expected_root_lock = render_lockfile(
            [
                ("alpha", "1.1.0", "aaa112"),
                ("gamma", "0.9.0", "eee555"),
            ]
        )
        expected_fuzz_lock = render_lockfile(
            [("fuzz-dep", "0.5.0", "ccc334")]
        )
        (self.repo / "Cargo.lock").write_text(expected_root_lock, encoding="utf-8")
        (self.repo / "fuzz" / "Cargo.lock").write_text(expected_fuzz_lock, encoding="utf-8")

        output_dir = self.tmp_path / "artifacts"
        gh_output = self.tmp_path / "github_output.txt"
        gh_summary = self.tmp_path / "github_summary.md"

        self.run_helper(output_dir, gh_output, gh_summary)

        outputs = dict(
            line.split("=", 1)
            for line in gh_output.read_text(encoding="utf-8").splitlines()
            if "=" in line
        )
        self.assertEqual(outputs.get("changed"), "true")

        patch_path = Path(outputs["patch_path"])
        report_path = Path(outputs["report_path"])
        self.assertTrue(patch_path.is_file())
        self.assertTrue(report_path.is_file())

        report = report_path.read_text(encoding="utf-8")
        self.assertIn("### `Cargo.lock`", report)
        self.assertIn("- `alpha`: `1.0.0` -> `1.1.0`", report)
        self.assertIn("- `gamma`: `0.9.0` (added)", report)
        self.assertIn("- `beta`: `2.0.0` (removed)", report)
        self.assertIn("### `fuzz/Cargo.lock`", report)
        self.assertIn("- Metadata or checksum refresh only.", report)
        self.assertNotIn("### `tests/support/labyrinth-services/Cargo.lock`", report)
        self.assertEqual(gh_summary.read_text(encoding="utf-8"), report)

        # Reset working tree to HEAD and verify the generated patch applies cleanly
        # and reproduces the exact updated lockfiles.
        run_git(self.repo, "checkout", "--", *self.lockfiles)
        run_git(self.repo, "apply", "--check", str(patch_path))
        run_git(self.repo, "apply", str(patch_path))
        self.assertEqual(
            (self.repo / "Cargo.lock").read_text(encoding="utf-8"),
            expected_root_lock,
        )
        self.assertEqual(
            (self.repo / "fuzz" / "Cargo.lock").read_text(encoding="utf-8"),
            expected_fuzz_lock,
        )

    def test_workflow_is_read_only_and_dependabot_keeps_github_actions(self) -> None:
        wf_text = WORKFLOW.read_text(encoding="utf-8")
        self.assertRegex(wf_text, r"(?m)^permissions:\s*\{\}\s*$")
        self.assertRegex(wf_text, r"(?m)^\s+contents:\s*read\s*$")
        self.assertNotIn("contents: write", wf_text)
        self.assertNotIn("pull-requests: write", wf_text)
        self.assertNotIn("peter-evans/create-pull-request", wf_text)
        self.assertNotIn("actions/create-github-app-token", wf_text)
        self.assertNotIn("secrets.", wf_text)
        self.assertNotIn("github.token", wf_text)
        self.assertNotIn("delete-branch", wf_text)
        self.assertIn("actions/upload-artifact@", wf_text)
        self.assertIn("steps.lockfile-diff.outputs.changed == 'true'", wf_text)
        self.assertIn(".github/scripts/checkout-siblings.sh", wf_text)
        self.assertIn(".github/scripts/cargo-lock-review-artifacts.py", wf_text)

        # Verify all third-party actions are pinned to 40-char lowercase hex SHAs.
        uses_refs = re.findall(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)", wf_text)
        self.assertTrue(uses_refs)
        for ref in uses_refs:
            self.assertRegex(ref, r"^[^@]+@[0-9a-f]{40}$")

        dep_text = DEPENDABOT.read_text(encoding="utf-8")
        self.assertIn('package-ecosystem: "github-actions"', dep_text)
        self.assertNotIn('package-ecosystem: "cargo"', dep_text)


if __name__ == "__main__":
    unittest.main()
