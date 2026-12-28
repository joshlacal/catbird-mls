#!/usr/bin/env python3
"""Tests for .github/scripts/checkout-siblings.sh and clone-sibling-heads.sh.

Verifies that both helpers:
  1. Refuse to overwrite or delete existing sibling destinations (including when
     using the default parent directory, an explicit --dest, or a dangling
     symlink) and leave pre-existing marker files completely untouched.
  2. Succeed cleanly when pointed at a fresh temporary --dest workspace.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
CHECKOUT_HELPER = REPO_ROOT / ".github" / "scripts" / "checkout-siblings.sh"
CLONE_HEADS_HELPER = REPO_ROOT / ".github" / "scripts" / "clone-sibling-heads.sh"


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


def create_bare_sibling(bare_root: Path, name: str, extra_commit: bool = False) -> tuple[str, str]:
    """Create a bare repo `<bare_root>/<name>.git` on branch `main`.

    Returns `(pinned_sha, head_sha)`.
    """
    work = bare_root / f"_work_{name}"
    work.mkdir(parents=True)
    run_git(work, "init", "-q", "-b", "main")
    (work / "README.md").write_text(f"# {name}\n", encoding="utf-8")
    run_git(work, "add", "README.md")
    run_git(work, "commit", "-q", "-m", "initial commit")
    pinned_sha = run_git(work, "rev-parse", "HEAD")

    head_sha = pinned_sha
    if extra_commit:
        (work / "UPDATE.md").write_text("second commit\n", encoding="utf-8")
        run_git(work, "add", "UPDATE.md")
        run_git(work, "commit", "-q", "-m", "second commit")
        head_sha = run_git(work, "rev-parse", "HEAD")

    bare = bare_root / f"{name}.git"
    run_git(bare_root, "clone", "-q", "--bare", str(work), str(bare))
    shutil.rmtree(work)
    return pinned_sha, head_sha


def setup_fake_repo(workspace: Path, pins: dict[str, str]) -> Path:
    """Create `<workspace>/catbird-mls` with `.github/sibling-pins.json` and both helpers."""
    fake_repo = workspace / "catbird-mls"
    scripts_dir = fake_repo / ".github" / "scripts"
    scripts_dir.mkdir(parents=True)
    (fake_repo / ".github" / "sibling-pins.json").write_text(
        json.dumps(pins, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    for helper in (CHECKOUT_HELPER, CLONE_HEADS_HELPER):
        dst = scripts_dir / helper.name
        shutil.copy2(helper, dst)
        dst.chmod(0o755)
    return fake_repo


class SiblingHelpersSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="catbird-mls-sibling-test-")
        self.tmp_path = Path(self._tmp.name)
        self.bare_root = self.tmp_path / "remotes"
        self.bare_root.mkdir()
        self.petrel_pin, self.petrel_head = create_bare_sibling(
            self.bare_root, "Petrel", extra_commit=False
        )
        self.atproto_pin, self.atproto_head = create_bare_sibling(
            self.bare_root, "catbird-atproto", extra_commit=True
        )
        self.pins = {
            "Petrel": self.petrel_pin,
            "catbird-atproto": self.atproto_pin,
        }
        self.base_env = os.environ.copy()
        self.base_env["SIBLING_GIT_BASE_URL"] = f"file://{self.bare_root}"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_checkout_siblings_refuses_existing_default_parent_and_preserves_marker(self) -> None:
        ws = self.tmp_path / "local-dev-checkout"
        fake_repo = setup_fake_repo(ws, self.pins)

        existing_sibling = ws / "Petrel"
        existing_sibling.mkdir(parents=True)
        marker = existing_sibling / "UNCOMMITTED_WORK.txt"
        marker_content = "keep-this-local-sibling-work-intact\n"
        marker.write_text(marker_content, encoding="utf-8")

        proc = subprocess.run(
            ["./.github/scripts/checkout-siblings.sh", "Petrel", "catbird-atproto"],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )

        self.assertNotEqual(proc.returncode, 0, "expected refusal when sibling already exists")
        self.assertIn("already exists", proc.stderr)
        self.assertTrue(marker.is_file(), "marker file must remain intact")
        self.assertEqual(marker.read_text(encoding="utf-8"), marker_content)
        self.assertFalse(
            (ws / "catbird-atproto").exists(),
            "must fail fast before creating other sibling directories",
        )

    def test_checkout_siblings_refuses_existing_explicit_dest_and_preserves_marker(self) -> None:
        ws = self.tmp_path / "explicit-dest-checkout"
        fake_repo = setup_fake_repo(ws, self.pins)
        custom_dest = self.tmp_path / "custom-dest"
        existing_sibling = custom_dest / "Petrel"
        existing_sibling.mkdir(parents=True)
        marker = existing_sibling / "MARKER.txt"
        marker.write_text("do-not-delete\n", encoding="utf-8")

        proc = subprocess.run(
            ["./.github/scripts/checkout-siblings.sh", "--dest", str(custom_dest), "Petrel"],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )

        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("already exists", proc.stderr)
        self.assertEqual(marker.read_text(encoding="utf-8"), "do-not-delete\n")

    def test_clone_sibling_heads_refuses_existing_default_parent_and_preserves_marker(self) -> None:
        ws = self.tmp_path / "local-dev-heads"
        fake_repo = setup_fake_repo(ws, self.pins)

        existing_sibling = ws / "Petrel"
        existing_sibling.mkdir(parents=True)
        marker = existing_sibling / "UNCOMMITTED_WORK.txt"
        marker_content = "keep-this-local-sibling-work-intact\n"
        marker.write_text(marker_content, encoding="utf-8")

        summary_file = self.tmp_path / "summary-refused.md"
        env = self.base_env.copy()
        env["GITHUB_STEP_SUMMARY"] = str(summary_file)

        proc = subprocess.run(
            ["./.github/scripts/clone-sibling-heads.sh"],
            cwd=fake_repo,
            env=env,
            capture_output=True,
            text=True,
        )

        self.assertNotEqual(proc.returncode, 0, "expected refusal when sibling already exists")
        self.assertIn("already exists", proc.stderr)
        self.assertTrue(marker.is_file(), "marker file must remain intact")
        self.assertEqual(marker.read_text(encoding="utf-8"), marker_content)
        self.assertFalse(
            (ws / "catbird-atproto").exists(),
            "must fail fast before cloning other siblings",
        )
        self.assertFalse(
            summary_file.exists(),
            "must not write drift summary when preflight refusal fails",
        )

    def test_clone_sibling_heads_refuses_dangling_symlink(self) -> None:
        ws = self.tmp_path / "symlink-heads"
        fake_repo = setup_fake_repo(ws, self.pins)
        custom_dest = self.tmp_path / "symlink-dest"
        custom_dest.mkdir()
        dangling = custom_dest / "Petrel"
        dangling.symlink_to(self.tmp_path / "does-not-exist")

        proc = subprocess.run(
            ["./.github/scripts/clone-sibling-heads.sh", "--dest", str(custom_dest)],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )

        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("already exists", proc.stderr)
        self.assertTrue(dangling.is_symlink(), "dangling symlink must remain untouched")

    def test_checkout_siblings_succeeds_in_fresh_temp_workspace(self) -> None:
        ws = self.tmp_path / "fresh-checkout-repo"
        fake_repo = setup_fake_repo(ws, self.pins)
        fresh_dest = self.tmp_path / "fresh-dest"

        proc = subprocess.run(
            [
                "./.github/scripts/checkout-siblings.sh",
                "--dest",
                str(fresh_dest),
                "Petrel",
                "catbird-atproto",
            ],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )

        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(run_git(fresh_dest / "Petrel", "rev-parse", "HEAD"), self.petrel_pin)
        self.assertEqual(
            run_git(fresh_dest / "catbird-atproto", "rev-parse", "HEAD"),
            self.atproto_pin,
        )

    def test_clone_sibling_heads_succeeds_in_fresh_temp_workspace(self) -> None:
        ws = self.tmp_path / "fresh-heads-repo"
        fake_repo = setup_fake_repo(ws, self.pins)
        fresh_dest = self.tmp_path / "fresh-heads-dest"
        heads_file = self.tmp_path / "heads.json"
        output_file = self.tmp_path / "github_output.txt"
        summary_file = self.tmp_path / "summary.md"

        env = self.base_env.copy()
        env["GITHUB_STEP_SUMMARY"] = str(summary_file)

        proc = subprocess.run(
            [
                "./.github/scripts/clone-sibling-heads.sh",
                "--dest",
                str(fresh_dest),
                "--write-heads",
                str(heads_file),
                "--github-output",
                str(output_file),
            ],
            cwd=fake_repo,
            env=env,
            capture_output=True,
            text=True,
        )

        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(run_git(fresh_dest / "Petrel", "rev-parse", "HEAD"), self.petrel_head)
        self.assertEqual(
            run_git(fresh_dest / "catbird-atproto", "rev-parse", "HEAD"),
            self.atproto_head,
        )
        heads = json.loads(heads_file.read_text(encoding="utf-8"))
        self.assertEqual(
            heads,
            {"Petrel": self.petrel_head, "catbird-atproto": self.atproto_head},
        )
        outputs = output_file.read_text(encoding="utf-8")
        self.assertIn("drift=true\n", outputs)
        summary = summary_file.read_text(encoding="utf-8")
        self.assertIn("| Petrel |", summary)
        self.assertIn("| catbird-atproto |", summary)

    def test_checkout_siblings_all_succeeds_in_fresh_temp_workspace(self) -> None:
        ws = self.tmp_path / "fresh-checkout-all-repo"
        fake_repo = setup_fake_repo(ws, self.pins)
        fresh_dest = self.tmp_path / "fresh-all-dest"

        proc = subprocess.run(
            ["./.github/scripts/checkout-siblings.sh", "--dest", str(fresh_dest), "--all"],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )

        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(run_git(fresh_dest / "Petrel", "rev-parse", "HEAD"), self.petrel_pin)
        self.assertEqual(
            run_git(fresh_dest / "catbird-atproto", "rev-parse", "HEAD"),
            self.atproto_pin,
        )

    def test_checkout_siblings_all_rejects_malformed_manifest_without_partial_output(self) -> None:
        cases = [
            (
                "invalid-second-sha",
                json.dumps(
                    {
                        "Petrel": self.petrel_pin,
                        "catbird-atproto": "not-a-valid-sha",
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
            ),
            ("broken-json", '{"Petrel": "' + self.petrel_pin + '", broken\n'),
            ("empty-object", "{}\n"),
        ]
        for label, manifest_text in cases:
            with self.subTest(case=label):
                ws = self.tmp_path / f"malformed-checkout-{label}"
                fake_repo = setup_fake_repo(ws, self.pins)
                (fake_repo / ".github" / "sibling-pins.json").write_text(
                    manifest_text,
                    encoding="utf-8",
                )
                fresh_dest = self.tmp_path / f"malformed-checkout-dest-{label}"

                proc = subprocess.run(
                    ["./.github/scripts/checkout-siblings.sh", "--dest", str(fresh_dest), "--all"],
                    cwd=fake_repo,
                    env=self.base_env,
                    capture_output=True,
                    text=True,
                )

                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"expected failure for malformed manifest ({label})",
                )
                self.assertFalse(
                    fresh_dest.exists(),
                    f"must not accept partial output or create destination ({label})",
                )

    def test_clone_sibling_heads_rejects_malformed_manifest_without_partial_output(self) -> None:
        cases = [
            (
                "invalid-second-sha",
                json.dumps(
                    {
                        "Petrel": self.petrel_pin,
                        "catbird-atproto": "not-a-valid-sha",
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
            ),
            ("broken-json", '{"Petrel": "' + self.petrel_pin + '", broken\n'),
            ("empty-object", "{}\n"),
        ]
        for label, manifest_text in cases:
            with self.subTest(case=label):
                ws = self.tmp_path / f"malformed-heads-{label}"
                fake_repo = setup_fake_repo(ws, self.pins)
                (fake_repo / ".github" / "sibling-pins.json").write_text(
                    manifest_text,
                    encoding="utf-8",
                )
                fresh_dest = self.tmp_path / f"malformed-heads-dest-{label}"
                summary_file = self.tmp_path / f"malformed-summary-{label}.md"
                env = self.base_env.copy()
                env["GITHUB_STEP_SUMMARY"] = str(summary_file)

                proc = subprocess.run(
                    ["./.github/scripts/clone-sibling-heads.sh", "--dest", str(fresh_dest)],
                    cwd=fake_repo,
                    env=env,
                    capture_output=True,
                    text=True,
                )

                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"expected failure for malformed manifest ({label})",
                )
                self.assertFalse(
                    fresh_dest.exists(),
                    f"must not accept partial output or clone any sibling ({label})",
                )
                self.assertFalse(
                    summary_file.exists(),
                    f"must not write drift summary when manifest parsing fails ({label})",
                )

    def test_helpers_do_not_use_bash4_mapfile(self) -> None:
        for helper in (CHECKOUT_HELPER, CLONE_HEADS_HELPER):
            content = helper.read_text(encoding="utf-8")
            self.assertNotIn("mapfile", content, f"{helper.name} must remain Bash 3 compatible")
            self.assertNotIn("readarray", content, f"{helper.name} must remain Bash 3 compatible")


if __name__ == "__main__":
    unittest.main(verbosity=2)
