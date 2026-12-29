#!/usr/bin/env python3
"""Unit and workflow regression tests for check-changed-paths.py and the CI rust gate."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import subprocess
import textwrap
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parent
GITHUB_DIR = SCRIPTS_DIR.parent
WORKFLOWS_DIR = GITHUB_DIR / "workflows"


def _load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_paths = _load_module("check_changed_paths", "check-changed-paths.py")


class PathFilterTests(unittest.TestCase):
    def test_ignore_mode_skips_docs_and_markdown_only_prs(self):
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "docs/ARCHITECTURE.md", "docs/diagrams/flow.svg"],
            ignore=["docs/**", "**/*.md"],
        )
        self.assertFalse(changed)
        self.assertEqual(triggers, [])

    def test_ignore_mode_triggers_on_mixed_code_and_docs_pr(self):
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "src/lib.rs", "docs/guide.md"],
            ignore=["docs/**", "**/*.md"],
        )
        self.assertTrue(changed)
        self.assertEqual(triggers, ["src/lib.rs"])

    def test_include_mode_skips_non_matching_files(self):
        patterns = [
            "src/**",
            "Cargo.*",
            "rust-toolchain.toml",
            ".github/workflows/ci.yml",
        ]
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "docs/notes.md", "LICENSE"],
            include=patterns,
        )
        self.assertFalse(changed)
        self.assertEqual(triggers, [])

    def test_include_mode_matches_cargo_glob_and_nested_paths(self):
        patterns = [
            "src/**",
            "Cargo.*",
            ".github/workflows/ci.yml",
        ]
        for path in [
            "Cargo.toml",
            "Cargo.lock",
            "src/client/live_plane.rs",
            ".github/workflows/ci.yml",
        ]:
            with self.subTest(path=path):
                changed, triggers = check_paths.evaluate_changed_files([path], include=patterns)
                self.assertTrue(changed)
                self.assertEqual(triggers, [path])

        changed, _ = check_paths.evaluate_changed_files(["sub/Cargo.toml"], include=patterns)
        self.assertFalse(changed)


def _extract_rust_aggregate_script(workflow_text: str) -> str:
    match = re.search(
        r"(?m)^  rust:\n(?:(?!^  \S).*\n)*?^        run: \|\n((?:          [^\n]*\n| *\n)+)",
        workflow_text,
    )
    assert match is not None, "Could not locate rust aggregate job run script in ci.yml"
    return textwrap.dedent(match.group(1))


class RustGateWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        workflow_text = (WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8")
        cls.script = _extract_rust_aggregate_script(workflow_text)

    def _run_gate(
        self,
        *,
        changes_result: str = "success",
        code_changed: str | None = "true",
        fmt_clippy: str = "success",
        unit: str = "success",
        integration: str = "success",
        sim: str = "success",
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "CHANGES_RESULT": changes_result,
            "FMT_CLIPPY_RESULT": fmt_clippy,
            "UNIT_RESULT": unit,
            "INTEGRATION_RESULT": integration,
            "SIM_RESULT": sim,
        }
        if code_changed is not None:
            env["CODE_CHANGED"] = code_changed
        return subprocess.run(
            ["bash", "-c", self.script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_code_true_passes_only_when_all_four_rust_jobs_succeed(self):
        proc = self._run_gate(
            changes_result="success",
            code_changed="true",
            fmt_clippy="success",
            unit="success",
            integration="success",
            sim="success",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_code_true_fails_when_any_rust_job_is_not_success(self):
        for field in ("fmt_clippy", "unit", "integration", "sim"):
            for bad_result in ("skipped", "failure", "cancelled", ""):
                kwargs = {
                    "changes_result": "success",
                    "code_changed": "true",
                    "fmt_clippy": "success",
                    "unit": "success",
                    "integration": "success",
                    "sim": "success",
                    field: bad_result,
                }
                with self.subTest(field=field, bad_result=bad_result):
                    proc = self._run_gate(**kwargs)
                    self.assertNotEqual(
                        proc.returncode,
                        0,
                        f"Expected failure for code=true with {field}={bad_result!r}",
                    )

    def test_code_false_passes_when_rust_jobs_are_skipped_or_success(self):
        proc = self._run_gate(
            changes_result="success",
            code_changed="false",
            fmt_clippy="skipped",
            unit="skipped",
            integration="skipped",
            sim="skipped",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        proc = self._run_gate(
            changes_result="success",
            code_changed="false",
            fmt_clippy="success",
            unit="skipped",
            integration="skipped",
            sim="skipped",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_code_false_fails_when_any_rust_job_fails_cancels_or_is_empty(self):
        for field in ("fmt_clippy", "unit", "integration", "sim"):
            for bad_result in ("failure", "cancelled", ""):
                kwargs = {
                    "changes_result": "success",
                    "code_changed": "false",
                    "fmt_clippy": "skipped",
                    "unit": "skipped",
                    "integration": "skipped",
                    "sim": "skipped",
                    field: bad_result,
                }
                with self.subTest(field=field, bad_result=bad_result):
                    proc = self._run_gate(**kwargs)
                    self.assertNotEqual(
                        proc.returncode,
                        0,
                        f"Expected failure for code=false with {field}={bad_result!r}",
                    )

    def test_non_success_changes_job_always_fails(self):
        for bad_changes in ("failure", "cancelled", "skipped", ""):
            with self.subTest(changes_result=bad_changes):
                proc = self._run_gate(
                    changes_result=bad_changes,
                    code_changed="false",
                    fmt_clippy="skipped",
                    unit="skipped",
                    integration="skipped",
                    sim="skipped",
                )
                self.assertNotEqual(proc.returncode, 0)

    def test_missing_empty_or_unknown_code_output_fails(self):
        bad_codes: list[str | None] = [
            None,
            "",
            " ",
            "TRUE",
            "FALSE",
            "yes",
            "no",
            "1",
            "0",
            "false ",
            "true\n",
            "unknown",
        ]
        for bad_code in bad_codes:
            for job_state in ("skipped", "success"):
                with self.subTest(code_changed=bad_code, job_state=job_state):
                    proc = self._run_gate(
                        changes_result="success",
                        code_changed=bad_code,
                        fmt_clippy=job_state,
                        unit=job_state,
                        integration=job_state,
                        sim=job_state,
                    )
                    self.assertNotEqual(
                        proc.returncode,
                        0,
                        f"Expected failure for code={bad_code!r} with jobs={job_state}",
                    )
                    if bad_code is not None:
                        self.assertIn("Invalid or empty code output", proc.stderr)


if __name__ == "__main__":
    unittest.main()
