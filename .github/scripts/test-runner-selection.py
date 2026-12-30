#!/usr/bin/env python3
"""Regression tests for platform-qualified self-hosted runner opt-in guards."""

from __future__ import annotations

import json
from pathlib import Path
import re
import unittest
from typing import Any


SCRIPTS_DIR = Path(__file__).resolve().parent
GITHUB_DIR = SCRIPTS_DIR.parent
WORKFLOWS_DIR = GITHUB_DIR / "workflows"

EXPECTED_REPO = "joshlacal/catbird-mls"

OPT_IN_WORKFLOWS = {
    "ci.yml",
    "verification-deep.yml",
    "apple-ffi-verify.yml",
}

EXPECTED_INPUTS: dict[str, tuple[str, ...]] = {
    "ci.yml": ("use_self_hosted_linux",),
    "verification-deep.yml": ("use_self_hosted_linux", "use_self_hosted_macos"),
    "apple-ffi-verify.yml": ("use_self_hosted_macos",),
}

# workflow -> job -> (input_name, self_hosted_labels, hosted_default)
OPT_IN_JOBS: dict[str, dict[str, tuple[str, list[str], str]]] = {
    "ci.yml": {
        "fmt-clippy": ("use_self_hosted_linux", ["self-hosted", "linux"], "ubuntu-24.04"),
        "unit-and-core-tests": ("use_self_hosted_linux", ["self-hosted", "linux"], "ubuntu-24.04"),
        "integration-tests": ("use_self_hosted_linux", ["self-hosted", "linux"], "ubuntu-24.04"),
        "sim-and-shuttle": ("use_self_hosted_linux", ["self-hosted", "linux"], "ubuntu-24.04"),
    },
    "verification-deep.yml": {
        "kani": ("use_self_hosted_linux", ["self-hosted", "linux"], "ubuntu-24.04"),
        "miri": ("use_self_hosted_linux", ["self-hosted", "linux"], "ubuntu-24.04"),
        "mutants": ("use_self_hosted_linux", ["self-hosted", "linux"], "ubuntu-24.04"),
        "fuzz": ("use_self_hosted_linux", ["self-hosted", "linux"], "ubuntu-24.04"),
        "proptest-deep": ("use_self_hosted_linux", ["self-hosted", "linux"], "ubuntu-24.04"),
        "sanitizers-and-dudect-macos": (
            "use_self_hosted_macos",
            ["self-hosted", "macOS", "ARM64"],
            "macos-15",
        ),
    },
    "apple-ffi-verify.yml": {
        "build-and-verify-apple": (
            "use_self_hosted_macos",
            ["self-hosted", "macOS"],
            "macos-15",
        ),
    },
}

ALWAYS_HOSTED_JOBS: dict[str, dict[str, str]] = {
    "ci.yml": {
        "changes": "ubuntu-24.04",
        "rust": "ubuntu-24.04",
    },
}


def _extract_jobs_runs_on(workflow_text: str) -> dict[str, str]:
    """Extract job -> runs-on scalar value from a GitHub Actions workflow file."""
    jobs_match = re.search(r"(?m)^jobs:\n", workflow_text)
    assert jobs_match is not None, "Missing top-level jobs: block"
    body = workflow_text[jobs_match.end() :]

    job_blocks = list(re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):\n", body))
    results: dict[str, str] = {}
    for idx, match in enumerate(job_blocks):
        job_name = match.group(1)
        start = match.end()
        end = job_blocks[idx + 1].start() if idx + 1 < len(job_blocks) else len(body)
        block = body[start:end]

        inline = re.search(r"(?m)^    runs-on:\s*([^\n]+)$", block)
        assert inline is not None, f"Job {job_name!r} is missing runs-on"
        first = inline.group(1).strip()
        if first in (">-", ">", "|-", "|"):
            lines: list[str] = []
            for line in block[inline.end() :].splitlines():
                if not line.strip():
                    continue
                if not line.startswith("      "):
                    break
                lines.append(line.strip())
            results[job_name] = " ".join(lines)
        else:
            results[job_name] = first.strip("'\"")
    return results


def _extract_workflow_dispatch_inputs(workflow_text: str) -> dict[str, dict[str, str]]:
    """Extract workflow_dispatch input definitions (type, default)."""
    match = re.search(
        r"(?m)^  workflow_dispatch:\n(?:^    inputs:\n((?:^      [^\n]*\n| *\n)+))",
        workflow_text,
    )
    if match is None:
        return {}
    block = match.group(1)
    inputs: dict[str, dict[str, str]] = {}
    current: str | None = None
    for line in block.splitlines():
        name_match = re.match(r"^      ([A-Za-z0-9_-]+):\s*$", line)
        if name_match:
            current = name_match.group(1)
            inputs[current] = {}
            continue
        if current is not None:
            kv = re.match(r"^        ([A-Za-z0-9_-]+):\s*(.+?)\s*$", line)
            if kv:
                inputs[current][kv.group(1)] = kv.group(2).strip("'\"")
    return inputs


def _extract_concurrency(workflow_text: str) -> tuple[str, str]:
    """Extract top-level concurrency group and cancel-in-progress values."""
    match = re.search(
        r"(?m)^concurrency:\n((?:^  [^\n]*\n| *\n)+)",
        workflow_text,
    )
    assert match is not None, "Missing top-level concurrency: block"
    block = match.group(1)
    group_match = re.search(r"(?m)^  group:\s*(.+?)\s*$", block)
    cancel_match = re.search(r"(?m)^  cancel-in-progress:\s*(.+?)\s*$", block)
    assert group_match is not None, "Missing concurrency.group"
    assert cancel_match is not None, "Missing concurrency.cancel-in-progress"
    return (
        group_match.group(1).strip("'\""),
        cancel_match.group(1).strip("'\""),
    )


def _extract_jobs_if(workflow_text: str) -> dict[str, str | None]:
    """Extract job -> optional job-level if expression from a workflow file."""
    jobs_match = re.search(r"(?m)^jobs:\n", workflow_text)
    assert jobs_match is not None, "Missing top-level jobs: block"
    body = workflow_text[jobs_match.end() :]

    job_blocks = list(re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):\n", body))
    results: dict[str, str | None] = {}
    for idx, match in enumerate(job_blocks):
        job_name = match.group(1)
        start = match.end()
        end = job_blocks[idx + 1].start() if idx + 1 < len(job_blocks) else len(body)
        block = body[start:end]

        inline = re.search(r"(?m)^    if:\s*([^\n]+)$", block)
        if inline is None:
            results[job_name] = None
            continue
        first = inline.group(1).strip()
        if first in (">-", ">", "|-", "|"):
            lines: list[str] = []
            for line in block[inline.end() :].splitlines():
                if not line.strip():
                    continue
                if not line.startswith("      "):
                    break
                lines.append(line.strip())
            results[job_name] = " ".join(lines)
        else:
            results[job_name] = first
    return results


def _gha_truthy(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, str):
        return value != ""
    if isinstance(value, (int, float)):
        return value != 0
    # Arrays and objects are always truthy in GitHub Actions expressions.
    return True


def _gha_equal(left: Any, right: Any) -> bool:
    if isinstance(left, str) and isinstance(right, str):
        return left.lower() == right.lower()
    return left == right


def _tokenize_gha_expr(expr: str) -> list[tuple[str, str]]:
    token_spec = re.compile(
        r"\s*(?:"
        r"(?P<OP>&&|\|\||==|!=|[()])"
        r"|(?P<STR>'(?:''|[^'])*')"
        r"|(?P<IDENT>[A-Za-z_][A-Za-z0-9_.-]*)"
        r")"
    )
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        m = token_spec.match(expr, pos)
        if m is None:
            raise ValueError(f"Unexpected token at offset {pos} in expression: {expr!r}")
        if m.end() == pos:
            break
        pos = m.end()
        kind = m.lastgroup
        assert kind is not None
        tokens.append((kind, m.group(kind)))
    return tokens


class _GhaExprParser:
    """Minimal GitHub Actions expression evaluator for runs-on expressions."""

    def __init__(self, tokens: list[tuple[str, str]], contexts: dict[str, dict[str, Any]]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.contexts = contexts

    def _peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self, expected: str | None = None) -> tuple[str, str]:
        tok = self._peek()
        if tok is None:
            raise ValueError("Unexpected end of expression")
        if expected is not None and tok[1] != expected:
            raise ValueError(f"Expected {expected!r}, got {tok!r}")
        self.pos += 1
        return tok

    def parse(self) -> Any:
        val = self._parse_or()
        if self._peek() is not None:
            raise ValueError(f"Trailing tokens in expression: {self.tokens[self.pos:]!r}")
        return val

    def _parse_or(self) -> Any:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok == ("OP", "||"):
            self._consume("||")
            right = self._parse_and()
            left = left if _gha_truthy(left) else right
        return left

    def _parse_and(self) -> Any:
        left = self._parse_eq()
        while (tok := self._peek()) is not None and tok == ("OP", "&&"):
            self._consume("&&")
            right = self._parse_eq()
            left = right if _gha_truthy(left) else left
        return left

    def _parse_eq(self) -> Any:
        left = self._parse_primary()
        while (tok := self._peek()) is not None and tok[0] == "OP" and tok[1] in ("==", "!="):
            op = self._consume()[1]
            right = self._parse_primary()
            eq = _gha_equal(left, right)
            left = eq if op == "==" else not eq
        return left

    def _parse_primary(self) -> Any:
        tok = self._consume()
        kind, value = tok
        if kind == "OP" and value == "(":
            inner = self._parse_or()
            self._consume(")")
            return inner
        if kind == "STR":
            return value[1:-1].replace("''", "'")
        if kind == "IDENT":
            if self._peek() == ("OP", "("):
                self._consume("(")
                arg = self._parse_or()
                self._consume(")")
                if value.lower() == "fromjson":
                    assert isinstance(arg, str)
                    return json.loads(arg)
                raise ValueError(f"Unsupported function in runs-on expression: {value!r}")
            lower = value.lower()
            if lower == "true":
                return True
            if lower == "false":
                return False
            if lower == "null":
                return None
            parts = value.split(".")
            cur: Any = self.contexts
            for part in parts:
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    return ""
            return cur
        raise ValueError(f"Unexpected token {tok!r}")


def evaluate_runs_on(runs_on_raw: str, contexts: dict[str, dict[str, Any]]) -> Any:
    """Evaluate a workflow runs-on value (literal or ${{ ... }} expression)."""
    match = re.fullmatch(r"\$\{\{\s*(.+?)\s*\}\}", runs_on_raw)
    if match is None:
        return runs_on_raw
    tokens = _tokenize_gha_expr(match.group(1))
    return _GhaExprParser(tokens, contexts).parse()


def evaluate_gha_template(template: str, contexts: dict[str, dict[str, Any]]) -> str:
    """Evaluate a string containing zero or more ${{ ... }} expressions."""

    def _replace(match: re.Match[str]) -> str:
        tokens = _tokenize_gha_expr(match.group(1))
        val = _GhaExprParser(tokens, contexts).parse()
        return "" if val is None else str(val)

    return re.sub(r"\$\{\{\s*(.+?)\s*\}\}", _replace, template)


def evaluate_job_if(if_expr: str | None, contexts: dict[str, dict[str, Any]]) -> bool:
    """Evaluate a job-level if expression (None means unconditionally true)."""
    if if_expr is None:
        return True
    match = re.fullmatch(r"\$\{\{\s*(.+?)\s*\}\}", if_expr.strip())
    raw = match.group(1) if match is not None else if_expr.strip()
    tokens = _tokenize_gha_expr(raw)
    return _gha_truthy(_GhaExprParser(tokens, contexts).parse())


class RunnerSelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow_texts: dict[str, str] = {
            path.name: path.read_text(encoding="utf-8")
            for path in sorted(WORKFLOWS_DIR.glob("*.yml"))
        }
        cls.runs_on_by_workflow: dict[str, dict[str, str]] = {
            name: _extract_jobs_runs_on(text)
            for name, text in cls.workflow_texts.items()
            if name in OPT_IN_WORKFLOWS
        }

    def _ctx(
        self,
        *,
        event_name: str = "workflow_dispatch",
        repository: str = EXPECTED_REPO,
        ref: str = "refs/heads/main",
        enable_var: str | None = "true",
        inputs: dict[str, Any] | None = None,
    ) -> dict[str, dict[str, Any]]:
        vars_ctx: dict[str, Any] = {}
        if enable_var is not None:
            vars_ctx["ENABLE_SELF_HOSTED_RUNNERS"] = enable_var
        return {
            "github": {
                "event_name": event_name,
                "repository": repository,
                "ref": ref,
            },
            "vars": vars_ctx,
            "inputs": dict(inputs or {}),
        }

    def test_other_workflows_never_use_self_hosted_runners(self) -> None:
        for name, text in self.workflow_texts.items():
            if name in OPT_IN_WORKFLOWS:
                continue
            runs_on_map = _extract_jobs_runs_on(text)
            self.assertTrue(runs_on_map, f"Expected at least one job in {name}")
            for job_name, runner in runs_on_map.items():
                with self.subTest(workflow=name, job=job_name):
                    self.assertNotIn("self-hosted", runner.lower())
                    self.assertNotIn("${{", runner)

    def test_manual_inputs_are_boolean_and_default_false(self) -> None:
        for workflow, expected_names in EXPECTED_INPUTS.items():
            inputs = _extract_workflow_dispatch_inputs(self.workflow_texts[workflow])
            with self.subTest(workflow=workflow):
                self.assertEqual(set(inputs.keys()), set(expected_names))
                for input_name in expected_names:
                    self.assertEqual(inputs[input_name].get("type"), "boolean")
                    self.assertEqual(inputs[input_name].get("default"), "false")

    def test_verification_deep_preserves_daily_schedule(self) -> None:
        self.assertRegex(
            self.workflow_texts["verification-deep.yml"],
            r"(?m)^  schedule:\n    - cron: '37 7 \* \* \*'$",
        )

    def test_always_hosted_jobs_stay_static_hosted(self) -> None:
        for workflow, jobs in ALWAYS_HOSTED_JOBS.items():
            for job_name, expected_runner in jobs.items():
                with self.subTest(workflow=workflow, job=job_name):
                    self.assertEqual(
                        self.runs_on_by_workflow[workflow][job_name],
                        expected_runner,
                    )

    def test_all_guards_satisfied_selects_platform_qualified_self_hosted(self) -> None:
        for workflow, jobs in OPT_IN_JOBS.items():
            for job_name, (input_name, expected_labels, _hosted) in jobs.items():
                with self.subTest(workflow=workflow, job=job_name):
                    resolved = evaluate_runs_on(
                        self.runs_on_by_workflow[workflow][job_name],
                        self._ctx(inputs={input_name: True}),
                    )
                    self.assertEqual(resolved, expected_labels)

    def test_missing_or_false_repo_var_opt_in_stays_hosted(self) -> None:
        for bad_var in (None, "", "false", "0", "no", "yes", "1", "true "):
            for workflow, jobs in OPT_IN_JOBS.items():
                for job_name, (input_name, _labels, hosted_default) in jobs.items():
                    with self.subTest(workflow=workflow, job=job_name, enable_var=bad_var):
                        resolved = evaluate_runs_on(
                            self.runs_on_by_workflow[workflow][job_name],
                            self._ctx(enable_var=bad_var, inputs={input_name: True}),
                        )
                        self.assertEqual(resolved, hosted_default)

    def test_missing_or_false_dispatch_input_stays_hosted(self) -> None:
        for workflow, jobs in OPT_IN_JOBS.items():
            for job_name, (input_name, _labels, hosted_default) in jobs.items():
                for inputs_ctx in ({}, {input_name: False}):
                    with self.subTest(workflow=workflow, job=job_name, inputs=inputs_ctx):
                        resolved = evaluate_runs_on(
                            self.runs_on_by_workflow[workflow][job_name],
                            self._ctx(inputs=inputs_ctx),
                        )
                        self.assertEqual(resolved, hosted_default)

    def test_cross_platform_inputs_are_isolated_in_verification_deep(self) -> None:
        runs_on = self.runs_on_by_workflow["verification-deep.yml"]
        # Enabling Linux self-hosted must not move macOS job off macos-15.
        self.assertEqual(
            evaluate_runs_on(
                runs_on["sanitizers-and-dudect-macos"],
                self._ctx(inputs={"use_self_hosted_linux": True, "use_self_hosted_macos": False}),
            ),
            "macos-15",
        )
        # Enabling macOS self-hosted must not move Linux jobs off ubuntu-24.04.
        for linux_job in ("kani", "miri", "mutants", "fuzz", "proptest-deep"):
            with self.subTest(job=linux_job):
                self.assertEqual(
                    evaluate_runs_on(
                        runs_on[linux_job],
                        self._ctx(
                            inputs={"use_self_hosted_linux": False, "use_self_hosted_macos": True}
                        ),
                    ),
                    "ubuntu-24.04",
                )

    def test_non_main_refs_stay_hosted(self) -> None:
        non_main_refs = (
            "refs/heads/feature",
            "refs/heads/main-dev",
            "refs/heads/stitch/ci-self-hosted-test-runners",
            "refs/tags/v1.0.0",
            "refs/pull/189/merge",
            "",
        )
        for bad_ref in non_main_refs:
            for workflow, jobs in OPT_IN_JOBS.items():
                for job_name, (input_name, _labels, hosted_default) in jobs.items():
                    with self.subTest(workflow=workflow, job=job_name, ref=bad_ref):
                        resolved = evaluate_runs_on(
                            self.runs_on_by_workflow[workflow][job_name],
                            self._ctx(ref=bad_ref, inputs={input_name: True}),
                        )
                        self.assertEqual(resolved, hosted_default)

    def test_non_workflow_dispatch_events_stay_hosted(self) -> None:
        for event_name in ("push", "pull_request", "pull_request_target", "schedule", "merge_group"):
            for workflow, jobs in OPT_IN_JOBS.items():
                for job_name, (input_name, _labels, hosted_default) in jobs.items():
                    with self.subTest(workflow=workflow, job=job_name, event=event_name):
                        resolved = evaluate_runs_on(
                            self.runs_on_by_workflow[workflow][job_name],
                            self._ctx(event_name=event_name, inputs={input_name: True}),
                        )
                        self.assertEqual(resolved, hosted_default)

    def test_forks_stay_hosted(self) -> None:
        for fork_repo in ("contributor/catbird-mls", "joshlacal/catbird-mls-fork", ""):
            for workflow, jobs in OPT_IN_JOBS.items():
                for job_name, (input_name, _labels, hosted_default) in jobs.items():
                    with self.subTest(workflow=workflow, job=job_name, repo=fork_repo):
                        resolved = evaluate_runs_on(
                            self.runs_on_by_workflow[workflow][job_name],
                            self._ctx(repository=fork_repo, inputs={input_name: True}),
                        )
                        self.assertEqual(resolved, hosted_default)

    def test_verification_deep_concurrency_isolates_push_from_schedule_and_manual(self) -> None:
        group_template, _cancel = _extract_concurrency(
            self.workflow_texts["verification-deep.yml"]
        )
        groups = {
            event_name: evaluate_gha_template(
                group_template,
                self._ctx(event_name=event_name, ref="refs/heads/main"),
            )
            for event_name in ("push", "schedule", "workflow_dispatch")
        }
        for event_name, resolved in groups.items():
            with self.subTest(event=event_name):
                self.assertTrue(resolved)
                self.assertNotIn("${{", resolved)

        # A main push must never share a concurrency group with scheduled or
        # manual full verification runs.
        self.assertNotEqual(groups["push"], groups["schedule"])
        self.assertNotEqual(groups["push"], groups["workflow_dispatch"])
        self.assertNotEqual(groups["schedule"], groups["workflow_dispatch"])

        # Same event on different refs must remain isolated, while repeated
        # pushes on the same ref still share a group.
        other_ref_push = evaluate_gha_template(
            group_template,
            self._ctx(event_name="push", ref="refs/heads/other"),
        )
        self.assertNotEqual(groups["push"], other_ref_push)
        self.assertEqual(
            groups["push"],
            evaluate_gha_template(
                group_template,
                self._ctx(event_name="push", ref="refs/heads/main"),
            ),
        )

    def test_verification_deep_push_only_runs_tier2_push_subset(self) -> None:
        push_tier_jobs = {
            "fuzz",
            "android-targets",
            "apple-xcframework",
            "python-bindings",
        }
        job_ifs = _extract_jobs_if(self.workflow_texts["verification-deep.yml"])
        self.assertTrue(
            push_tier_jobs.issubset(job_ifs.keys()),
            f"Missing expected push-tier jobs: {push_tier_jobs - set(job_ifs.keys())}",
        )
        for job_name, if_expr in job_ifs.items():
            expected_on_push = job_name in push_tier_jobs
            with self.subTest(job=job_name, event="push"):
                self.assertEqual(
                    evaluate_job_if(if_expr, self._ctx(event_name="push")),
                    expected_on_push,
                    f"Job {job_name!r} has unexpected push trigger behavior (if={if_expr!r})",
                )
            for full_event in ("schedule", "workflow_dispatch"):
                with self.subTest(job=job_name, event=full_event):
                    self.assertTrue(
                        evaluate_job_if(if_expr, self._ctx(event_name=full_event)),
                        f"Job {job_name!r} must run on {full_event} (if={if_expr!r})",
                    )


if __name__ == "__main__":
    unittest.main()
