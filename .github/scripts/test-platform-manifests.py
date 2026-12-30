#!/usr/bin/env python3
"""Unit and dry-run tests for platform artifact manifest verification and read-only workflow invariants."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parent
GITHUB_DIR = SCRIPTS_DIR.parent
WORKFLOWS_DIR = GITHUB_DIR / "workflows"
SIBLING_PINS_PATH = GITHUB_DIR / "sibling-pins.json"
VERIFIER_SCRIPT = SCRIPTS_DIR / "verify-platform-manifests.py"

SPEC = importlib.util.spec_from_file_location("verify_platform_manifests", VERIFIER_SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


SAMPLE_REPO = "joshlacal/catbird-mls"
SAMPLE_REF = "refs/heads/main"
SAMPLE_COMMIT = "a" * 40
SAMPLE_RUN_URL = "https://github.com/joshlacal/catbird-mls/actions/runs/123456789"


def _write_android_native_manifest(path: Path, commit: str, abis: list[str] | None = None) -> None:
    selected_abis = (
        ["arm64-v8a", "armeabi-v7a", "x86", "x86_64"] if abis is None else abis
    )
    inputs = {
        "native_source_revision": commit,
        "native_source_tree": "b" * 40,
        "features": "labyrinth",
    }
    artifacts = {
        "src/main/kotlin/blue/catbird/mls/catbird_mls.kt": {
            "sha256": "c" * 64,
            "bytes": 128,
        }
    }
    for abi in selected_abis:
        artifacts[f"src/main/jniLibs/{abi}/libcatbird_mls.so"] = {
            "sha256": "d" * 64,
            "bytes": 256,
        }
    receipt = {
        "schema": 2,
        "kind": "android",
        "abis": sorted(selected_abis),
        "inputs": inputs,
        "inputs_sha256": MOD.digest_json(inputs),
        "artifacts": artifacts,
    }
    path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _populate_dry_run_bundle(dist_dir: Path, commit: str = SAMPLE_COMMIT) -> None:
    (dist_dir / "CatbirdMLSFFI.xcframework.zip").write_bytes(b"fake-xcframework-zip")
    (dist_dir / "CatbirdMLS.swift").write_text("// fake swift bindings\n", encoding="utf-8")
    (dist_dir / "catbird-mls-android.tar.gz").write_bytes(b"fake-android-tarball")
    _write_android_native_manifest(dist_dir / "android-native-build-manifest.json", commit)
    (dist_dir / "catbird-mls-python-macos.tar.gz").write_bytes(b"fake-python-tarball")

    for platform, manifest_name in MOD.PLATFORM_MANIFEST_FILENAMES.items():
        subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "write-platform-manifest",
                "--platform",
                platform,
                "--dist-dir",
                str(dist_dir),
                "--sibling-pins",
                str(SIBLING_PINS_PATH),
                "--repository",
                SAMPLE_REPO,
                "--ref",
                SAMPLE_REF,
                "--commit",
                commit,
                "--run-url",
                SAMPLE_RUN_URL,
                "--output",
                str(dist_dir / manifest_name),
            ],
            check=True,
            capture_output=True,
            text=True,
        )


class PlatformManifestVerifierTests(unittest.TestCase):
    def test_dry_run_verifies_apple_android_python_against_repo_sibling_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist_dir = Path(tmp)
            _populate_dry_run_bundle(dist_dir)
            combined_path = dist_dir / "catbird-mls-platform-verify-manifest.json"
            result = subprocess.run(
                [
                    sys.executable,
                    str(VERIFIER_SCRIPT),
                    "verify",
                    "--dist-dir",
                    str(dist_dir),
                    "--sibling-pins",
                    str(SIBLING_PINS_PATH),
                    "--expected-repository",
                    SAMPLE_REPO,
                    "--expected-ref",
                    SAMPLE_REF,
                    "--expected-commit",
                    SAMPLE_COMMIT,
                    "--run-url",
                    SAMPLE_RUN_URL,
                    "--output",
                    str(combined_path),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertIn("OK: verified Apple, Android, and Python artifact manifests", result.stdout)
            combined = json.loads(combined_path.read_text(encoding="utf-8"))
            self.assertEqual(combined["mode"], "read-only-verify")
            self.assertEqual(
                combined["siblings"],
                json.loads(SIBLING_PINS_PATH.read_text(encoding="utf-8")),
            )
            self.assertEqual(set(combined["platforms"].keys()), {"apple", "android", "python"})
            self.assertEqual(
                set(combined["artifacts"].keys()),
                {
                    "CatbirdMLSFFI.xcframework.zip",
                    "CatbirdMLS.swift",
                    "catbird-mls-android.tar.gz",
                    "android-native-build-manifest.json",
                    "catbird-mls-python-macos.tar.gz",
                },
            )

    def test_rejects_drifted_sibling_pin_in_any_platform_manifest(self) -> None:
        for platform, manifest_name in MOD.PLATFORM_MANIFEST_FILENAMES.items():
            with self.subTest(platform=platform):
                with tempfile.TemporaryDirectory() as tmp:
                    dist_dir = Path(tmp)
                    _populate_dry_run_bundle(dist_dir)
                    manifest_path = dist_dir / manifest_name
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    manifest["siblings"]["labyrinth"] = "0" * 40
                    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

                    with self.assertRaisesRegex(ValueError, "sibling pins do not match"):
                        MOD.verify_platform_manifests(
                            dist_dir=dist_dir,
                            sibling_pins_path=SIBLING_PINS_PATH,
                            expected_repository=SAMPLE_REPO,
                            expected_ref=SAMPLE_REF,
                            expected_commit=SAMPLE_COMMIT,
                            run_url=SAMPLE_RUN_URL,
                        )

    def test_rejects_commit_mismatch_across_platform_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist_dir = Path(tmp)
            _populate_dry_run_bundle(dist_dir)
            manifest_path = dist_dir / "python-artifact-manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["commit"] = "f" * 40
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "commit .* !="):
                MOD.verify_platform_manifests(
                    dist_dir=dist_dir,
                    sibling_pins_path=SIBLING_PINS_PATH,
                    expected_repository=SAMPLE_REPO,
                    expected_ref=SAMPLE_REF,
                    expected_commit=SAMPLE_COMMIT,
                    run_url=SAMPLE_RUN_URL,
                )

    def test_rejects_tampered_artifact_checksum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist_dir = Path(tmp)
            _populate_dry_run_bundle(dist_dir)
            (dist_dir / "CatbirdMLS.swift").write_text("// tampered!\n", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "size|sha256"):
                MOD.verify_platform_manifests(
                    dist_dir=dist_dir,
                    sibling_pins_path=SIBLING_PINS_PATH,
                    expected_repository=SAMPLE_REPO,
                    expected_ref=SAMPLE_REF,
                    expected_commit=SAMPLE_COMMIT,
                    run_url=SAMPLE_RUN_URL,
                )

    def test_rejects_incomplete_android_native_build_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist_dir = Path(tmp)
            _populate_dry_run_bundle(dist_dir)
            native_path = dist_dir / "android-native-build-manifest.json"
            _write_android_native_manifest(native_path, SAMPLE_COMMIT, abis=["arm64-v8a"])
            # Refresh android-artifact-manifest so the native manifest check itself is exercised.
            android_manifest = MOD.build_platform_manifest(
                platform="android",
                dist_dir=dist_dir,
                sibling_pins_path=SIBLING_PINS_PATH,
                repository=SAMPLE_REPO,
                ref=SAMPLE_REF,
                commit=SAMPLE_COMMIT,
                run_url=SAMPLE_RUN_URL,
            )
            MOD.write_json(dist_dir / "android-artifact-manifest.json", android_manifest)

            with self.assertRaisesRegex(ValueError, "expected complete Android ABI set"):
                MOD.verify_platform_manifests(
                    dist_dir=dist_dir,
                    sibling_pins_path=SIBLING_PINS_PATH,
                    expected_repository=SAMPLE_REPO,
                    expected_ref=SAMPLE_REF,
                    expected_commit=SAMPLE_COMMIT,
                    run_url=SAMPLE_RUN_URL,
                )


class ReadOnlyWorkflowContractTests(unittest.TestCase):
    def test_automated_release_workflow_is_removed(self) -> None:
        self.assertFalse((WORKFLOWS_DIR / "release.yml").exists())

    def test_platform_artifacts_verify_workflow_is_explicit_and_read_only(self) -> None:
        workflow_path = WORKFLOWS_DIR / "platform-artifacts-verify.yml"
        self.assertTrue(workflow_path.is_file(), f"Missing {workflow_path}")
        text = workflow_path.read_text(encoding="utf-8")

        # Explicit workflow_dispatch trigger only (no push/tags trigger).
        self.assertRegex(text, r"(?m)^on:\n  workflow_dispatch:\s*$")
        self.assertNotRegex(text, r"(?m)^  push:")
        self.assertNotRegex(text, r"(?m)^\s+tags:")

        # Strictly read-only permissions (no write permissions anywhere, and no actions: read).
        self.assertNotRegex(text, r"(?m)^\s*[a-z-]+:\s*write\b")
        self.assertNotRegex(text, r"(?m)^\s*actions:\s*read\b")

        # Same-run artifacts must use immutable pinned actions/download-artifact steps per directory.
        self.assertNotIn("gh run download", text)
        self.assertNotIn("GH_TOKEN", text)
        self.assertEqual(
            len(re.findall(r"uses:\s+actions/download-artifact@[0-9a-f]{40}\b", text)),
            3,
        )

        # No GitHub Release or tag publishing commands.
        self.assertNotIn("gh release", text)
        self.assertNotIn("git tag", text)


if __name__ == "__main__":
    unittest.main()
