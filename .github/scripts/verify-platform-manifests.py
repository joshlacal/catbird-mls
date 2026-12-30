#!/usr/bin/env python3
"""Generate and verify Apple, Android, and Python platform artifact manifests against sibling pins."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any


SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
REQUIRED_SIBLINGS = ("Petrel", "PetrelCatbird", "catbird-atproto", "labyrinth", "mls-ds")
ANDROID_ABIS = {"arm64-v8a", "armeabi-v7a", "x86", "x86_64"}

PLATFORM_EXPECTED_ARTIFACTS: dict[str, tuple[str, ...]] = {
    "apple": (
        "CatbirdMLSFFI.xcframework.zip",
        "CatbirdMLS.swift",
    ),
    "android": (
        "catbird-mls-android.tar.gz",
        "android-native-build-manifest.json",
    ),
    "python": (
        "catbird-mls-python-macos.tar.gz",
    ),
}

PLATFORM_MANIFEST_FILENAMES: dict[str, str] = {
    "apple": "apple-artifact-manifest.json",
    "android": "android-artifact-manifest.json",
    "python": "python-artifact-manifest.json",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def digest_json(value: Any) -> str:
    return sha256_bytes(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )


def load_sibling_pins(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise ValueError(f"Missing sibling pins file: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(raw, dict) or not raw:
        raise ValueError(f"{path} must be a non-empty JSON object")

    pins: dict[str, str] = {}
    for repo, sha in raw.items():
        if not isinstance(repo, str) or not REPO_NAME_RE.fullmatch(repo):
            raise ValueError(f"{path}: invalid sibling repository name {repo!r}")
        if not isinstance(sha, str) or not SHA40_RE.fullmatch(sha):
            raise ValueError(
                f"{path}: sibling {repo!r} must map to a 40-char lowercase hex SHA, got {sha!r}"
            )
        pins[repo] = sha

    missing = [name for name in REQUIRED_SIBLINGS if name not in pins]
    if missing:
        raise ValueError(f"{path}: missing required sibling pins: {', '.join(missing)}")
    return dict(sorted(pins.items()))


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def build_platform_manifest(
    *,
    platform: str,
    dist_dir: Path,
    sibling_pins_path: Path,
    repository: str,
    ref: str,
    commit: str,
    run_url: str,
) -> dict[str, Any]:
    if platform not in PLATFORM_EXPECTED_ARTIFACTS:
        raise ValueError(f"Unsupported platform: {platform!r}")
    if not SHA40_RE.fullmatch(commit):
        raise ValueError(f"commit must be a 40-char lowercase hex SHA, got {commit!r}")
    pins = load_sibling_pins(sibling_pins_path)

    artifacts: dict[str, dict[str, Any]] = {}
    for filename in PLATFORM_EXPECTED_ARTIFACTS[platform]:
        artifact_path = dist_dir / filename
        if not artifact_path.is_file():
            raise ValueError(f"Missing expected {platform} artifact: {artifact_path}")
        size = artifact_path.stat().st_size
        if size <= 0:
            raise ValueError(f"Expected non-empty {platform} artifact: {artifact_path}")
        artifacts[filename] = {
            "sha256": sha256_file(artifact_path),
            "bytes": size,
        }

    return {
        "schema": 1,
        "platform": platform,
        "repository": repository,
        "ref": ref,
        "commit": commit,
        "run": run_url,
        "siblings": pins,
        "artifacts": artifacts,
    }


def verify_android_native_manifest(path: Path, expected_commit: str) -> None:
    if not path.is_file():
        raise ValueError(f"Missing Android native build manifest: {path}")
    try:
        receipt = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc

    if not isinstance(receipt, dict):
        raise ValueError(f"{path}: manifest must be a JSON object")
    if receipt.get("schema") != 2:
        raise ValueError(f"{path}: expected schema 2, got {receipt.get('schema')!r}")
    if receipt.get("kind") != "android":
        raise ValueError(f"{path}: expected kind 'android', got {receipt.get('kind')!r}")

    inputs = receipt.get("inputs")
    if not isinstance(inputs, dict):
        raise ValueError(f"{path}: missing inputs object")
    if digest_json(inputs) != receipt.get("inputs_sha256"):
        raise ValueError(f"{path}: inputs_sha256 does not match inputs payload")

    revision = inputs.get("native_source_revision")
    if revision != expected_commit:
        raise ValueError(
            f"{path}: native_source_revision {revision!r} does not match expected commit {expected_commit!r}"
        )

    abis = receipt.get("abis")
    if not isinstance(abis, list) or set(abis) != ANDROID_ABIS:
        raise ValueError(
            f"{path}: expected complete Android ABI set {sorted(ANDROID_ABIS)}, got {abis!r}"
        )

    artifacts = receipt.get("artifacts")
    if not isinstance(artifacts, dict):
        raise ValueError(f"{path}: missing artifacts object")
    expected_entries = {"src/main/kotlin/blue/catbird/mls/catbird_mls.kt"} | {
        f"src/main/jniLibs/{abi}/libcatbird_mls.so" for abi in ANDROID_ABIS
    }
    missing_entries = sorted(expected_entries - set(artifacts.keys()))
    if missing_entries:
        raise ValueError(
            f"{path}: missing Android native build entries: {', '.join(missing_entries)}"
        )


def verify_platform_manifests(
    *,
    dist_dir: Path,
    sibling_pins_path: Path,
    expected_repository: str,
    expected_ref: str,
    expected_commit: str,
    run_url: str,
) -> dict[str, Any]:
    if not SHA40_RE.fullmatch(expected_commit):
        raise ValueError(
            f"expected_commit must be a 40-char lowercase hex SHA, got {expected_commit!r}"
        )
    expected_pins = load_sibling_pins(sibling_pins_path)

    verified_platforms: dict[str, dict[str, Any]] = {}
    combined_artifacts: dict[str, dict[str, Any]] = {}

    for platform, manifest_name in PLATFORM_MANIFEST_FILENAMES.items():
        manifest_path = dist_dir / manifest_name
        if not manifest_path.is_file():
            raise ValueError(f"Missing {platform} artifact manifest: {manifest_path}")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON in {manifest_path}: {exc}") from exc

        if not isinstance(manifest, dict):
            raise ValueError(f"{manifest_path}: manifest must be a JSON object")
        if manifest.get("schema") != 1:
            raise ValueError(
                f"{manifest_path}: expected schema 1, got {manifest.get('schema')!r}"
            )
        if manifest.get("platform") != platform:
            raise ValueError(
                f"{manifest_path}: expected platform {platform!r}, got {manifest.get('platform')!r}"
            )
        if manifest.get("repository") != expected_repository:
            raise ValueError(
                f"{manifest_path}: repository {manifest.get('repository')!r} != {expected_repository!r}"
            )
        if manifest.get("ref") != expected_ref:
            raise ValueError(
                f"{manifest_path}: ref {manifest.get('ref')!r} != {expected_ref!r}"
            )
        if manifest.get("commit") != expected_commit:
            raise ValueError(
                f"{manifest_path}: commit {manifest.get('commit')!r} != {expected_commit!r}"
            )

        siblings = manifest.get("siblings")
        if not isinstance(siblings, dict) or siblings != expected_pins:
            raise ValueError(
                f"{manifest_path}: sibling pins do not match {sibling_pins_path}"
            )

        artifacts = manifest.get("artifacts")
        expected_names = set(PLATFORM_EXPECTED_ARTIFACTS[platform])
        if not isinstance(artifacts, dict) or set(artifacts.keys()) != expected_names:
            raise ValueError(
                f"{manifest_path}: expected artifacts {sorted(expected_names)}, got {sorted(artifacts.keys()) if isinstance(artifacts, dict) else artifacts!r}"
            )

        for filename in sorted(expected_names):
            entry = artifacts[filename]
            if not isinstance(entry, dict):
                raise ValueError(f"{manifest_path}: invalid artifact entry for {filename}")
            recorded_sha = entry.get("sha256")
            recorded_bytes = entry.get("bytes")
            if not isinstance(recorded_sha, str) or not SHA256_RE.fullmatch(recorded_sha):
                raise ValueError(
                    f"{manifest_path}: invalid sha256 for {filename}: {recorded_sha!r}"
                )
            if not isinstance(recorded_bytes, int) or recorded_bytes <= 0:
                raise ValueError(
                    f"{manifest_path}: invalid byte size for {filename}: {recorded_bytes!r}"
                )

            artifact_path = dist_dir / filename
            if not artifact_path.is_file():
                raise ValueError(f"{manifest_path}: missing artifact on disk: {artifact_path}")
            actual_bytes = artifact_path.stat().st_size
            actual_sha = sha256_file(artifact_path)
            if actual_bytes != recorded_bytes:
                raise ValueError(
                    f"{manifest_path}: {filename} size {actual_bytes} != recorded {recorded_bytes}"
                )
            if actual_sha != recorded_sha:
                raise ValueError(
                    f"{manifest_path}: {filename} sha256 {actual_sha} != recorded {recorded_sha}"
                )
            combined_artifacts[filename] = {
                "sha256": actual_sha,
                "bytes": actual_bytes,
                "platform": platform,
            }

        verified_platforms[platform] = {
            "manifest": manifest_name,
            "sha256": sha256_file(manifest_path),
            "bytes": manifest_path.stat().st_size,
        }

    verify_android_native_manifest(
        dist_dir / "android-native-build-manifest.json",
        expected_commit=expected_commit,
    )

    return {
        "schema": 1,
        "mode": "read-only-verify",
        "repository": expected_repository,
        "ref": expected_ref,
        "commit": expected_commit,
        "run": run_url,
        "siblings": expected_pins,
        "platforms": verified_platforms,
        "artifacts": combined_artifacts,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    writer = sub.add_parser(
        "write-platform-manifest",
        help="Write a single-platform artifact manifest pinned to .github/sibling-pins.json.",
    )
    writer.add_argument("--platform", choices=sorted(PLATFORM_EXPECTED_ARTIFACTS), required=True)
    writer.add_argument("--dist-dir", type=Path, required=True)
    writer.add_argument("--sibling-pins", type=Path, required=True)
    writer.add_argument("--repository", required=True)
    writer.add_argument("--ref", required=True)
    writer.add_argument("--commit", required=True)
    writer.add_argument("--run-url", required=True)
    writer.add_argument("--output", type=Path, required=True)

    verifier = sub.add_parser(
        "verify",
        help="Verify Apple, Android, and Python artifact manifests against .github/sibling-pins.json.",
    )
    verifier.add_argument("--dist-dir", type=Path, required=True)
    verifier.add_argument("--sibling-pins", type=Path, required=True)
    verifier.add_argument("--expected-repository", required=True)
    verifier.add_argument("--expected-ref", required=True)
    verifier.add_argument("--expected-commit", required=True)
    verifier.add_argument("--run-url", required=True)
    verifier.add_argument("--output", type=Path)

    args = parser.parse_args(argv)

    if args.command == "write-platform-manifest":
        manifest = build_platform_manifest(
            platform=args.platform,
            dist_dir=args.dist_dir,
            sibling_pins_path=args.sibling_pins,
            repository=args.repository,
            ref=args.ref,
            commit=args.commit,
            run_url=args.run_url,
        )
        write_json(args.output, manifest)
        print(
            f"OK: wrote {args.platform} artifact manifest {args.output} "
            f"({len(manifest['artifacts'])} artifacts, {len(manifest['siblings'])} sibling pins)"
        )
        return 0

    combined = verify_platform_manifests(
        dist_dir=args.dist_dir,
        sibling_pins_path=args.sibling_pins,
        expected_repository=args.expected_repository,
        expected_ref=args.expected_ref,
        expected_commit=args.expected_commit,
        run_url=args.run_url,
    )
    if args.output is not None:
        write_json(args.output, combined)
    print(
        f"OK: verified Apple, Android, and Python artifact manifests against {args.sibling_pins} "
        f"({len(combined['artifacts'])} artifacts, {len(combined['siblings'])} sibling pins)"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
