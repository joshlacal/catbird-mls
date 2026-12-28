#!/usr/bin/env python3
"""Sync and verify the canonical clean-chat lexicon copy.

The runtime crate consumes the single checked-in schema at
``src/chat_v2/transcript/vectors/blue.catbird.chat.defs.json``.
``--check-mirror`` verifies that the checked-in copy, the canonical
``PetrelCatbird`` lexicon, and the ``mls-ds`` mirror are byte-identical.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys


SOURCE_RELATIVE = Path(
    "PetrelCatbird/lexicons/blue/catbird/chat/blue.catbird.chat.defs.json"
)
MIRROR_RELATIVE = Path(
    "mls-ds/lexicon/blue/catbird/chat/blue.catbird.chat.defs.json"
)
ARTIFACT_RELATIVE = Path(
    "src/chat_v2/transcript/vectors/blue.catbird.chat.defs.json"
)
GENERATOR_NAME = "scripts/generate_chat_schema.py"


def repository_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "PetrelCatbird").is_dir() and (parent / "mls-ds").is_dir():
            return parent
    return Path(__file__).resolve().parents[2]


def petrel_catbird_root() -> Path:
    override = os.environ.get("PETREL_CATBIRD_ROOT")
    if override:
        return Path(override).resolve()
    return repository_root() / "PetrelCatbird"


def source_path(value: str | Path | None) -> Path:
    rel = Path(value or SOURCE_RELATIVE)
    if rel.parts and rel.parts[0] == "PetrelCatbird":
        return (petrel_catbird_root() / Path(*rel.parts[1:])).resolve()
    return (repository_root() / rel).resolve()


def artifact_path(value: str | Path | None) -> Path:
    return (Path(__file__).resolve().parents[1] / (value or ARTIFACT_RELATIVE)).resolve()


def load_defs_bytes(path: Path) -> tuple[bytes, str]:
    raw = path.read_bytes()
    parsed = json.loads(raw)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("defs"), dict):
        raise ValueError(f"{path} is not a defs lexicon object")
    digest = hashlib.sha256(raw).hexdigest()
    return raw, digest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", help="canonical lexicon path, relative to the monorepo")
    parser.add_argument("--artifact", help="artifact path, relative to catbird-mls")
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the checked-in artifact instead of writing it",
    )
    parser.add_argument(
        "--check-mirror",
        action="store_true",
        help="verify the checked-in schema, PetrelCatbird source, and mls-ds mirror are byte-identical",
    )
    args = parser.parse_args()

    canonical_file = source_path(args.source)
    destination = artifact_path(args.artifact)
    canonical_bytes, canonical_digest = load_defs_bytes(canonical_file)

    if args.check_mirror:
        checked_in_bytes, checked_in_digest = load_defs_bytes(destination)
        if checked_in_bytes != canonical_bytes:
            raise ValueError(
                f"{destination} differs from canonical source {canonical_file} "
                f"(checked-in {checked_in_digest}, canonical {canonical_digest})"
            )
        mirror_file = source_path(MIRROR_RELATIVE)
        if mirror_file.exists():
            mirror_bytes, mirror_digest = load_defs_bytes(mirror_file)
            if mirror_bytes != canonical_bytes:
                raise ValueError(
                    "mls-ds lexicon mirror differs from PetrelCatbird canonical source "
                    f"(canonical {canonical_digest}, mirror {mirror_digest})"
                )
            print(
                f"{ARTIFACT_RELATIVE} and {MIRROR_RELATIVE}: verified exact mirror of "
                f"{SOURCE_RELATIVE} (SHA-256 {canonical_digest})"
            )
        else:
            print(
                f"{ARTIFACT_RELATIVE}: verified exact mirror of "
                f"{SOURCE_RELATIVE} (SHA-256 {canonical_digest})"
            )
        return 0

    if args.check:
        actual_bytes, actual_digest = load_defs_bytes(destination)
        if actual_bytes != canonical_bytes:
            raise ValueError(
                f"{destination} is stale (checked-in {actual_digest}, canonical {canonical_digest}); "
                f"run {GENERATOR_NAME}"
            )
        print(f"{destination}: verified source SHA-256 {canonical_digest}")
        return 0

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(canonical_bytes)
    print(f"{destination}: synced from source SHA-256 {canonical_digest}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"generate_chat_schema.py: {error}", file=sys.stderr)
        raise SystemExit(1)
