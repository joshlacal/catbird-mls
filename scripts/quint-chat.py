#!/usr/bin/env python3
"""Generate reproducible Quint delivery schedules and replay them through two MLS clients."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
MODEL = "tests/quint/chat_delivery.qnt"
QUINT_VERSION = "0.33.1"
BACKEND = "typescript"
TEST = "quint_delivery::replay_traces"
SCENARIOS = {
    "lostReplyRestartRetryPeerSyncTest": "delivery-witness",
    "reconciledRetryTest": "reconciled-retry",
    "laterBobSendWhilePendingTest": "later-send",
    "interleavedSendAndReadTest": "interleaved",
}


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def seed_value(value):
    seed = int(value, 0)
    if not 0 <= seed < 2**64:
        raise argparse.ArgumentTypeError("must fit in an unsigned 64-bit integer")
    return seed


def run_process(command, **kwargs):
    print("+", shlex.join(map(str, command)), flush=True)
    return subprocess.run(command, cwd=ROOT, check=True, **kwargs)


def trace_digests(directory):
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(directory.glob("*.itf.json")) if path.is_file()}


def generate(args):
    # Keep the directory on failure, including partial output from Quint.
    if args.out:
        out = args.out.resolve()
        out.mkdir(parents=True, exist_ok=False)
    else:
        out = Path(tempfile.mkdtemp(prefix="quint-chat-")).resolve()
    seed = args.seed if args.seed is not None else secrets.randbits(64)
    print(f"Campaign seed={hex(seed)}  traces={args.traces}  steps={args.steps}  dir={out}", flush=True)
    # Use the same backend in CI and on developer machines. A saved ITF file
    # replays without Node, Quint, or the original random generator.
    quint = ["npx", "--yes", f"--package=@informalsystems/quint@{QUINT_VERSION}", "quint"]
    model_tests = out / "model-tests"
    model_tests.mkdir()
    run_process([*quint, "test", MODEL, f"--backend={BACKEND}", "--seed=0x1",
                 f"--out-itf={model_tests / '{test}.itf.json'}"])
    # The deliberately broken model test is kept in model-tests/. Replay only
    # the named, valid scenarios at the top level alongside the random samples.
    for name, stem in SCENARIOS.items():
        generated = model_tests / f"{name}.itf.json"
        filename = f"{stem}.itf.json"
        committed = ROOT / "tests/quint" / filename
        if stem in ("delivery-witness", "reconciled-retry"):
            fixed = json.loads(committed.read_text())
            fresh = json.loads(generated.read_text())
            if (fixed["vars"], fixed["states"]) != (fresh["vars"], fresh["states"]):
                raise ValueError(f"Regenerated witness differs from {committed}; inspect {generated}")
        shutil.copyfile(generated, out / filename)
    common = [*quint, "run", MODEL, f"--backend={BACKEND}", "--invariant=allInvariants",
              "--verbosity=1"]
    run_process([*common, f"--seed={hex(seed)}", f"--max-samples={args.traces}",
                 f"--n-traces={args.traces}", f"--max-steps={args.steps}",
                 f"--out-itf={out / 'schedule-{seq}.itf.json'}"])
    schedules = sorted(out.glob("schedule-*.itf.json"))
    if len(schedules) != args.traces:
        raise ValueError(f"Expected {args.traces} generated schedules, got {len(schedules)}")
    counts = Counter()
    for path in schedules:
        states = json.loads(path.read_text())["states"]
        if len(states) != args.steps + 1:
            raise ValueError(f"{path} stopped after {len(states) - 1} of {args.steps} steps")
        counts.update(state["lastAction"] for state in states[1:])
    summary = dict(quint=QUINT_VERSION, backend=BACKEND, seed=hex(seed),
                   schedules=len(schedules), steps=args.steps, generated_actions=dict(sorted(counts.items())),
                   files=trace_digests(out))
    (out / "campaign.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Random action counts: {dict(sorted(counts.items()))}", flush=True)
    return out


def replay(path):
    source = path.resolve(strict=True)
    if not (source.is_dir() or source.name.endswith(".itf.json")):
        raise ValueError(f"Expected an ITF trace or a directory of traces: {source}")
    if source.is_dir() and (source / "campaign.json").exists():
        manifest = json.loads((source / "campaign.json").read_text())
        if trace_digests(source) != manifest["files"]:
            raise ValueError(f"Trace files differ from the saved campaign in {source}")
    command = ["cargo", "test", "--locked", "--features", "sim", "--test",
               "client_live_chat_data_plane", TEST, "--", "--exact", "--ignored", "--nocapture",
               "--color", "never", "--format", "pretty"]
    # Developer machines coordinate heavy jobs via ctl. CI may use Cargo directly.
    ctl = shutil.which("ctl")
    if ctl is None and (Path.home() / ".cargo/bin/ctl").is_file():
        ctl = str(Path.home() / ".cargo/bin/ctl")
    if ctl:
        command = [ctl, "run", "--slot", "cargo", "--", *command]
    # Cargo also exits zero if a renamed/filtered test matches nothing.
    # With the exact filter, the libtest summary must record one successful test.
    print("+", shlex.join(command), flush=True)
    env = dict(os.environ, CATBIRD_QUINT_TRACES=str(source))
    with subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True) as proc:
        passed = False
        for line in proc.stdout:
            print(line, end="", flush=True)
            if line.startswith("test result: ok. 1 passed; 0 failed;"):
                passed = True
        if proc.wait():
            raise subprocess.CalledProcessError(proc.returncode, command)
    if not passed:
        raise ValueError(f"Missing success record for {TEST}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    campaign = modes.add_parser("run", help="generate schedules and replay the campaign")
    campaign.add_argument("--seed", type=seed_value, help="decimal or 0x-prefixed seed (default: random)")
    campaign.add_argument("--traces", type=positive, default=8, help="random schedules (default: 8)")
    campaign.add_argument("--steps", type=positive, default=16, help="actions per schedule (default: 16)")
    campaign.add_argument("--out", type=Path, help="new campaign directory (default: a temporary directory)")
    campaign.add_argument("--generate-only", action="store_true", help="save schedules without running the SDK")
    saved = modes.add_parser("replay", help="replay a saved ITF file or directory without regenerating")
    saved.add_argument("path", type=Path)
    args = parser.parse_args()
    if args.mode == "replay":
        replay(args.path)
    else:
        out = generate(args)
        if not args.generate_only:
            replay(out)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
