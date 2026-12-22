#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Run a short receipt check on the pipelock executable inside a packaged release archive.

The archive must be the linux/amd64 one for this version, checksums.txt must
name its digest, and its executable must be the one the frozen build of this
commit, run and attempt recorded. Only then does that extracted executable
serve ordinary synthetic traffic through scripts/receipt-load, with one restart
halfway. Every request must have its signed receipts, the executable's own
verify command must accept them, and the harness must report that it ran this
exact file.

Any refusal or failure exits 1 and writes no evidence. A pass writes one JSON
record naming the archive, the executable, the frozen manifest, the commit and
the run. This is a short functional check: it does not replace longer receipt
runs, other platforms or other receipt formats.

  release_receipt_check.py --dist DIR --frozen DIR --harness BIN --work DIR --evidence FILE \\
      --version V --commit C --tree T --run-id R --freeze-attempt A
"""

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tarfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import frozen_artifact as fa  # noqa: E402

GOOS, GOARCH = "linux", "amd64"
RECIPE = "receipt-check/legacy-2k-restart-v1"
REQUESTS, WARMUP, CHAINS, CONCURRENCY, RESTART_AFTER = 2000, 200, 8, 128, 1000
HARNESS_ARGS = [
    "--modes", "required", "--requests", str(REQUESTS), "--warmup", str(WARMUP), "--concurrency", str(CONCURRENCY),
    "--chains", str(CHAINS), "--destinations", "per-request", "--restart-after", str(RESTART_AFTER),
    "--ready-timeout", "120s", "--request-timeout", "300s", "--verify-timeout", "600s",
]
# Longer than a healthy run on a shared runner, shorter than the job's own limit.
HARNESS_SECONDS = 1200
TIMEOUT_GRACE_SECONDS = 30
RESULT = os.path.join(f"chains-{CHAINS}-required", "result.json")
HEX64 = re.compile(r"[0-9a-f]{64}")


def packaged_executable(dist, frozen, version, commit, tree, run_id, freeze_attempt):
    """The archive's executable, proved to be the frozen one. Returns its bytes and the identities it was proved against."""
    for label, value in (("version", version), ("commit", commit), ("tree", tree), ("run id", run_id), ("freeze attempt", freeze_attempt)):
        if not value:
            raise fa.FrozenError(f"no {label} given")
    manifest, _ = fa.verify(frozen, GOOS, GOARCH, version=version, commit=commit, run_id=run_id, run_attempt=freeze_attempt)
    if manifest.get("tree") != tree:
        raise fa.FrozenError(f"manifest tree {manifest.get('tree')!r} is not {tree!r}")
    want = next(f["sha256"] for f in manifest["files"] if (f["id"], f["goos"], f["goarch"]) == ("pipelock", GOOS, GOARCH))
    name = fa.archive_name("pipelock", version, GOOS, GOARCH)
    archive = os.path.join(dist, name)
    if not os.path.isfile(archive):
        raise fa.FrozenError(f"{name}: missing")
    digest = fa.sha256_file(archive)
    with open(os.path.join(dist, "checksums.txt"), encoding="utf-8") as handle:
        named = [line.split()[0] for line in handle if line.split()[1:] == [name]]
    if named != [digest]:
        raise fa.FrozenError(f"{name}: checksums.txt does not name its digest")
    payload = fa.archive_member(archive, fa.binary_name("pipelock", GOOS))
    got = hashlib.sha256(payload).hexdigest()
    if got != want:
        raise fa.FrozenError(f"{name}: packaged pipelock is {got}, not the frozen {want}")
    return payload, {"archive": name, "archive_sha256": digest, "binary_sha256": got,
                     "manifest_sha256": fa.sha256_file(os.path.join(frozen, "manifest.json"))}


def judge(result, binary_sha256):
    """Every reason this harness result is not a full pass of the recipe on exactly this file."""
    def at(*keys):
        value = result
        for key in keys:
            value = value.get(key) if isinstance(value, dict) else None
        return value

    total = REQUESTS + WARMUP
    want = {
        ("schema_version",): 2, ("mode",): "required", ("receipt_format",): "legacy", ("receipt_chains",): CHAINS,
        ("requests",): REQUESTS, ("warmup_requests",): WARMUP, ("concurrency",): CONCURRENCY,
        ("inputs", "binary", "sha256"): binary_sha256,
        ("inputs", "workload", "destinations"): "per-request",
        ("performance", "verdict"): "measured", ("performance", "errors"): 0, ("performance", "body_read_errors"): 0,
        ("performance", "unexpected"): 0, ("performance", "not_run"): 0,
        ("integrity", "verdict"): "pass", ("integrity", "receipt_attribution"): "per_request_destination",
        ("integrity", "receipt_missing"): 0,
        ("integrity", "receipt_header", "expected"): total, ("integrity", "receipt_header", "missing"): 0,
        ("integrity", "receipt_header", "mismatch"): 0, ("integrity", "sink", "status"): "ok",
        ("integrity", "verify", "ran"): True, ("integrity", "verify", "exit"): 0,
        ("integrity", "shutdown", "clean"): True,
        ("restart", "after_requests"): RESTART_AFTER, ("restart", "ready"): True, ("restart", "shutdown", "clean"): True,
        ("restart", "verify_before_restart", "ran"): True, ("restart", "verify_before_restart", "exit"): 0,
    }
    wrong = [f"{'.'.join(path)} is {at(*path)!r}, not {value!r}" for path, value in want.items()
             if at(*path) != value or type(at(*path)) is not type(value)]
    source_sha256 = at("inputs", "harness", "source_sha256")
    if not isinstance(source_sha256, str) or not HEX64.fullmatch(source_sha256):
        wrong.append("the harness source digest is missing")
    return wrong


def check(args):
    payload, identity = packaged_executable(args.dist, args.frozen, args.version, args.commit, args.tree,
                                            args.run_id, args.freeze_attempt)
    if os.path.lexists(args.evidence):
        raise fa.FrozenError(f"{args.evidence}: already exists")
    os.makedirs(args.work)
    binary = os.path.join(args.work, "pipelock")
    with open(binary, "wb") as handle:
        handle.write(payload)
    os.chmod(binary, 0o755)
    out = os.path.join(args.work, "run")
    proc = subprocess.Popen([args.harness, "--binary", binary, "--out", out, *HARNESS_ARGS],
                            start_new_session=True)
    try:
        code = proc.wait(timeout=HARNESS_SECONDS)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=TIMEOUT_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        raise fa.FrozenError(f"the receipt run did not finish in {HARNESS_SECONDS} seconds") from None
    if code != 0:
        raise fa.FrozenError(f"the receipt run failed with exit {code}")
    with open(os.path.join(out, RESULT), encoding="utf-8") as handle:
        result = json.load(handle)
    wrong = judge(result, identity["binary_sha256"])
    if wrong:
        raise fa.FrozenError("; ".join(wrong))
    evidence = {
        "schema": 1, "check": "receipt-functional", "result": "pass", "recipe": RECIPE,
        "version": args.version, "commit": args.commit, "tree": args.tree,
        "run_id": args.run_id, "freeze_attempt": args.freeze_attempt, "platform": f"{GOOS}/{GOARCH}", **identity,
        "tested_sha256": result["inputs"]["binary"]["sha256"],
        "harness_source_sha256": result["inputs"]["harness"]["source_sha256"],
        "requests": REQUESTS + WARMUP, "receipts_missing": 0,
        "seconds": result["performance"].get("seconds"),
        "requests_per_second": result["performance"].get("requests_per_second"),
    }
    with open(args.evidence, "x", encoding="utf-8") as handle:
        json.dump(evidence, handle, indent=1, sort_keys=True)
        handle.write("\n")
    return evidence


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("dist", "frozen", "harness", "work", "evidence", "version", "commit", "tree", "run-id", "freeze-attempt"):
        parser.add_argument(f"--{name}", required=True)
    try:
        evidence = check(parser.parse_args(argv))
    except (fa.FrozenError, OSError, ValueError, KeyError, TypeError, tarfile.TarError, EOFError) as err:
        print(f"release-receipt-check: {err}", file=sys.stderr)
        return 1
    print(json.dumps(evidence, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
