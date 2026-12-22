#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Contract for the packaged-archive receipt check: what it refuses, and where the workflows require it."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

if __package__:
    from . import release_receipt_check as rc
    from .test_frozen_artifact import COMMIT, make_dist, write
else:
    import release_receipt_check as rc
    from test_frozen_artifact import COMMIT, make_dist, write

ROOT = Path(__file__).resolve().parents[1]
VERSION, TREE = "3.9.1", "t" * 40
ARCHIVE = f"pipelock_{VERSION}_linux_amd64.tar.gz"
# Writes the result it is given, with the digest of the executable it was told to run.
HARNESS = """#!{python}
import hashlib, json, os, sys
json.dump(sys.argv[1:], open({argv_log!r}, "w"))
binary, out = sys.argv[sys.argv.index("--binary") + 1], sys.argv[sys.argv.index("--out") + 1]
case = json.load(open({case!r}))
result = case["result"]
if result is not None:
    if result["inputs"]["binary"]["sha256"] == "ACTUAL":
        result["inputs"]["binary"]["sha256"] = hashlib.sha256(open(binary, "rb").read()).hexdigest()
    os.makedirs(os.path.join(out, "chains-8-required"))
    json.dump(result, open(os.path.join(out, "chains-8-required", "result.json"), "w"))
sys.exit(case["exit"])
"""
GOOD = {
    "schema_version": 2, "mode": "required", "receipt_format": "legacy", "receipt_chains": 8,
    "requests": 2000, "warmup_requests": 200, "concurrency": 128,
    "inputs": {"binary": {"sha256": "ACTUAL"}, "harness": {"source_sha256": "a" * 64},
               "workload": {"destinations": "per-request"}},
    "performance": {"verdict": "measured", "errors": 0, "body_read_errors": 0, "unexpected": 0, "not_run": 0,
                    "seconds": 200.0, "requests_per_second": 10.0},
    "integrity": {"verdict": "pass", "receipt_attribution": "per_request_destination", "receipt_missing": 0,
                  "receipt_header": {"expected": 2200, "missing": 0, "mismatch": 0},
                  "sink": {"status": "ok"}, "verify": {"ran": True, "exit": 0}, "shutdown": {"clean": True}},
    "restart": {"after_requests": 1000, "ready": True, "shutdown": {"clean": True}, "verify_before_restart": {"ran": True, "exit": 0}},
}


def pack(dist: Path, payload: bytes, name="pipelock"):
    """The packaged archive and the checksums file that names it."""
    dist.mkdir(exist_ok=True)
    with tarfile.open(dist / ARCHIVE, "w:gz") as bundle:
        member = tarfile.TarInfo(name)
        member.size, member.mode = len(payload), 0o755
        bundle.addfile(member, io.BytesIO(payload))
    (dist / "checksums.txt").write_text(f"{hashlib.sha256((dist / ARCHIVE).read_bytes()).hexdigest()}  {ARCHIVE}\n")


class Check(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.frozen = make_dist(self.tmp)
        write(self.frozen, version=VERSION, tree=TREE)
        self.payload = (self.frozen / "pipelock_linux_amd64" / "pipelock").read_bytes()
        self.dist = self.tmp / "archive"
        pack(self.dist, self.payload)
        self.case = self.tmp / "case.json"
        self.argv_log = self.tmp / "argv.json"
        self.harness = self.tmp / "harness"
        self.harness.write_text(HARNESS.format(python=sys.executable, case=str(self.case), argv_log=str(self.argv_log)))
        self.harness.chmod(0o755)
        self.evidence = self.tmp / "evidence.json"

    def run_check(self, result=GOOD, code=0, **over):
        self.case.write_text(json.dumps({"result": result, "exit": code}))
        args = {"dist": self.dist, "frozen": self.frozen, "harness": self.harness, "work": self.tmp / "work",
                "evidence": self.evidence, "version": VERSION, "commit": COMMIT, "tree": TREE, "run-id": "7", "freeze-attempt": "1", **over}
        argv = [x for k, v in args.items() for x in (f"--{k}", str(v))]
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            status = rc.main(argv)
        return status, err.getvalue()

    def refused(self, reason, started=False, **kw):
        status, err = self.run_check(**kw)
        self.assertEqual(status, 1)
        self.assertRegex(err, reason)
        self.assertFalse(self.evidence.exists(), "a refusal left evidence behind")
        self.assertEqual((self.tmp / "work").exists(), started, "harness state")
        shutil.rmtree(self.tmp / "work", ignore_errors=True)

    def test_a_pass_names_the_archive_executable_manifest_commit_and_run(self):
        status, err = self.run_check()
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(json.loads(self.argv_log.read_text()),
                         ["--binary", str(self.tmp / "work" / "pipelock"),
                          "--out", str(self.tmp / "work" / "run"),
                          "--modes", "required", "--requests", "2000", "--warmup", "200", "--concurrency", "128",
                          "--chains", "8", "--destinations", "per-request", "--restart-after", "1000",
                          "--ready-timeout", "120s", "--request-timeout", "300s", "--verify-timeout", "600s"])
        got = json.loads(self.evidence.read_text())
        binary = hashlib.sha256(self.payload).hexdigest()
        self.assertEqual((got["binary_sha256"], got["tested_sha256"]), (binary, binary))
        self.assertEqual(got["archive_sha256"], hashlib.sha256((self.dist / ARCHIVE).read_bytes()).hexdigest())
        self.assertEqual(got["manifest_sha256"], hashlib.sha256((self.frozen / "manifest.json").read_bytes()).hexdigest())
        self.assertEqual({k: got[k] for k in ("result", "recipe", "version", "commit", "tree", "run_id", "freeze_attempt", "requests")},
                         {"result": "pass", "recipe": rc.RECIPE, "version": VERSION, "commit": COMMIT, "tree": TREE,
                          "run_id": "7", "freeze_attempt": "1", "requests": 2200})

    def test_wrong_rebuilt_or_absent_archives_never_start_the_harness(self):
        pack(self.dist, self.payload + b"rebuilt")
        self.refused("packaged pipelock is .*, not the frozen")
        pack(self.dist, self.payload, name="nested/pipelock")
        self.refused("expected one top-level pipelock file")
        pack(self.dist, self.payload)
        with open(self.dist / ARCHIVE, "ab") as fh:
            fh.write(b"x")
        self.refused("checksums.txt does not name its digest")
        pack(self.dist, self.payload)
        sums = self.dist / "checksums.txt"
        sums.write_text(sums.read_text() * 2)
        self.refused("checksums.txt does not name its digest")
        (self.dist / ARCHIVE).unlink()
        self.refused("missing")
        (self.dist / ARCHIVE).write_bytes(b"not an archive")
        sums.write_text(f"{hashlib.sha256(b'not an archive').hexdigest()}  {ARCHIVE}\n")
        self.refused("release-receipt-check: ")
        sums.unlink()
        self.refused("checksums.txt")

    def test_incomplete_or_foreign_provenance_refuses(self):
        for key, reason in (("version", "9.9.9"), ("commit", "d" * 40), ("tree", "u" * 40), ("run-id", "8"), ("freeze-attempt", "2")):
            self.refused("manifest", **{key: reason})
            self.refused("no .* given", **{key: ""})

    def test_a_changed_frozen_file_or_manifest_refuses(self):
        path = self.frozen / "pipelock_linux_amd64" / "pipelock"
        path.write_bytes(b"other")
        self.refused("is not the manifest's")
        path.write_bytes(self.payload)
        (self.frozen / "manifest.json").unlink()
        self.refused("manifest.json")

    def test_a_failed_or_silent_run_leaves_no_evidence(self):
        for code in (1, 3, 4):
            self.refused(f"failed with exit {code}", started=True, code=code)
        self.refused("result.json", started=True, result=None)
        lost = copy.deepcopy(GOOD)
        lost["integrity"]["receipt_missing"] = 1
        self.refused("integrity.receipt_missing is 1", started=True, result=lost)
        other = copy.deepcopy(GOOD)
        other["inputs"]["binary"]["sha256"] = "f" * 64
        self.refused("inputs.binary.sha256", started=True, result=other)
        single = copy.deepcopy(GOOD)
        single["inputs"]["workload"]["destinations"] = "single"
        del single["integrity"]["receipt_attribution"]
        self.refused("inputs.workload.destinations", started=True, result=single)

    def test_timeout_signals_harness_and_kills_child_process_group(self):
        child_pid_file = self.tmp / "child.pid"
        got_term_file = self.tmp / "got.term"
        child_term_file = self.tmp / "child.term"
        child = (f"import signal, sys, time\n"
                 f"signal.signal(signal.SIGTERM, lambda *_: open({str(child_term_file)!r}, 'w').write('term'))\n"
                 f"time.sleep(30)\n")
        self.harness.write_text(
            f"#!{sys.executable}\n"
            f"import signal, subprocess, sys, time\n"
            f"signal.signal(signal.SIGTERM, lambda *_: open({str(got_term_file)!r}, 'w').write('term'))\n"
            f"child = subprocess.Popen([sys.executable, '-c', {child!r}])\n"
            f"open({str(child_pid_file)!r}, 'w').write(str(child.pid))\n"
            f"time.sleep(30)\n"
        )
        with mock.patch.object(rc, "HARNESS_SECONDS", 2), mock.patch.object(rc, "TIMEOUT_GRACE_SECONDS", 1):
            started = time.monotonic()
            self.refused("did not finish", started=True)
        # The child sleeps 30 seconds; waiting it out is not a cleanup.
        self.assertLess(time.monotonic() - started, 15)
        self.assertTrue(got_term_file.exists(), "harness did not receive SIGTERM before SIGKILL")
        self.assertTrue(child_term_file.exists(), "the harness's child was killed without being asked to stop")
        child_pid = int(child_pid_file.read_text())
        # Reap delay for kernel cleanup after SIGKILL to process group.
        deadline = time.monotonic() + 2.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.05)
        self.assertFalse(alive, f"child process {child_pid} was orphaned after timeout")

    def test_existing_work_or_evidence_refuses_without_starting_harness(self):
        (self.tmp / "work").mkdir()
        status, err = self.run_check()
        self.assertEqual(status, 1)
        self.assertRegex(err, "File exists")
        self.assertFalse(self.argv_log.exists(), "harness started with pre-existing work dir")
        shutil.rmtree(self.tmp / "work")

        self.evidence.write_text("stale\n")
        status, err = self.run_check()
        self.assertEqual(status, 1)
        self.assertRegex(err, "already exists")
        self.assertFalse((self.tmp / "work").exists(), "work dir created with pre-existing evidence")
        self.assertFalse(self.argv_log.exists(), "harness started with pre-existing evidence")
        self.assertEqual(self.evidence.read_text(), "stale\n")

    def test_every_judged_field_is_required_exactly(self):
        paths = [("schema_version",), ("mode",), ("receipt_format",), ("receipt_chains",), ("requests",), ("warmup_requests",), ("concurrency",),
                 ("inputs", "binary", "sha256"), ("inputs", "harness", "source_sha256"), ("inputs", "workload", "destinations"),
                 ("performance", "verdict"), ("performance", "errors"), ("performance", "body_read_errors"), ("performance", "unexpected"), ("performance", "not_run"),
                 ("integrity", "verdict"), ("integrity", "receipt_attribution"), ("integrity", "receipt_missing"), ("integrity", "receipt_header", "expected"),
                 ("integrity", "receipt_header", "missing"), ("integrity", "receipt_header", "mismatch"), ("integrity", "sink", "status"),
                 ("integrity", "verify", "ran"), ("integrity", "verify", "exit"), ("integrity", "shutdown", "clean"),
                 ("restart", "after_requests"), ("restart", "ready"), ("restart", "shutdown", "clean"),
                 ("restart", "verify_before_restart", "ran"), ("restart", "verify_before_restart", "exit")]
        good = copy.deepcopy(GOOD)
        good["inputs"]["binary"]["sha256"] = "b" * 64
        self.assertEqual(rc.judge(good, "b" * 64), [])
        for path in paths:
            for value in ("missing", None, "wrong", 1 if path[-1] != "schema_version" else 3, False):
                bad = copy.deepcopy(good)
                target = bad
                for key in path[:-1]:
                    target = target[key]
                if value == "missing":
                    del target[path[-1]]
                elif value == target[path[-1]] and type(value) is type(target[path[-1]]):
                    continue
                else:
                    target[path[-1]] = value
                self.assertEqual(len(rc.judge(bad, "b" * 64)), 1, (path, value))
        non_str_hash = copy.deepcopy(good)
        non_str_hash["inputs"]["harness"]["source_sha256"] = 10**63
        self.assertEqual(len(rc.judge(non_str_hash, "b" * 64)), 1)
        self.assertTrue(rc.judge({}, "b" * 64))
        self.assertTrue(rc.judge([], "b" * 64))


class Wiring(unittest.TestCase):
    def setUp(self):
        import yaml
        wf = ROOT / ".github" / "workflows"
        load = lambda name: yaml.safe_load((wf / name).read_text())  # noqa: E731
        self.text = (wf / "receipt-check.yaml").read_text()
        self.shared, self.release, self.rehearsal = load("receipt-check.yaml"), load("release.yaml")["jobs"], load("release-rehearsal.yaml")

    def test_the_shared_check_is_read_only_and_cannot_be_skipped_over(self):
        self.assertEqual(self.shared["permissions"], {"contents": "read"})
        job = self.shared["jobs"]["check"]
        self.assertEqual(job["permissions"], {"contents": "read"})
        self.assertNotIn("secrets.", self.text)
        self.assertNotIn("continue-on-error", self.text)
        self.assertNotIn("if", job)
        conditional = [s for s in job["steps"] if "if" in s]
        self.assertEqual([s["if"] for s in conditional], ["${{ failure() }}"])
        failure_paths = [line.strip() for line in conditional[0]["with"]["path"].splitlines() if line.strip()]
        self.assertEqual(failure_paths, [
            "${{ runner.temp }}/receipt-check/run/*/result.json",
            "${{ runner.temp }}/receipt-check/run/*/proxy.log",
        ])
        runs = [s.get("run", "") for s in job["steps"]]
        self.assertLess(runs.index("bash scripts/ci-retry.sh go mod download"),
                        next(i for i, run in enumerate(runs) if run.startswith("go build")))
        setup_go = [s for s in job["steps"] if str(s.get("uses", "")).startswith("actions/setup-go@")]
        self.assertEqual(len(setup_go), 1)
        self.assertIs(setup_go[0]["with"]["cache"], False)
        uploads = [s for s in job["steps"] if "upload-artifact" in s.get("uses", "")]
        self.assertEqual(len(uploads), 2)
        self.assertEqual(uploads[0]["with"]["path"], "${{ runner.temp }}/receipt-check.json")
        self.assertEqual(uploads[0]["with"]["if-no-files-found"], "error")
        self.assertIs(uploads[0]["with"]["overwrite"], True)
        self.assertNotIn("if", uploads[0])
        self.assertLess(rc.HARNESS_SECONDS, job["timeout-minutes"] * 60)
        inputs = self.shared.get("on", self.shared.get(True))["workflow_call"]["inputs"]
        self.assertTrue(all(i["required"] for i in inputs.values()))
        downloads = [s for s in job["steps"] if "download-artifact" in s.get("uses", "")]
        self.assertEqual([s["with"]["artifact-ids"] for s in downloads],
                         ["${{ inputs.frozen_artifact_id }}", "${{ inputs.archive_artifact_id }}"])
        self.assertTrue(all(s["with"]["digest-mismatch"] == "error" for s in downloads))
        guard = job["steps"][0]
        self.assertEqual(guard["name"], "Require exact artifact IDs")
        self.assertEqual(self.shared.get("on", self.shared.get(True))["workflow_call"]["outputs"]["archive_sha256"]["value"],
                         "${{ jobs.check.outputs.archive_sha256 }}")
        self.assertEqual(job["outputs"], {"archive_sha256": "${{ steps.check.outputs.archive_sha256 }}"})
        check_step = next(s for s in job["steps"] if s.get("id") == "check")
        # Run the step's real post-check lines to verify GITHUB_OUTPUT emission and jq -er refusal.
        lines = check_step["run"].splitlines()
        post_idx = next(i for i, line in enumerate(lines) if "--freeze-attempt" in line) + 1
        post_script = "set -euo pipefail\n" + "\n".join(lines[post_idx:]) + "\n"
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            out_file, summary_file = td / "github_output", td / "summary"
            digest = "a" * 64
            (td / "receipt-check.json").write_text(json.dumps({"archive_sha256": digest}) + "\n")
            res = subprocess.run(["bash", "-c", post_script],
                                 env={**os.environ, "RUNNER_TEMP": tmpdir,
                                      "GITHUB_OUTPUT": str(out_file), "GITHUB_STEP_SUMMARY": str(summary_file)},
                                 capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(out_file.read_text(), f"archive_sha256={digest}\n")
            for bad in ({}, {"archive_sha256": None}):
                out_file.write_text("")
                (td / "receipt-check.json").write_text(json.dumps(bad) + "\n")
                res = subprocess.run(["bash", "-c", post_script],
                                     env={**os.environ, "RUNNER_TEMP": tmpdir,
                                          "GITHUB_OUTPUT": str(out_file), "GITHUB_STEP_SUMMARY": str(summary_file)},
                                     capture_output=True, text=True, timeout=5, check=False)
                self.assertNotEqual(res.returncode, 0, bad)
                self.assertEqual(out_file.read_text(), "", bad)
        self.assertEqual(guard["env"], {
            "FROZEN_ID": "${{ inputs.frozen_artifact_id }}",
            "ARCHIVE_ID": "${{ inputs.archive_artifact_id }}",
        })
        for frozen_id, archive_id, want_ok in (
            ("123", "456", True), ("", "456", False), ("123", "", False),
            ("123,456", "789", False), ("abc", "456", False), ("123 456", "789", False),
        ):
            res = subprocess.run(["bash", "-c", guard["run"]],
                                 env={"FROZEN_ID": frozen_id, "ARCHIVE_ID": archive_id},
                                 capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(res.returncode == 0, want_ok, (frozen_id, archive_id, res.stdout, res.stderr))

    def test_both_callers_pass_the_frozen_and_packaged_artifacts(self):
        for jobs, check, build, freeze, version in (
                (self.release, "release-receipt-check", "release-build", "release-freeze", "needs.release-preflight.outputs.version"),
                (self.rehearsal["jobs"], "receipts", "package", "frozen", "needs.frozen.outputs.version")):
            job = jobs[check]
            self.assertEqual(job["uses"], "./.github/workflows/receipt-check.yaml")
            self.assertEqual(job["permissions"], {"contents": "read"})
            self.assertFalse({"if", "secrets"} & set(job))
            self.assertLessEqual({build, freeze}, set(job["needs"]))
            given = job["with"]
            self.assertEqual(given["version"], "${{ " + version + " }}")
            self.assertEqual(given["frozen_artifact_id"], "${{ needs." + freeze + ".outputs.artifact_id }}")
            self.assertEqual(given["freeze_attempt"], "${{ needs." + freeze + ".outputs.attempt }}")
            output = given["archive_artifact_id"].split(".outputs.")[1].split(" ")[0]
            self.assertEqual(jobs[build]["outputs"][output], "${{ steps.receipt-archive.outputs.artifact-id }}")
            steps = jobs[build]["steps"]
            ids = [s.get("id") or s.get("name") for s in steps]
            self.assertLess(ids.index("Bind the packaged archives to the frozen bytes"), ids.index("receipt-archive"))
            upload = steps[ids.index("receipt-archive")]["with"]
            self.assertEqual(upload["path"].split("\n")[:2], ["dist/pipelock_${{ " + version + " }}_linux_amd64.tar.gz", "dist/checksums.txt"])
            self.assertEqual(upload["if-no-files-found"], "error")

    def test_nothing_is_promoted_or_published_without_it(self):
        self.assertIn("release-receipt-check", self.release["release-promote"]["needs"])
        for name, job in self.release.items():
            if name in ("release-publish", "release-publish-chart", "release-attest-chart"):
                self.assertIn("release-promote", job["needs"])
            if name == "release-point-latest":
                self.assertIn("release-publish", job["needs"])
            if name in ("release-promote", "release-publish", "release-point-latest"):
                # :latest may outlive a failed sibling pointer, but never an unpublished release.
                self.assertEqual(job.get("if"), "${{ !cancelled() && needs.release-publish.outputs.published == 'true' }}"
                                 if name == "release-point-latest" else None)

    def test_the_rehearsal_fails_unless_the_check_and_its_refusals_pass(self):
        timing = self.rehearsal["jobs"]["timing"]
        self.assertLessEqual({"receipts", "receipt-refusals"}, set(timing["needs"]))
        step = timing["steps"][0]
        run = step["run"]
        self.assertIn('test "$RECEIPTS_RESULT" = success && test "$REFUSALS_RESULT" = success', run)
        self.assertEqual(self.rehearsal["jobs"]["package"]["outputs"]["archive_sha256"],
                         "${{ steps.archive-digest.outputs.archive_sha256 }}")
        self.assertEqual(step["env"]["PACKAGED_ARCHIVE_SHA256"], "${{ needs.package.outputs.archive_sha256 }}")
        self.assertEqual(step["env"]["RECEIPT_ARCHIVE_SHA256"], "${{ needs.receipts.outputs.archive_sha256 }}")
        self.assertIn('test "$RECEIPT_ARCHIVE_SHA256" = "$PACKAGED_ARCHIVE_SHA256"', run)
        control = self.rehearsal["jobs"]["receipt-refusals"]["steps"][-1]["run"]
        for label in ("an executable rebuilt from the same commit", "another program", "a missing archive",
                      "an archive its checksums file does not name", "another version", "another commit", "another freeze attempt"):
            self.assertIn(f'refuse "{label}"', control)


if __name__ == "__main__":
    unittest.main()
