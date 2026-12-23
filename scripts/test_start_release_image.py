# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""start-release-image.sh against a scripted docker, one fault at a time."""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DOCKER = """#!/usr/bin/env bash
echo "$*" >> "$STATE/calls"
broken() { [ "$FAULT" = "$1" ]; }
version="pipelock version 1.2.3"; if broken version; then version="pipelock version 1.2.30"; fi
case "$1" in
run)
  if broken start; then exit 125; fi
  if broken start-created; then echo cid; exit 127; fi
  if broken empty-id; then exit 0; fi
  case "$*" in
  *"cp /pipelock"*) echo init > "$STATE/kind" ;;
  *) echo "$IMAGE_KIND" > "$STATE/kind" ;;
  esac
  echo cid ;;
exec)
  case "$*" in
  *healthcheck)
    if broken slow-health; then sleep 2; exit 1; fi
    if broken hang-exec; then sleep 10; exit 1; fi
    if broken health || broken dies || broken logs-fail; then exit 1; fi ;;
  *) echo "$version" ;;
  esac ;;
inspect)
  kind="$(cat "$STATE/kind" 2>/dev/null || true)"
  case "$*" in
  *Running*)
    if [ "$kind" = "pipelock" ]; then
      if broken dies; then echo false; else echo true; fi
    else
      if broken hang; then echo true; else echo false; fi
    fi ;;
  *)
    case "$kind" in
    pipelock) if broken stop; then echo 137; else echo 0; fi ;;
    init) if broken copy; then echo 1; else echo 0; fi ;;
    license)
      if broken serves; then echo 0
      elif broken wrong-exit; then echo 127
      elif broken exec; then echo 126
      else echo 1; fi ;;
    esac ;;
  esac ;;
logs)
  kind="$(cat "$STATE/kind" 2>/dev/null || true)"
  if broken logs-fail; then exit 1; fi
  case "$kind" in
  init) if broken copy; then echo "cp: permission denied" >&2; else echo "$version"; fi ;;
  license)
    if broken exec; then echo "exec format error" >&2
    elif broken non-config; then echo 'FTL license service failed error="open database: permission denied"' >&2
    else echo 'FTL license service failed error="load config: SUBSCRIPTION_PRODUCTS is required" service=license-service' >&2; fi ;;
  *) echo "pipelock startup log" >&2 ;;
  esac ;;
esac
"""


class StartReleaseImage(unittest.TestCase):
    def run_script(self, name, fault="", wait_seconds="1"):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "docker"
            fake.write_text(DOCKER)
            fake.chmod(0o755)
            kind = "license" if name == "pipelock-license-service" else ("init" if name == "pipelock-init" else "pipelock")
            env = {**os.environ, "DOCKER": str(fake), "STATE": tmp, "FAULT": fault,
                   "IMAGE_KIND": kind, "START_WAIT_SECONDS": wait_seconds}
            done = subprocess.run([str(ROOT / "scripts/start-release-image.sh"), name, "example/image@sha256:0", "arm64", "1.2.3"],
                                  env=env, capture_output=True, text=True, check=False, timeout=30)
            return done.returncode, done.stderr, (Path(tmp) / "calls").read_text() if (Path(tmp) / "calls").exists() else ""

    def test_working_images_pass_without_network_on_the_right_platform(self):
        for name in ("pipelock", "pipelock-init", "pipelock-license-service"):
            code, err, calls = self.run_script(name)
            self.assertEqual(code, 0, err)
            self.assertIn("--platform linux/arm64 --network none example/image@sha256:0", calls)

    def test_each_fault_fails(self):
        faults_by_image = {
            "pipelock": ("start", "start-created", "empty-id", "health", "dies", "version", "stop", "logs-fail"),
            "pipelock-init": ("start", "start-created", "empty-id", "copy", "version", "hang"),
            "pipelock-license-service": ("start", "start-created", "empty-id", "serves", "hang", "exec", "wrong-exit", "non-config"),
            "other": ("",),
        }
        for name, faults in faults_by_image.items():
            for fault in faults:
                code, err, _ = self.run_script(name, fault)
                self.assertEqual(code, 1, (name, fault, err))
                self.assertIn("::error::", err, (name, fault))
        for bad_wait in ("0", "-5", "abc"):
            code, err, _ = self.run_script("pipelock", wait_seconds=bad_wait)
            self.assertEqual(code, 1, bad_wait)
            self.assertIn("::error::", err, bad_wait)

    def test_the_container_is_removed_even_after_a_failure(self):
        cases = {
            "pipelock": ("", "start-created", "health", "dies", "version", "stop"),
            "pipelock-init": ("", "start-created", "copy", "version", "hang"),
            "pipelock-license-service": ("", "start-created", "serves", "hang", "exec", "wrong-exit", "non-config"),
        }
        for name, faults in cases.items():
            for fault in faults:
                self.assertIn("rm -f cid", self.run_script(name, fault)[2], (name, fault))

    def test_wait_seconds_bounds_wall_clock_time_and_hung_exec(self):
        for fault in ("slow-health", "hang-exec"):
            started = time.monotonic()
            code, err, calls = self.run_script("pipelock", fault, wait_seconds="2")
            elapsed = time.monotonic() - started
            self.assertEqual(code, 1, (fault, err))
            self.assertIn("::error::", err, fault)
            self.assertIn("rm -f cid", calls, fault)
            self.assertLess(elapsed, 6.0, (fault, elapsed))

    def test_release_and_rehearsal_start_every_image_on_both_architectures(self):
        def step(workflow, job, name):
            steps = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text())["jobs"][job]["steps"]
            names = [s.get("name") for s in steps]
            return names, names.index(name), steps[names.index(name)]
        names, at, start = step("release.yaml", "release-build", "Start the release containers")
        run = start["run"]
        self.assertEqual(start["timeout-minutes"], 15, "a Docker call that never returns must not hold a release")
        self.assertEqual(names[at - 1], "Bind the release images to the frozen bytes")
        for image in ("pipelock", "pipelock-init", "pipelock-license-service"):
            for arch in ("amd64", "arm64"):
                self.assertIn(f"start {image} {arch} ", run)
        rehearsal_doc = yaml.safe_load((ROOT / ".github/workflows/release-rehearsal.yaml").read_text())
        paths = rehearsal_doc[True]["pull_request"]["paths"]
        for required_path in ("scripts/start-release-image.sh", "Dockerfile.goreleaser", "Dockerfile.init", "Dockerfile.license-service"):
            self.assertIn(required_path, paths)
        jobs = rehearsal_doc["jobs"]
        rehearsal = [s for job in jobs.values() for s in job.get("steps", []) if s.get("name") == "Start the rehearsal containers"]
        self.assertEqual(len(rehearsal), 1)
        self.assertEqual(rehearsal[0]["timeout-minutes"], 15)
        self.assertIn("for image in pipelock pipelock-init pipelock-license-service; do", rehearsal[0]["run"])
        self.assertIn("for arch in amd64 arm64; do", rehearsal[0]["run"])


if __name__ == "__main__":
    unittest.main()
