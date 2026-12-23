# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""start-release-image.sh against a scripted docker, one fault at a time."""

from __future__ import annotations

import os
import subprocess
import tempfile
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
  case "$*" in
  *" -d "*) if broken start; then exit 125; fi; echo cid ;;
  *"cp /pipelock"*) if broken copy; then exit 1; fi; echo "$version" ;;
  *) if broken serves; then exit 0; fi; if broken exec; then echo "exec format error" >&2; exit 1; fi; echo "FTL license service failed" >&2; exit 1 ;;
  esac ;;
exec) case "$*" in *healthcheck) if broken health; then exit 1; fi ;; *) echo "$version" ;; esac ;;
inspect) case "$*" in *Running*) if broken dies; then echo false; else echo true; fi ;; *) if broken stop; then echo 137; else echo 0; fi ;; esac ;;
esac
"""


class StartReleaseImage(unittest.TestCase):
    def run_script(self, name, fault=""):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "docker"
            fake.write_text(DOCKER)
            fake.chmod(0o755)
            env = {**os.environ, "DOCKER": str(fake), "STATE": tmp, "FAULT": fault, "START_WAIT_SECONDS": "1"}
            done = subprocess.run([str(ROOT / "scripts/start-release-image.sh"), name, "example/image@sha256:0", "arm64", "1.2.3"],
                                  env=env, capture_output=True, text=True, check=False, timeout=30)
            return done.returncode, done.stderr, (Path(tmp) / "calls").read_text() if (Path(tmp) / "calls").exists() else ""

    def test_working_images_pass_without_network_on_the_right_platform(self):
        for name in ("pipelock", "pipelock-init", "pipelock-license-service"):
            code, err, calls = self.run_script(name)
            self.assertEqual(code, 0, err)
            self.assertIn("--platform linux/arm64 --network none example/image@sha256:0", calls)

    def test_each_fault_fails(self):
        for name, faults in {"pipelock": ("start", "health", "version", "stop"), "pipelock-init": ("copy", "version"),
                             "pipelock-license-service": ("serves", "exec"), "other": ("",)}.items():
            for fault in faults:
                code, err, _ = self.run_script(name, fault)
                self.assertEqual(code, 1, (name, fault))
                self.assertIn("::error::", err)

    def test_the_container_is_removed_even_after_a_failure(self):
        for fault in ("", "health", "version", "stop"):
            self.assertIn("rm -f cid", self.run_script("pipelock", fault)[2])

    def test_release_and_rehearsal_start_every_image_on_both_architectures(self):
        def step(workflow, job, name):
            steps = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text())["jobs"][job]["steps"]
            names = [s.get("name") for s in steps]
            return names, names.index(name), steps[names.index(name)]["run"]
        names, at, run = step("release.yaml", "release-build", "Start the release containers")
        self.assertEqual(names[at - 1], "Bind the release images to the frozen bytes")
        for image in ("pipelock", "pipelock-init", "pipelock-license-service"):
            for arch in ("amd64", "arm64"):
                self.assertIn(f"start {image} {arch} ", run)
        jobs = yaml.safe_load((ROOT / ".github/workflows/release-rehearsal.yaml").read_text())["jobs"]
        rehearsal = [s["run"] for job in jobs.values() for s in job.get("steps", []) if s.get("name") == "Start the rehearsal containers"]
        self.assertEqual(len(rehearsal), 1)
        self.assertIn("for image in pipelock pipelock-init pipelock-license-service; do", rehearsal[0])
        self.assertIn("for arch in amd64 arm64; do", rehearsal[0])


if __name__ == "__main__":
    unittest.main()
