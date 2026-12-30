# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/snapshot-version.sh against real throwaway repositories."""

import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "snapshot-version.sh"


def order(version):
    """SemVer precedence for X.Y.Z and X.Y.Z-pre: numbers compare as numbers and sort below words."""
    core, _, pre = version.partition("-")
    parts = [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")] if pre else []
    return [int(n) for n in core.split(".")], not pre, parts


@unittest.skipUnless(shutil.which("bash") and shutil.which("git"), "requires bash and git")
class SnapshotVersion(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.git("init", "-q", ".")

    def git(self, *args, cwd=None):
        identity = {f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER")
                    for what, value in (("NAME", "test"), ("EMAIL", "test@example.com"))}
        env = {**os.environ, **identity, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        return subprocess.run(["git", *args], cwd=cwd or self.repo, env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, *tags):
        self.git("commit", "-q", "--allow-empty", "-m", "change")
        for tag in tags:
            self.git("tag", "-a", tag, "-m", tag)

    def run_script(self, cwd=None):
        return subprocess.run(["bash", str(SCRIPT)], cwd=cwd or self.repo, capture_output=True, text=True)

    def version(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_names_the_next_patch_the_count_and_the_commit(self):
        self.commit("v3.9.0")
        self.commit()
        self.assertEqual(self.version(), f"3.9.1-snapshot.2.g{self.git('rev-parse', 'HEAD')[:12]}")

    def test_every_later_commit_sorts_higher(self):
        self.commit("v3.9.9")
        versions = []
        for _ in range(12):  # past 9, where text order would put 10 below 2
            self.commit()
            versions.append(self.version())
        self.assertEqual(versions, sorted(versions, key=order))
        self.assertEqual(len(set(versions)), len(versions))
        self.commit("v3.10.0")
        self.commit()
        after = self.version()
        self.assertTrue(after.startswith("3.10.1-snapshot."))
        self.assertGreater(order(after), order(versions[-1]))
        self.assertGreater(order(after), order("3.10.0"))

    def test_sorts_between_other_test_builds_and_the_next_release(self):
        self.commit("v3.9.0")
        self.commit()
        version = self.version()
        for older in ("3.9.0", "3.9.1-preview.202612291712", "3.9.1-rc.20261230.2"):
            self.assertGreater(order(version), order(older))
        self.assertLess(order(version), order("3.9.1"))
        self.assertRegex(version, re.compile(r"^\d+\.\d+\.\d+-snapshot\.[1-9]\d*\.g[0-9a-f]{12}$"))

    def test_only_a_stable_tag_sets_the_base(self):
        self.commit("v3.9.0")
        self.commit("v3.9.1-preview.202612291712", "v3.10.0-rc.1", "verifier-v9.9.9", "v4")
        self.assertTrue(self.version().startswith("3.9.1-snapshot.2."))

    def test_refuses_without_a_stable_tag(self):
        self.commit("v3.10.0-rc.1")
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_refuses_a_malformed_tag(self):
        self.commit("v3.9.0.1")
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_refuses_a_shallow_clone(self):
        self.commit("v3.9.0")
        self.commit()
        self.git("clone", "-q", "--depth", "1", self.repo.as_uri(), str(self.tmp / "shallow"), cwd=self.tmp)
        result = self.run_script(self.tmp / "shallow")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("shallow clone", result.stderr)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
