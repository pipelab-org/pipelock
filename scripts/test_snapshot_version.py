# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/snapshot_version.py against real throwaway repositories."""

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent / "snapshot_version.py"


def order(version):
    """SemVer precedence for X.Y.Z and X.Y.Z-pre: numbers compare as numbers and sort below words."""
    core, _, pre = version.partition("-")
    for number in [*core.split("."), *(p for p in pre.split(".") if p.isdigit())]:
        if number != str(int(number)):
            raise ValueError(f"{version}: SemVer refuses the leading zero in {number}")
    parts = [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")] if pre else []
    return [int(n) for n in core.split(".")], not pre, parts


@unittest.skipUnless(shutil.which("git"), "requires git")
class SnapshotVersion(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.commits = 0
        self.git("init", "-q", ".")

    def git(self, *args, cwd=None):
        identity = {f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER")
                    for what, value in (("NAME", "test"), ("EMAIL", "test@example.com"))}
        env = {**os.environ, **identity, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        return subprocess.run(["git", *args], cwd=cwd or self.repo, env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, *tags):
        # A number in the message keeps two commits made in one second from being the same commit.
        self.commits += 1
        self.git("commit", "-q", "--allow-empty", "-m", f"change {self.commits}")
        for tag in tags:
            self.git("tag", "-a", tag, "-m", tag)

    def run_script(self, cwd=None, env=None):
        return subprocess.run([sys.executable, str(SCRIPT)], cwd=cwd or self.repo, env=env, capture_output=True, text=True)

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

    def test_merging_an_older_hotfix_release_never_lowers_the_version(self):
        self.commit("v3.9.0")
        self.git("branch", "release")
        self.commit("v3.10.0")
        self.commit()
        before = self.version()
        self.assertTrue(before.startswith("3.10.1-snapshot."))
        main = self.git("symbolic-ref", "--short", "HEAD")
        self.git("checkout", "-q", "release")
        self.commit("v3.9.1")
        self.git("checkout", "-q", main)
        self.git("merge", "-q", "--no-ff", "-m", "bring the hotfix back", "release")
        merged = self.version()
        self.commit()
        self.assertGreater(order(merged), order(before))
        self.assertGreater(order(self.version()), order(merged))

    def test_the_highest_tag_wins_whatever_its_kind_or_place(self):
        self.commit("v3.9.0")
        self.git("tag", "v3.10.0")  # lightweight, on the same commit as an annotated tag
        self.assertTrue(self.version().startswith("3.10.1-snapshot.1."))
        self.commit("v3.2.0")
        self.assertTrue(self.version().startswith("3.10.1-snapshot.2."))

    def test_a_malformed_tag_is_ignored_and_never_stops_the_build(self):
        self.commit("v3.9.0")
        self.commit("v3.9.0.1", "v3.09.5", "v03.10.0", "v3.10", "v3.10.0x", "vv3.11.0")
        self.assertTrue(self.version().startswith("3.9.1-snapshot.2."))

    def test_an_unmerged_tag_does_not_count(self):
        self.commit("v3.9.0")
        main = self.git("symbolic-ref", "--short", "HEAD")
        self.git("checkout", "-q", "-b", "other")
        self.commit("v4.0.0")
        self.git("checkout", "-q", main)
        self.assertTrue(self.version().startswith("3.9.1-snapshot.1."))

    def test_a_large_release_number_counts_or_stops_the_build(self):
        # internal/rules/bundle_test.go checks that Pipelock can read the largest one.
        self.commit("v3.9.0")
        for tag, base in (("v3.9.1000000000", "3.9.1000000001"), ("v3.9.9223372036854775806", "3.9.9223372036854775807")):
            self.commit(tag)
            self.assertTrue(self.version().startswith(f"{base}-snapshot."), tag)
        self.commit("v" + "9" * 126 + ".0.0")  # one character past the release limit, so never a release
        self.assertTrue(self.version().startswith("3.9.9223372036854775807-snapshot."))
        for tag in ("v3.9.9223372036854775807", "v3.9223372036854775808.0", "v99999999999999999999.0.0"):
            self.commit(tag)
            result = self.run_script()
            self.assertNotEqual(result.returncode, 0, tag)
            self.assertEqual(result.stdout, "")
            self.assertIn("too large", result.stderr)

    @unittest.skipIf(os.name == "nt", "the stand-in is a shell script")
    def test_refuses_when_git_fails_or_answers_nonsense(self):
        self.commit("v3.9.0")
        self.commit("v3.10.0")
        real = shutil.which("git")
        fakes = self.tmp / "bin"
        fakes.mkdir()
        env = {**os.environ, "PATH": f"{fakes}:{os.environ['PATH']}"}
        fake = fakes / "git"
        for command in ("for-each-ref", "rev-parse --verify", "rev-list", "rev-parse --is-shallow-repository"):
            # The last one answers in part and then fails, which must count as a failure.
            for answer in ("exit 128", "exit 0", "echo nonsense; exit 0", "echo refs/tags/v3.9.0; exit 2",
                           "printf refs/tags/v3.9.0; exit 0"):
                with self.subTest(command=command, answer=answer):
                    fake.write_text(f'#!/bin/sh\ncase "$*" in "{command}"*) {answer};; esac\nexec "{real}" "$@"\n')
                    fake.chmod(0o755)
                    result = self.run_script(env=env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")
                    self.assertNotIn("Traceback", result.stderr)

    @unittest.skipIf(os.name == "nt", "these names need a filesystem that keeps raw bytes")
    def test_a_strange_tag_name_is_one_name_and_never_a_version(self):
        self.commit("v3.9.0")
        head = self.git("rev-parse", "HEAD")
        names = [f"v9.9.9{mark}x" for mark in ("\u2028", "\u2029", "\u0085")] + [f"x{mark}v9.9.9" for mark in ("\u2028", "\u0085")]
        names += ["v9.9.\u0669", "v\uff19.9.9", "sub/v9.9.9"]
        refs = [name.encode() for name in names] + [b"v9.9.9\xff", b"\xff\xfe"]
        update = b"".join(b"create refs/tags/%b %b\n" % (ref, head.encode()) for ref in refs)
        subprocess.run(["git", "update-ref", "--stdin"], cwd=self.repo, input=update, check=True)
        self.assertEqual(len(subprocess.run(["git", "for-each-ref", "refs/tags/"], cwd=self.repo, check=True,
                                            capture_output=True).stdout.split(b"\n")), len(refs) + 2)
        self.assertTrue(self.version().startswith("3.9.1-snapshot.1."))

    def test_personal_git_settings_do_not_change_the_answer(self):
        self.commit("v3.9.0", "v3.10.0", "v3.2.0")
        for name, value in (("column.ui", "always"), ("tag.sort", "refname"), ("color.ui", "always")):
            self.git("config", name, value)
        self.assertTrue(self.version().startswith("3.10.1-snapshot.1."))

    def test_refuses_without_git(self):
        self.commit("v3.9.0")
        result = self.run_script(env={**os.environ, "PATH": str(self.tmp)})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_refuses_without_a_stable_tag(self):
        self.commit("v3.10.0-rc.1")
        result = self.run_script()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_refuses_when_only_malformed_tags_exist(self):
        self.commit("v3.9.0.1", "v3.09.0")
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
