# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Behavioral and contract tests for scripts/ci_preflight.py."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from scripts import ci_preflight

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yaml"


class PreflightPlanTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self._tmp.name)
        self._git("init", "-b", "main")
        self._git("config", "user.email", "test@example.invalid")
        self._git("config", "user.name", "Test")
        (self.repo / "README.md").write_text("# test\n", encoding="utf-8")
        (self.repo / "internal" / "small").mkdir(parents=True)
        (self.repo / "internal" / "small" / "a.go").write_text("package small\n", encoding="utf-8")
        (self.repo / "internal" / "proxy").mkdir(parents=True)
        (self.repo / "internal" / "proxy" / "p.go").write_text("package proxy\n", encoding="utf-8")
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / "scripts" / "run_script_tests.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        self._git("add", ".")
        self._git("commit", "-m", "base")
        self.base = self._git("rev-parse", "HEAD").strip()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(self.repo), *args],
            check=True,
            capture_output=True,
            text=True,
            env=self._clean_env(),
        ).stdout

    def _clean_env(self, **env: str) -> dict[str, str]:
        environment = os.environ.copy()
        for var in ci_preflight.GIT_REPO_ENV_VARS:
            environment.pop(var, None)
        environment.pop("PRE_COMMIT_TO_REF", None)
        environment.pop("PRE_COMMIT_LOCAL_BRANCH", None)
        environment.pop("PRE_COMMIT_RUNNING_LEGACY", None)
        environment.pop("PIPELOCK_PREFLIGHT_BASE", None)
        environment.pop("GIT_CONFIG", None)
        for name in [key for key in environment if key.startswith("GIT_CONFIG_")]:
            environment.pop(name, None)
        environment["GIT_CONFIG_GLOBAL"] = "/dev/null"
        environment["GIT_CONFIG_SYSTEM"] = "/dev/null"
        environment.update(env)
        return environment

    def preflight(self, *args: str, input_text: str | None = None, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts/ci_preflight.py"), "--repo", str(self.repo), "--dry-run", *args],
            input=input_text,
            capture_output=True,
            text=True,
            env=self._clean_env(**env),
        )

    def test_pushed_ref_and_base(self) -> None:
        self._git("checkout", "-b", "feature")
        (self.repo / "README.md").write_text("changed\n", encoding="utf-8")
        self._git("commit", "-am", "feature")
        feature = self._git("rev-parse", "HEAD").strip()
        self._git("tag", "-a", "matching", "-m", "tag")

        def stdin_line(ref: str, oid: str) -> str:
            return f"{ref} {oid} {ref} {'0' * 40}\n"

        # Annotated tag resolves to its peeled commit and runs in a clean snapshot.
        matching = self.preflight("--base", self.base, "--pre-push", input_text=stdin_line("refs/tags/matching", "matching"))
        self.assertEqual(matching.returncode, 0, matching.stderr)
        self.assertIn("changed file(s)", matching.stdout)

        # --base '@{-1}' resolves in the main checkout before entering the detached snapshot.
        prev_base = self.preflight("--base", "@{-1}", "--pre-push", input_text=stdin_line("refs/heads/feature", feature))
        self.assertEqual(prev_base.returncode, 0, prev_base.stderr)
        self.assertIn("1 changed file(s) vs @{-1}", prev_base.stdout)

        # Push-time preflight inspects a clean snapshot of each pushed commit, so staged,
        # unstaged, and untracked working-tree files cannot alter planned checks or block pushes.
        (self.repo / "internal" / "small" / "a.go").write_text("package small\n// staged\n", encoding="utf-8")
        self._git("add", "internal/small/a.go")
        (self.repo / "internal" / "small" / "untracked.go").write_text("package small\n", encoding="utf-8")
        (self.repo / "scratch.txt").write_text("notes\n", encoding="utf-8")
        snap_plan = self.preflight("--base", self.base, "--pre-push", input_text=stdin_line("refs/heads/feature", feature))
        self.assertEqual(snap_plan.returncode, 0, snap_plan.stderr)
        self.assertIn("1 changed file(s)", snap_plan.stdout)
        self.assertNotIn("go vet", snap_plan.stdout)
        self._git("reset", "--hard", "HEAD")
        (self.repo / "internal" / "small" / "untracked.go").unlink()
        (self.repo / "scratch.txt").unlink()

        # Pushing a ref already contained in base skips checks.
        contained = self.preflight("--base", self.base, "--pre-push", input_text=stdin_line("refs/heads/main", self.base))
        self.assertEqual(contained.returncode, 0, contained.stderr)
        self.assertIn("already contained", contained.stdout)

        # Pushing a non-HEAD branch validates that branch's own snapshot cleanly.
        self._git("checkout", "main")
        non_head = self.preflight("--base", self.base, "--pre-push", input_text=stdin_line("refs/heads/feature", feature))
        self.assertEqual(non_head.returncode, 0, non_head.stderr)
        self.assertIn(feature[:10], non_head.stdout)
        self.assertIn("1 changed file(s)", non_head.stdout)

        # Identical tips (branch + tag) are deduplicated to one snapshot; distinct tips each run.
        self._git("checkout", "-b", "feature2", "main")
        (self.repo / "internal" / "small" / "a.go").write_text("package small\n// f2\n", encoding="utf-8")
        self._git("commit", "-am", "feature2")
        feature2 = self._git("rev-parse", "HEAD").strip()
        dedup_and_multi = self.preflight(
            "--base",
            self.base,
            "--pre-push",
            input_text=(
                stdin_line("refs/heads/feature", feature)
                + stdin_line("refs/tags/matching", "matching")
                + stdin_line("refs/heads/feature2", feature2)
            ),
        )
        self.assertEqual(dedup_and_multi.returncode, 0, dedup_and_multi.stderr)
        self.assertEqual(dedup_and_multi.stdout.count(f"({feature[:10]})"), 1, dedup_and_multi.stdout)
        self.assertEqual(dedup_and_multi.stdout.count(f"({feature2[:10]})"), 1, dedup_and_multi.stdout)

        invalid = self.preflight("--base", "missing", "--pre-push", input_text=stdin_line("refs/heads/feature", feature))
        self.assertEqual(invalid.returncode, 1)
        self.assertIn("cannot resolve base", invalid.stderr)
        self.assertIn("PIPELOCK_PREFLIGHT_BASE", invalid.stderr)
        for zeros in ("0" * 40, "0" * 64):
            deleted = self.preflight("--pre-push", input_text=f"(delete) {zeros} refs/heads/old {feature}\n")
            self.assertEqual(deleted.returncode, 0)
            self.assertIn("remote delete", deleted.stdout)
        short_zero = self.preflight("--base", self.base, "--pre-push", input_text=stdin_line("refs/heads/x", "0"))
        self.assertEqual(short_zero.returncode, 1)
        self.assertIn("cannot resolve pushed ref", short_zero.stderr)
        malformed = self.preflight("--base", self.base, "--pre-push", input_text="only-two fields\n")
        self.assertEqual(malformed.returncode, 1)
        self.assertIn("malformed pre-push stdin", malformed.stderr)
        missing = self.preflight("--base", self.base, "--pre-push", input_text=stdin_line("refs/heads/x", "not-a-ref"))
        self.assertEqual(missing.returncode, 1)
        self.assertIn("cannot resolve pushed ref", missing.stderr)
        env_base = self.preflight(PIPELOCK_PREFLIGHT_BASE=self.base)
        self.assertEqual(env_base.returncode, 0, env_base.stderr)
        overridden = self.preflight("--base", self.base, PIPELOCK_PREFLIGHT_BASE="missing")
        self.assertEqual(overridden.returncode, 0, overridden.stderr)
        empty = self.preflight(PIPELOCK_PREFLIGHT_BASE="")
        self.assertIn("origin/main", empty.stderr)

    def _copy_hook_scripts(self) -> Path:
        scripts_dir = self.repo / "scripts"
        scripts_dir.mkdir(exist_ok=True)
        for name in ("ci_preflight.py", "ci_test_packages.py", "git-pre-push.sh", "install-git-hooks.sh"):
            shutil.copy2(ROOT / "scripts" / name, scripts_dir / name)
        (scripts_dir / "git-pre-push.sh").chmod(0o755)
        (scripts_dir / "install-git-hooks.sh").chmod(0o755)
        return scripts_dir

    def test_real_multi_ref_git_push_hook(self) -> None:
        """Prove real multi-ref git pushes validate every distinct ahead tip via snapshots."""
        scripts_dir = self._copy_hook_scripts()

        with tempfile.TemporaryDirectory() as remote_tmp:
            counter_file = Path(remote_tmp) / "pin-check-runs.txt"
            (scripts_dir / "check-python-pins.sh").write_text(
                f"#!/usr/bin/env bash\nset -euo pipefail\necho run >> {shlex.quote(str(counter_file))}\n"
                "grep -q '==' requirements.txt\n",
                encoding="utf-8",
            )
            (scripts_dir / "check-python-pins.sh").chmod(0o755)
            self._git("add", "scripts")
            self._git("commit", "-m", "add preflight scripts")

            remote = Path(remote_tmp) / "origin.git"
            upstream = Path(remote_tmp) / "upstream.git"
            subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True, env=self._clean_env())
            subprocess.run(["git", "init", "--bare", str(upstream)], check=True, capture_output=True, env=self._clean_env())
            self._git("remote", "add", "origin", str(remote))
            self._git("remote", "add", "upstream", str(upstream))
            self._git("push", "-u", "origin", "main")
            self._git("push", "upstream", "main")

            # Clean install via scripts/install-git-hooks.sh, even when command-scope
            # GIT_CONFIG_* overrides (e.g. `git -c core.hooksPath=... push`) exist in os.environ.
            with patch.dict(
                os.environ,
                {
                    "GIT_CONFIG_PARAMETERS": "'core.hooksPath=/nonexistent/custom-hooks'",
                    "GIT_CONFIG_COUNT": "1",
                    "GIT_CONFIG_KEY_0": "core.hooksPath",
                    "GIT_CONFIG_VALUE_0": "/nonexistent/custom-hooks",
                },
            ):
                inst = subprocess.run(
                    ["sh", str(scripts_dir / "install-git-hooks.sh")],
                    cwd=self.repo, capture_output=True, text=True, env=self._clean_env(),
                )
            self.assertEqual(inst.returncode, 0, inst.stdout + inst.stderr)
            self.assertTrue((self.repo / ".git" / "hooks" / "pre-push").is_file())

            self._git("checkout", "-b", "branch-good", "main")
            (self.repo / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
            self._git("add", "requirements.txt")
            self._git("commit", "-m", "good branch")
            self._git("tag", "-a", "tag-good", "-m", "tag on branch-good")

            self._git("checkout", "-b", "branch-good-2", "main")
            (self.repo / "requirements.txt").write_text("other==2.0\n", encoding="utf-8")
            self._git("add", "requirements.txt")
            self._git("commit", "-m", "second good branch")

            self._git("checkout", "-b", "branch-bad", "main")
            (self.repo / "requirements.txt").write_text("example>=1.0\n", encoding="utf-8")
            self._git("add", "requirements.txt")
            self._git("commit", "-m", "bad branch")
            sha_bad = self._git("rev-parse", "HEAD").strip()

            def git_push(*args: str, **extra_env: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    ["git", "-C", str(self.repo), "push", "origin", *args],
                    capture_output=True,
                    text=True,
                    env=self._clean_env(**extra_env),
                )

            def remote_refs() -> str:
                return subprocess.run(
                    ["git", "--git-dir", str(remote), "show-ref"],
                    check=True,
                    capture_output=True,
                    text=True,
                    env=self._clean_env(),
                ).stdout

            # 1. Mixed push with a changed, base-contained first ref (main:refs/heads/base-copy)
            # followed by a failing second ref (branch-bad): Git sends BOTH records, skips
            # base-copy, validates branch-bad in its snapshot, and blocks the entire push.
            self._git("checkout", "main")
            counter_file.unlink(missing_ok=True)
            mixed_fail = git_push("main:refs/heads/base-copy", "branch-bad")
            self.assertNotEqual(mixed_fail.returncode, 0, mixed_fail.stdout + mixed_fail.stderr)
            self.assertIn(sha_bad[:10], mixed_fail.stdout + mixed_fail.stderr)
            self.assertEqual(len(counter_file.read_text(encoding="utf-8").splitlines()), 1)
            self.assertNotIn("refs/heads/base-copy", remote_refs())
            self.assertNotIn("refs/heads/branch-bad", remote_refs())

            # 2. Multi-tip push checked out on branch-good with failing branch-bad also fails closed.
            self._git("checkout", "branch-good")
            counter_file.unlink(missing_ok=True)
            multi_fail = git_push("branch-good", "branch-bad")
            self.assertNotEqual(multi_fail.returncode, 0, multi_fail.stdout + multi_fail.stderr)
            self.assertEqual(len(counter_file.read_text(encoding="utf-8").splitlines()), 2)
            self.assertNotIn("refs/heads/branch-good", remote_refs())
            self.assertNotIn("refs/heads/branch-bad", remote_refs())

            # 3. Multi-ref push with base-contained base-copy + two valid tips + duplicate tag
            # validates each distinct ahead tip exactly once (2 runs total) and succeeds,
            # even with unrelated scratch files in the working tree.
            scratch = self.repo / "scratch.txt"
            scratch.write_text("local notes\n", encoding="utf-8")
            counter_file.unlink(missing_ok=True)
            multi_ok = git_push("main:refs/heads/base-copy", "branch-good", "tag-good", "branch-good-2")
            self.assertEqual(multi_ok.returncode, 0, multi_ok.stdout + multi_ok.stderr)
            self.assertEqual(len(counter_file.read_text(encoding="utf-8").splitlines()), 2)
            refs = remote_refs()
            self.assertIn("refs/heads/base-copy", refs)
            self.assertIn("refs/heads/branch-good", refs)
            self.assertIn("refs/tags/tag-good", refs)
            self.assertIn("refs/heads/branch-good-2", refs)
            scratch.unlink()

            # 4. Deleting a remote branch and pushing against a fork base (PIPELOCK_PREFLIGHT_BASE=upstream/main)
            # both work cleanly. Remove the local origin/main tracking ref first so the fork push genuinely
            # depends on PIPELOCK_PREFLIGHT_BASE rather than falling back to origin/main.
            delete_ok = git_push(":branch-good-2")
            self.assertEqual(delete_ok.returncode, 0, delete_ok.stdout + delete_ok.stderr)
            self.assertNotIn("refs/heads/branch-good-2", remote_refs())
            self._git("update-ref", "-d", "refs/remotes/origin/main")
            fork_without_override = git_push("branch-good-2")
            self.assertNotEqual(fork_without_override.returncode, 0, fork_without_override.stdout + fork_without_override.stderr)
            self.assertIn("cannot resolve base 'origin/main'", fork_without_override.stderr)
            self.assertNotIn("refs/heads/branch-good-2", remote_refs())
            fork_ok = git_push("branch-good-2", PIPELOCK_PREFLIGHT_BASE="upstream/main")
            self.assertEqual(fork_ok.returncode, 0, fork_ok.stdout + fork_ok.stderr)
            self.assertIn("refs/heads/branch-good-2", remote_refs())

    def test_install_git_hooks_requires_python3(self) -> None:
        scripts_dir = self._copy_hook_scripts()
        hooks = self.repo / ".git" / "hooks"
        original = b"#!/bin/sh\nexit 0\n"
        (hooks / "pre-push").write_bytes(original)
        with tempfile.TemporaryDirectory() as bin_dir:
            for command in ("git", "mkdir"):
                executable = shutil.which(command)
                self.assertIsNotNone(executable)
                (Path(bin_dir) / command).symlink_to(executable)
            result = subprocess.run(
                [str(scripts_dir / "install-git-hooks.sh")],
                cwd=self.repo, capture_output=True, text=True, env=self._clean_env(PATH=bin_dir),
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("install-git-hooks: install Python 3", result.stderr)
        self.assertEqual((hooks / "pre-push").read_bytes(), original)
        self.assertFalse((hooks / ".pipelock-install-hooks.lock").exists())
        self.assertFalse((hooks / "pipelock-preflight").exists())

    def test_install_git_hooks_respects_held_lock(self) -> None:
        scripts_dir = self._copy_hook_scripts()
        hooks = self.repo / ".git" / "hooks"
        lock = hooks / ".pipelock-install-hooks.lock"
        lock.mkdir()
        original = b"#!/bin/sh\nexit 0\n"
        (hooks / "pre-push").write_bytes(original)

        # Model a mkdir utility reporting success when a competing creator won.
        real_mkdir = shutil.which("mkdir")
        self.assertIsNotNone(real_mkdir)
        mkdir = scripts_dir / "mkdir"
        mkdir.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = ".git/hooks/.pipelock-install-hooks.lock" ]; then exit 0; fi\n'
            f'exec {shlex.quote(real_mkdir)} "$@"\n',
            encoding="utf-8",
        )
        mkdir.chmod(0o755)
        result = subprocess.run(
            ["sh", str(scripts_dir / "install-git-hooks.sh")],
            cwd=self.repo, capture_output=True, text=True, timeout=30,
            env=self._clean_env(PATH=f"{scripts_dir}{os.pathsep}{os.environ['PATH']}"),
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("another installation holds", result.stderr)
        self.assertTrue(lock.is_dir())
        self.assertEqual((hooks / "pre-push").read_bytes(), original)
        self.assertFalse((hooks / "pre-push.user").exists())
        self.assertFalse((hooks / "pipelock-preflight").exists())

    def test_install_git_hooks_preserves_existing_and_chains(self) -> None:
        """Prove install-git-hooks.sh preserves custom and pre-commit hooks, chains stdin/args, and respects core.hooksPath."""
        scripts_dir = self._copy_hook_scripts()

        with tempfile.TemporaryDirectory() as remote_tmp:
            pin_runs = Path(remote_tmp) / "pin-runs.txt"
            (scripts_dir / "check-python-pins.sh").write_text(
                f"#!/usr/bin/env bash\nset -euo pipefail\necho run >> {shlex.quote(str(pin_runs))}\n"
                "grep -q '==' requirements.txt\n",
                encoding="utf-8",
            )
            (scripts_dir / "check-python-pins.sh").chmod(0o755)
            self._git("add", "scripts")
            self._git("commit", "-m", "add hook scripts")

            remote = Path(remote_tmp) / "origin.git"
            subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True, env=self._clean_env())
            self._git("remote", "add", "origin", str(remote))
            self._git("push", "-u", "origin", "main")

            hooks_dir = self.repo / ".git" / "hooks"
            hook_path = hooks_dir / "pre-push"
            user_hook = hooks_dir / "pre-push.user"
            legacy_hook = hooks_dir / "pre-push.legacy"

            # 1. Existing custom hook (even one mentioning the marker string in a comment) is
            # preserved at pre-push.user and receives args + full stdin.
            user_log = Path(remote_tmp) / "user-hook.log"
            fail_flag = Path(remote_tmp) / "fail-user-hook"
            hook_path.write_text(
                "#!/bin/sh\n"
                "# note: mentions pipelock-managed-pre-push-hook but is a user hook\n"
                f"printf 'ARGS:%s\\n' \"$*\" > {shlex.quote(str(user_log))}\n"
                f"cat >> {shlex.quote(str(user_log))}\n"
                f"if [ -f {shlex.quote(str(fail_flag))} ]; then exit 7; fi\n",
                encoding="utf-8",
            )
            hook_path.chmod(0o755)

            # Concurrent install-git-hooks.sh runs serialize cleanly without losing pre-push.user.
            p1 = subprocess.Popen(
                ["sh", str(scripts_dir / "install-git-hooks.sh")],
                cwd=self.repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=self._clean_env(),
            )
            p2 = subprocess.Popen(
                ["sh", str(scripts_dir / "install-git-hooks.sh")],
                cwd=self.repo, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=self._clean_env(),
            )
            out1, err1 = p1.communicate(timeout=30)
            out2, err2 = p2.communicate(timeout=30)
            self.assertEqual(p1.returncode, 0, out1 + err1)
            self.assertEqual(p2.returncode, 0, out2 + err2)
            self.assertTrue(user_hook.is_file())
            self.assertIn("ARGS:", user_hook.read_text(encoding="utf-8"))
            self.assertIn("\n# pipelock-managed-pre-push-hook\n", hook_path.read_text(encoding="utf-8"))
            self.assertTrue((hooks_dir / "pipelock-preflight" / "scripts" / "ci_preflight.py").is_file())
            self.assertTrue((hooks_dir / "pipelock-preflight" / "scripts" / "ci_test_packages.py").is_file())

            # Re-running installer is idempotent and does not overwrite pre-push.user.
            inst2 = subprocess.run(
                ["sh", str(scripts_dir / "install-git-hooks.sh")],
                cwd=self.repo, capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertEqual(inst2.returncode, 0, inst2.stdout + inst2.stderr)
            self.assertIn("ARGS:", user_hook.read_text(encoding="utf-8"))

            self._git("checkout", "-b", "feat-chain", "main")
            (self.repo / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
            self._git("add", "requirements.txt")
            self._git("commit", "-m", "valid pinned")

            # Failing preserved hook blocks push after preflight passes.
            fail_flag.write_text("1", encoding="utf-8")
            blocked = subprocess.run(
                ["git", "-C", str(self.repo), "push", "origin", "main:refs/heads/c1", "feat-chain"],
                capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertNotEqual(blocked.returncode, 0)
            logged = user_log.read_text(encoding="utf-8")
            self.assertIn(f"ARGS:origin {remote}", logged)
            self.assertIn("refs/heads/c1", logged)
            self.assertIn("refs/heads/feat-chain", logged)
            fail_flag.unlink()

            # Passing preserved hook allows push and runs preflight once.
            pin_runs.unlink(missing_ok=True)
            allowed = subprocess.run(
                ["git", "-C", str(self.repo), "push", "origin", "main:refs/heads/c1", "feat-chain"],
                capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertEqual(allowed.returncode, 0, allowed.stdout + allowed.stderr)
            self.assertEqual(len(pin_runs.read_text(encoding="utf-8").splitlines()), 1)

            # 2. Reverse order: if pre-commit moved our hook to pre-push.legacy and owns pre-push,
            # a non-delegating pre-push is rejected so we never report success for an inactive hook,
            # whereas a recognized delegating pre-commit wrapper updates pre-push.legacy in place
            # and cleans up any duplicate pre-commit hook left at pre-push.user.
            hook_path.rename(legacy_hook)
            hook_path.write_text("#!/bin/sh\n# non-delegating script\nexit 0\n", encoding="utf-8")
            hook_path.chmod(0o755)
            inactive_legacy = subprocess.run(
                ["sh", str(scripts_dir / "install-git-hooks.sh")],
                cwd=self.repo, capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertNotEqual(inactive_legacy.returncode, 0, inactive_legacy.stdout + inactive_legacy.stderr)
            self.assertIn("not a recognized delegating pre-commit wrapper", inactive_legacy.stderr)

            # Simulate pre-commit reinstall after make install-hooks had wrapped an earlier pre-commit:
            # pre-push is a delegating pre-commit wrapper, pre-push.legacy is Pipelock, and pre-push.user
            # is an identical copy of pre-push. When PRE_COMMIT_RUNNING_LEGACY=1 is already set, runtime
            # push skips the identical duplicate (preventing recursion/nested migration), while a customized
            # pre-push.user that differs from pre-push is NEVER deleted or silently skipped.
            delegating_wrapper = (
                "#!/bin/sh\n"
                "# File generated by pre-commit: https://pre-commit.com\n"
                "# hook-impl delegates to pre-push.legacy\n"
                'if [ "${PRE_COMMIT_RUNNING_LEGACY:-}" = "1" ]; then exit 99; fi\n'
                'PRE_COMMIT_RUNNING_LEGACY=1 exec "$(dirname "$0")/pre-push.legacy" "$@"\n'
            )
            hook_path.write_text(delegating_wrapper, encoding="utf-8")
            hook_path.chmod(0o755)
            # First prove a customized hook containing pre-commit markers is preserved and still executed.
            custom_marker_log = Path(remote_tmp) / "custom-marker.log"
            user_hook.write_text(
                "#!/bin/sh\n"
                "# File generated by pre-commit: https://pre-commit.com\n"
                "# hook-impl customized by user\n"
                f"echo ran-custom > {shlex.quote(str(custom_marker_log))}\n",
                encoding="utf-8",
            )
            user_hook.chmod(0o755)
            inst_custom = subprocess.run(
                ["sh", str(scripts_dir / "install-git-hooks.sh")],
                cwd=self.repo, capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertEqual(inst_custom.returncode, 0, inst_custom.stdout + inst_custom.stderr)
            self.assertTrue(user_hook.is_file(), "customized pre-push.user must not be deleted")
            self.assertIn("keeping customized hook", inst_custom.stderr)
            custom_push = subprocess.run(
                ["git", "-C", str(self.repo), "push", "origin", "feat-chain:refs/heads/custom-kept"],
                capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertEqual(custom_push.returncode, 0, custom_push.stdout + custom_push.stderr)
            self.assertEqual(custom_marker_log.read_text(encoding="utf-8").strip(), "ran-custom")

            # Now test a differing unmodified generated pre-commit wrapper at pre-push.user
            # (for example after upgrading pre-commit or changing virtualenvs so INSTALL_PYTHON differs).
            # It must be skipped at push time when PRE_COMMIT_RUNNING_LEGACY=1 (avoiding nested
            # migration errors) and cleaned up on re-running install-git-hooks.sh.
            old_generated_wrapper = (
                "#!/usr/bin/env bash\n"
                "# File generated by pre-commit: https://pre-commit.com\n"
                "# ID: 138fd403232d2ddd5efb44317e38bf03\n\n"
                "# start templated\n"
                "INSTALL_PYTHON=/nonexistent/old-venv/bin/python\n"
                "ARGS=(hook-impl --config=.pre-commit-config.yaml --hook-type=pre-push)\n"
                "# end templated\n\n"
                'HERE="$(cd "$(dirname "$0")" && pwd)"\n'
                'ARGS+=(--hook-dir "$HERE" -- "$@")\n\n'
                'if [ -x "$INSTALL_PYTHON" ]; then\n'
                '    exec "$INSTALL_PYTHON" -mpre_commit "${ARGS[@]}"\n'
                'elif command -v pre-commit > /dev/null; then\n'
                '    exec pre-commit "${ARGS[@]}"\n'
                'else\n'
                "    echo '`pre-commit` not found.  Did you forget to activate your virtualenv?' 1>&2\n"
                "    exit 1\n"
                "fi\n"
            )
            user_hook.write_text(old_generated_wrapper, encoding="utf-8")
            user_hook.chmod(0o755)
            self.assertNotEqual(hook_path.read_text(encoding="utf-8"), user_hook.read_text(encoding="utf-8"))

            # Even before re-running install-git-hooks.sh, runtime push skips the differing unmodified
            # pre-commit wrapper at pre-push.user instead of triggering nested pre-commit migration.
            nested_diff_ok = subprocess.run(
                ["git", "-C", str(self.repo), "push", "origin", "feat-chain:refs/heads/nested-diff-ok"],
                capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertEqual(nested_diff_ok.returncode, 0, nested_diff_ok.stdout + nested_diff_ok.stderr)
            self.assertIn("skipping duplicate pre-commit hook", nested_diff_ok.stderr)

            # Re-running install-git-hooks.sh updates pre-push.legacy in place and removes the differing
            # unmodified pre-commit wrapper at pre-push.user.
            inst_diff_legacy = subprocess.run(
                ["sh", str(scripts_dir / "install-git-hooks.sh")],
                cwd=self.repo, capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertEqual(inst_diff_legacy.returncode, 0, inst_diff_legacy.stdout + inst_diff_legacy.stderr)
            self.assertFalse(user_hook.exists())

            # Exact byte-identical duplicate wrapper is also skipped at runtime and pruned on reinstall.
            user_hook.write_text(delegating_wrapper, encoding="utf-8")
            user_hook.chmod(0o755)
            nested_ok = subprocess.run(
                ["git", "-C", str(self.repo), "push", "origin", "feat-chain:refs/heads/nested-ok"],
                capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertEqual(nested_ok.returncode, 0, nested_ok.stdout + nested_ok.stderr)
            self.assertIn("skipping duplicate pre-commit hook", nested_ok.stderr)

            inst_legacy = subprocess.run(
                ["sh", str(scripts_dir / "install-git-hooks.sh")],
                cwd=self.repo, capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertEqual(inst_legacy.returncode, 0, inst_legacy.stdout + inst_legacy.stderr)
            self.assertIn("File generated by pre-commit", hook_path.read_text(encoding="utf-8"))
            self.assertIn("# pipelock-managed-pre-push-hook", legacy_hook.read_text(encoding="utf-8"))
            self.assertFalse(user_hook.exists())

            # 2b. Interruption recovery: if SIGTERM arrives after displacing the existing fallback
            # driver or after moving an existing pre-push hook to pre-push.user, cleanup restores the
            # displaced resource before releasing the lock.
            real_mv = shutil.which("mv")
            self.assertIsNotNone(real_mv, "mv is required on PATH")
            driver_marker = hooks_dir / "pipelock-preflight" / "scripts" / "ci_preflight.py"
            driver_marker.write_text("# original fallback driver\n", encoding="utf-8")
            with tempfile.TemporaryDirectory() as sig_bin_str:
                sig_bin = Path(sig_bin_str)
                fake_mv = sig_bin / "mv"
                fake_mv.write_text(
                    "#!/bin/sh\n"
                    f'"{real_mv}" "$@"\n'
                    'case "$2" in\n'
                    '  *.pipelock-preflight.old.*|*/pre-push.user)\n'
                    '    kill -TERM "$PPID"\n'
                    '    ;;\n'
                    'esac\n',
                    encoding="utf-8",
                )
                fake_mv.chmod(0o755)
                sig_env = self._clean_env()
                sig_env["PATH"] = f"{sig_bin}{os.pathsep}{sig_env.get('PATH', '')}"

                # Interrupt after displacing fallback driver: original driver must be restored.
                term_driver = subprocess.run(
                    ["sh", str(scripts_dir / "install-git-hooks.sh")],
                    cwd=self.repo, capture_output=True, text=True, env=sig_env,
                )
                self.assertEqual(term_driver.returncode, 143, term_driver.stdout + term_driver.stderr)
                self.assertTrue(driver_marker.is_file(), "displaced fallback driver was not restored on SIGTERM")
                self.assertEqual(driver_marker.read_text(encoding="utf-8"), "# original fallback driver\n")
                self.assertFalse((hooks_dir / ".pipelock-install-hooks.lock").exists())

                # Interrupt after displacing original pre-push hook to pre-push.user: original hook
                # must be restored and pre-push.user must not be left orphaned.
                legacy_hook.unlink()
                shutil.rmtree(hooks_dir / "pipelock-preflight")
                hook_path.write_text("#!/bin/sh\n# original custom hook before SIGTERM\n", encoding="utf-8")
                hook_path.chmod(0o755)
                term_hook = subprocess.run(
                    ["sh", str(scripts_dir / "install-git-hooks.sh")],
                    cwd=self.repo, capture_output=True, text=True, env=sig_env,
                )
                self.assertEqual(term_hook.returncode, 143, term_hook.stdout + term_hook.stderr)
                self.assertTrue(hook_path.is_file(), "displaced original pre-push was not restored on SIGTERM")
                self.assertIn("original custom hook before SIGTERM", hook_path.read_text(encoding="utf-8"))
                self.assertFalse(user_hook.exists(), "pre-push.user should be restored back to pre-push on SIGTERM")
                self.assertFalse((hooks_dir / ".pipelock-install-hooks.lock").exists())

            # 3. Conflict guard: if both an unmanaged pre-push and pre-push.user exist, refuse without clobbering.
            user_hook.write_text("#!/bin/sh\n# existing user hook\n", encoding="utf-8")
            conflict = subprocess.run(
                ["sh", str(scripts_dir / "install-git-hooks.sh")],
                cwd=self.repo, capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertNotEqual(conflict.returncode, 0)
            self.assertIn("already exist", conflict.stderr)
            self.assertIn("original custom hook before SIGTERM", hook_path.read_text(encoding="utf-8"))
            self.assertIn("existing user hook", user_hook.read_text(encoding="utf-8"))

            # 4. core.hooksPath set: installer refuses and prints stdin-replaying snippet without writing.
            custom_dir = Path(remote_tmp) / "custom-hooks"
            custom_dir.mkdir()
            self._git("config", "core.hooksPath", str(custom_dir))
            refused = subprocess.run(
                ["sh", str(scripts_dir / "install-git-hooks.sh")],
                cwd=self.repo, capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("core.hooksPath", refused.stderr)
            self.assertIn("git-pre-push.sh", refused.stderr)
            self.assertIn("tmp_stdin", refused.stderr)
            self.assertEqual(list(custom_dir.iterdir()), [])

    def test_installed_hook_works_from_older_checkout_without_pre_push_flag(self) -> None:
        """Prove installed pre-push hook falls back to its bundled driver on older checkouts."""
        scripts_dir = self.repo / "scripts"
        scripts_dir.mkdir(exist_ok=True)
        # Base commit simulates an older checkout whose ci_preflight.py has no --pre-push flag (exits 2).
        (scripts_dir / "ci_preflight.py").write_text(
            "#!/usr/bin/env python3\nimport argparse\np = argparse.ArgumentParser()\np.add_argument('--base')\np.parse_args()\n",
            encoding="utf-8",
        )
        (scripts_dir / "check-python-pins.sh").write_text(
            "#!/usr/bin/env bash\nset -euo pipefail\ngrep -q '==' requirements.txt\n",
            encoding="utf-8",
        )
        (scripts_dir / "check-python-pins.sh").chmod(0o755)
        self._git("add", "scripts")
        self._git("commit", "-m", "older checkout without --pre-push")

        with tempfile.TemporaryDirectory() as remote_tmp:
            remote = Path(remote_tmp) / "origin.git"
            subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True, env=self._clean_env())
            self._git("remote", "add", "origin", str(remote))
            self._git("push", "-u", "origin", "main")

            # Install the current hook from a branch that has the new hook scripts.
            self._git("checkout", "-b", "branch-with-new-hooks", "main")
            for name in ("ci_preflight.py", "ci_test_packages.py", "git-pre-push.sh", "install-git-hooks.sh"):
                shutil.copy2(ROOT / "scripts" / name, scripts_dir / name)
            (scripts_dir / "git-pre-push.sh").chmod(0o755)
            (scripts_dir / "install-git-hooks.sh").chmod(0o755)
            self._git("add", "scripts")
            self._git("commit", "-m", "add current preflight scripts")

            inst = subprocess.run(
                ["sh", str(scripts_dir / "install-git-hooks.sh")],
                cwd=self.repo, capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertEqual(inst.returncode, 0, inst.stdout + inst.stderr)

            # Create valid and broken feature branches off the older main commit.
            self._git("checkout", "-b", "feat-valid", "main")
            (self.repo / "requirements.txt").write_text("example==1.0\n", encoding="utf-8")
            self._git("add", "requirements.txt")
            self._git("commit", "-m", "valid pinned requirement")

            self._git("checkout", "-b", "feat-broken", "main")
            (self.repo / "requirements.txt").write_text("example>=1.0\n", encoding="utf-8")
            self._git("add", "requirements.txt")
            self._git("commit", "-m", "unpinned requirement")

            # Check out the older main commit (predating --pre-push) and push feature branches from it.
            self._git("checkout", "main")
            self.assertNotIn("--pre-push", (scripts_dir / "ci_preflight.py").read_text(encoding="utf-8"))

            ok_push = subprocess.run(
                ["git", "-C", str(self.repo), "push", "origin", "feat-valid"],
                capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertEqual(ok_push.returncode, 0, ok_push.stdout + ok_push.stderr)

            bad_push = subprocess.run(
                ["git", "-C", str(self.repo), "push", "origin", "feat-broken"],
                capture_output=True, text=True, env=self._clean_env(),
            )
            self.assertNotEqual(bad_push.returncode, 0, bad_push.stdout + bad_push.stderr)
            self.assertIn("python pin policy", bad_push.stdout + bad_push.stderr)

    def test_push_snapshot_validates_committed_go_inputs(self) -> None:
        """Prove push-time Go checks run against a clean commit snapshot (no untracked embed/Go or staged fixes)."""
        if not shutil.which("go"):
            self.skipTest("go toolchain required")
        (self.repo / "go.mod").write_text("module example.invalid/preflighttest\n\ngo 1.24\n", encoding="utf-8")
        self._git("add", "go.mod")
        self._git("commit", "-m", "add go.mod")
        base_sha = self._git("rev-parse", "HEAD").strip()

        def run_push_vet() -> int:
            head_sha = self._git("rev-parse", "HEAD").strip()
            stdin_text = f"refs/heads/feat {head_sha} refs/heads/feat {'0' * 40}\n"
            import io
            with (
                patch.object(ci_preflight, "build_plan", return_value=([("go vet (OSS)", ["go", "vet", "./internal/small"], {})], [])),
                patch.object(sys, "stdin", io.StringIO(stdin_text)),
            ):
                return ci_preflight.main(["--repo", str(self.repo), "--base", base_sha, "--pre-push"])

        # 1. Tracked Go file with //go:embed defaults.json where defaults.json is ONLY untracked,
        # and a repository post-checkout hook attempts to generate defaults.json on checkout.
        post_checkout = self.repo / ".git" / "hooks" / "post-checkout"
        post_checkout.write_text(
            "#!/bin/sh\n"
            'printf \'{"generated": true}\\n\' > internal/small/defaults.json\n',
            encoding="utf-8",
        )
        post_checkout.chmod(0o755)
        self._git("checkout", "-b", "feat")
        (self.repo / "internal" / "small" / "embed.go").write_text(
            'package small\n\nimport _ "embed"\n\n//go:embed defaults.json\nvar rawDefaults []byte\n',
            encoding="utf-8",
        )
        self._git("add", "internal/small/embed.go")
        self._git("commit", "-m", "add embed without asset")
        (self.repo / "internal" / "small" / "defaults.json").write_text('{"ok": true}\n', encoding="utf-8")
        # Dirty working tree passes `go vet`, proving the bug would hide without a snapshot.
        dirty_vet = subprocess.run(["go", "vet", "./internal/small"], cwd=self.repo, capture_output=True, text=True)
        self.assertEqual(dirty_vet.returncode, 0, dirty_vet.stderr)
        # Push-time snapshot MUST fail because defaults.json is not committed and post-checkout is disabled.
        self.assertNotEqual(run_push_vet(), 0)
        post_checkout.unlink()

        # 2. Commit defaults.json, commit broken a.go, then stage a repair without committing.
        self._git("add", "internal/small/defaults.json")
        (self.repo / "internal" / "small" / "a.go").write_text("package small\n\nvar _ = missingSymbol\n", encoding="utf-8")
        self._git("add", "internal/small/a.go")
        self._git("commit", "-m", "commit defaults and broken a.go")
        (self.repo / "internal" / "small" / "a.go").write_text("package small\n\nvar _ = 1\n", encoding="utf-8")
        self._git("add", "internal/small/a.go")
        self.assertEqual(subprocess.run(["go", "vet", "./internal/small"], cwd=self.repo, capture_output=True).returncode, 0)
        self.assertNotEqual(run_push_vet(), 0)

        # 3. Revert staged fix, supply missingSymbol via untracked helper.go: snapshot MUST still fail.
        self._git("reset", "--hard", "HEAD")
        helper = self.repo / "internal" / "small" / "helper.go"
        helper.write_text("package small\n\nconst missingSymbol = 1\n", encoding="utf-8")
        self.assertEqual(subprocess.run(["go", "vet", "./internal/small"], cwd=self.repo, capture_output=True).returncode, 0)
        self.assertNotEqual(run_push_vet(), 0)
        helper.unlink()

        # 4. Commit the real fix and keep unrelated scratch file: push-time snapshot MUST pass.
        (self.repo / "internal" / "small" / "a.go").write_text("package small\n\nvar _ = 1\n", encoding="utf-8")
        self._git("add", "internal/small/a.go")
        self._git("commit", "-m", "fix a.go")
        (self.repo / "scratch.txt").write_text("unrelated scratch\n", encoding="utf-8")
        self.assertEqual(run_push_vet(), 0)

        # No temporary worktree leaked.
        worktrees = [line for line in self._git("worktree", "list", "--porcelain").splitlines() if line.startswith("worktree ")]
        self.assertEqual(len(worktrees), 1, worktrees)

        # 5. Sparse checkout in the contributor's worktree still materializes omitted committed
        # scripts/ files inside commit_snapshot without expanding the source worktree.
        (self.repo / "scripts").mkdir(exist_ok=True)
        (self.repo / "scripts" / "policy-marker.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self._git("add", "scripts/policy-marker.sh")
        self._git("commit", "-m", "add policy marker script")
        sparse_head = self._git("rev-parse", "HEAD").strip()
        self._git("config", "core.sparseCheckout", "true")
        (self.repo / ".git" / "info" / "sparse-checkout").write_text("go.mod\ninternal/small/\n", encoding="utf-8")
        self._git("read-tree", "-mu", "HEAD")
        self.assertFalse((self.repo / "scripts" / "policy-marker.sh").exists())
        with ci_preflight.commit_snapshot(self.repo, sparse_head) as snap:
            self.assertTrue((snap / "scripts" / "policy-marker.sh").is_file())
        self.assertFalse((self.repo / "scripts" / "policy-marker.sh").exists())

    def test_portable_shell_policies(self) -> None:
        script = (ROOT / "scripts/check-python-pins.sh").read_text()
        self.assertNotRegex(script, r"\b(mapfile|readarray)\b")
        (self.repo / "requirements.txt").write_text("example==1.0 \\\n    --hash=sha256:abc\n")
        self._git("add", "requirements.txt")
        run = lambda: subprocess.run(
            ["bash", str(ROOT / "scripts/check-python-pins.sh")],
            cwd=self.repo,
            capture_output=True,
            text=True,
            env=self._clean_env(),
        )
        self.assertEqual(run().returncode, 0)
        (self.repo / "requirements.txt").write_text("example>=1.0\n")
        self.assertNotEqual(run().returncode, 0)
        real_grep = shutil.which("grep")
        self.assertIsNotNone(real_grep, "grep is required on PATH")
        with tempfile.TemporaryDirectory() as bindir_str:
            bindir = Path(bindir_str)
            grep = bindir / "grep"
            # Simulate macOS BSD grep: reject -P/--perl-regexp and GNU \b in patterns.
            grep.write_text(
                "#!/bin/sh\n"
                'for arg do\n'
                '  case "$arg" in\n'
                '    --perl-regexp|-*P*) exit 2 ;;\n'
                '    *\\\\b*) exit 2 ;;\n'
                '  esac\n'
                'done\n'
                f'exec "{real_grep}" "$@"\n',
                encoding="utf-8",
            )
            grep.chmod(0o755)
            env = self._clean_env()
            env["PATH"] = str(bindir) + os.pathsep + env["PATH"]
            result = subprocess.run(["bash", "scripts/check-config-consumption.sh"], cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        schema = ROOT / "internal/config/schema.go"
        # The script's extraction must agree with independently parsed schema fields.
        import re
        expected = sorted(set(re.findall(r'^\t([A-Z][A-Za-z0-9]*)\s+\S+.*yaml:"', schema.read_text(), re.M)))
        actual = subprocess.check_output(["awk", r'/^\t[A-Z][A-Za-z0-9]*[[:space:]]+[^[:space:]]+.*yaml:"/ { print $1 }', str(schema)], text=True).splitlines()
        self.assertEqual(expected, sorted(set(actual)))

    def test_policy_trigger_matrix(self) -> None:
        cases = {
            "README.md": set(),
            "internal/small/a.go": {"config consumption policy", "clock literals policy"},
            "internal/small/a_test.go": {"test stability policy", "clock literals policy", "test deadline scaling policy"},
            "internal/proxy/p_test.go": {
                "test stability policy",
                "clock literals policy",
                "test deadline scaling policy",
                "shard load budget (OSS)",
                "shard load budget (enterprise)",
            },
            "configs/default.yaml": {"clock literals policy"},
            "configs/nested/custom.yaml": {"clock literals policy"},
            "examples/demo/config.yml": {"clock literals policy"},
            "charts/pipelock/values.yaml": {"clock literals policy"},
            "docs/sample.yaml": set(), "other/foo.yml": set(),
            "requirements.txt": {"python pin policy"},
            ".github/requirements-scripts-test.txt": {"python pin policy"},
            "codecov.yml": {"codecov upload count policy"},
            "scripts/check_codecov_upload_count.py": {"codecov upload count policy"},
            ".github/workflows/release-tests.yaml": {"Go matrix policy"},
            "scripts/deadlinescaling/x.go": {"test deadline scaling policy", "config consumption policy", "clock literals policy"},
            "internal/testwait/x.go": {"test deadline scaling policy", "config consumption policy", "clock literals policy"},
            "scripts/teststability/x.go": {"test stability policy", "config consumption policy", "clock literals policy"},
            "scripts/test-stability-allowlist.txt": {"test stability policy"},
            "scripts/config-consumption-allowlist.txt": {"config consumption policy"},
            "scripts/clock-literals-baseline.txt": {"clock literals policy"},
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                steps, _ = ci_preflight.policy_steps([path], [], [])
                self.assertEqual({x[0] for x in steps}, expected)
        for path in ("new_test.go", "deleted_test.go", "internal/newpkg/a.go"):
            steps, _ = ci_preflight.policy_steps([path], [path], [])
            labels = {x[0] for x in steps}
            self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)
        for path in ("scripts/ci_test_packages.py", "scripts/ci_test_durations.json"):
            self.assertEqual(len([s for s in ci_preflight.policy_steps([path], [], [])[0] if "shard load" in s[0]]), 2)

    def test_ci_policy_and_precommit_contract(self) -> None:
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        # Map every non-setup/non-install run command in lint-policy to a real
        # non-script content trigger so CI drift fails this guard.
        content_triggers: dict[str, list[str]] = {
            "bash scripts/check-python-pins.sh": ["requirements.txt"],
            "python3 scripts/run_script_tests.py": [".github/workflows/ci.yaml"],
            "bash scripts/check-test-stability.sh": ["internal/small/a_test.go"],
            "bash scripts/check-config-consumption.sh": ["internal/small/a.go"],
            "bash scripts/check-codecov-upload-count.sh": ["codecov.yml"],
            "bash scripts/check-go-matrix.sh": [".github/workflows/release-tests.yaml"],
            "bash scripts/check-clock-literals.sh": ["configs/default.yaml"],
            "bash scripts/check-test-deadline-scaling.sh": ["internal/small/a_test.go"],
            "make docs-check": ["README.md"],
            "make source-header-check": ["internal/small/a.go"],
            "python3 scripts/ci_test_packages.py --check-budget": ["internal/proxy/p_test.go"],
            "python3 scripts/ci_test_packages.py --tags enterprise --check-budget": ["internal/proxy/p_test.go"],
        }
        ci_runs = [
            line.strip()
            for step in workflow["jobs"]["lint-policy"]["steps"]
            for line in step.get("run", "").splitlines()
            if line.strip()
            and not line.strip().startswith(("pip install", "bash scripts/ci-apt-install.sh"))
        ]
        self.assertEqual(set(ci_runs), set(content_triggers))
        for ci_cmd, trigger_paths in content_triggers.items():
            with self.subTest(ci_cmd=ci_cmd):
                steps, _ = ci_preflight.build_plan(self.repo, self.base, trigger_paths)
                rendered = [
                    " ".join(["python3" if cmd[0] == sys.executable else cmd[0], *cmd[1:]])
                    for _, cmd, _ in steps
                ]
                self.assertIn(ci_cmd, rendered)
                if ci_cmd.startswith("bash scripts/check-"):
                    script_path = ci_cmd.split()[1]
                    self_steps, _ = ci_preflight.build_plan(self.repo, self.base, [script_path])
                    self.assertIn(["bash", script_path], [cmd for _, cmd, _ in self_steps])
        config = yaml.safe_load((ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
        hooks = {h["id"]: h for repo in config["repos"] for h in repo["hooks"]}
        self.assertEqual(hooks["go-mod-tidy"]["files"], r"(^(go\.mod|go\.sum)$|\.go$)")
        self.assertFalse(hooks["go-mod-tidy"]["always_run"])
        for removed in ("ci-preflight", "go-vet", "go-build", "golangci-lint", "go-test"):
            self.assertNotIn(removed, hooks)
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("install-hooks:\n\tsh scripts/install-git-hooks.sh", makefile)

    def test_git_add_modify_delete_budget_and_consumption_triggers(self) -> None:
        test_file = self.repo / "internal" / "small" / "a_test.go"
        test_file.write_text("package small\n", encoding="utf-8")
        heavy_test_file = self.repo / "internal" / "proxy" / "p_test.go"
        heavy_test_file.write_text("package proxy\n", encoding="utf-8")
        self._git("add", ".")
        self._git("commit", "-m", "add base tests")
        base = self._git("rev-parse", "HEAD").strip()

        # Modifying an existing non-heavy *_test.go does NOT trigger shard load budget.
        test_file.write_text("package small\n// edit\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, base)
        added_deleted, untracked = ci_preflight.change_details(self.repo, merge_base)
        steps, _ = ci_preflight.build_plan(
            self.repo, merge_base, paths, added_or_deleted_paths=added_deleted, untracked_paths=untracked
        )
        labels = {label for label, _, _ in steps}
        self.assertIn("test deadline scaling policy", labels)
        self.assertNotIn("shard load budget (OSS)", labels)
        self.assertNotIn("config consumption policy", labels)

        # Modifying an existing heavy-tree *_test.go DOES trigger shard load budget
        # because tree_test_names() rescans heavy-tree test functions.
        heavy_test_file.write_text("package proxy\n// new test func\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, base)
        added_deleted, untracked = ci_preflight.change_details(self.repo, merge_base)
        steps, _ = ci_preflight.build_plan(
            self.repo, merge_base, paths, added_or_deleted_paths=added_deleted, untracked_paths=untracked
        )
        labels = {label for label, _, _ in steps}
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)
        heavy_test_file.write_text("package proxy\n", encoding="utf-8")

        # Deleting a *_test.go triggers shard load budget (OSS + enterprise).
        test_file.unlink()
        merge_base, paths = ci_preflight.changed_files(self.repo, base)
        added_deleted, untracked = ci_preflight.change_details(self.repo, merge_base)
        steps, _ = ci_preflight.build_plan(
            self.repo, merge_base, paths, added_or_deleted_paths=added_deleted, untracked_paths=untracked
        )
        labels = {label for label, _, _ in steps}
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)

        # Deleting a non-test .go file triggers config consumption and shard load budget
        # (since package inventory can change). Restore a_test.go first so the budget
        # trigger is isolated to the non-test deletion.
        self._git("checkout", "--", "internal/small/a_test.go")
        (self.repo / "internal" / "small" / "a.go").unlink()
        merge_base, paths = ci_preflight.changed_files(self.repo, base)
        added_deleted, untracked = ci_preflight.change_details(self.repo, merge_base)
        steps, _ = ci_preflight.build_plan(
            self.repo, merge_base, paths, added_or_deleted_paths=added_deleted, untracked_paths=untracked
        )
        labels = {label for label, _, _ in steps}
        self.assertIn("config consumption policy", labels)
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)

        # Removing only a nested go.mod changes parent module `go list ./...` inventory and
        # must trigger shard load budgets without touching any .go file.
        self._git("checkout", "--", "internal/small/a.go")
        submod = self.repo / "submod"
        submod.mkdir()
        (submod / "go.mod").write_text("module example.invalid/submod\n\ngo 1.26.0\n", encoding="utf-8")
        (submod / "s.go").write_text("package submod\n", encoding="utf-8")
        self._git("add", "submod")
        self._git("commit", "-m", "add nested module")
        submod_base = self._git("rev-parse", "HEAD").strip()
        (submod / "go.mod").unlink()
        merge_base, paths = ci_preflight.changed_files(self.repo, submod_base)
        added_deleted, untracked = ci_preflight.change_details(self.repo, merge_base)
        steps, _ = ci_preflight.build_plan(
            self.repo, merge_base, paths, added_or_deleted_paths=added_deleted, untracked_paths=untracked
        )
        labels = {label for label, _, _ in steps}
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)

    def test_build_constraint_edit_schedules_budget_checks(self) -> None:
        go_file = self.repo / "internal" / "small" / "a.go"
        # Ordinary edit without build-constraint change does not schedule budgets.
        go_file.write_text("package small\n// regular edit\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = {label for label, _, _ in steps}
        self.assertNotIn("shard load budget (OSS)", labels)
        self.assertNotIn("shard load budget (enterprise)", labels)

        # Adding //go:build enterprise changes OSS package inventory and schedules both budgets.
        go_file.write_text("//go:build enterprise\n\npackage small\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = {label for label, _, _ in steps}
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)

        # Removing //go:build enterprise also schedules both budgets.
        self._git("commit", "-am", "add enterprise build tag")
        tagged_base = self._git("rev-parse", "HEAD").strip()
        go_file.write_text("package small\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, tagged_base)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = {label for label, _, _ in steps}
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)

        # Legacy // +build constraint edit also schedules both budgets.
        go_file.write_text("// +build linux\n\npackage small\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = {label for label, _, _ in steps}
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)

        # Inserting a blank line below an existing // +build comment directly above `package`
        # activates that legacy constraint without changing the directive line itself.
        go_file.write_text("// +build enterprise\npackage small\n", encoding="utf-8")
        self._git("commit", "-am", "inactive plus-build comment")
        inactive_base = self._git("rev-parse", "HEAD").strip()
        go_file.write_text("// +build enterprise\n\npackage small\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, inactive_base)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = {label for label, _, _ in steps}
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)

        # Deactivating it by removing the blank line also schedules both budgets.
        self._git("commit", "-am", "activate plus-build comment")
        active_base = self._git("rev-parse", "HEAD").strip()
        go_file.write_text("// +build enterprise\npackage small\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, active_base)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = {label for label, _, _ in steps}
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)

        # Moving a blank line across a /* ... */ block comment changes Go's legacy // +build
        # boundary (active when blank line precedes /* ... */, inactive when /* ... */ precedes blank line).
        go_file.write_text("// +build enterprise\n\n/* license */\npackage small\n", encoding="utf-8")
        self._git("commit", "-am", "plus-build active before block comment")
        block_active_base = self._git("rev-parse", "HEAD").strip()
        go_file.write_text("// +build enterprise\n/* license */\n\npackage small\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, block_active_base)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = {label for label, _, _ in steps}
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)
        self.assertEqual(ci_preflight._go_build_header("// +build enterprise\n\n/* license */\npackage small\n"), ("// +build enterprise",))
        self.assertEqual(ci_preflight._go_build_header("// +build enterprise\n/* license */\n\npackage small\n"), ())
        self.assertEqual(ci_preflight._go_build_header("/* license */\n\n// +build enterprise\n\npackage small\n"), ())
        self.assertEqual(ci_preflight._go_build_header("//go:build enterprise\n/* license */\npackage small\n"), ("//go:build enterprise",))

        # Go's go/build treats Unicode whitespace (including NBSP U+00A0) as valid
        # build-directive whitespace. Verify both real `go list` inventory and preflight planning.
        (self.repo / "go.mod").write_text("module example.invalid/ws\n\ngo 1.26.0\n", encoding="utf-8")
        go_file.write_text("package small\n", encoding="utf-8")
        self._git("add", "go.mod", "internal/small/a.go")
        self._git("commit", "-m", "plain small package for unicode build-tag check")
        nbsp_base = self._git("rev-parse", "HEAD").strip()
        go_file.write_text("//go:build\u00a0enterprise\n\npackage small\n", encoding="utf-8")
        if shutil.which("go"):
            oss_list = subprocess.run(
                ["go", "list", "./internal/small"],
                cwd=self.repo,
                capture_output=True,
                text=True,
                env=self._clean_env(),
            )
            self.assertNotEqual(oss_list.returncode, 0)
            self.assertIn("build constraints exclude", oss_list.stderr)
            ent_list = subprocess.run(
                ["go", "list", "-tags", "enterprise", "./internal/small"],
                cwd=self.repo,
                capture_output=True,
                text=True,
                env=self._clean_env(),
            )
            self.assertEqual(ent_list.returncode, 0, ent_list.stderr)
        merge_base, paths = ci_preflight.changed_files(self.repo, nbsp_base)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = {label for label, _, _ in steps}
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)
        self.assertEqual(ci_preflight._go_build_header("//go:build\u00a0enterprise\n\npackage small\n"), ("//go:build\u00a0enterprise",))
        self.assertEqual(ci_preflight._go_build_header("//\u00a0+build\u00a0enterprise\n\u00a0\npackage small\n"), ("//\u00a0+build\u00a0enterprise",))

    def test_untracked_warnings_and_index(self) -> None:
        (self.repo / "configs").mkdir()
        for path in ("fresh_test.go", "requirements.txt", "configs/fresh.yaml"):
            (self.repo / path).write_text("example\n", encoding="utf-8")
        base, paths = ci_preflight.changed_files(self.repo, self.base)
        added, untracked = ci_preflight.change_details(self.repo, base)
        _, notes = ci_preflight.build_plan(self.repo, base, paths, added_or_deleted_paths=added, untracked_paths=untracked)
        self.assertTrue(any("check-test-deadline-scaling.sh" in n and "fresh_test.go" in n and "tracked files only" in n for n in notes))
        self.assertTrue(any("check-python-pins.sh" in n and "requirements.txt" in n for n in notes))
        self.assertTrue(any("check-clock-literals.sh" in n and "configs/fresh.yaml" in n for n in notes))
        self.assertEqual(self._git("diff", "--cached", "--name-only"), "")

    def test_required_tools(self) -> None:
        for label, cmd, missing in [
            ("docs check", ["make", "docs-check"], "rg"),
            ("config consumption policy", ["bash", "scripts/check-config-consumption.sh"], "grep"),
            ("config consumption policy", ["bash", "scripts/check-config-consumption.sh"], "awk"),
            ("test deadline scaling policy", ["bash", "scripts/check-test-deadline-scaling.sh"], "go"),
            ("shard load budget (OSS)", [sys.executable, "scripts/ci_test_packages.py", "--check-budget"], "go"),
            (
                "shard load budget (enterprise)",
                [sys.executable, "scripts/ci_test_packages.py", "--tags", "enterprise", "--check-budget"],
                "go",
            ),
            ("Go matrix policy", ["bash", "scripts/check-go-matrix.sh"], "python3"),
            ("golangci-lint (OSS)", ["golangci-lint", "run"], "golangci-lint"),
        ]:
            with self.subTest(missing=missing), patch.object(
                ci_preflight.shutil, "which", side_effect=lambda name, m=missing: None if name == m else "/bin/true"
            ):
                errors = ci_preflight.check_required_tools([(label, cmd, {})])
                self.assertTrue(any(missing in e and label in e for e in errors), errors)
        with (
            patch.object(ci_preflight.shutil, "which", return_value="/bin/true"),
            patch.object(ci_preflight.subprocess, "run") as run,
        ):
            errors = ci_preflight.check_required_tools([("config consumption policy", ["bash", "x"], {})])
            self.assertEqual(errors, [])
            run.assert_not_called()
            run.return_value.returncode = 1
            errors = ci_preflight.check_required_tools([("Go matrix policy", ["bash", "x"], {})])
            self.assertTrue(any("PyYAML" in e and "Go matrix policy" in e for e in errors), errors)

            # Distinct interpreters (e.g. a venv sys.executable vs PATH python3) are each probed.
            probed: list[str] = []

            def fake_run(cmd: list[str], **_kwargs: object) -> object:
                probed.append(cmd[0])
                proc = type("P", (), {"returncode": 1 if cmd[0] == "/venv/bin/python" else 0})()
                return proc

            run.side_effect = fake_run
            errors = ci_preflight.check_required_tools(
                [
                    ("Go matrix policy", ["bash", "scripts/check-go-matrix.sh"], {}),
                    ("script unit tests", ["/venv/bin/python", "scripts/run_script_tests.py"], {}),
                ]
            )
            self.assertEqual(probed, ["python3", "/venv/bin/python"])
            self.assertTrue(any("/venv/bin/python" in e and "script unit tests" in e for e in errors), errors)
            self.assertFalse(any("Go matrix policy" in e for e in errors), errors)

            # Changed script unit tests skip PyYAML probe when no targeted test imports yaml,
            # and still probe when a targeted test (or its local scripts helper) imports yaml.
            scripts_dir = self.repo / "scripts"
            scripts_dir.mkdir(exist_ok=True)
            (scripts_dir / "test_plain.py").write_text("import unittest\n", encoding="utf-8")
            (scripts_dir / "yaml_helper.py").write_text("import yaml\n", encoding="utf-8")
            (scripts_dir / "test_uses_yaml.py").write_text("import unittest\nimport yaml_helper\n", encoding="utf-8")
            probed.clear()
            plain_errors = ci_preflight.check_required_tools(
                [("changed script unit tests", ["/venv/bin/python", "-m", "unittest", "scripts/test_plain.py"], {})],
                repo=self.repo,
            )
            self.assertEqual(plain_errors, [])
            self.assertEqual(probed, [])
            yaml_errors = ci_preflight.check_required_tools(
                [("changed script unit tests", ["/venv/bin/python", "-m", "unittest", "scripts/test_uses_yaml.py"], {})],
                repo=self.repo,
            )
            self.assertEqual(probed, ["/venv/bin/python"])
            self.assertTrue(any("PyYAML" in e and "changed script unit tests" in e for e in yaml_errors), yaml_errors)

    @unittest.skipUnless(shutil.which("go"), "Go is required for the real deadline analyzer")
    def test_real_deadline_violation_fails_preflight(self) -> None:
        for name in ("scripts/deadlinescaling", "internal/testwait"):
            shutil.copytree(ROOT / name, self.repo / name)
        for name in ("check-test-deadline-scaling.sh", "check-test-stability.sh", "check-clock-literals.sh"):
            shutil.copy2(ROOT / "scripts" / name, self.repo / "scripts" / name)
        (self.repo / "go.mod").write_text("module github.com/luckyPipewrench/pipelock\n\ngo 1.26.0\n", encoding="utf-8")
        self._git("add", ".")
        self._git("commit", "-m", "fixture")
        base = self._git("rev-parse", "HEAD").strip()
        test_path = self.repo / "internal/small/a_test.go"
        test_path.write_text(
            'package small\nimport ("testing"; "time")\n'
            'func TestWait(t *testing.T) { select { case <-time.After(10 * time.Second): t.Fatal("timeout") } }\n',
            encoding="utf-8",
        )
        self._git("add", "internal/small/a_test.go")
        # Provide a sentinel golangci-lint binary on PATH (outside self.repo) so
        # environments without golangci-lint (such as CI's lint-policy job) still
        # execute the fast policy step, while failing loudly (exit 99) if execution
        # ever gets past it.
        with tempfile.TemporaryDirectory() as fake_bin_dir:
            sentinel = Path(fake_bin_dir) / "golangci-lint"
            sentinel.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            sentinel.chmod(0o755)
            env = self._clean_env()
            env["PATH"] = f"{fake_bin_dir}{os.pathsep}{env.get('PATH', '')}"
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/ci_preflight.py"), "--repo", str(self.repo), "--base", base, "--skip-race"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("FAILED at step 'test deadline scaling policy'", result.stderr, result.stdout + result.stderr)
            self.assertIn("a_test.go", result.stdout + result.stderr)
            self.assertIn("failing wait uses a raw duration", result.stdout + result.stderr)

            # Passing control: scaling the wait with testwait.Deadline passes the
            # deadline-scaling step (progressing past it to the next step).
            test_path.write_text(
                'package small\nimport ("testing"; "time"; "github.com/luckyPipewrench/pipelock/internal/testwait")\n'
                'func TestWait(t *testing.T) { select { case <-time.After(testwait.Deadline(10 * time.Second)): t.Fatal("timeout") } }\n',
                encoding="utf-8",
            )
            self._git("add", "internal/small/a_test.go")
            control = subprocess.run(
                [sys.executable, str(ROOT / "scripts/ci_preflight.py"), "--repo", str(self.repo), "--base", base, "--skip-race"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertIn("==> test deadline scaling policy", control.stdout)
            self.assertNotIn("FAILED at step 'test deadline scaling policy'", control.stderr)

    def test_cross_targets_match_ci_workflow(self) -> None:
        workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        matrix = workflow["jobs"]["test-cross-target"]["strategy"]["matrix"]["target"]
        expected = tuple(tuple(item.split("/", 1)) for item in matrix)
        self.assertEqual(ci_preflight.CROSS_TARGETS, expected)

    def test_docs_only_change_skips_go_steps(self) -> None:
        (self.repo / "README.md").write_text("# updated\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        steps, notes = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = [label for label, _, _ in steps]
        self.assertEqual(labels, ["docs check"])
        self.assertEqual(notes, [])

    def test_small_go_package_plans_vet_cross_target_lint_race_and_headers(self) -> None:
        (self.repo / "internal" / "small" / "a.go").write_text("package small\n// edit\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        steps, notes = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = [label for label, _, _ in steps]
        self.assertIn("go vet (OSS)", labels)
        self.assertIn("go vet (enterprise)", labels)
        for goos, goarch in ci_preflight.CROSS_TARGETS:
            self.assertIn(f"go vet (OSS, {goos}/{goarch})", labels)
            self.assertIn(f"go vet (enterprise, {goos}/{goarch})", labels)
        self.assertIn("golangci-lint (OSS)", labels)
        self.assertIn("golangci-lint (enterprise)", labels)
        self.assertIn("go test -race (OSS)", labels)
        self.assertIn("go test -race (enterprise)", labels)
        self.assertIn("source header check", labels)
        self.assertEqual(notes, [])

    def test_heavy_tree_never_plans_whole_package_race(self) -> None:
        (self.repo / "internal" / "proxy" / "p.go").write_text("package proxy\n// edit\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        steps, notes = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = [label for label, _, _ in steps]
        self.assertNotIn("go test -race (OSS)", labels)
        self.assertNotIn("go test -race (enterprise)", labels)
        self.assertIn("go test compile (OSS, heavy)", labels)
        self.assertIn("go test compile (enterprise, heavy)", labels)
        self.assertTrue(any("internal/proxy" in note for note in notes))

    def test_untracked_new_package_is_planned(self) -> None:
        new_dir = self.repo / "internal" / "fresh"
        new_dir.mkdir()
        (new_dir / "f.go").write_text("package fresh\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        self.assertIn("internal/fresh/f.go", paths)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        vet = next(cmd for label, cmd, _ in steps if label == "go vet (OSS)")
        self.assertEqual(vet, ["go", "vet", "./internal/fresh"])

    def test_testdata_change_plans_owning_package(self) -> None:
        data = self.repo / "internal" / "small" / "testdata"
        data.mkdir()
        (data / "case.json").write_text("{}\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        race = next(cmd for label, cmd, _ in steps if label == "go test -race (OSS)")
        self.assertEqual(race, ["go", "test", "-race", "-count=1", "./internal/small"])

    def test_module_file_change_is_not_reported_as_fully_checked(self) -> None:
        (self.repo / "go.sum").write_text("example.invalid/x v1.0.0 h1:abc=\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        steps, notes = ci_preflight.build_plan(self.repo, merge_base, paths)
        self.assertEqual(steps, [])
        self.assertTrue(any("go.sum" in note and "no local check" in note for note in notes), notes)

    def test_workflow_change_plans_script_runner(self) -> None:
        wf_dir = self.repo / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "ci.yaml").write_text("name: CI\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        labels = [label for label, _, _ in steps]
        self.assertIn("script unit tests", labels)

    def test_invalid_base_ref_fails_closed(self) -> None:
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "ci_preflight.py"), "--repo", str(self.repo), "--base", "refs/nonexistent", "--dry-run"],
            capture_output=True,
            text=True,
            env=self._clean_env(),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot resolve base", result.stderr)
        self.assertIn("git fetch origin main", result.stderr)
        self.assertIn("--base", result.stderr)

    def test_cross_package_rename_plans_both_source_and_destination(self) -> None:
        body = (
            "package small\n\n"
            "func movedHelper(a, b int) int {\n"
            "\tsum := a + b\n"
            "\treturn sum * 2\n"
            "}\n"
        )
        (self.repo / "internal" / "small" / "a.go").write_text(body, encoding="utf-8")
        (self.repo / "internal" / "small" / "b.go").write_text("package small\nfunc keep() {}\n", encoding="utf-8")
        self._git("add", ".")
        self._git("commit", "-m", "add moveable file")
        self.base = self._git("rev-parse", "HEAD").strip()
        dest_dir = self.repo / "internal" / "other"
        dest_dir.mkdir()
        (self.repo / "internal" / "small" / "a.go").rename(dest_dir / "a.go")
        (dest_dir / "a.go").write_text(body.replace("package small", "package other", 1), encoding="utf-8")
        self._git("add", "-A")
        # Confirm Git detects an actual staged rename (R) rather than delete+add.
        staged_status = self._git("status", "--porcelain", "-z")
        self.assertTrue(staged_status.startswith("R  "), repr(staged_status))
        # Staged rename includes both source and destination packages.
        merge_base, staged_paths = ci_preflight.changed_files(self.repo, self.base)
        staged_steps, _ = ci_preflight.build_plan(self.repo, merge_base, staged_paths)
        staged_vet = next(cmd for label, cmd, _ in staged_steps if label == "go vet (OSS)")
        self.assertEqual(staged_vet, ["go", "vet", "./internal/other", "./internal/small"])
        # Committed rename also includes both via --no-renames.
        self._git("commit", "-m", "move a")
        merge_base, committed_paths = ci_preflight.changed_files(self.repo, self.base)
        committed_steps, _ = ci_preflight.build_plan(self.repo, merge_base, committed_paths)
        committed_vet = next(cmd for label, cmd, _ in committed_steps if label == "go vet (OSS)")
        self.assertEqual(committed_vet, ["go", "vet", "./internal/other", "./internal/small"])

    def test_intent_to_add_rename_collects_both_sides_for_budget_check(self) -> None:
        body = (
            "package small\n\n"
            "func movedHelper(a, b int) int {\n"
            "\tsum := a + b\n"
            "\treturn sum * 2\n"
            "}\n"
        )
        (self.repo / "internal" / "small" / "a.go").write_text(body, encoding="utf-8")
        self._git("add", ".")
        self._git("commit", "-m", "add intent-to-add rename base")
        base = self._git("rev-parse", "HEAD").strip()
        dest_dir = self.repo / "internal" / "moved"
        dest_dir.mkdir()
        (self.repo / "internal" / "small" / "a.go").rename(dest_dir / "a.go")
        self._git("add", "-N", "internal/moved/a.go")
        status_raw = self._git("status", "--porcelain", "-z")
        self.assertIn(" R internal/moved/a.go\0internal/small/a.go\0", status_raw)
        merge_base, paths = ci_preflight.changed_files(self.repo, base)
        added_deleted, untracked = ci_preflight.change_details(self.repo, merge_base)
        self.assertIn("internal/moved/a.go", paths)
        self.assertIn("internal/small/a.go", paths)
        self.assertIn("internal/moved/a.go", added_deleted)
        self.assertIn("internal/small/a.go", added_deleted)
        steps, _ = ci_preflight.build_plan(
            self.repo, merge_base, paths, added_or_deleted_paths=added_deleted, untracked_paths=untracked
        )
        labels = {label for label, _, _ in steps}
        self.assertTrue({"shard load budget (OSS)", "shard load budget (enterprise)"} <= labels)

    def test_build_context_filters_enterprise_and_os_only_packages(self) -> None:
        (self.repo / "go.mod").write_text("module example.invalid/preflight\n\ngo 1.26.0\n", encoding="utf-8")
        ent_dir = self.repo / "enterprise" / "only"
        ent_dir.mkdir(parents=True)
        (ent_dir / "only.go").write_text("//go:build enterprise\n\npackage only\n", encoding="utf-8")
        lin_dir = self.repo / "internal" / "linonly"
        lin_dir.mkdir(parents=True)
        (lin_dir / "lin.go").write_text("//go:build linux\n\npackage linonly\n", encoding="utf-8")
        self._git("add", ".")
        self._git("commit", "-m", "add tagged packages")
        self.base = self._git("rev-parse", "HEAD").strip()
        (ent_dir / "only.go").write_text("//go:build enterprise\n\npackage only\n// edit\n", encoding="utf-8")
        (lin_dir / "lin.go").write_text("//go:build linux\n\npackage linonly\n// edit\n", encoding="utf-8")
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        with patch.dict(os.environ, {"GOOS": "linux"}):
            steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths, skip_race=True)
        by_label = {label: cmd for label, cmd, _ in steps}
        self.assertEqual(by_label["go vet (OSS)"], ["go", "vet", "./internal/linonly"])
        self.assertEqual(
            by_label["go vet (enterprise)"],
            ["go", "vet", "-tags", "enterprise", "./enterprise/only", "./internal/linonly"],
        )
        self.assertNotIn("go vet (OSS, darwin/arm64)", by_label)
        self.assertEqual(
            by_label["go vet (enterprise, darwin/arm64)"],
            ["go", "vet", "-tags", "enterprise", "./enterprise/only"],
        )
        self.assertEqual(
            by_label["go vet (OSS, linux/arm64)"],
            ["go", "vet", "./internal/linonly"],
        )

    def test_changed_script_tests_set_scripts_pythonpath(self) -> None:
        scripts_dir = self.repo / "scripts"
        scripts_dir.mkdir(exist_ok=True)
        (scripts_dir / "helper_mod.py").write_text("VALUE = 42\n", encoding="utf-8")
        (scripts_dir / "test_sibling.py").write_text(
            "import unittest\nimport helper_mod\n"
            "class T(unittest.TestCase):\n    def test_v(self): self.assertEqual(helper_mod.VALUE, 42)\n",
            encoding="utf-8",
        )
        self._git("add", ".")
        self._git("commit", "-m", "add sibling test")
        self.base = self._git("rev-parse", "HEAD").strip()
        (scripts_dir / "test_sibling.py").write_text(
            "import unittest\nimport helper_mod\n"
            "class T(unittest.TestCase):\n    def test_v(self): self.assertEqual(helper_mod.VALUE, 42)\n# edit\n",
            encoding="utf-8",
        )
        merge_base, paths = ci_preflight.changed_files(self.repo, self.base)
        steps, _ = ci_preflight.build_plan(self.repo, merge_base, paths)
        label, cmd, extra_env = next(s for s in steps if s[0] == "changed script unit tests")
        self.assertEqual(label, "changed script unit tests")
        self.assertIn(str(scripts_dir), extra_env.get("PYTHONPATH", "").split(":"))
        proc = subprocess.run(cmd, cwd=self.repo, env=self._clean_env(**extra_env), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_dry_run_exits_zero(self) -> None:
        (self.repo / "README.md").write_text("# changed\n", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "ci_preflight.py"), "--repo", str(self.repo), "--base", self.base, "--dry-run"],
            capture_output=True,
            text=True,
            env=self._clean_env(),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("docs check: make docs-check", result.stdout)

    def test_shell_scripts_and_requirements_trigger_script_unit_tests(self) -> None:
        for path in ("scripts/ci_race_shard.sh", "scripts/test_example.sh", ".github/requirements-scripts-test.txt"):
            with self.subTest(path=path):
                steps, _ = ci_preflight.build_plan(self.repo, self.base, [path])
                labels = {label for label, _, _ in steps}
                self.assertIn("script unit tests", labels)
                cmd = next(c for label, c, _ in steps if label == "script unit tests")
                self.assertEqual(cmd, [sys.executable, "scripts/run_script_tests.py"])

    def test_policy_only_keeps_policy_and_script_tests_but_skips_go_suites(self) -> None:
        paths = ["internal/small/a_test.go", ".github/workflows/ci.yaml", "go.mod"]
        steps, notes = ci_preflight.build_plan(self.repo, self.base, paths, policy_only=True)
        labels = {label for label, _, _ in steps}
        self.assertIn("script unit tests", labels)
        self.assertIn("test stability policy", labels)
        self.assertIn("test deadline scaling policy", labels)
        self.assertIn("source header check", labels)
        for heavy in ("go vet (OSS)", "golangci-lint (OSS)", "go test -race (OSS)"):
            self.assertNotIn(heavy, labels)
        self.assertEqual(notes, [])

    def test_policy_only_cli_flag_skips_go_suites(self) -> None:
        (self.repo / "internal" / "small" / "a_test.go").write_text(
            "package small\nimport \"testing\"\nfunc TestEdited(t *testing.T) {}\n",
            encoding="utf-8",
        )
        (self.repo / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
        (self.repo / ".github" / "workflows" / "ci.yaml").write_text("name: CI\n", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "ci_preflight.py"), "--repo", str(self.repo), "--base", self.base, "--policy-only", "--dry-run"],
            capture_output=True,
            text=True,
            env=self._clean_env(),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("script unit tests:", result.stdout)
        self.assertIn(f"{ci_preflight.SKIP_RACE_SCRIPT_TESTS_ENV}=1", result.stdout)
        self.assertIn("test stability policy:", result.stdout)
        self.assertNotIn("go vet", result.stdout)
        self.assertNotIn("golangci-lint", result.stdout)

    def test_policy_only_and_skip_race_exclude_indirect_script_race_tests(self) -> None:
        default_steps, _ = ci_preflight.build_plan(self.repo, self.base, [".github/workflows/ci.yaml"])
        default_env = next(env for label, _, env in default_steps if label == "script unit tests")
        self.assertNotIn(ci_preflight.SKIP_RACE_SCRIPT_TESTS_ENV, default_env)

        for kwargs in ({"policy_only": True}, {"skip_race": True}):
            with self.subTest(**kwargs):
                steps, _ = ci_preflight.build_plan(self.repo, self.base, [".github/workflows/ci.yaml"], **kwargs)
                step_env = next(env for label, _, env in steps if label == "script unit tests")
                self.assertEqual(step_env.get(ci_preflight.SKIP_RACE_SCRIPT_TESTS_ENV), "1")

        # Also applies to targeted changed script tests when the snapshot honors the env var.
        (self.repo / "scripts" / "test_ci_changed_tests.py").write_text(
            f"import unittest\n# honors {ci_preflight.SKIP_RACE_SCRIPT_TESTS_ENV}\n",
            encoding="utf-8",
        )
        targeted, _ = ci_preflight.build_plan(self.repo, self.base, ["scripts/test_ci_changed_tests.py"], policy_only=True)
        targeted_env = next(env for label, _, env in targeted if label == "changed script unit tests")
        self.assertEqual(targeted_env.get(ci_preflight.SKIP_RACE_SCRIPT_TESTS_ENV), "1")

        # Older snapshots whose test_ci_changed_tests.py predates PIPELOCK_SKIP_SCRIPT_RACE_TESTS
        # skip the unguarded indirect race test modules under --policy-only / --skip-race,
        # respect run_script_tests.py's package boundaries (excluding non-package subtrees
        # such as scripts/e2e/browser_repro), and leave the default path unchanged.
        (self.repo / "scripts" / "test_ci_changed_tests.py").write_text("import unittest\n", encoding="utf-8")
        (self.repo / "scripts" / "test_safe_script.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        (self.repo / "scripts" / "weird_test_suite.py").write_text(
            "import unittest\nclass W(unittest.TestCase):\n    def test_w(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        (self.repo / "scripts" / "helper_test_data.py").write_text(
            "DATA = 1\n",
            encoding="utf-8",
        )
        non_pkg = self.repo / "scripts" / "e2e" / "browser_repro"
        non_pkg.mkdir(parents=True, exist_ok=True)
        (non_pkg / "managed.py").write_text("VALUE = 1\n", encoding="utf-8")
        (non_pkg / "test_artifacts.py").write_text(
            "import unittest\nimport managed\nclass B(unittest.TestCase):\n    def test_b(self): self.assertEqual(managed.VALUE, 1)\n",
            encoding="utf-8",
        )
        pkg_dir = self.repo / "scripts" / "pkg"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
        (pkg_dir / "test_pkg.py").write_text(
            "import unittest\nclass P(unittest.TestCase):\n    def test_p(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        old_policy_steps, old_policy_notes = ci_preflight.build_plan(
            self.repo, self.base, [".github/workflows/ci.yaml"], policy_only=True,
        )
        old_cmd, old_env = next((cmd, env) for label, cmd, env in old_policy_steps if label == "script unit tests")
        self.assertIn("scripts/test_safe_script.py", old_cmd)
        self.assertIn("scripts/weird_test_suite.py", old_cmd)
        self.assertIn("scripts/pkg/test_pkg.py", old_cmd)
        self.assertNotIn("scripts/helper_test_data.py", old_cmd)
        self.assertNotIn("scripts/e2e/browser_repro/test_artifacts.py", old_cmd)
        self.assertNotIn("scripts/test_ci_changed_tests.py", old_cmd)
        self.assertTrue(any("scripts/test_ci_changed_tests.py" in n for n in old_policy_notes), old_policy_notes)
        old_run = subprocess.run(old_cmd, cwd=self.repo, capture_output=True, text=True, env=self._clean_env(**old_env))
        self.assertEqual(old_run.returncode, 0, old_run.stdout + old_run.stderr)
        old_default_steps, _ = ci_preflight.build_plan(self.repo, self.base, [".github/workflows/ci.yaml"])
        old_default_cmd = next(cmd for label, cmd, _ in old_default_steps if label == "script unit tests")
        self.assertEqual(old_default_cmd, [sys.executable, "scripts/run_script_tests.py"])

        # End-to-end proof: with CGO_ENABLED=0 and the exclusion env set, both
        # real-race script test modules pass cleanly without invoking go test -race.
        scripts_path = str(ROOT / "scripts")
        env = self._clean_env(
            CGO_ENABLED="0",
            PYTHONPATH=os.pathsep.join(filter(None, [scripts_path, os.environ.get("PYTHONPATH", "")])),
            **{ci_preflight.SKIP_RACE_SCRIPT_TESTS_ENV: "1"},
        )
        for mod in ("scripts/test_ci_changed_tests.py", "scripts/test_ci_flake_hunter.py"):
            with self.subTest(module=mod):
                proc = subprocess.run(
                    [sys.executable, "-m", "unittest", mod],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    env=env,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_pre_push_supports_snapshots_predating_run_script_tests(self) -> None:
        # Simulate a non-HEAD branch forked before scripts/run_script_tests.py existed,
        # where only a shell script under scripts/ changed.
        self._git("rm", "scripts/run_script_tests.py")
        (self.repo / "scripts").mkdir(exist_ok=True)
        (self.repo / "Makefile").write_text("source-header-check:\n\t@true\n", encoding="utf-8")
        (self.repo / "scripts" / "ci-retry.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (self.repo / "scripts" / "test_legacy_script.py").write_text(
            "import unittest\nclass LegacyTest(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
            encoding="utf-8",
        )
        self._git("add", "Makefile", "scripts/ci-retry.sh", "scripts/test_legacy_script.py")
        self._git("commit", "-m", "legacy base without run_script_tests.py")
        legacy_base = self._git("rev-parse", "HEAD").strip()

        # Passing legacy feature branch: edit only scripts/ci-retry.sh.
        self._git("checkout", "-b", "legacy-ok", legacy_base)
        (self.repo / "scripts" / "ci-retry.sh").write_text("#!/bin/sh\n# updated\nexit 0\n", encoding="utf-8")
        self._git("commit", "-am", "edit shell script on legacy branch")
        legacy_ok_sha = self._git("rev-parse", "HEAD").strip()

        # Failing legacy feature branch: unit test fails and must still fail closed.
        self._git("checkout", "-b", "legacy-fail", legacy_base)
        (self.repo / "scripts" / "ci-retry.sh").write_text("#!/bin/sh\n# broken\nexit 0\n", encoding="utf-8")
        (self.repo / "scripts" / "test_legacy_script.py").write_text(
            "import unittest\nclass LegacyTest(unittest.TestCase):\n    def test_ok(self): self.fail('boom')\n",
            encoding="utf-8",
        )
        self._git("commit", "-am", "break legacy script test")
        legacy_fail_sha = self._git("rev-parse", "HEAD").strip()

        # Snapshot with neither run_script_tests.py nor any *test*.py files.
        self._git("checkout", "-b", "legacy-no-tests", legacy_base)
        self._git("rm", "scripts/test_legacy_script.py")
        (self.repo / "scripts" / "ci-retry.sh").write_text("#!/bin/sh\n# no py tests\nexit 0\n", encoding="utf-8")
        self._git("commit", "-am", "no python script tests")
        legacy_notests_sha = self._git("rev-parse", "HEAD").strip()

        # Switch back to a different branch so each push exercises a non-HEAD snapshot.
        self._git("checkout", "main")

        def run_real_pre_push(ref: str, sha: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "ci_preflight.py"), "--repo", str(self.repo), "--base", legacy_base, "--pre-push"],
                input=f"{ref} {sha} {ref} {'0' * 40}\n",
                capture_output=True,
                text=True,
                env=self._clean_env(),
            )

        ok_proc = run_real_pre_push("refs/heads/legacy-ok", legacy_ok_sha)
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertIn("-m unittest scripts/test_legacy_script.py", ok_proc.stdout)

        fail_proc = run_real_pre_push("refs/heads/legacy-fail", legacy_fail_sha)
        self.assertNotEqual(fail_proc.returncode, 0, fail_proc.stdout + fail_proc.stderr)
        self.assertIn("script unit tests", fail_proc.stdout + fail_proc.stderr)

        notests_proc = run_real_pre_push("refs/heads/legacy-no-tests", legacy_notests_sha)
        self.assertEqual(notests_proc.returncode, 0, notests_proc.stdout + notests_proc.stderr)
        self.assertNotIn("script unit tests", notests_proc.stdout)


if __name__ == "__main__":
    unittest.main()
