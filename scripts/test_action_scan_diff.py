# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
ACTION = (ROOT / "action.yml").read_text(encoding="utf-8")


class ActionScanDiffTest(unittest.TestCase):
    def test_instrument_error_cannot_present_as_clean(self) -> None:
        self.assertIn('if [ "$SCAN_RC" -ne 0 ] && [ "$SCAN_RC" -ne 1 ]; then', ACTION)
        error_branch = ACTION.index('if [ "$SCAN_RC" -ne 0 ] && [ "$SCAN_RC" -ne 1 ]; then')
        branch_end = ACTION.index("\n        fi", error_branch)
        self.assertIn("exit 1", ACTION[error_branch:branch_end])
        self.assertIn('> "$SCAN_OUT" 2> "$SCAN_ERR"', ACTION)
        self.assertNotIn('> "$SCAN_OUT" 2>&1', ACTION)

    def test_exit_status_and_json_result_must_agree(self) -> None:
        self.assertIn('[ "$FINDINGS" -eq 0 ] && [ "$SCAN_RC" -ne 0 ]', ACTION)
        self.assertIn('[ "$FINDINGS" -gt 0 ] && [ "$SCAN_RC" -ne 1 ]', ACTION)
        self.assertIn("scan result disagrees with its exit status", ACTION)
        mismatch_start = ACTION.index(
            'if { [ "$FINDINGS" -eq 0 ] && [ "$SCAN_RC" -ne 0 ]; }'
        )
        mismatch_end = ACTION.index("\n        fi", mismatch_start)
        self.assertIn("exit 1", ACTION[mismatch_start:mismatch_end])


def runner_commands(output: str) -> list[tuple[str, str]]:
    """Return the workflow commands the Actions runner would act on.

    The runner accepts "::name props::data" after leading whitespace and
    "##[name props]data" anywhere in a line, and ignores both between
    stop-commands and its token.
    """
    known = {"error", "warning", "notice", "add-mask", "stop-commands"}
    token = None
    found = []
    for line in re.split(r"\r\n|\r|\n", output):
        match = re.match(r"\s*::([^\s:]+)(?: .*?)?::(.*)", line) or re.search(
            r"##\[([^\s\]]+)[^\]]*\](.*)", line
        )
        if match is None:
            continue
        name, data = match.groups()
        if token is not None:
            if name == token:
                token = None
            continue
        if name not in known:
            continue
        if name == "stop-commands":
            token = data
            if re.fullmatch(r"[0-9a-f]{32}", data):
                continue
        found.append((name, data))
    if token is not None:
        found.append(("unresumed", token))
    return found


class ActionScanDiffOutputTest(unittest.TestCase):
    FORGED = (
        "::error::FORGED",
        "::add-mask::e",
        "::stop-commands::forged-token",
        "dir/x##[stop-commands]forged-token",
        "a##[error]FORGED",
        "a\n::error::FORGED",
        "a\r::error::FORGED",
    )

    def run_scan_step(
        self, stdout: str, stderr: str, code: int, fail: str, git_stderr: str = ""
    ) -> subprocess.CompletedProcess[str]:
        steps = yaml.safe_load(ACTION)["runs"]["steps"]
        step = next(item for item in steps if item["name"] == "Scan PR diff")
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            (base / "out").write_text(stdout, encoding="utf-8", newline="")
            (base / "err").write_text(stderr, encoding="utf-8", newline="")
            (base / "git_err").write_text(git_stderr, encoding="utf-8", newline="")
            for name, body in {
                "git": f'cat "{base}/git_err" >&2; exit 0',
                "pipelock": f'cat "{base}/out"; cat "{base}/err" >&2; exit {code}',
            }.items():
                (base / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                (base / name).chmod(0o700)
            env = os.environ | {
                "PATH": f"{base}:{os.environ['PATH']}",
                "PIPELOCK_FAIL_ON_FINDINGS": fail,
                "PIPELOCK_EXCLUDE": "",
                "BASE_REF": "main",
                "CONFIG_PATH": "",
            }
            result = subprocess.run(
                ["bash", "-e", "-o", "pipefail", "-c", step["run"]],
                cwd=base, env=env, capture_output=True, check=False,
            )
        return subprocess.CompletedProcess(
            result.args, result.returncode,
            result.stdout.decode(), result.stderr.decode(),
        )

    def test_file_name_cannot_issue_workflow_command(self) -> None:
        for name in self.FORGED:
            for fail, code, level in (("true", 1, "error"), ("false", 0, "warning")):
                with self.subTest(name=name, fail=fail):
                    finding = {
                        "file": name, "line": 1, "content": "",
                        "pattern": "Test Rule", "severity": "critical",
                    }
                    result = self.run_scan_step(json.dumps([finding]), "", 1, fail)
                    self.assertEqual(result.returncode, code, result.stderr)
                    self.assertIn("Test Rule (critical)", result.stdout)
                    commands = runner_commands(result.stdout + result.stderr)
                    self.assertEqual([c[0] for c in commands], [level], commands)
                    self.assertIn("ecrets detected in PR diff (1)", commands[0][1])

    def test_scan_error_text_cannot_issue_workflow_command(self) -> None:
        for name in self.FORGED:
            # Exit 2 is an instrument error; exit 0 with no JSON is unverified.
            for code in (2, 0):
                with self.subTest(name=name, code=code):
                    result = self.run_scan_step("", f"ERROR: bad\n{name}", code, "false")
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("ERROR: bad", result.stdout)
                    commands = runner_commands(result.stdout + result.stderr)
                    self.assertEqual([c[0] for c in commands], ["error"], commands)
                    self.assertIn("could not scan the PR diff", commands[0][1])

    def test_git_diff_stderr_cannot_issue_workflow_command(self) -> None:
        finding = {
            "file": "safe.go", "line": 1, "content": "",
            "pattern": "Test Rule", "severity": "critical",
        }
        cases = (
            ("clean", "[]", "", 0, "false", 0, []),
            ("findings-warn", json.dumps([finding]), "", 1, "false", 0, ["warning"]),
            ("findings-fail", json.dumps([finding]), "", 1, "true", 1, ["error"]),
            ("scan-error", "", "ERROR: bad", 2, "false", 1, ["error"]),
        )
        for name in self.FORGED:
            for label, out, err, code, fail, want_rc, want_cmds in cases:
                with self.subTest(name=name, case=label):
                    result = self.run_scan_step(
                        out, err, code, fail, git_stderr=f"warning: diff note\n{name}\n"
                    )
                    self.assertEqual(result.returncode, want_rc, result.stderr)
                    self.assertIn("warning: diff note", result.stdout)
                    commands = runner_commands(result.stdout + result.stderr)
                    self.assertEqual([c[0] for c in commands], want_cmds, commands)


if __name__ == "__main__":
    unittest.main()
