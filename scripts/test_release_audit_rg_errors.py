#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for release-audit searches and checkout-step checks."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RELEASE_AUDIT = ROOT / "scripts" / "release-audit.sh"


class ReleaseAuditRipgrepErrorTest(unittest.TestCase):
    def test_issue_comment_search_error_cannot_report_ok(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            fake_rg = Path(temp_dir) / "rg"
            fake_rg.write_text(
                "#!/usr/bin/env bash\n"
                "if [[ \"$*\" == *issue_comment:* ]]; then\n"
                "  exit 2\n"
                "fi\n"
                "exit 1\n",
                encoding="utf-8",
            )
            fake_rg.chmod(fake_rg.stat().st_mode | stat.S_IXUSR)
            raw_bash = shutil.which("bash") or "/bin/bash"
            bash_path = Path(raw_bash) if os.path.isabs(raw_bash) else Path.cwd() / raw_bash
            result = subprocess.run(
                [str(bash_path), str(RELEASE_AUDIT)],
                cwd=ROOT,
                env=os.environ | {"PATH": os.pathsep.join([temp_dir, str(bash_path.parent), "/usr/bin", "/bin"])},
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ripgrep exited with 2", result.stderr)
        self.assertNotIn("release audit: OK", result.stderr)


CHECKOUT = "actions/checkout@" + "0" * 40
FLAG = "persist-credentials: false"

# The script-test job has no ripgrep, so searches go through grep. Both use
# exit 1 for no match and 2 for an error.
GREP_BACKED_RG = """#!/usr/bin/env bash
args=()
paths=0
while (($#)); do
  case "$1" in
    --glob) shift ;;
    *) [[ -e "$1" ]] && paths=1; args+=("$1") ;;
  esac
  shift
done
((paths)) && args=(-r "${args[@]}")
exec grep -P "${args[@]}"
"""


class ReleaseAuditCheckoutStepTest(unittest.TestCase):
    def audit(self, steps: str) -> tuple[subprocess.CompletedProcess[str], str]:
        """Audit one pull_request workflow made of these steps."""
        workflow = (
            "name: probe\non:\n  pull_request:\njobs:\n  probe:\n"
            "    runs-on: ubuntu-latest\n    steps:\n"
            + textwrap.indent(textwrap.dedent(steps).strip("\n"), "      ")
            + "\n"
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            for name in ("scripts", "examples", "bin"):
                (root / name).mkdir()
            shutil.copy(RELEASE_AUDIT, root / "scripts")
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            # The audit always reads the verifier workflow's trigger paths.
            shutil.copy(ROOT / ".github" / "workflows" / "verifiers.yaml", workflows)
            for name in ("Makefile", "Dockerfile", ".goreleaser.yaml"):
                shutil.copy(ROOT / name, root)
            (workflows / "probe.yaml").write_bytes(workflow.encode())
            fake_rg = root / "bin" / "rg"
            fake_rg.write_text(GREP_BACKED_RG, encoding="utf-8")
            fake_rg.chmod(fake_rg.stat().st_mode | stat.S_IXUSR)
            result = subprocess.run(
                ["bash", str(root / "scripts" / "release-audit.sh")],
                cwd=root,
                env=os.environ | {"PATH": f"{fake_rg.parent}{os.pathsep}{os.environ['PATH']}"},
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
        return result, workflow

    def assert_reported(self, steps: str) -> None:
        result, workflow = self.audit(steps)
        bad = [n for n, line in enumerate(workflow.split("\n"), 1) if "# BAD" in line]
        self.assertEqual(len(bad), 1)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertRegex(result.stderr, rf"(?m)^\.github/workflows/probe\.yaml:{bad[0]}(:|$)")
        self.assertNotIn("release audit: OK", result.stderr)

    def test_accepts_safe_checkouts_and_script_literals(self):
        cases = {
            "unnamed": f"""
                - uses: {CHECKOUT} # v7
                  with:
                    path: caller
                    {FLAG} # never keep the token
                    sparse-checkout: |
                      .github
                """,
            "named, with before uses": f"""
                - name: Checkout
                  id: source
                  with:
                    # comment
                    {FLAG}
                  uses: {CHECKOUT}
                """,
            "shell constant": f"""
                - name: Read pin
                  id: pin
                  run: |
                    checkout='      uses: {CHECKOUT}'

                    # uses: {CHECKOUT}
                    echo "$checkout"
                """,
            "step text in a block scalar": f"""
                - run: |
                    cat <<'YAML'
                    - name: fake
                      uses: {CHECKOUT}
                    YAML
                - run: >-
                    echo done
                """,
            "one-line literals": f"""
                - name: Check {CHECKOUT}
                  run: grep {CHECKOUT} file
                # - uses: {CHECKOUT}
                """,
        }
        for name, steps in cases.items():
            with self.subTest(name):
                result, _ = self.audit(steps)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("release audit: OK", result.stderr)

    def test_reports_checkout_without_its_own_flag(self):
        cases = {
            "unnamed": f"- uses: {CHECKOUT} # BAD",
            "named": f"""
                - name: Checkout
                  id: source
                  uses: {CHECKOUT} # BAD
                  with:
                    path: caller
                """,
            "second checkout": f"""
                - uses: {CHECKOUT}
                  with:
                    {FLAG}
                - uses: {CHECKOUT} # BAD
                """,
            "followed by a safe checkout": f"""
                - uses: {CHECKOUT} # BAD
                - uses: {CHECKOUT}
                  with:
                    {FLAG}
                """,
            "flag in a block scalar": f"""
                - uses: {CHECKOUT} # BAD
                  with:
                    sparse-checkout: |
                      {FLAG}
                """,
            "flag in comments": f"""
                - uses: {CHECKOUT} # BAD {FLAG}
                  with:
                    # {FLAG}
                    path: caller
                """,
            "flag in the step name": f"""
                - name: "checkout with {FLAG}"
                  uses: {CHECKOUT} # BAD
                """,
            "flag outside with": f"""
                - uses: {CHECKOUT} # BAD
                  env:
                    {FLAG}
                """,
            "flag from an expression": f"""
                - uses: {CHECKOUT} # BAD
                  with:
                    persist-credentials: ${{{{ inputs.keep }}}}
                """,
            "flag value with a false prefix": f"""
                - uses: {CHECKOUT} # BAD
                  with:
                    {FLAG}y
                """,
            "after a block scalar ends": f"""
                - run: |
                    echo "{FLAG}"
                - uses: {CHECKOUT} # BAD
                """,
            "after a comment shaped like a block scalar": f"""
                - name: first # note: |
                  uses: {CHECKOUT} # BAD
                """,
        }
        for name, steps in cases.items():
            with self.subTest(name):
                self.assert_reported(steps)

    def test_true_flag_is_banned(self):
        result, _ = self.audit(f"""
            - uses: {CHECKOUT}
              with:
                persist-credentials: true
            """)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("persist-credentials: true is banned", result.stderr)
        self.assertIn("without persist-credentials: false", result.stderr)

    def test_reports_shapes_it_cannot_read(self):
        cases = {
            "flow step": f"- {{uses: {CHECKOUT}}} # BAD",
            "multi-line flow step": f"""
                - {{name: x,
                  id: y, uses: {CHECKOUT}}} # BAD
                """,
            "quoted key": f"""
                - name: x
                  "uses": {CHECKOUT} # BAD
                """,
            "quoted value": f"- uses: '{CHECKOUT}' # BAD",
            "folded value": f"""
                - uses: >- # BAD
                    {CHECKOUT}
                """,
            "dash on its own line": f"""
                -
                  uses: {CHECKOUT} # BAD
                """,
            "nested step": f"""
                - name: group
                  parallel:
                    - uses: {CHECKOUT} # BAD
                """,
            "flag inside an open quote": f"""
                - uses: {CHECKOUT}
                  with:
                    ref: "x # BAD
                    {FLAG}
                    "
                """,
            "comment hiding a line break": f"# note\r      - uses: {CHECKOUT} # BAD",
        }
        for name, steps in cases.items():
            with self.subTest(name):
                self.assert_reported(steps)


if __name__ == "__main__":
    unittest.main()
