#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Native fuzz target parity and upload-only workflow contracts."""

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

from scripts.test_specialist_workflow_triggers import job_block, step_run_script

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ".github/workflows/go-fuzz.yaml"


def load_runner():
    spec = importlib.util.spec_from_file_location("fuzz_targets", ROOT / "scripts/fuzz-targets.py")
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    return runner


# One parity check shared by make fuzz and the workflow's matrix job.
_RUNNER = load_runner()
MANIFEST = _RUNNER.MANIFEST
check_targets = _RUNNER.check_targets


class NativeFuzzWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.workflow = (ROOT / WORKFLOW).read_text()
        self.manifest = json.loads((ROOT / MANIFEST).read_text())

    def test_inventory_matches_every_native_go_fuzz_function(self):
        check_targets(ROOT, self.manifest)
        self.assertIn(
            {"package": "./internal/scanner", "target": "FuzzScanURL"},
            self.manifest["include"],
        )

    def test_parity_rejects_one_sided_additions_removals_and_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "fuzz_test.go"
            source.write_text("package fixture\nfunc FuzzExample(f *testing.F) {}\n")
            row = {"package": "./.", "target": "FuzzExample"}
            manifest = {"include": [row]}
            check_targets(root, manifest)
            # Match both sides so a swapped set difference cannot pass.
            with self.assertRaisesRegex(AssertionError, r"unlisted=set\(\), missing=\{\('\./\.', 'FuzzAdded'\)\}$"):
                check_targets(root, {"include": [row, {"package": "./.", "target": "FuzzAdded"}]})
            source.write_text(source.read_text() + "func FuzzAdded(f *testing.F) {}\n")
            with self.assertRaisesRegex(AssertionError, r"unlisted=\{\('\./\.', 'FuzzAdded'\)\}, missing=set\(\)$"):
                check_targets(root, manifest)
            source.write_text("package fixture\nfunc FuzzExample(f *testing.F) {}\n")
            with self.assertRaisesRegex(AssertionError, "duplicate"):
                check_targets(root, {"include": [row, row]})
            with self.assertRaisesRegex(AssertionError, "empty"):
                check_targets(root, {"include": []})

    def test_matrix_is_read_from_manifest_after_parity_check(self):
        targets = job_block(self.workflow, "targets")
        self.assertIn("python3 -m unittest discover -s scripts -p 'test_go_fuzz_workflow.py'", targets)
        self.assertIn("matrix: ${{ steps.targets.outputs.matrix }}", targets)
        fuzz = job_block(self.workflow, "fuzz")
        self.assertIn("matrix: ${{ fromJSON(needs.targets.outputs.matrix) }}", fuzz)
        self.assertIn("fail-fast: false", fuzz)
        # Exercise the actual matrix-emission command without recursively running this suite.
        script = step_run_script(self.workflow, "targets", "Read checked-in targets")
        emit = script.splitlines()[-1]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            subprocess.run(["bash", "-euo", "pipefail", "-c", emit], cwd=ROOT,
                           env=dict(os.environ, GITHUB_OUTPUT=str(output)), check=True)
            self.assertEqual(json.loads(output.read_text().removeprefix("matrix=")), self.manifest)

    def test_make_uses_manifest_runner_and_anchored_names(self):
        makefile = (ROOT / "Makefile").read_text()
        recipe = makefile.split("\nfuzz:\n", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(recipe, "\t@python3 scripts/fuzz-targets.py")
        runner = load_runner()
        with mock.patch("sys.argv", ["fuzz-targets.py"]), mock.patch.object(
            runner, "run_target", return_value=0
        ) as run, mock.patch("builtins.print"):
            self.assertEqual(runner.main(), 0)
        self.assertEqual(run.call_count, len(self.manifest["include"]))
        for call, row in zip(run.call_args_list, self.manifest["include"]):
            self.assertEqual(call.args, (row, "30s"))
        with mock.patch("sys.argv", ["fuzz-targets.py"]), mock.patch.object(
            runner, "run_target", return_value=1
        ) as run, mock.patch("builtins.print"):
            self.assertEqual(runner.main(), 1)
            self.assertEqual(run.call_count, 1)
        # go test exits 0 for an unmatched -fuzz, so the runner itself must refuse
        # unknown and duplicate rows before invoking Go.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".github").mkdir()
            (root / "fuzz_test.go").write_text("package fixture\nfunc FuzzExample(f *testing.F) {}\n")
            known = {"package": "./.", "target": "FuzzExample"}
            for rows in ([{"package": "./.", "target": "FuzzGone"}], [known, known]):
                (root / MANIFEST).write_text(json.dumps({"include": rows}))
                with mock.patch.object(runner, "ROOT", root), mock.patch("sys.argv", ["fuzz-targets.py"]), \
                        mock.patch.object(runner, "run_target") as run, mock.patch("sys.stderr"):
                    self.assertEqual(runner.main(), 1)
                    run.assert_not_called()

    def test_fuzz_failure_stays_red_and_uploads_target_inputs(self):
        fuzz = job_block(self.workflow, "fuzz")
        self.assertNotIn("continue-on-error", fuzz)
        self.assertIn("FUZZTIME: 30s", fuzz)
        self.assertIn('python3 scripts/fuzz-targets.py --package "$FUZZ_PACKAGE" --target "$FUZZ_TARGET" --fuzztime "$FUZZTIME"', fuzz)
        self.assertIn("if: ${{ failure() && steps.fuzz.outcome == 'failure' }}", fuzz)
        self.assertIn("path: ${{ matrix.package }}/testdata/fuzz/${{ matrix.target }}/", fuzz)
        self.assertIn("name: fuzz-crash-${{ matrix.target }}", fuzz)
        self.assertIn("if-no-files-found: ignore", fuzz)

    def test_runner_requires_target_completion_and_positive_executions(self):
        runner = load_runner()
        row = {"package": "./fixture", "target": "FuzzExample"}
        output = {"Action": "output", "Test": row["target"],
                  "Output": "fuzz: elapsed: 1s, execs: 10 (10/sec)\n"}
        passed = {"Action": "pass", "Test": row["target"]}
        cases = (
            ("fuzzed", [output, passed], 0, 0),
            ("missing", [{"Action": "pass"}], 0, 1),
            ("skipped", [{"Action": "skip", "Test": row["target"]}], 0, 1),
            ("no-executions", [passed], 0, 1),
            ("zero-executions", [output | {"Output": output["Output"].replace("execs: 10", "execs: 0")}, passed], 0, 1),
            ("other-target", [output | {"Test": "FuzzOther"}, passed], 0, 1),
            ("no-completion", [output], 0, 1),
            ("crash", [output, {"Action": "fail", "Test": row["target"]}], 1, 1),
            ("compile-error", [], 1, 1),
            ("signal", [output, passed], -15, -15),
            ("malformed", [output, passed, "not-json"], 0, 1),
        )
        for name, events, exit_code, expected in cases:
            with self.subTest(name=name), mock.patch.object(runner.subprocess, "Popen") as popen, \
                    mock.patch("builtins.print"), mock.patch("sys.stderr"):
                process = popen.return_value.__enter__.return_value
                process.stdout = iter(json.dumps(event) + "\n" if isinstance(event, dict) else event for event in events)
                process.wait.return_value = exit_code
                self.assertEqual(runner.run_target(row, "30s"), expected)
                self.assertEqual(popen.call_args.args[0], ["go", "test", "-json", "-run=^$",
                                 "-fuzz=^FuzzExample$", "-fuzztime=30s", "./fixture"])

    def test_runner_selects_only_the_requested_manifest_target(self):
        runner = load_runner()
        row = self.manifest["include"][0]
        with mock.patch("sys.argv", ["fuzz-targets.py", "--package", row["package"],
                                     "--target", row["target"]]), \
                mock.patch.object(runner, "run_target", return_value=0) as run:
            self.assertEqual(runner.main(), 0)
            run.assert_called_once_with(row, "30s")
        for args in (["--target", row["target"]],
                     ["--package", row["package"], "--target", "FuzzMissing"]):
            with self.subTest(args=args), mock.patch("sys.argv", ["fuzz-targets.py", *args]), \
                    mock.patch.object(runner, "run_target") as run, mock.patch("sys.stderr"):
                with self.assertRaises(SystemExit):
                    runner.main()
                run.assert_not_called()

    def test_unprivileged_pr_workflow_never_restores_cross_run_state(self):
        self.assertIn("\npermissions: {}\n", self.workflow)
        self.assertIn("group: ${{ github.workflow }}-${{ github.event.pull_request.number }}", self.workflow)
        self.assertIn("cancel-in-progress: true", self.workflow)
        self.assertNotRegex(self.workflow, r"pull_request_target:|workflow_run:|secrets\.|download-artifact|actions/cache")
        for job in ("targets", "fuzz"):
            block = job_block(self.workflow, job)
            self.assertIn("permissions:\n      contents: read\n", block)
            self.assertEqual(block.count("uses: actions/checkout@"), block.count("persist-credentials: false"))
            self.assertIn("timeout-minutes: 5", block)
            # Job-level env expressions: contexts allowed by GitHub's availability table,
            # https://docs.github.com/en/actions/reference/workflows-and-actions/contexts
            # (jobs.<job_id>.env). Any other context invalidates the whole workflow file.
            env = re.search(r"(?m)^    env:\n((?:      .*\n)+)", block)
            for root in re.findall(r"\$\{\{\s*([A-Za-z_]+)", env.group(1) if env else ""):
                self.assertIn(root, {"github", "needs", "strategy", "matrix", "vars", "secrets", "inputs"})
        self.assertIn("cache: false", self.workflow)
        self.assertIn("GOCACHE: ${{ runner.temp }}/native-go-fuzz", self.workflow)
        self.assertIn("GOTOOLCHAIN: local", self.workflow)
        # Go 1.26's fuzz coordinator can fail a clean run when -fuzztime expires
        # (go.dev/issue/75804); the fix ships in Go 1.27.
        self.assertIn("go-version: '1.27'", self.workflow)
        # Pin to the same revisions the main CI workflow already uses.
        main = (ROOT / ".github/workflows/ci.yaml").read_text()
        for action in re.findall(r"uses: (\S+)", self.workflow):
            self.assertRegex(action, r"@[0-9a-f]{40}$")
            self.assertIn("uses: " + action, main)

    def test_check_targets_skips_toolchain_and_keeps_project_packages(self):
        runner = load_runner()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.mod").write_text("module example.com/project\n\ngo 1.26\n")
            (root / "internal/a").mkdir(parents=True)
            (root / "internal/a/a_test.go").write_text("package a\nfunc FuzzReal(f *testing.F) {}\n")
            # Go toolchain, nested module, and ignored dirs with Fuzz* tests must be skipped.
            (root / "go/pkg/tool/linux_amd64").mkdir(parents=True)
            (root / "go/src/net/url").mkdir(parents=True)
            (root / "go/VERSION").write_text("go1.27.3\n")
            (root / "go/src/go.mod").write_text("module std\n")
            (root / "go/src/net/url/url_test.go").write_text("package url\nfunc FuzzStdlib(f *testing.F) {}\n")
            (root / "tools/demo").mkdir(parents=True)
            (root / "tools/demo/go.mod").write_text("module example.com/other/demo\n")
            (root / "tools/demo/demo_test.go").write_text("package demo\nfunc FuzzDemo(f *testing.F) {}\n")
            (root / ".cache").mkdir(parents=True)
            (root / ".cache/c_test.go").write_text("package c\nfunc FuzzCache(f *testing.F) {}\n")
            (root / "testdata").mkdir(parents=True)
            (root / "testdata/t_test.go").write_text("package t\nfunc FuzzFixture(f *testing.F) {}\n")

            manifest = {"include": [{"package": "./internal/a", "target": "FuzzReal"}]}
            runner.check_targets(root, manifest)

            # A real unlisted project fuzz target in a new top-level package must still fail.
            (root / "pkg/newpkg").mkdir(parents=True)
            (root / "pkg/newpkg/n_test.go").write_text("package newpkg\nfunc FuzzUnlisted(f *testing.F) {}\n")
            with self.assertRaisesRegex(AssertionError, "FuzzUnlisted"):
                runner.check_targets(root, manifest)

    def test_unreadable_toolchain_module_is_not_treated_as_project_source(self):
        if os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0):
            self.skipTest("chmod 0 does not deny file reads on Windows or as root")
        runner = load_runner()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.mod").write_text("module example.com/project\n\ngo 1.26\n")
            (root / "internal/a").mkdir(parents=True)
            (root / "internal/a/a_test.go").write_text("package a\nfunc FuzzReal(f *testing.F) {}\n")
            src_mod = root / "go/src/go.mod"
            src_mod.parent.mkdir(parents=True)
            src_mod.write_text("module std\n")
            (root / "go/test").mkdir()
            (root / "go/test/bad_test.go").write_text("package bad\nfunc FuzzStdlib(f *testing.F) {}\n")
            os.chmod(src_mod, 0)
            manifest = {"include": [{"package": "./internal/a", "target": "FuzzReal"}]}
            try:
                with self.assertRaises(OSError):
                    runner.check_targets(root, manifest)
            finally:
                os.chmod(src_mod, 0o600)
            (root / "go/pkg/tool/linux_amd64").mkdir(parents=True)
            (root / "go/bin").mkdir()
            (root / "go/bin/go").write_text("#!/bin/sh\n")
            os.chmod(src_mod, 0)
            try:
                runner.check_targets(root, manifest)
            finally:
                os.chmod(src_mod, 0o600)

    def test_unsearchable_subdirectory_does_not_crash_check_targets(self):
        if os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0):
            self.skipTest("chmod 0 does not deny directory traversal on Windows or as root")
        runner = load_runner()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.mod").write_text("module example.com/project\n\ngo 1.26\n")
            (root / "internal/a").mkdir(parents=True)
            (root / "internal/a/a_test.go").write_text("package a\nfunc FuzzReal(f *testing.F) {}\n")
            locked = root / "locked"
            locked.mkdir()
            (locked / "x_test.go").write_text("package locked\nfunc FuzzLocked(f *testing.F) {}\n")
            os.chmod(locked, 0)
            manifest = {"include": [{"package": "./internal/a", "target": "FuzzReal"}]}
            try:
                runner.check_targets(root, manifest)
            finally:
                os.chmod(locked, 0o700)

    def test_symlinked_subdirectory_is_not_probed(self):
        if os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0):
            self.skipTest("chmod 0 does not deny file reads on Windows or as root")
        runner = load_runner()
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as directory:
            outside_mod = Path(outer) / "src" / "go.mod"
            outside_mod.parent.mkdir(parents=True)
            outside_mod.write_text("module std\n")
            os.chmod(outside_mod, 0)
            root = Path(directory)
            (root / "go.mod").write_text("module example.com/project\n\ngo 1.26\n")
            (root / "internal/a").mkdir(parents=True)
            (root / "internal/a/a_test.go").write_text("package a\nfunc FuzzReal(f *testing.F) {}\n")
            os.symlink(outer, root / "linked")
            manifest = {"include": [{"package": "./internal/a", "target": "FuzzReal"}]}
            try:
                runner.check_targets(root, manifest)
            finally:
                os.chmod(outside_mod, 0o600)


if __name__ == "__main__":
    unittest.main()
