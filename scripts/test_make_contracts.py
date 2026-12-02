# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Subprocess checks for the Makefile's read-only validation contracts."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts/check_lint_version.py"


class LintVersionContract(unittest.TestCase):
    def test_conflicting_workflow_pins_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for index, version in enumerate(("v2.13.2", "v2.13.1")):
                path = Path(directory) / f"{index}.yaml"
                path.write_text("jobs: {lint: {steps: [{uses: golangci/golangci-lint-action@sha, with: {version: " + version + "}}]}}")
                paths.append(str(path))
            result = subprocess.run(["python3", str(CHECK), *paths], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("pins disagree across workflows", result.stderr)

    def test_make_targets_invoke_pin_check(self):
        for target in ("lint", "fmt", "debt-check"):
            with self.subTest(target=target):
                result = subprocess.run(
                    ["make", "-n", target], cwd=ROOT,
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("python3 scripts/check_lint_version.py .github/workflows/ci.yaml", result.stdout)

    def run_check(self, workflow, installed="1.64.8"):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "ci.yaml"
            path.write_text(workflow, encoding="utf-8")
            binary = root / "golangci-lint"
            binary.write_text(f"#!/bin/sh\necho 'golangci-lint has version {installed} built with go1.26.0 from fixture on 2026-01-01T00:00:00Z'\n")
            binary.chmod(0o755)
            return subprocess.run(
                ["python3", str(CHECK), str(path)],
                env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"},
                capture_output=True,
                text=True,
                timeout=10,
            )

    def test_structural_pin_and_mismatch(self):
        workflow = """jobs:
  lint:
    steps:
      - uses: other/action@v1
        with: {version: v0.0.1}
      - uses: golangci/golangci-lint-action@sha
        with: {version: v1.64.8}
"""
        self.assertEqual(self.run_check(workflow).returncode, 0)
        self.assertEqual(self.run_check(workflow.replace("golangci/golangci-lint-action", "GolangCI/GolangCI-Lint-Action")).returncode, 0)
        self.assertNotEqual(self.run_check(workflow, "1.64.7").returncode, 0)
        self.assertNotEqual(self.run_check(workflow, "1.64.8-dev").returncode, 0)
        self.assertNotEqual(self.run_check(workflow, "unknown").returncode, 0)

    def test_missing_malformed_and_ambiguous_pins_fail(self):
        base = "jobs: {lint: {steps: [{uses: golangci/golangci-lint-action@sha, with: {version: %s}}]}}"
        for workflow in (
            "jobs: {}",
            base % "null",
            base % "latest",
            base % "v1.64.8" + "\ninvalid: [",
            "jobs: {lint: {steps: [{uses: golangci/golangci-lint-action@sha, with: {version: v1.64.8, version: v1.64.7}}]}}",
            "jobs: {lint: {steps: malformed}}",
            "jobs: {a: {steps: [{uses: golangci/golangci-lint-action@sha, with: {version: v1.64.8}}]}, b: {steps: [{uses: golangci/golangci-lint-action@sha, with: {version: v1.64.7}}]}}",
        ):
            with self.subTest(workflow=workflow):
                self.assertNotEqual(self.run_check(workflow).returncode, 0)


class TidyContract(unittest.TestCase):
    def test_tidy_check_preserves_files_and_detects_drift(self):
        if not shutil.which("go"):
            self.skipTest("Go unavailable")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.mod").write_text("module example.com/contract\n\ngo 1.26\n")
            (root / "main.go").write_text("package contract\n")
            source = (ROOT / "Makefile").read_text()
            target = re.search(r"(?m)^tidy-check:\n(?:\t.*\n)+", source)
            self.assertIsNotNone(target)
            (root / "Makefile").write_text(target.group())
            env = {**os.environ, "GOWORK": "off", "GOPROXY": "off"}

            def run():
                before = (root / "go.mod").read_bytes()
                result = subprocess.run(
                    ["make", "tidy-check"], cwd=root, env=env,
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual((root / "go.mod").read_bytes(), before)
                self.assertFalse((root / "go.sum").exists())
                return result

            self.assertEqual(run().returncode, 0)
            (root / "go.mod").write_text(
                "module example.com/contract\n\ngo 1.26\n\nrequire example.com/unused v1.0.0\n"
            )
            drift = run()
            self.assertNotEqual(drift.returncode, 0)
            self.assertIn("diff current/go.mod tidy/go.mod", drift.stdout + drift.stderr)
            (root / "go.mod").write_text("module example.com/contract\n\ngo 1.26\n")
            (root / "go.sum").write_text("example.com/unused v1.0.0 h1:unused\n")
            before_sum = (root / "go.sum").read_bytes()
            result = subprocess.run(
                ["make", "tidy-check"], cwd=root, env=env,
                capture_output=True, text=True, timeout=30,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((root / "go.sum").read_bytes(), before_sum)


class StatsContract(unittest.TestCase):
    def _run_stats(self, go_script: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = (ROOT / "Makefile").read_text(encoding="utf-8")
            target = re.search(r"(?m)^stats:.*\n(?:\t.*\n)+", source)
            self.assertIsNotNone(target)
            (root / "Makefile").write_text(target.group(), encoding="utf-8")
            bin_dir = root / "bin"
            bin_dir.mkdir()
            fake_go = bin_dir / "go"
            fake_go.write_text(go_script, encoding="utf-8")
            fake_go.chmod(0o755)
            env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
            return subprocess.run(
                ["make", "stats"],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )

    def test_stats_propagates_go_test_failure(self):
        result = self._run_stats(
            "#!/bin/sh\necho '--- FAIL: TestCanonicalStats (0.00s)'\necho 'FAIL'\nexit 1\n"
        )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("FAIL", result.stdout + result.stderr)

    def test_stats_preserves_unmatched_startup_error(self):
        result = self._run_stats(
            "#!/bin/sh\necho 'build failed: syntax error in package' >&2\nexit 2\n"
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("build failed: syntax error in package", result.stderr)

    def test_stats_rejects_bare_pass_without_stats_output(self):
        result = self._run_stats(
            "#!/bin/sh\necho 'testing: warning: no tests to run'\necho 'PASS'\nexit 0\n"
        )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("did not produce expected output", result.stderr)

    def test_stats_propagates_nonzero_exit_even_with_complete_output(self):
        result = self._run_stats(
            "#!/bin/sh\n"
            "echo '    stats_test.go:60: DLP patterns:      74'\n"
            "echo '    stats_test.go:61: Response patterns: 34'\n"
            "echo '    stats_test.go:62: Chain patterns:    10'\n"
            "echo '    stats_test.go:63: Preset files:      7'\n"
            "echo '    stats_test.go:64: Direct deps:       28'\n"
            "echo '--- PASS: TestCanonicalStats (0.00s)'\n"
            "echo 'PASS'\n"
            "exit 7\n"
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("Error 7", result.stdout + result.stderr)

    def test_stats_rejects_each_missing_requirement_individually(self):
        complete_lines = [
            "    stats_test.go:60: DLP patterns:      74",
            "    stats_test.go:61: Response patterns: 34",
            "    stats_test.go:62: Chain patterns:    10",
            "    stats_test.go:63: Preset files:      7",
            "    stats_test.go:64: Direct deps:       28",
            "--- PASS: TestCanonicalStats (0.00s)",
        ]
        for idx, omitted in enumerate(complete_lines):
            with self.subTest(omitted=omitted):
                remaining = complete_lines[:idx] + complete_lines[idx + 1 :]
                body = "\n".join(f"echo '{line}'" for line in remaining)
                result = self._run_stats(f"#!/bin/sh\n{body}\necho 'PASS'\nexit 0\n")
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("did not produce expected output", result.stderr)

    def test_stats_rejects_non_numeric_or_diagnostic_field_values(self):
        base_fields = [
            ("DLP patterns", "    stats_test.go:60: DLP patterns:      74"),
            ("Response patterns", "    stats_test.go:61: Response patterns: 34"),
            ("Chain patterns", "    stats_test.go:62: Chain patterns:    10"),
            ("Preset files", "    stats_test.go:63: Preset files:      7"),
            ("Direct deps", "    stats_test.go:64: Direct deps:       28"),
        ]
        for idx, (label, _) in enumerate(base_fields):
            for kind, bad_line in (
                ("non-numeric", f"    stats_test.go:64: {label}: unavailable"),
                ("diagnostic-suffix", f"    stats_test.go:64: diagnostic count unavailable. {label}: 0"),
            ):
                with self.subTest(label=label, kind=kind):
                    lines = [line for _, line in base_fields]
                    lines[idx] = bad_line
                    body = "\n".join(f"echo '{line}'" for line in lines)
                    result = self._run_stats(
                        f"#!/bin/sh\n{body}\necho '--- PASS: TestCanonicalStats (0.00s)'\necho 'PASS'\nexit 0\n"
                    )
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn("did not produce expected output", result.stderr)

    def test_stats_succeeds_and_filters_expected_lines(self):
        result = self._run_stats(
            "#!/bin/sh\n"
            "echo 'noise line'\n"
            "echo '    stats_test.go:60: DLP patterns:      74'\n"
            "echo '    stats_test.go:61: Response patterns: 34'\n"
            "echo '    stats_test.go:62: Chain patterns:    10'\n"
            "echo '    stats_test.go:63: Preset files:      7'\n"
            "echo '    stats_test.go:64: Direct deps:       28'\n"
            "echo '--- PASS: TestCanonicalStats (0.00s)'\n"
            "echo 'PASS'\n"
            "exit 0\n"
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for expected in (
            "DLP patterns:      74",
            "Response patterns: 34",
            "Chain patterns:    10",
            "Preset files:      7",
            "Direct deps:       28",
            "--- PASS: TestCanonicalStats (0.00s)",
        ):
            self.assertIn(expected, result.stdout)
        self.assertNotIn("noise line", result.stdout)


class BenchEgressWrapperContract(unittest.TestCase):
    def _run_wrapper(
        self,
        args: list[str],
        bench_exit: int = 0,
        readonly_bench_dir: bool = False,
        readonly_root: bool = False,
        simulate_noexec_root: bool = False,
        extra_env: dict[str, str] | None = None,
    ):
        script_src = (ROOT / "bench" / "egress" / "run-all.sh").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()
            script = root / "bench" / "egress" / "run-all.sh"
            script.parent.mkdir(parents=True)
            script.write_text(script_src, encoding="utf-8")
            script.chmod(0o755)
            sentinel = b"sentinel-make-build-binary"
            (root / "pipelock").write_bytes(sentinel)

            log_path = Path(directory) / "invocations.log"
            bin_dir = Path(directory) / "bin"
            bin_dir.mkdir()
            fake_go = bin_dir / "go"
            fake_go.write_text(
                f"""#!/usr/bin/env bash
set -euo pipefail
out=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-o" ]]; then
    out="$2"
    shift 2
    continue
  fi
  shift
done
if [[ -n "${{GOTMPDIR:-}}" ]]; then
  test -d "$GOTMPDIR"
  printf 'go-tmpdir:%s\\n' "$GOTMPDIR" >> "{log_path}"
fi
printf 'go-build:%s\\n' "$out" >> "{log_path}"
if [[ "$(basename "$out")" == "bench-egress" ]]; then
  cat > "$out" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'bench-args:%s\\n' "$*" >> "{log_path}"
out_file=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "--output" ]]; then
    out_file="$2"
    shift 2
    continue
  fi
  shift
done
if [[ {bench_exit} -eq 0 && -n "$out_file" ]]; then
  printf '{{}}\\n' > "$out_file"
fi
exit {bench_exit}
EOF
else
  cat > "$out" <<'EOF'
#!/usr/bin/env bash
printf 'unexpected direct invocation of %s\\n' "$0" >&2
exit 99
EOF
fi
chmod +x "$out"
""",
                encoding="utf-8",
            )
            fake_go.chmod(0o755)
            if simulate_noexec_root:
                real_chmod = shutil.which("chmod")
                self.assertIsNotNone(real_chmod)
                fake_chmod = bin_dir / "chmod"
                fake_chmod.write_text(
                    f"""#!/usr/bin/env bash
if [[ "$1" == "+x" && "$2" == "{root}/.bench-egress-build."* ]]; then
  exec "{real_chmod}" -x "$2"
fi
exec "{real_chmod}" "$@"
""",
                    encoding="utf-8",
                )
                fake_chmod.chmod(0o755)

            tmpdir = Path(directory) / ("exec-tmp" if (readonly_root or simulate_noexec_root) else "nonexistent-tmpdir")
            if readonly_root or simulate_noexec_root:
                tmpdir.mkdir()
            env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ['PATH']}",
                "TMPDIR": str(tmpdir),
            }
            if extra_env:
                env.update(extra_env)
            resolved_args = [
                a.replace("{ROOT}", str(root)).replace("{DIR}", str(directory))
                for a in args
            ]
            if readonly_bench_dir:
                script.parent.chmod(0o555)
            if readonly_root:
                root.chmod(0o555)
                if os.access(root, os.W_OK):
                    root.chmod(0o755)
                    if readonly_bench_dir:
                        script.parent.chmod(0o755)
                    self.skipTest("directory write denial is ineffective in this environment")
            try:
                result = subprocess.run(
                    ["bash", str(script), *resolved_args],
                    cwd=root,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            finally:
                if readonly_root:
                    root.chmod(0o755)
                if readonly_bench_dir:
                    script.parent.chmod(0o755)
            self.assertEqual((root / "pipelock").read_bytes(), sentinel)
            self.assertFalse((root / "bench-egress").exists())
            self.assertFalse((root / "bench-mcpstdio").exists())
            logged = log_path.read_text(encoding="utf-8").splitlines() if log_path.exists() else []
            built_paths = [line.removeprefix("go-build:") for line in logged if line.startswith("go-build:")]
            for built in built_paths:
                self.assertFalse(Path(built).exists(), f"temp binary not cleaned up: {built}")
            return result, built_paths, logged, tmpdir

    def test_run_all_builds_outside_repo_root_and_cleans_up(self):
        result, built_paths, _, _ = self._run_wrapper(["--output", "{DIR}/out.json"], bench_exit=0)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(built_paths), 3)
        self.assertIn("results written to", result.stdout)

    def test_run_all_honors_explicit_gotmpdir(self):
        with tempfile.TemporaryDirectory() as custom_gotmp:
            result, built_paths, logged, _ = self._run_wrapper(
                ["--output", "{DIR}/out.json"],
                extra_env={"GOTMPDIR": custom_gotmp},
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(len(built_paths), 3)
            gotmp_lines = [line.removeprefix("go-tmpdir:") for line in logged if line.startswith("go-tmpdir:")]
            self.assertEqual(gotmp_lines, [custom_gotmp] * 3)

    def test_run_all_handles_readonly_bench_dir_and_readonly_root(self):
        result_ro_bench, built_ro_bench, _, _ = self._run_wrapper(
            ["--output", "{DIR}/out.json"], readonly_bench_dir=True
        )
        self.assertEqual(result_ro_bench.returncode, 0, result_ro_bench.stdout + result_ro_bench.stderr)
        self.assertEqual(len(built_ro_bench), 3)

        result_ro_root, built_ro_root, _, tmpdir = self._run_wrapper(
            ["--output", "{DIR}/out.json"], readonly_root=True
        )
        self.assertEqual(result_ro_root.returncode, 0, result_ro_root.stdout + result_ro_root.stderr)
        self.assertEqual(len(built_ro_root), 3)
        for built in built_ro_root:
            self.assertTrue(built.startswith(str(tmpdir) + "/"), built)

    def test_run_all_falls_back_when_root_refuses_execution(self):
        result, built_paths, _, tmpdir = self._run_wrapper(
            ["--output", "{DIR}/out.json"], simulate_noexec_root=True
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(built_paths), 3)
        for built in built_paths:
            self.assertTrue(built.startswith(str(tmpdir) + "/"), built)

    def test_run_all_accepts_dash_leading_output_filename(self):
        result, built_paths, logged, _ = self._run_wrapper(["--output", "-overhead.json"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(built_paths), 3)
        self.assertTrue(any("--output -overhead.json" in line for line in logged), logged)

    def test_run_all_propagates_failure_and_cleans_up(self):
        result, built_paths, _, _ = self._run_wrapper(["--output", "{DIR}/out.json"], bench_exit=7)
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertEqual(len(built_paths), 3)
        self.assertNotIn("results written to", result.stdout)

    def test_run_all_rejects_missing_empty_or_flag_output_before_building(self):
        for bad_args in (
            ["--output"],
            ["--output", ""],
            ["--output", "--release"],
            ["--output", "--long"],
            ["--output", "--output"],
            ["--output", "-h"],
            ["--output", "--help"],
        ):
            with self.subTest(args=bad_args):
                result, built_paths, _, _ = self._run_wrapper(bad_args)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("missing or invalid value for --output", result.stderr)
                self.assertEqual(built_paths, [])


if __name__ == "__main__":
    unittest.main()
