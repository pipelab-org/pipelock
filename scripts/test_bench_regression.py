# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Synthetic admission/runner tests; no Go executable or benchmark is run."""

from __future__ import annotations

from collections import Counter
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check-bench-regression.sh"
SPEC = importlib.util.spec_from_file_location("bench_run", HERE / "bench_run.py")
RUN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUN)
COMMAND = ["go", "test", "-bench=.", "-benchmem", "-count=6", "-benchtime=100ms", "-run=^$", "./internal/scanner/", "./internal/mcp/"]


SAMPLE_COMMAND = [arg if not arg.startswith("-count=") else "-count=1" for arg in COMMAND]
PACKAGE_PREFIX = "github.com/luckyPipewrench/pipelock/internal/"


def narrowed_command(package, pattern="^BenchmarkExample$"):
    return ["go", "test", f"-bench={pattern}", *SAMPLE_COMMAND[3:-2], PACKAGE_PREFIX + package]


def inputs(source="baseline-source", command=None):
    return {
        "source": source, "go": "go version go1.27.0 linux/amd64",
        "machine": "Linux synthetic-kernel x86_64 GNU/Linux", "command": list(COMMAND if command is None else command),
        "go_env": {"GOOS": "linux", "GOARCH": "amd64", "GOFLAGS": "", "GOEXPERIMENT": "", "CGO_ENABLED": "1"},
    }


def samples(name="BenchmarkExample-4", ns=100, package="scanner"):
    return ("goos: linux\ngoarch: amd64\n"
            f"pkg: github.com/luckyPipewrench/pipelock/internal/{package}\n"
            f"cpu: Synthetic Processor\n{name} 1000 {ns} ns/op 0 B/op 0 allocs/op\n")


class InputsTest(unittest.TestCase):
    def test_matching_inputs(self):
        RUN.validate_inputs(inputs(), inputs("candidate-source"))

    def test_input_mismatches_and_missing_fields(self):
        for key in ("go", "machine", "command", "go_env"):
            with self.subTest(key=key):
                other = inputs()
                other[key] = "different"
                with self.assertRaisesRegex(RUN.RunError, "mismatch"):
                    RUN.validate_inputs(inputs(), other)
                other.pop(key)
                with self.assertRaisesRegex(RUN.RunError, "missing"):
                    RUN.validate_inputs(inputs(), other)
        for key in inputs()["go_env"]:
            with self.subTest(environment=key):
                base = inputs()
                base["go_env"].pop(key)
                with self.assertRaisesRegex(RUN.RunError, "missing"):
                    RUN.validate_inputs(base, copy.deepcopy(base))
                other = inputs()
                other["go_env"][key] = "different"
                with self.assertRaisesRegex(RUN.RunError, "mismatch"):
                    RUN.validate_inputs(inputs(), other)

    def test_actual_versions_are_resolved_in_each_directory(self):
        directory = Path("/synthetic-source")
        answers = ["go version go1.27.0 linux/amd64", inputs()["machine"], json.dumps(inputs()["go_env"])]
        with patch.object(RUN, "command_output", side_effect=answers) as output:
            got = RUN.run_inputs(directory, "source-id", COMMAND)
        self.assertEqual(got["source"], "source-id")
        self.assertEqual(got["command"], COMMAND)
        self.assertEqual(output.call_args_list[0].args, (["go", "version"], directory))
        self.assertTrue(all(call.args[1] == directory for call in output.call_args_list))

    def test_subprocess_output_is_checked(self):
        with patch.object(RUN.subprocess, "run") as process:
            process.return_value.stdout = " result\n"
            self.assertEqual(RUN.command_output(["go", "version"], Path("/source")), "result")
        self.assertTrue(process.call_args.kwargs["check"])

    def test_checkout_root_clean_and_dirty(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for dirty in ("?? new.txt", " M modified.txt", "M  staged.txt"):
                with self.subTest(status=dirty), patch.object(RUN, "command_output", side_effect=[str(root), dirty]):
                    with self.assertRaisesRegex(RUN.RunError, "clean"):
                        RUN.checkout_state(root)
            with patch.object(RUN, "command_output", side_effect=[str(root), "", "source-id"]):
                self.assertEqual(RUN.checkout_state(root), "source-id")
            with patch.object(RUN, "command_output", return_value=str(root.parent)):
                with self.assertRaisesRegex(RUN.RunError, "checkout root"):
                    RUN.checkout_state(root)


class OutputTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.directory = Path(self.scratch.name)
        self.base, self.cur = self.directory / "base.txt", self.directory / "cur.txt"
        env_patch = patch.dict(os.environ, {"GOMAXPROCS": "4", "GOFLAGS": ""})
        env_patch.start()
        self.addCleanup(env_patch.stop)

    def compare(self, base, cur, **kwargs):
        self.base.write_text(base)
        self.cur.write_text(cur)
        RUN.validate_outputs(self.base, self.cur, inputs(), **kwargs)

    def test_repeated_package_headers_and_one_cpu_without_suffix(self):
        text = samples() + samples(package="mcp")
        self.compare(text, text)
        self.compare(samples("BenchmarkOne"), samples("BenchmarkOne"))
        # Go's testing.benchmarkName omits -<procs> when procs == 1 and never emits -1.
        with self.assertRaisesRegex(RUN.RunError, "missing baseline benchmark"):
            self.compare(samples("BenchmarkOne"), samples("BenchmarkOne-1"))
        text = samples("BenchmarkOne-2") + samples("BenchmarkOne-4")
        self.compare(text, text)

    def test_mismatched_headers(self):
        for key, new_value in (("goos", "other-os"), ("goarch", "other-arch"), ("cpu", "Other Processor")):
            with self.subTest(key=key):
                text = samples()
                old = next(line for line in text.splitlines() if line.startswith(key + ":"))
                with self.assertRaisesRegex(RUN.RunError, "header mismatch"):
                    self.compare(text, text.replace(old, f"{key}: {new_value}"))

    def test_cpu_header_omitted_when_go_has_no_cpu_name(self):
        # testing/benchmark.go prints CPUName only when it is nonempty.
        text = (samples() + samples(package="mcp")).replace("cpu: Synthetic Processor\n", "")
        self.compare(text, text)
        self.assertEqual(RUN.output_metadata(self.base)["cpu"], "")

    def test_cpu_header_omission_must_match_both_sides(self):
        present = samples()
        absent = present.replace("cpu: Synthetic Processor\n", "")
        for base, cur in ((present, absent), (absent, present)):
            with self.subTest(base=base), self.assertRaisesRegex(RUN.RunError, "header mismatch: cpu"):
                self.compare(base, cur)

    def test_explicit_empty_or_conflicting_cpu_headers_are_refused(self):
        for header in ("cpu:", "cpu: ", "cpu:\t", "cpu:   ", "cpu: Other Processor\ncpu: Synthetic Processor"):
            text = samples().replace("cpu: Synthetic Processor", header)
            for base, cur in ((text, text), (samples(), text), (text, samples())):
                with self.subTest(header=header), self.assertRaisesRegex(RUN.RunError, "missing or inconsistent benchmark header: cpu"):
                    self.compare(base, cur)

    def test_headers_must_match_resolved_target(self):
        text = samples().replace("goos: linux", "goos: other-os")
        with self.assertRaisesRegex(RUN.RunError, "resolved Go environment"):
            self.compare(text, text)

    def test_missing_or_inconsistent_headers(self):
        for key in ("goos", "goarch", "cpu"):
            text = samples()
            header = next(line for line in text.splitlines() if line.startswith(key + ":"))
            bad_headers = [text + f"{key}: other\n", text.replace(header, f"{key}: ")]
            if key != "cpu":
                bad_headers.append(text.replace(header + "\n", ""))
            for bad in bad_headers:
                with self.subTest(key=key, bad=bad), self.assertRaisesRegex(RUN.RunError, "missing or inconsistent"):
                    self.compare(bad, samples())

    def test_effective_processors_match_per_shared_benchmark(self):
        for cur in (samples("BenchmarkExample-16"), samples("BenchmarkExample-4") + samples("BenchmarkExample-16")):
            with self.subTest(cur=cur), self.assertRaisesRegex(RUN.RunError, "GOMAXPROCS"):
                self.compare(samples(), cur)

    def test_required_sample_count_is_checked_on_both_sides_per_cpu(self):
        text = (samples("BenchmarkExample-2") + samples("BenchmarkExample-4")) * 3
        self.compare(text, text, count=3)
        for wrong in (text.replace(samples("BenchmarkExample-2"), "", 1),
                      text + samples("BenchmarkExample-4")):
            for base, cur in ((wrong, text), (text, wrong)):
                with self.subTest(base=base, cur=cur), self.assertRaisesRegex(RUN.RunError, "sample count"):
                    self.compare(base, cur, count=3)

    def test_missing_package_or_samples_is_refused(self):
        for text in (samples().replace("pkg: github.com/luckyPipewrench/pipelock/internal/scanner\n", ""), "", "BenchmarkProgress-4\n"):
            with self.subTest(text=text), self.assertRaises(RUN.RunError):
                self.compare(text, samples())

    def test_malformed_nsop_cannot_be_scored_as_zero(self):
        for value in ("broken", "NaN", "-1", "1e3"):
            with self.subTest(value=value), self.assertRaisesRegex(RUN.RunError, "invalid benchmark ns/op"):
                self.compare(samples(), samples().replace("100 ns/op", f"{value} ns/op"))
        for row in ("BenchmarkExample-4 0 100 ns/op", "BenchmarkExample-4 1000 extra 100 ns/op"):
            with self.subTest(row=row), self.assertRaisesRegex(RUN.RunError, "invalid benchmark ns/op"):
                self.compare(samples(), samples().replace("BenchmarkExample-4 1000 100 ns/op", row))


class PairTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="bench pair ")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name).resolve()
        self.base, self.cur, self.out = (self.root / name for name in ("base", "cur", "output"))
        for directory in (self.base, self.cur, self.out):
            directory.mkdir()
        self.sources = {self.base: "baseline-source", self.cur: "candidate-source"}
        self.calls = []
        self.failure = None
        self.raw_candidate = samples()
        self.source_patch = patch.object(RUN, "checkout_state", side_effect=lambda path: self.sources[path])
        self.input_patch = patch.object(RUN, "run_inputs", side_effect=lambda path, source, command: inputs(source, command))
        self.process_patch = patch.object(RUN.subprocess, "run", side_effect=self.measurement)
        full_rounds = patch.dict(os.environ, {
            "BENCH_FULL_CANDIDATE_ROUNDS": "0",
            "GOMAXPROCS": "4",
            "GOFLAGS": "",
        })
        for mock in (self.source_patch, self.input_patch, self.process_patch, full_rounds):
            mock.start()
            self.addCleanup(mock.stop)

    def test_allocation_capture_retains_in_process_repetitions(self):
        def measurement(command, *, cwd, check, stdout, stderr):
            self.calls.append((cwd, list(command)))
            stdout.write(samples() * RUN.ALLOCATION_REPETITIONS)
        with patch.object(RUN.subprocess, "run", side_effect=measurement):
            RUN.capture_allocations(self.base, self.cur, self.out)
        self.assertEqual(len(self.calls), 2)
        for _, command in self.calls:
            self.assertIn(f"-count={RUN.ALLOCATION_REPETITIONS}", command)
            self.assertIn("-benchtime=1x", command)
        self.assertIn("Unchanged benchmarks: 1", (self.out / "allocation-summary.md").read_text())

    def test_allocation_capture_reports_deltas_without_failure(self):
        def measurement(command, *, cwd, check, stdout, stderr):
            rows = samples() * RUN.ALLOCATION_REPETITIONS
            if cwd == self.cur:
                rows = rows.replace("0 allocs/op", "3 allocs/op")
            stdout.write(rows)
        with patch.object(RUN.subprocess, "run", side_effect=measurement):
            RUN.capture_allocations(self.base, self.cur, self.out)
        self.assertIn("| 0 | 3 | +3 |", (self.out / "allocation-summary.md").read_text())

    def test_allocation_capture_fails_on_benchmark_failure(self):
        self.failure = self.base
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            with self.assertRaises(subprocess.CalledProcessError):
                RUN.capture_allocations(self.base, self.cur, self.out)
        self.assertIn("synthetic stderr", errors.getvalue())
        self.assertFalse((self.out / "allocation-summary.md").exists())

    def measurement(self, command, *, cwd, check, stdout, stderr):
        self.assertTrue(check)
        self.calls.append((cwd, list(command)))
        if (self.out / "execution.jsonl").exists():
            journal = [json.loads(line) for line in (self.out / "execution.jsonl").read_text().splitlines()]
            self.assertEqual(len(journal), len(self.calls))
            self.assertEqual(journal[-1]["side"], "baseline" if cwd == self.base else "candidate")
        stdout.write(samples() if cwd == self.base else self.raw_candidate)
        stderr.write("synthetic stderr\n")
        if cwd == self.failure:
            raise subprocess.CalledProcessError(9, command)

    def capture(self, command=None):
        RUN.capture_pair(self.base, self.cur, self.out, list(COMMAND if command is None else command))

    def test_alternating_single_sample_commands_and_retained_inputs(self):
        self.capture()
        expected = [side for number in range(1, 7) for side in
                    ((self.base, self.cur) if number % 2 else (self.cur, self.base))]
        commands = [SAMPLE_COMMAND if index < 2 or side == self.base else narrowed_command("scanner")
                    for index, side in enumerate(expected)]
        self.assertEqual(self.calls, list(zip(expected, commands)))
        execution = [json.loads(line) for line in (self.out / "execution.jsonl").read_text().splitlines()]
        self.assertEqual([entry["side"] for entry in execution],
                         ["baseline" if side == self.base else "candidate" for side in expected])
        self.assertEqual([entry["round"] for entry in execution], [number for number in range(1, 7) for _ in range(2)])
        for entry, command in zip(execution, commands):
            self.assertEqual(entry["command"], command)
            for key in ("stdout", "stderr"):
                self.assertEqual((self.out / entry[key]).stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.out / "baseline.txt").read_text().count("100 ns/op"), 6)
        self.assertEqual((self.out / "current.txt").read_text().count("100 ns/op"), 6)
        recorded = json.loads((self.out / "inputs.json").read_text())
        self.assertEqual(recorded["baseline"], inputs(command=SAMPLE_COMMAND))
        self.assertEqual(recorded["candidate"], inputs("candidate-source", SAMPLE_COMMAND))
        self.assertEqual(recorded["rounds"], 6)
        self.assertEqual(recorded["requested_command"], COMMAND)
        for name in ("inputs.json", "baseline.txt", "current.txt", "baseline.stderr", "current.stderr", "execution.jsonl"):
            path = self.out / name
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertIn("# Source: candidate-source", (self.out / "current.txt").read_text())

    def test_one_and_odd_round_counts(self):
        for count in (1, 3):
            with self.subTest(count=count), tempfile.TemporaryDirectory(dir=self.root) as directory:
                self.out, self.calls = Path(directory), []
                command = [f"-count={count}" if arg.startswith("-count=") else arg for arg in COMMAND]
                self.capture(command)
                expected = [side for number in range(1, count + 1) for side in
                            ((self.base, self.cur) if number % 2 else (self.cur, self.base))]
                commands = [SAMPLE_COMMAND if index < 2 or side == self.base else narrowed_command("scanner")
                            for index, side in enumerate(expected)]
                self.assertEqual(self.calls, list(zip(expected, commands)))
                self.assertEqual((self.out / "current.txt").read_text().count("100 ns/op"), count)

    def test_broad_candidate_is_narrowed_by_package_after_first_round(self):
        scanner = samples("BenchmarkExample/A[1]/a.b-4") + samples("BenchmarkExample/B+/x|y-4")
        mcp = samples("BenchmarkExample-4", package="mcp")
        added = samples("BenchmarkExample/A[1]/x|y-4")
        scanner_cmd = narrowed_command("scanner", r"^BenchmarkExample$/^A\[1\]$/^a\.b$|^BenchmarkExample$/^B\+$/^x\|y$")
        mcp_cmd = narrowed_command("mcp")

        def measurement(command, *, cwd, stdout, **kwargs):
            self.calls.append((cwd, command))
            if command == SAMPLE_COMMAND:
                stdout.write(scanner + mcp + (added if cwd == self.cur else ""))
            else:
                self.assertEqual(cwd, self.cur)
                self.assertIn(command, (mcp_cmd, scanner_cmd))
                stdout.write(mcp if command == mcp_cmd else scanner)

        with patch.object(RUN.subprocess, "run", side_effect=measurement):
            self.capture()
        for number in range(1, 7):
            content = (self.out / f"candidate-{number}.txt").read_text()
            self.assertIn(scanner, content)
            self.assertIn(mcp, content)
            self.assertEqual(added in content, number == 1)
        self.assertEqual(self.calls[:2], [(self.base, SAMPLE_COMMAND), (self.cur, SAMPLE_COMMAND)])
        for offset, number in enumerate(range(2, 7)):
            base = [(self.base, SAMPLE_COMMAND)]
            candidate = [(self.cur, scanner_cmd), (self.cur, mcp_cmd)]
            expected = base + candidate if number % 2 else candidate + base
            self.assertEqual(self.calls[2 + 3 * offset:5 + 3 * offset], expected)
        journal = [json.loads(line) for line in (self.out / "execution.jsonl").read_text().splitlines()]
        self.assertEqual([entry["command"] for entry in journal], [cmd for _, cmd in self.calls])
        for entry in journal:
            self.assertIn("# Command:", (self.out / entry["stdout"]).read_text())

    def test_opt_out_and_targeted_commands_keep_full_candidate_rounds(self):
        targeted = [arg.replace("-bench=.", "-bench=BenchmarkExample") for arg in COMMAND]
        with_cpu = [*COMMAND[:-1], "-cpu=4", COMMAND[-1]]
        with_separate_flag = ["go", "test", "-tags", "enterprise", *COMMAND[2:]]
        with_skip = [*COMMAND[:-1], "-skip=BenchmarkOther", COMMAND[-1]]
        with_go_file = [*COMMAND[:-1], "bench_test.go"]
        for command, opt_out in (
            (COMMAND, "1"),
            (targeted, "0"),
            (with_cpu, "0"),
            (with_separate_flag, "0"),
            (with_skip, "0"),
            (with_go_file, "0"),
        ):
            with self.subTest(command=command), tempfile.TemporaryDirectory(dir=self.root) as directory:
                self.out, self.calls = Path(directory), []
                with patch.dict(os.environ, {"BENCH_FULL_CANDIDATE_ROUNDS": opt_out}):
                    self.capture(command)
                _, sample_command = RUN.single_sample_command(command)
                self.assertEqual(len(self.calls), 12)
                self.assertTrue(all(actual == sample_command for _, actual in self.calls))

    def test_invalid_package_name_refused_by_common_candidate_commands(self):
        for bad_pkg in ("-exec=evil", "example.com/..."):
            with self.subTest(pkg=bad_pkg):
                with self.assertRaisesRegex(RUN.RunError, "invalid benchmark package"):
                    RUN.common_candidate_commands(SAMPLE_COMMAND, {(bad_pkg, "BenchmarkExample"): Counter({4: 1})})

    def test_gomaxprocs_one_and_cpu_suffix_boundaries(self):
        # F1: -cpu=1 deleting BenchmarkCheck/v-1 and replacing with BenchmarkCheck/v must fail closed.
        cpu1_cmd = [*COMMAND[:-1], "-cpu=1", COMMAND[-1]]
        base_v1 = samples("BenchmarkCheck/v-1")
        cand_v = samples("BenchmarkCheck/v")
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            self.out, self.calls = Path(directory), []
            with patch.object(RUN.subprocess, "run", side_effect=lambda cmd, *, cwd, stdout, **kw: stdout.write(
                base_v1 if cwd == self.base else cand_v)):
                with self.assertRaisesRegex(RUN.RunError, "missing baseline benchmark.*BenchmarkCheck/v-1"):
                    self.capture(cpu1_cmd)

        # F1: -cpu=1,2 with BenchmarkHyphenNumber/pinned-64 parses procs=1 and procs=2 without phantom pinned key.
        sample_file = self.root / "cpu12.txt"
        sample_file.write_text(samples("BenchmarkHyphenNumber/pinned-64") + samples("BenchmarkHyphenNumber/pinned-64-2"))
        meta = RUN.output_metadata(sample_file, cpu_list=[1, 2])
        self.assertEqual(
            meta["counts"],
            {("github.com/luckyPipewrench/pipelock/internal/scanner", "BenchmarkHyphenNumber/pinned-64"): Counter({1: 1, 2: 1})},
        )

        # F1: GOMAXPROCS=1 without -cpu= keeps BenchmarkHyphenNumber/pinned-64 intact and narrows round 2 to it.
        pinned = samples("BenchmarkHyphenNumber/pinned-64")
        added = samples("BenchmarkCandidateOnly")
        pinned_cmd = narrowed_command("scanner", r"^BenchmarkHyphenNumber$/^pinned\-64$")
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            self.out, self.calls = Path(directory), []

            def measurement(command, *, cwd, stdout, **kwargs):
                self.calls.append((cwd, command))
                if command == SAMPLE_COMMAND:
                    stdout.write(pinned + (added if cwd == self.cur else ""))
                else:
                    self.assertEqual(command, pinned_cmd)
                    stdout.write(pinned)

            with patch.dict(os.environ, {"GOMAXPROCS": "1"}), patch.object(RUN.subprocess, "run", side_effect=measurement):
                self.capture()
            self.assertIn((self.cur, pinned_cmd), self.calls)

            # Leading-zero GOMAXPROCS=01 is accepted by Go as 1 CPU.
            with patch.dict(os.environ, {"GOMAXPROCS": "01"}):
                self.assertEqual(RUN._command_cpu_list(SAMPLE_COMMAND), [1])

            # Inherited GOFLAGS -skip disables narrowing so user exclusions stay intact.
            self.assertEqual(
                RUN.common_candidate_commands(
                    SAMPLE_COMMAND,
                    {("github.com/luckyPipewrench/pipelock/internal/scanner", "BenchmarkKeep"): Counter({4: 1})},
                    goflags="-skip=^BenchmarkKeep$/^hidden$",
                ),
                [SAMPLE_COMMAND],
            )

    def test_narrowed_bench_pattern_allows_omitted_baseline_benchmark(self):
        targeted = [arg.replace("-bench=.", "-bench=BenchmarkScan") for arg in COMMAND]
        base_out = samples("BenchmarkScanKeep-4") + samples("BenchmarkScanOld-4")
        cand_out = samples("BenchmarkScanKeep-4")
        with patch.object(RUN.subprocess, "run", side_effect=lambda cmd, *, cwd, stdout, **kw: stdout.write(
            base_out if cwd == self.base else cand_out)):
            self.capture(targeted)
        self.assertEqual((self.out / "current.txt").read_text().count("BenchmarkScanKeep-4"), 6)

    def test_missing_baseline_benchmark_stops_in_the_round_it_is_missing(self):
        for round_number in (1, 2):
            with self.subTest(round_number=round_number), tempfile.TemporaryDirectory(dir=self.root) as directory:
                self.out, self.calls = Path(directory), []

                def measurement(command, *, cwd, stdout, **kwargs):
                    self.calls.append((cwd, command))
                    side_round = sum(path == cwd for path, _ in self.calls)
                    stdout.write(samples())
                    if cwd == self.base or side_round != round_number:
                        stdout.write(samples("BenchmarkRequired-4"))

                with patch.object(RUN.subprocess, "run", side_effect=measurement):
                    with self.assertRaisesRegex(RUN.RunError, "missing baseline benchmark.*BenchmarkRequired"):
                        self.capture()
                self.assertEqual(len(self.calls), 2 * round_number)
                self.assertFalse((self.out / "baseline.txt").exists())

    def test_baseline_benchmark_cannot_disappear_from_both_sides(self):
        def measurement(command, *, cwd, stdout, **kwargs):
            self.calls.append((cwd, command))
            stdout.write(samples())
            if len(self.calls) <= 2:
                stdout.write(samples("BenchmarkFirstRoundOnly-4"))

        with patch.object(RUN.subprocess, "run", side_effect=measurement):
            with self.assertRaisesRegex(RUN.RunError, "baseline benchmark set or GOMAXPROCS changed in round 2"):
                self.capture()
        self.assertEqual(len(self.calls), 4)

    def test_narrowed_candidate_rejects_extra_samples(self):
        self.raw_candidate += samples("BenchmarkCandidateOnly-4")
        with self.assertRaisesRegex(RUN.RunError, "unexpected benchmark.*BenchmarkCandidateOnly"):
            self.capture()
        self.assertEqual(len(self.calls), 4)

    def test_invalid_count_is_refused_before_measurement(self):
        for value in ("0", "-1", "1.5", "invalid", " 2", str(2**100)):
            command = [f"-count={value}" if arg.startswith("-count=") else arg for arg in COMMAND]
            with self.subTest(value=value), self.assertRaisesRegex(RUN.RunError, "positive Go integer"):
                self.capture(command)
        for command in ([arg for arg in COMMAND if not arg.startswith("-count=")], [*COMMAND, "-count=2"]):
            with self.subTest(command=command), self.assertRaisesRegex(RUN.RunError, "one -count"):
                self.capture(command)
        self.assertEqual(self.calls, [])
        self.assertFalse((self.out / "inputs.json").exists())

    def test_each_round_is_validated_before_running_the_next(self):
        original = self.measurement
        def changed(command, **kwargs):
            if kwargs["cwd"] == self.cur and any(path == self.cur for path, _ in self.calls):
                self.raw_candidate = samples("BenchmarkExample-8")
            return original(command, **kwargs)
        with patch.object(RUN.subprocess, "run", side_effect=changed), self.assertRaisesRegex(RUN.RunError, "GOMAXPROCS"):
            self.capture()
        self.assertEqual(len(self.calls), 4)
        self.assertTrue((self.out / "candidate-2.txt").exists())
        self.assertFalse((self.out / "baseline.txt").exists())

    def test_preexisting_sample_is_not_overwritten(self):
        sentinel = self.root / "sentinel"
        sentinel.write_text("keep")
        for name in ("baseline-1.txt", "baseline-1.stderr", "execution.jsonl"):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.root) as directory:
                self.out = Path(directory)
                (self.out / name).symlink_to(sentinel)
                with self.assertRaises(FileExistsError):
                    self.capture()
                self.assertEqual(sentinel.read_text(), "keep")
        self.assertEqual(self.calls, [])

    def test_same_source_refused_before_measurement(self):
        self.sources[self.cur] = self.sources[self.base]
        with self.assertRaisesRegex(RUN.RunError, "distinct source"):
            self.capture()
        self.assertEqual(self.calls, [])

    def test_mismatched_inputs_stop_before_measurement(self):
        def changed(path, source, command):
            data = inputs(source)
            if path == self.cur:
                data["go"] = "go version go1.26.0 linux/amd64"
            return data
        with patch.object(RUN, "run_inputs", side_effect=changed), self.assertRaisesRegex(RUN.RunError, "mismatch: go"):
            self.capture()
        self.assertEqual(self.calls, [])

    def test_failed_measurement_stops_pair_and_validation(self):
        for failed in (self.base, self.cur):
            with self.subTest(failed=failed), tempfile.TemporaryDirectory(dir=self.root) as directory:
                self.out = Path(directory)
                self.calls = []
                self.failure = failed
                with patch.object(RUN, "validate_outputs") as validate, self.assertRaises(subprocess.CalledProcessError):
                    self.capture()
                validate.assert_not_called()
                self.assertEqual(len(self.calls), 1 if failed == self.base else 2)

    def test_output_mismatch_is_not_an_accepted_pair(self):
        self.raw_candidate = samples("BenchmarkExample-8")
        with self.assertRaisesRegex(RUN.RunError, "GOMAXPROCS"):
            self.capture()

    def test_preexisting_capture_and_symlink_not_overwritten(self):
        sentinel = self.root / "sentinel"
        sentinel.write_text("keep")
        (self.out / "inputs.json").symlink_to(sentinel)
        with self.assertRaises(FileExistsError):
            self.capture()
        self.assertEqual(sentinel.read_text(), "keep")
        self.assertEqual(self.calls, [])

    def test_output_must_stay_outside_checkouts(self):
        inside = self.cur / "output"
        inside.mkdir()
        with self.assertRaisesRegex(RUN.RunError, "outside"):
            RUN.capture_pair(self.base, self.cur, inside, COMMAND)
        self.assertEqual(self.calls, [])

    def test_source_or_toolchain_change_is_refused(self):
        original = RUN.measure
        for key in ("source", "inputs"):
            with self.subTest(key=key), tempfile.TemporaryDirectory(dir=self.root) as directory:
                self.out = Path(directory)
                self.sources[self.cur] = "candidate-source"
                def measure(path, source, metadata, output, command, **kwargs):
                    original(path, source, metadata, output, command, **kwargs)
                    if key == "source":
                        self.sources[self.base] = "changed-source"
                self.sources[self.base] = "baseline-source"
                if key == "source":
                    with patch.object(RUN, "measure", side_effect=measure), self.assertRaisesRegex(RUN.RunError, "changed"):
                        self.capture()
                else:
                    real_inputs = inputs()
                    changed_inputs = inputs()
                    changed_inputs["go"] = "changed"
                    sequence = [real_inputs, inputs("candidate-source"), changed_inputs]
                    with patch.object(RUN, "run_inputs", side_effect=sequence), self.assertRaisesRegex(RUN.RunError, "inputs changed before"):
                        self.capture()

    def test_measure_rejects_changes_after_command(self):
        answers = ["baseline-source", "changed-source"]
        with patch.object(RUN, "checkout_state", side_effect=answers), self.assertRaisesRegex(RUN.RunError, "inputs changed while"):
            RUN.measure(self.base, "baseline-source", inputs(), self.out / "sample.txt", COMMAND)


class SymlinkPairTest(PairTest):
    """Exercise the pair fixture with the same aliasing as macOS /var."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="bench symlink ")
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name).resolve()
        real = root / "real"
        real.mkdir()
        link = root / "link"
        link.symlink_to(real, target_is_directory=True)
        with patch.object(tempfile, "tempdir", str(link)):
            super().setUp()


class ShellTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.base, self.cur = self.root / "base.txt", self.root / "current.txt"
        self.base.write_text(samples())
        self.cur.write_text(samples())
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("BENCH_")}
        self.env.update(TMPDIR=str(self.root), GOTMPDIR=str(self.root), GOCACHE=str(self.root))

    def shell(self, body, *args):
        return subprocess.run(["bash", "-c", 'source "$1"\n' + body, "synthetic-test", str(SCRIPT), *map(str, args)],
                              env=self.env, capture_output=True, text=True, timeout=10, check=False)

    def compare(self, base, cur, *, pattern=".", summary=""):
        self.base.write_text(base)
        self.cur.write_text(cur)
        self.env["BENCH_PATTERN"] = pattern
        return self.shell('compare_measurements "$2" "$3" "$4" "$5"', self.base, self.cur, self.root, summary)

    def test_existing_numeric_semantics(self):
        for before, after, status in ((100, 150, 0), (100, 151, 1), (0, 0, 0), (0, 1, 1)):
            with self.subTest(before=before, after=after):
                result = self.compare(samples(ns=before), samples(ns=after))
                self.assertEqual(result.returncode, status, result.stderr)
        result = self.compare(samples(ns=100) + samples(ns=200), samples(ns=160) + samples(ns=90))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_names_full_vs_narrowed_and_no_overlap(self):
        base = samples() + samples("BenchmarkRemoved-4")
        self.assertEqual(self.compare(base, samples()).returncode, 1)
        narrowed = self.compare(base, samples(), pattern="Example")
        self.assertEqual(narrowed.returncode, 0, narrowed.stderr)
        self.assertIn("not compared", narrowed.stderr)
        result = self.compare(samples(), samples("BenchmarkOther-4"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("no benchmark names overlap", result.stderr)

    def test_summary_failure_is_display_only(self):
        summary = self.root / "synthetic-summary"
        summary.write_text("#!/bin/sh\necho display-failure >&2\nexit 1\n")
        summary.chmod(0o700)
        result = self.compare(samples(), samples(), summary=str(summary))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("summary unavailable", result.stderr)
        result = self.compare(samples(), samples(ns=160), summary=str(summary))
        self.assertEqual(result.returncode, 1)
        self.assertIn("+60.00%", result.stderr)

    def test_unexpected_comparator_error_is_not_a_pass(self):
        result = self.shell('ROOT_DIR="$4"\ncompare_measurements "$2" "$3" "$4" ""', self.base, self.cur, self.root)
        self.assertEqual(result.returncode, 2)
        self.assertIn("failed unexpectedly", result.stderr)

    def test_missing_baseline_invalid_threshold_unknown_argument(self):
        for name, value, args, message in (("BENCH_BASELINE_DIR", "", [], "set BENCH_BASELINE_DIR"),
                                          ("BENCH_REGRESSION_THRESHOLD_PCT", "invalid", [], "non-negative"),
                                          ("BENCH_BASELINE_DIR", "", ["--unknown"], "unknown argument")):
            with self.subTest(name=name, args=args):
                self.env[name] = value
                result = self.shell('main "${@:2}"', *args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(message, result.stderr)
                self.env.pop(name)

    def test_main_stops_after_measurement_failure_without_scoring(self):
        self.env["BENCH_BASELINE_DIR"] = str(self.root / "baseline-source")
        historical = self.root / "historical.txt"
        historical.write_text("historical sentinel")
        self.env["BENCH_BASELINE"] = str(historical)
        result = self.shell('''
capture_measurements() { echo synthetic-capture-failure >&2; return 2; }
benchstat_path() { echo unexpected-summary >&2; }
compare_measurements() { echo unexpected-comparison >&2; }
status=0
main || status=$?
exit "$status"
''')
        self.assertEqual(result.returncode, 2)
        self.assertIn("synthetic-capture-failure", result.stderr)
        self.assertNotIn("unexpected", result.stderr)
        self.assertEqual(historical.read_text(), "historical sentinel")

    def test_explicit_historical_writer_stays_separate(self):
        result = self.shell('write_baseline() { echo explicit-writer; }\nmain --update-baseline')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "explicit-writer\n")

    def test_main_passes_allow_missing_baseline_only_when_narrowed(self):
        self.env["BENCH_BASELINE_DIR"] = str(self.root / "baseline-source")
        body = '''
capture_measurements() { printf '%s\\n' "$*"; return 0; }
benchstat_path() { return 1; }
compare_measurements() { return 0; }
main
'''
        default_res = self.shell(body)
        self.assertEqual(default_res.returncode, 0, default_res.stderr)
        self.assertNotIn("--allow-missing-baseline", default_res.stdout)

        self.env["BENCH_PACKAGES"] = "./internal/scanner/"
        pkg_res = self.shell(body)
        self.assertEqual(pkg_res.returncode, 0, pkg_res.stderr)
        self.assertIn("--allow-missing-baseline", pkg_res.stdout)
        self.env.pop("BENCH_PACKAGES")

        self.env["BENCH_PATTERN"] = "BenchmarkExample"
        pat_res = self.shell(body)
        self.assertEqual(pat_res.returncode, 0, pat_res.stderr)
        self.assertIn("--allow-missing-baseline", pat_res.stdout)


class CLITest(unittest.TestCase):
    def test_helper_errors_return_configuration_status(self):
        args = ["bench_run.py", "--baseline", "/baseline", "--candidate", "/candidate", "--output", "/output", "--", *COMMAND]
        for error in (RUN.RunError("incompatible"), FileNotFoundError("missing"), subprocess.CalledProcessError(9, COMMAND), json.JSONDecodeError("invalid", "", 0)):
            with self.subTest(error=error), patch.object(RUN.sys, "argv", args), patch.object(RUN, "capture_pair", side_effect=error), contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(RUN.main(), 2)
                self.assertIn("measurement refused", stderr.getvalue())
        with patch.object(RUN.sys, "argv", args), patch.object(RUN, "capture_pair"):
            self.assertEqual(RUN.main(), 0)
        with patch.object(RUN.sys, "argv", [*args[:-len(COMMAND)], "other-command"]), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            RUN.main()
        self.assertEqual(error.exception.code, 2)


class RealGoProducerTest(unittest.TestCase):
    def setUp(self):
        env_patch = patch.dict(os.environ, {
            "BENCH_FULL_CANDIDATE_ROUNDS": "0",
            "GOFLAGS": "",
            "GOMAXPROCS": "4",
        })
        env_patch.start()
        self.addCleanup(env_patch.stop)

    def _init_repo(self, path: Path, bench_code: str) -> None:
        path.mkdir()
        git_env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
        subprocess.run(["git", "init", "-q"], cwd=path, env=git_env, check=True)
        subprocess.run(["git", "config", "user.name", "Example"], cwd=path, env=git_env, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=path, env=git_env, check=True)
        (path / "go.mod").write_text("module example.com/benchprobe\n\ngo 1.24\n")
        (path / "p").mkdir()
        (path / "p/bench_test.go").write_text(bench_code)
        subprocess.run(["git", "add", "."], cwd=path, env=git_env, check=True)
        subprocess.run(
            ["git", "-c", "commit.gpgSign=false", "-c", f"core.hooksPath={os.devnull}", "commit", "-qm", "init"],
            cwd=path, env=git_env, check=True,
        )

    def test_real_go_test_narrowing_and_cpu1_hyphen_names(self):
        go_bin = shutil.which("go")
        if not go_bin:
            self.skipTest("go binary required for real producer benchmark test")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            base_repo, cand_repo, out_ok, out_cpu1, out_fail = (
                tmp_root / name for name in ("base", "cand", "out-ok", "out-cpu1", "out-fail")
            )
            for p in (out_ok, out_cpu1, out_fail):
                p.mkdir()

            base_code = (
                "package p\nimport \"testing\"\n"
                "func BenchmarkKeep(b *testing.B) {\n"
                "    b.Run(\"pinned-64\", func(b *testing.B) { for b.Loop() {} })\n"
                "}\n"
            )
            cand_code = (
                "package p\nimport \"testing\"\n"
                "func BenchmarkKeep(b *testing.B) {\n"
                "    b.Run(\"pinned-64\", func(b *testing.B) { for b.Loop() {} })\n"
                "}\n"
                "func BenchmarkCandOnly(b *testing.B) { for b.Loop() {} }\n"
            )
            self._init_repo(base_repo, base_code)
            self._init_repo(cand_repo, cand_code)
            cmd = ["go", "test", "-bench=.", "-benchmem", "-count=2", "-benchtime=1x", "-run=^$", "./p"]
            RUN.capture_pair(base_repo, cand_repo, out_ok, cmd)
            self.assertIn("BenchmarkCandOnly", (out_ok / "candidate-1.txt").read_text())
            self.assertNotIn("BenchmarkCandOnly", (out_ok / "candidate-2.txt").read_text())
            self.assertIn("BenchmarkKeep/pinned-64", (out_ok / "candidate-2.txt").read_text())

            # Real -cpu=1 with pinned-64 succeeds.
            cmd_cpu1 = ["go", "test", "-bench=.", "-benchmem", "-count=2", "-benchtime=1x", "-cpu=1", "-run=^$", "./p"]
            RUN.capture_pair(base_repo, cand_repo, out_cpu1, cmd_cpu1)
            self.assertIn("BenchmarkKeep/pinned-64", (out_cpu1 / "candidate-2.txt").read_text())

            # Real -cpu=1 with deleted v-1 replaced by v fails closed.
            base_v1 = tmp_root / "base-v1"
            cand_v = tmp_root / "cand-v"
            self._init_repo(base_v1, "package p\nimport \"testing\"\nfunc BenchmarkCheck(b *testing.B) { b.Run(\"v-1\", func(b *testing.B) { for b.Loop() {} }) }\n")
            self._init_repo(cand_v, "package p\nimport \"testing\"\nfunc BenchmarkCheck(b *testing.B) { b.Run(\"v\", func(b *testing.B) { for b.Loop() {} }) }\n")
            with self.assertRaisesRegex(RUN.RunError, "missing baseline benchmark.*BenchmarkCheck/v-1"):
                RUN.capture_pair(base_v1, cand_v, out_fail, cmd_cpu1)

    def test_real_go_edge_cases_slash_descendant_goflags_cpu_and_allow_missing(self):
        go_bin = shutil.which("go")
        if not go_bin:
            self.skipTest("go binary required for real producer benchmark test")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            cmd = ["go", "test", "-bench=.", "-benchmem", "-count=2", "-benchtime=1x", "-run=^$", "./p"]

            # 1. Candidate-only slash-named sub-benchmark under a baseline leaf is skipped in round 2.
            base_slash, cand_slash, out_slash = tmp_root / "base-slash", tmp_root / "cand-slash", tmp_root / "out-slash"
            out_slash.mkdir()
            self._init_repo(
                base_slash,
                "package p\nimport \"testing\"\n"
                "func BenchmarkX(b *testing.B) { b.Run(\"a\", func(b *testing.B) { for b.Loop() {} }) }\n",
            )
            self._init_repo(
                cand_slash,
                "package p\nimport \"testing\"\n"
                "func BenchmarkX(b *testing.B) {\n"
                "    b.Run(\"a\", func(b *testing.B) { for b.Loop() {} })\n"
                "    b.Run(\"a/extra\", func(b *testing.B) { for b.Loop() {} })\n"
                "}\n",
            )
            RUN.capture_pair(base_slash, cand_slash, out_slash, cmd)
            self.assertIn("BenchmarkX/a/extra", (out_slash / "candidate-1.txt").read_text())
            self.assertNotIn("BenchmarkX/a/extra", (out_slash / "candidate-2.txt").read_text())
            self.assertIn("BenchmarkX/a", (out_slash / "candidate-2.txt").read_text())

            # 2. Narrowed BENCH_PACKAGES run tolerates removed baseline benchmark when allow_missing_baseline=True.
            base_rem, cand_rem, out_rem = tmp_root / "base-rem", tmp_root / "cand-rem", tmp_root / "out-rem"
            out_rem.mkdir()
            self._init_repo(
                base_rem,
                "package p\nimport \"testing\"\n"
                "func BenchmarkKeep(b *testing.B) { for b.Loop() {} }\n"
                "func BenchmarkGone(b *testing.B) { for b.Loop() {} }\n",
            )
            self._init_repo(
                cand_rem,
                "package p\nimport \"testing\"\n"
                "func BenchmarkKeep(b *testing.B) { for b.Loop() {} }\n",
            )
            RUN.capture_pair(base_rem, cand_rem, out_rem, cmd, allow_missing_baseline=True)
            self.assertIn("BenchmarkKeep", (out_rem / "candidate-2.txt").read_text())
            self.assertNotIn("BenchmarkGone", (out_rem / "current.txt").read_text())

            # 3. GOFLAGS=-cpu=1 overrides GOMAXPROCS=4 so pinned-64 parses identically on both sides.
            base_gf, cand_gf, out_gf = tmp_root / "base-gf", tmp_root / "cand-gf", tmp_root / "out-gf"
            out_gf.mkdir()
            self._init_repo(
                base_gf,
                "package p\nimport \"testing\"\n"
                "func BenchmarkKeep(b *testing.B) { b.Run(\"pinned-64\", func(b *testing.B) { for b.Loop() {} }) }\n",
            )
            self._init_repo(
                cand_gf,
                "package p\nimport \"testing\"\n"
                "func BenchmarkKeep(b *testing.B) { b.Run(\"pinned-64\", func(b *testing.B) { for b.Loop() {} }) }\n"
                "func BenchmarkCandOnly(b *testing.B) { for b.Loop() {} }\n",
            )
            with patch.dict(os.environ, {"GOMAXPROCS": "4", "GOFLAGS": "-cpu=1"}):
                RUN.capture_pair(base_gf, cand_gf, out_gf, cmd)
            self.assertNotIn("BenchmarkCandOnly", (out_gf / "candidate-2.txt").read_text())
            self.assertIn("BenchmarkKeep/pinned-64", (out_gf / "candidate-2.txt").read_text())

            # 4. -cpu=1,2 with colliding names v and v-2 passes via exact deconvolution, and still rejects duplicates.
            base_c12, cand_c12, out_c12 = tmp_root / "base-c12", tmp_root / "cand-c12", tmp_root / "out-c12"
            out_c12.mkdir()
            c12_code = (
                "package p\nimport \"testing\"\n"
                "func BenchmarkCheck(b *testing.B) {\n"
                "    b.Run(\"v\", func(b *testing.B) { for b.Loop() {} })\n"
                "    b.Run(\"v-2\", func(b *testing.B) { for b.Loop() {} })\n"
                "}\n"
            )
            self._init_repo(base_c12, c12_code)
            self._init_repo(cand_c12, c12_code + "// distinct commit\n")
            cmd_c12 = ["go", "test", "-bench=.", "-benchmem", "-count=2", "-benchtime=1x", "-cpu=1,2", "-run=^$", "./p"]
            RUN.capture_pair(base_c12, cand_c12, out_c12, cmd_c12)
            self.assertEqual((out_c12 / "current.txt").read_text().count("BenchmarkCheck/v-2 "), 4)

            dup = tmp_root / "dup.txt"
            dup.write_text((out_c12 / "baseline-1.txt").read_text() + "BenchmarkCheck/v 1000 100 ns/op\n")
            with self.assertRaisesRegex(RUN.RunError, "sample count"):
                RUN.validate_outputs(
                    dup, out_c12 / "candidate-1.txt",
                    json.loads((out_c12 / "inputs.json").read_text())["baseline"],
                    count=1, cpu_list=[1, 2],
                )

            # Symmetric incomplete -cpu=1,2 output (CPU 2 missing ns/op on both sides) must fail closed.
            base_header = "\n".join(
                line for line in (out_c12 / "baseline-1.txt").read_text().splitlines()
                if not line.startswith("Benchmark")
            )
            only_cpu1 = base_header + "\nBenchmarkAlpha 1000 100 ns/op\n"
            inc_base, inc_cand = tmp_root / "inc-base.txt", tmp_root / "inc-cand.txt"
            inc_base.write_text(only_cpu1)
            inc_cand.write_text(only_cpu1)
            with self.assertRaisesRegex(RUN.RunError, "sample count"):
                RUN.validate_outputs(
                    inc_base, inc_cand,
                    json.loads((out_c12 / "inputs.json").read_text())["baseline"],
                    count=1, cpu_list=[1, 2],
                )

            # 5. Go flag aliases (-test.skip, --cpu=1, -test.cpu=1, -cpu=+1, -cpu=1,, interior quote).
            for gf in ("-test.cpu=1", "--cpu=1", "-cpu=+1", "-cpu=1,", "-tags=bench'probe -cpu=1"):
                self.assertEqual(RUN._command_cpu_list(cmd, gf), [1], gf)
            for skip_gf in ("-skip=^BenchmarkX$", "--skip=^BenchmarkX$", "-test.skip=^BenchmarkX$", "--test.skip=^BenchmarkX$"):
                self.assertEqual(
                    RUN.common_candidate_commands(cmd, {("./p", "BenchmarkX/a"): Counter({4: 1})}, goflags=skip_gf),
                    [cmd],
                    skip_gf,
                )


if __name__ == "__main__":
    unittest.main()
