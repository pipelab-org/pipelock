# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Contract tests for the repository-owned race-test invocation shape."""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

from scripts.ci_test_packages import TEST_SPLITS


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts" / "run-race-test.sh"
CI_RACE_PRODUCERS = (
    "test-oss-go126",
    "test-oss-go127",
    "test-enterprise-go126",
    "test-enterprise-go127",
)
LEGACY_CI_RACE_PRODUCERS = ("test-oss", "test-enterprise")
ATTEMPT_MARGIN_SECONDS = 300
SHELL_ASSIGNMENT = r"[A-Za-z_][A-Za-z0-9_]*=(?:[^\s\"']*|\"[^\"]*\"|'[^']*')"
COMMAND_PREFIX = rf"(?:env\s+)?(?:{SHELL_ASSIGNMENT}\s+)*"
RUNNER_COMMAND = re.compile(
    rf"^{COMMAND_PREFIX}(?:bash\s+)?scripts/run-race-test\.sh(?:\s|$)"
)
DIRECT_RACE_COMMAND = re.compile(
    rf"(?:^|[;&|]\s*){COMMAND_PREFIX}go test\b.*(?:^|\s)-race(?:\s|$)"
)


def printed_command(*args: str) -> str:
    result = subprocess.run(
        ["bash", str(RUNNER), *args, "--print-command"],
        cwd=ROOT,
        check=True,
        text=True,
        capture_output=True,
    )
    return result.stdout.strip()


def job_block(workflow: str, name: str) -> str:
    marker = f"  {name}:\n"
    start = workflow.index(marker)
    next_job = re.search(r"(?m)^  [A-Za-z0-9_-]+:\n", workflow[start + len(marker) :])
    end = len(workflow) if next_job is None else start + len(marker) + next_job.start()
    return workflow[start:end]


def race_workflow() -> str:
    """Include the invoked shard body in each job for command and deadline mutations."""
    ci = (ROOT / ".github/workflows/ci.yaml").read_text(encoding="utf-8")
    body = (ROOT / "scripts/ci_race_shard.sh").read_text(encoding="utf-8")
    for variant in ("oss", "enterprise"):
        job = job_block(ci, f"test-{variant}-go126")
        call = f'setsid --wait bash scripts/ci_race_shard.sh --variant {variant} --shard "$shard"'
        if 'for shard in "$SHARD" "$PARTNER"; do' not in job or not any(
            line.strip().startswith(call) for line in job.splitlines()
        ):
            raise ValueError(f"missing paired race invocation for {variant}")
        ci = ci.replace(job, job + body + "\n", 1)
    return ci


def race_execution_counts(block: str) -> tuple[int, int]:
    runner_count = 0
    direct_count = 0
    for line in block.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if RUNNER_COMMAND.search(stripped):
            runner_count += 1
        if DIRECT_RACE_COMMAND.search(stripped):
            direct_count += 1
    return runner_count, direct_count


def make_target_block(makefile: str, name: str) -> str:
    marker = f"{name}:"
    start = makefile.index(marker)
    next_target = re.search(
        r"(?m)^[A-Za-z0-9_.%/-]+(?:\s[^:]*)?:",
        makefile[start + len(marker) :],
    )
    end = len(makefile) if next_target is None else start + len(marker) + next_target.start()
    return makefile[start:end]


def workflow_step_block(workflow: str, name: str) -> str:
    marker = f"      - name: {name}\n"
    start = workflow.index(marker)
    next_step = workflow.find("\n      - ", start + len(marker))
    return workflow[start:] if next_step == -1 else workflow[start:next_step]


def ci_race_shape_errors(ci: str) -> list[str]:
    """Return CI race-shape contract breaks so synthetic drift can fail closed."""
    errors = []
    delegated: list[str] = []
    inline: list[str] = []
    drifted: list[str] = []
    mixed: list[str] = []
    split_topology = any(f"  {name}:\n" in ci for name in CI_RACE_PRODUCERS)
    producer_names = CI_RACE_PRODUCERS if split_topology else LEGACY_CI_RACE_PRODUCERS
    for name in producer_names:
        try:
            job = job_block(ci, name)
        except ValueError:
            errors.append(f"missing {name}")
            continue
        runner_count, direct_count = race_execution_counts(job)
        if runner_count and direct_count:
            mixed.append(name)
            continue
        if runner_count:
            delegated.append(name)
            continue
        if (
            direct_count
            and '-p="$package_parallelism" -parallel=2' in job
            and "-timeout=25m -count=1" in job
            and (
                'ci_test_packages.py ${planner_tags[@]+"${planner_tags[@]}"} --shard "$shard" --selector'
                if name.endswith("go126")
                else 'ci_test_packages.py --shard "$TEST_SHARD" --selector'
            ) in job
            and '${selector_args[@]+"${selector_args[@]}"}' in job
        ):
            inline.append(name)
        else:
            drifted.append(name)
    if mixed:
        errors.append(f"CI race jobs mixed runner delegation with direct race execution: {mixed}")
    if drifted:
        errors.append(f"CI race jobs drifted from shared shape: {drifted}")
    if delegated and inline:
        errors.append("CI race jobs mixed runner delegation with inline shape")
    if not delegated and not inline and not drifted:
        errors.append("CI race producers were not found")
    return errors


def ci_retry_budget_errors(ci: str) -> list[str]:
    """Budget complete command attempts, independent of package execution waves."""
    errors = []
    for name in CI_RACE_PRODUCERS:
        job = job_block(ci, name)
        job_timeout = re.search(r"(?m)^    timeout-minutes: (\d+)\s*$", job)
        test_timeout = re.search(r"-timeout=(\d+)m\b", job)
        if job_timeout is None or test_timeout is None:
            errors.append(f"{name}: missing explicit job or test deadline")
            continue
        retry_command = re.search(r"(?m)^\s*bash scripts/ci-test-with-retry\.sh\b[^\n]*$", job)
        if retry_command is None:
            errors.append(f"{name}: missing bounded retry runner")
            continue
        attempt_timeout = re.search(
            r"--attempt-timeout-seconds ([1-9][0-9]*) --(?:\s*\\)?\s*$",
            retry_command[0],
        )
        if attempt_timeout is None:
            errors.append(f"{name}: missing whole-command attempt deadline")
            continue
        seconds = int(attempt_timeout[1])
        # Only go test's own timeout panic names the test that hung. Compile
        # time and package waves run before a test binary's timer starts, so a
        # one-minute margin let the attempt deadline win and the shard died
        # silently; five minutes keeps go test's panic first.
        if seconds - int(test_timeout[1]) * 60 < ATTEMPT_MARGIN_SECONDS:
            errors.append(
                f"{name}: attempt deadline must exceed the package timeout by "
                f"{ATTEMPT_MARGIN_SECONDS} seconds so go test names a hung test"
            )
        # Capture allows the command's ten-second KILL grace, plus ten seconds
        # to stop a stuck reader. Both readers run concurrently. The existing
        # buffer covers group cleanup, setup and upload; round up to minutes.
        minimum = (2 * (seconds + 20) + 59) // 60 + 5
        if int(job_timeout[1]) < minimum:
            errors.append(f"{name}: job budget must be at least {minimum} minutes")
    return errors


class TestRaceTestShape(unittest.TestCase):
    def test_ci_job_budget_covers_the_timeout_retry(self) -> None:
        ci = race_workflow()
        self.assertEqual(ci_retry_budget_errors(ci), [])

    def test_shortening_one_retry_budget_is_detected(self) -> None:
        ci = race_workflow()
        name = "test-enterprise-go126"
        original = job_block(ci, name)
        shortened, count = re.subn(
            r"(?m)^    timeout-minutes: \d+$",
            "    timeout-minutes: 20",
            original,
        )
        self.assertEqual(count, 1)
        drifted = ci.replace(original, shortened, 1)
        self.assertIn(
            f"{name}: job budget must be at least 68 minutes",
            ci_retry_budget_errors(drifted),
        )

    def test_package_timeout_cannot_substitute_for_an_attempt_deadline(self) -> None:
        ci = race_workflow()
        name = "test-enterprise-go126"
        original = job_block(ci, name)
        unbounded, count = re.subn(r" --attempt-timeout-seconds [0-9]+", "", original)
        self.assertEqual(count, 1)
        drifted = ci.replace(original, unbounded, 1)
        self.assertIn(
            f"{name}: missing whole-command attempt deadline",
            ci_retry_budget_errors(drifted),
        )

    def test_package_timeout_too_close_to_attempt_deadline_is_detected(self) -> None:
        ci = race_workflow()
        name = "test-oss-go126"
        original = job_block(ci, name)
        # A package timeout one minute inside the attempt deadline, the shape
        # that once let the attempt deadline win before go test named the hang.
        crowded, count = re.subn(r"-timeout=25m\b", "-timeout=30m", original)
        self.assertEqual(count, 1)
        self.assertIn(
            f"{name}: attempt deadline must exceed the package timeout by 300 seconds so go test names a hung test",
            ci_retry_budget_errors(ci.replace(original, crowded, 1)),
        )

    def test_attempt_deadline_changes_recompute_the_job_budget(self) -> None:
        ci = race_workflow()
        name = "test-oss-go127"
        original = job_block(ci, name)
        longer, count = re.subn(r"--attempt-timeout-seconds [0-9]+", "--attempt-timeout-seconds 2400", original)
        self.assertEqual(count, 1)
        self.assertIn(
            f"{name}: job budget must be at least 86 minutes",
            ci_retry_budget_errors(ci.replace(original, longer, 1)),
        )

    def test_oss_proxy_shape_limits_package_fanout(self) -> None:
        from scripts.ci_test_packages import selector_args, shard_selector

        saw_dual = False
        for index in range(TEST_SPLITS["proxy"]):
            shard = f"proxy-{index}"
            flags = [arg.partition("=")[0] + "=" for arg in selector_args(shard_selector(shard))]
            if len(flags) == 2:
                saw_dual = True
            with self.subTest(shard=shard):
                command = printed_command("--shard", shard)

                self.assertIn("go test -race -p=1 -parallel=2 -count=1 -timeout=20m", command)
                self.assertIn("github.com/luckyPipewrench/pipelock/internal/proxy", command)
                for flag in flags:
                    self.assertIn(flag, command)
                # Multi-flag selectors must be separate argv tokens, not one
                # newline-joined flag string.
                self.assertNotIn("\\n", command)
        self.assertTrue(saw_dual, "expected at least one banded proxy shard with both -run= and -skip=")

    def test_unsplit_shard_has_no_test_selector(self) -> None:
        command = printed_command("--shard", "rest-0")

        self.assertNotIn("-run", command)
        self.assertNotIn("-skip", command)

    def test_run_pattern_cannot_override_a_sub_shard_selector(self) -> None:
        result = subprocess.run(
            ["bash", str(RUNNER), "--shard", "scanner-1", "--run", "TestX", "--print-command"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )

        self.assertEqual(result.returncode, 2)
        self.assertIn("already selects its tests", result.stderr)

    def test_enterprise_rest_shape_uses_common_limits(self) -> None:
        command = printed_command("--shard", "rest-0", "--tags", "enterprise")

        self.assertIn("go test -race -p=2 -parallel=2 -count=1 -timeout=20m", command)
        self.assertIn("-tags enterprise", command)

    def test_named_package_selection_cannot_bypass_common_limits(self) -> None:
        command = printed_command("--packages", "./internal/config ./internal/mcp")

        self.assertIn("go test -race -p=2 -parallel=2 -count=1 -timeout=20m", command)
        self.assertIn("./internal/config ./internal/mcp", command)

    def test_local_and_release_targets_delegate_to_the_runner(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        release = (ROOT / ".github/workflows/release-tests.yaml").read_text(encoding="utf-8")

        test_target = make_target_block(makefile, "test")
        self.assertEqual(test_target.count("$(MAKE) --no-print-directory test-sharded"), 1)
        for target in (
            "test-runtime-critical",
            "test-shard-%",
            "test-shard-enterprise-%",
            "test-sharded",
            "test-sharded-enterprise",
        ):
            with self.subTest(target=target):
                self.assertEqual(
                    race_execution_counts(make_target_block(makefile, target)),
                    (1, 0),
                )
        self.assertEqual(
            race_execution_counts(workflow_step_block(release, "Run tests")),
            (1, 0),
        )

    def test_ci_keeps_the_same_race_shape_until_it_delegates_to_the_runner(self) -> None:
        ci = race_workflow()
        self.assertEqual(ci_race_shape_errors(ci), [])

    def test_workflow_selector_argv(self) -> None:
        expansion = '${selector_args[@]+"${selector_args[@]}"}'
        for path, expected in ((".github/workflows/ci.yaml", [2, 1, 1]),
                               (".github/workflows/ci-flake-hunter.yaml", [1]),
                               ("scripts/ci_race_shard.sh", [1])):
            source = (ROOT / path).read_text(encoding="utf-8")
            blocks = source.split('test_selector="$(python3 scripts/ci_test_packages.py ')[1:]
            self.assertEqual(len(blocks), len(expected), path)
            for block, calls in zip(blocks, expected):
                planner, body = block.split("\n", 1)
                self.assertRegex(planner, r'--selector\)" \|\| (?:exit|finish) \$\?')
                splitter = re.search(r"(?ms)^\s*selector_args=\(\).*?^\s*fi$", body)
                self.assertIsNotNone(splitter, path)
                commands = body.replace("\\\n", " ").splitlines()
                self.assertEqual(sum("go test " in line and expansion in line
                                     and not line.lstrip().startswith("#") for line in commands), calls, path)
                for flags in ([], ["-skip=^TestZ$"], ["-run=^Test[A-E]", r"-skip=^(?:TestA|TestB\w*)$"]):
                    with self.subTest(path=path, planner=planner, flags=flags):
                        script = ('test_selector="$1"\n' + splitter.group() +
                                  '\nfor arg in ' + expansion + '; do echo "$arg"; done')
                        result = subprocess.run(["bash", "-uc", script, "test", "\n".join(flags)],
                                                check=True, capture_output=True, text=True)
                        self.assertEqual(result.stdout.splitlines(), flags)

    def test_dropping_the_shard_selector_fails_the_contract(self) -> None:
        # Sub-shard package lists are identical. Without the selector each
        # sub-shard runs the whole tree, so the split silently doubles work
        # and the release partition check still passes: it builds its own
        # selectors and never reads this command line.
        ci = race_workflow()
        first_producer = "test-oss-go126" if "  test-oss-go126:\n" in ci else "test-oss"
        original_job = job_block(ci, first_producer)
        dropped = original_job.replace('${selector_args[@]+"${selector_args[@]}"}', "")
        self.assertNotEqual(dropped, original_job)
        drifted = ci.replace(original_job, dropped, 1)
        self.assertIn(
            f"CI race jobs drifted from shared shape: ['{first_producer}']",
            ci_race_shape_errors(drifted),
        )

    def test_one_drifted_ci_race_job_fails_the_contract(self) -> None:
        ci = race_workflow()
        first_producer = "test-oss-go126" if "  test-oss-go126:\n" in ci else "test-oss"
        original_job = job_block(ci, first_producer)
        original_shape = 'go test ${tags[@]+"${tags[@]}"} -race -p="$package_parallelism" -parallel=2'
        self.assertEqual(original_job.count(original_shape), 1)
        drifted_job = original_job.replace(
            original_shape,
            "go test -race -p=8 -parallel=8",
            1,
        )
        drifted = ci.replace(original_job, drifted_job, 1)
        self.assertIn(
            f"CI race jobs drifted from shared shape: ['{first_producer}']",
            ci_race_shape_errors(drifted),
        )

    def test_comment_mention_of_the_runner_does_not_disable_the_shape_contract(self) -> None:
        ci = race_workflow()
        commented = "  # later: scripts/run-race-test.sh\n" + ci.replace(
            '-p="$package_parallelism" -parallel=2',
            "-p=8 -parallel=8",
        )
        errors = ci_race_shape_errors(commented)
        self.assertTrue(any("drifted from shared shape" in error for error in errors), errors)

    def test_non_command_runner_mention_does_not_disable_the_shape_contract(self) -> None:
        ci = race_workflow()
        mentioned = ci.replace(
            '          for shard in "$SHARD" "$PARTNER"; do',
            '          echo "scripts/run-race-test.sh is the preferred path"\n          for shard in "$SHARD" "$PARTNER"; do',
            1,
        ).replace('-p="$package_parallelism" -parallel=2', "-p=8 -parallel=8")
        errors = ci_race_shape_errors(mentioned)
        self.assertTrue(any("drifted from shared shape" in error for error in errors), errors)

    def test_partial_runner_delegation_fails_the_contract(self) -> None:
        ci = race_workflow()
        first_producer = "test-oss-go126" if "  test-oss-go126:\n" in ci else "test-oss"
        for prefix in ("", 'GOFLAGS="" ', "env GOFLAGS=-mod=readonly "):
            with self.subTest(prefix=prefix):
                mixed = ci.replace(
                    '          for shard in "$SHARD" "$PARTNER"; do',
                    '          scripts/run-race-test.sh --shard proxy\n          for shard in "$SHARD" "$PARTNER"; do',
                    1,
                ).replace('go test ${tags[@]+"${tags[@]}"} -race', prefix + 'go test ${tags[@]+"${tags[@]}"} -race', 1)
                self.assertIn(
                    f"CI race jobs mixed runner delegation with direct race execution: ['{first_producer}']",
                    ci_race_shape_errors(mixed),
                )

    def test_assignment_prefixed_commands_count_as_executable(self) -> None:
        block = """GOFLAGS="" scripts/run-race-test.sh --shard proxy
env CGO_ENABLED=1 go test -race ./internal/proxy
"""
        self.assertEqual(race_execution_counts(block), (1, 1))

    def test_invalid_selection_fails_before_running_go(self) -> None:
        result = subprocess.run(
            ["bash", str(RUNNER), "--shard", "mcp-0", "--packages", "./internal/mcp"],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )

        self.assertEqual(result.returncode, 2)
        self.assertIn("exactly one", result.stderr)

    def test_release_check_does_not_repeat_packages_covered_by_test(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        release_check = next(
            line for line in makefile.splitlines() if line.startswith("release-check:")
        )

        self.assertEqual(
            release_check,
            "release-check: test lint release-audit runtime-policy-audit",
        )
        self.assertIn("test-replay-harness:", makefile)
        self.assertIn("test-runtime-critical:", makefile)

    def test_ordinary_coverage_is_not_a_second_race_suite(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        coverage_target = makefile.split("test-cover:", 1)[1].split("\n\n", 1)[0]

        self.assertIn("go test -count=1 -coverprofile=coverage.out ./...", coverage_target)
        self.assertNotIn("-race", coverage_target)


if __name__ == "__main__":
    unittest.main()
