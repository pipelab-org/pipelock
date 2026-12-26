#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Print a compact package timing summary from `go test -json` output."""

from __future__ import annotations

import argparse
import collections
import json
import math
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, field


FAILED_OUTPUT_LIMIT = 80


def escape_terminal_text(value: str) -> str:
    return "".join(
        character if character.isprintable() else f"\\u{ord(character):04x}"
        for character in value
    )


def normalize_elapsed(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    try:
        elapsed = float(value)
    except OverflowError:
        return 0.0
    return elapsed if math.isfinite(elapsed) and elapsed > 0 else 0.0


@dataclass
class _ActionResult:
    action: str = ""
    elapsed: float = 0.0
    output: collections.deque[str] = field(
        default_factory=lambda: collections.deque(maxlen=FAILED_OUTPUT_LIMIT)
    )


@dataclass
class PackageResult(_ActionResult):
    tests: dict[str, "TestResult"] = field(default_factory=dict)


@dataclass
class TestResult(_ActionResult):
    max_elapsed: float = 0.0
    has_completed: bool = False
    paused: bool = False


def parse_events(
    lines: Iterable[str], *, output_limit: int = FAILED_OUTPUT_LIMIT
) -> dict[str, PackageResult]:
    results: dict[str, PackageResult] = {}

    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue

        package = event.get("Package")
        if not isinstance(package, str) or package == "":
            continue

        result = results.setdefault(
            package, PackageResult(output=collections.deque(maxlen=output_limit))
        )
        action = event.get("Action")
        test = event.get("Test")
        test_result = None
        if isinstance(test, str) and test != "":
            test_result = result.tests.setdefault(
                test, TestResult(output=collections.deque(maxlen=output_limit))
            )

        if action == "output":
            output = event.get("Output")
            if isinstance(output, str):
                output_line = output.rstrip("\n")
                if test_result is not None:
                    test_result.output.append(output_line)
                else:
                    result.output.append(output_line)
            continue

        if action == "run" and test_result is not None:
            test_result.action = action
            test_result.paused = False
            continue
        if action in {"pause", "cont"} and test_result is not None:
            test_result.paused = action == "pause"
            continue

        if action in {"pass", "fail", "skip"}:
            elapsed = normalize_elapsed(event.get("Elapsed", 0.0))
            if test_result is not None:
                test_result.action = action
                test_result.elapsed = elapsed
                test_result.paused = False
                test_result.has_completed = True
                test_result.max_elapsed = max(test_result.max_elapsed, elapsed)
                continue

            result.action = action
            result.elapsed = elapsed

    return results


def retained_elapsed(test_result: TestResult) -> float:
    return max(test_result.elapsed, test_result.max_elapsed)


def format_duration(seconds: float) -> str:
    if seconds >= 60:
        minutes, remainder = divmod(seconds, 60)
        return f"{int(minutes)}m{remainder:04.1f}s"
    return f"{seconds:.1f}s"


def print_summary(
    results: dict[str, PackageResult],
    *,
    label: str,
    top: int,
    top_tests: int = 25,
    out: object | None = None,
) -> None:
    if out is None:
        out = sys.stdout
    packages = [
        (package, result)
        for package, result in results.items()
        if result.action in {"pass", "fail", "skip"}
    ]
    packages.sort(key=lambda item: item[1].elapsed, reverse=True)

    total = sum(result.elapsed for _, result in packages)
    print(f"Go test package timing ({escape_terminal_text(label)})", file=out)
    print(f"packages: {len(packages)}; summed package time: {format_duration(total)}", file=out)
    print(f"slowest {min(top, len(packages))} packages:", file=out)
    for package, result in packages[:top]:
        print(
            f"  {format_duration(result.elapsed):>8}  {result.action:<4}  "
            f"{escape_terminal_text(package)}",
            file=out,
        )

    tests = [
        (package, test, test_result)
        for package, result in packages
        for test, test_result in result.tests.items()
        if test_result.has_completed or test_result.action in {"pass", "fail", "skip"}
    ]
    tests.sort(key=lambda item: retained_elapsed(item[2]), reverse=True)
    if tests:
        print(f"slowest {min(top_tests, len(tests))} tests:", file=out)
        print(
            "  elapsed values can overlap for parallel tests; they are wall-clock "
            "attribution, not exclusive CPU time",
            file=out,
        )
        for package, test, test_result in tests[:top_tests]:
            print(
                f"  {format_duration(retained_elapsed(test_result)):>8}  "
                f"{test_result.action:<4}  {escape_terminal_text(package)} "
                f"{escape_terminal_text(test)}",
                file=out,
            )

    failures = [(package, result) for package, result in packages if result.action == "fail"]
    if not failures:
        return

    all_failed_tests = [
        (package, test, test_result)
        for package, result in failures
        for test, test_result in sorted(result.tests.items())
        if test_result.action == "fail"
    ]
    if all_failed_tests:
        print("failed tests:", file=out)
        for package, test, test_result in all_failed_tests:
            print(
                f"--- {escape_terminal_text(package)} {escape_terminal_text(test)} "
                f"({format_duration(test_result.elapsed)}) ---",
                file=out,
            )
            for line in test_result.output:
                print(escape_terminal_text(line), file=out)

    interrupted_tests = [
        (package, test, test_result)
        for package, result in failures
        for test, test_result in sorted(result.tests.items())
        if test_result.action == "run" and test_result.output
    ]
    if interrupted_tests:
        print("interrupted test output:", file=out)
        for package, test, test_result in interrupted_tests:
            print(
                f"--- {escape_terminal_text(package)} {escape_terminal_text(test)} ---",
                file=out,
            )
            for line in test_result.output:
                print(escape_terminal_text(line), file=out)

    package_output_failures = [
        (package, result) for package, result in failures if result.output
    ]
    if package_output_failures:
        print("failed package output tails:", file=out)
        for package, result in package_output_failures:
            print(f"--- {escape_terminal_text(package)} ---", file=out)
            for line in result.output:
                print(escape_terminal_text(line), file=out)


def print_full_failed_output(lines: Iterable[str], results: dict[str, PackageResult]) -> None:
    """Replay failed diagnostics from disk without retaining output in memory."""
    previous = None
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            # Go and its toolchain may write text around the JSON stream. Keep
            # that evidence too; silently dropping it hides formatter failures.
            print("unparsed diagnostic: " + escape_terminal_text(line.rstrip("\n")))
            continue
        if not isinstance(event, dict):
            continue
        package = event.get("Package")
        if not isinstance(package, str):
            continue
        result = results.get(package)
        output = event.get("Output")
        if result is None or result.action != "fail" or not isinstance(output, str):
            continue
        test = event.get("Test")
        test = test if isinstance(test, str) else ""
        if test:
            test_result = result.tests.get(test)
            if test_result is None or test_result.action not in {"fail", "run"}:
                continue
            heading = "interrupted test output:" if test_result.action == "run" else "failed tests:"
        else:
            heading = "failed package output:"
        key = (package, test)
        if key != previous:
            print(heading)
            name = package + (" " + test if test else "")
            print(f"--- {escape_terminal_text(name)} ---")
            previous = key
        print(escape_terminal_text(output.rstrip("\n")))


def rewind_position(lines: Iterable[str]) -> int | None:
    """Return a replayable input position, or None when the input is a pipe."""
    seekable = getattr(lines, "seekable", None)
    if not callable(seekable):
        return None
    try:
        if not seekable():
            return None
        position = lines.tell()
        # Check rewinding before consuming the stream, when a fallback can
        # still capture it if this is an unusual file-like object.
        lines.seek(position)
    except (AttributeError, OSError, ValueError):
        return None
    return position


def summarize_full_output(lines: Iterable[str], *, label: str, top: int, top_tests: int) -> dict[str, PackageResult]:
    """Replay failed diagnostics without retaining all output in memory."""
    position = rewind_position(lines)
    if position is not None:
        results = parse_events(lines, output_limit=0)
        print_summary(results, label=label, top=top, top_tests=top_tests)
        lines.seek(position)
        print_full_failed_output(lines, results)
        return results

    # Pipes cannot be rewound, so capture exactly one temporary copy for the
    # second pass after package terminal states are known.
    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as captured:
        def capture():
            for line in lines:
                captured.write(line)
                if not line.endswith("\n"):
                    captured.write("\n")
                yield line

        results = parse_events(capture(), output_limit=0)
        print_summary(results, label=label, top=top, top_tests=top_tests)
        captured.seek(0)
        print_full_failed_output(captured, results)
        return results


def has_failed_packages(results: dict[str, PackageResult]) -> bool:
    return any(result.action == "fail" for result in results.values())


# Exit status when a top-level test ran past --max-test-seconds. It differs from
# the failed-package status so the shard log says which rule tripped.
OVER_CEILING_STATUS = 3


def tests_over_ceiling(
    results: dict[str, PackageResult], limit: float
) -> list[tuple[str, str, float]]:
    """Return (package, test, elapsed) for top-level tests that ran past limit.

    Only top-level tests count: the shard planner places whole top-level tests,
    so one slow top-level test is what overloads a shard, and a subtest's time is
    already part of its parent's.
    """
    over = []
    for package, result in results.items():
        for test, test_result in result.tests.items():
            if "/" in test or not (
                test_result.has_completed or test_result.action in {"pass", "fail", "skip"}
            ):
                continue
            worst = retained_elapsed(test_result)
            if worst > limit:
                over.append((package, test, worst))
    over.sort(key=lambda item: item[2], reverse=True)
    return over


def tests_nearing_ceiling(
    results: dict[str, PackageResult], warn_limit: float, max_limit: float = 0.0
) -> list[tuple[str, str, float]]:
    """Return (package, test, elapsed) for top-level tests past warn_limit but not over max_limit."""
    nearing = [
        item
        for item in tests_over_ceiling(results, warn_limit)
        if not (max_limit > 0 and item[2] > max_limit)
    ]
    return nearing


def _escape_gh_command(value: str) -> str:
    return escape_terminal_text(value).replace("%", "%25")


def report_tests_over_ceiling(
    over: list[tuple[str, str, float]], limit: float, out: object | None = None
) -> None:
    if out is None:
        out = sys.stdout
    for package, test, elapsed in over:
        print(
            f"::error title=Test over its time ceiling::{_escape_gh_command(package)} "
            f"{_escape_gh_command(test)} took {format_duration(elapsed)}, over the "
            f"{format_duration(limit)} ceiling for one top-level test. Split it into "
            "smaller top-level tests or make it faster: the shard planner places whole "
            "top-level tests, and one this slow can push a shard past its deadline.",
            file=out,
        )


def report_tests_nearing_ceiling(
    nearing: list[tuple[str, str, float]],
    warn_limit: float,
    ceiling: float = 0.0,
    out: object | None = None,
) -> None:
    if out is None:
        out = sys.stdout
    ceiling_note = (
        f" ({format_duration(ceiling)} hard ceiling)" if ceiling > 0 else ""
    )
    for package, test, elapsed in nearing:
        print(
            f"::warning title=Test nearing its time ceiling::{_escape_gh_command(package)} "
            f"{_escape_gh_command(test)} took {format_duration(elapsed)}, over the "
            f"{format_duration(warn_limit)} early warning{ceiling_note}. Split it into "
            "smaller top-level tests or make it faster before it crosses the ceiling and reds main.",
            file=out,
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Summarize package timings from go test -json output."
    )
    parser.add_argument("--label", default="go test", help="label printed in the summary")
    parser.add_argument("--top", type=int, default=20, help="number of slow packages to print")
    parser.add_argument(
        "--top-tests", type=int, default=25, help="number of slow tests to print"
    )
    parser.add_argument(
        "--full-failed-output",
        action="store_true",
        help="retain complete output for failed packages instead of bounded tails",
    )
    parser.add_argument(
        "--allow-failed-packages",
        action="store_true",
        help="return success after reporting failed packages",
    )
    parser.add_argument(
        "--sanitize-raw",
        action="store_true",
        help="escape captured input without parsing it",
    )
    parser.add_argument(
        "--max-test-seconds",
        type=float,
        default=0.0,
        help="fail when any top-level test ran longer than this many seconds (0 disables)",
    )
    parser.add_argument(
        "--warn-test-seconds",
        type=float,
        default=0.0,
        help="warn when any top-level test ran longer than this many seconds without failing (0 disables)",
    )
    args = parser.parse_args()

    if args.top < 1:
        parser.error("--top must be at least 1")
    if args.top_tests < 1:
        parser.error("--top-tests must be at least 1")
    if args.max_test_seconds < 0 or not math.isfinite(args.max_test_seconds):
        parser.error("--max-test-seconds must be a finite number of seconds, 0 or more")
    if args.warn_test_seconds < 0 or not math.isfinite(args.warn_test_seconds):
        parser.error("--warn-test-seconds must be a finite number of seconds, 0 or more")

    if args.sanitize_raw:
        for line in sys.stdin:
            print(escape_terminal_text(line.rstrip("\n")))
        return 0

    if args.full_failed_output:
        results = summarize_full_output(sys.stdin, label=args.label, top=args.top, top_tests=args.top_tests)
    else:
        results = parse_events(sys.stdin)
        print_summary(results, label=args.label, top=args.top, top_tests=args.top_tests)
    if args.warn_test_seconds > 0:
        nearing = tests_nearing_ceiling(results, args.warn_test_seconds, args.max_test_seconds)
        if nearing:
            report_tests_nearing_ceiling(nearing, args.warn_test_seconds, args.max_test_seconds)
    if has_failed_packages(results) and not args.allow_failed_packages:
        return 1
    if args.max_test_seconds > 0:
        over = tests_over_ceiling(results, args.max_test_seconds)
        if over:
            report_tests_over_ceiling(over, args.max_test_seconds)
            return OVER_CEILING_STATUS
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
