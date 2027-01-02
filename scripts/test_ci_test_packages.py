# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Adversarial tests for release and CI package sharding."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import tempfile
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from fnmatch import fnmatchcase
from pathlib import Path
from unittest.mock import patch

import os
import shutil
import subprocess
import sys

from scripts import ci_test_packages
from scripts.ci_test_packages import (
    HEAVY_TREES,
    PACKAGE_SHARDS,
    SHARD_BUDGET_SECONDS,
    SHARDS,
    TEST_SPLITS,
    exact_names_regex,
    predicted_loads,
    load_durations,
    load_package_durations,
    name_bucket,
    package_in_tree,
    partition_names,
    package_suffix,
    partition_errors,
    select_packages,
    selector_selects,
    shard_selector,
    tree_test_names,
)


class SelectorHeadroomTests(unittest.TestCase):
    def test_grouped_warning_and_overflow(self):
        out = io.StringIO()
        with patch.object(ci_test_packages, "SHARDS", ("a", "b")), \
             patch.object(ci_test_packages, "unit_shard_names", return_value=()), \
             patch.object(ci_test_packages, "shard_selector", return_value="x" * 96000), \
             redirect_stdout(out):
            self.assertEqual(ci_test_packages.check_selectors(), 0)
        self.assertEqual(out.getvalue().count("::warning title="), 1)
        self.assertIn("TEST_SPLITS/UNIT_SPLITS", out.getvalue())
        err = io.StringIO()
        with patch.object(ci_test_packages, "SHARDS", ("a",)), \
             patch.object(ci_test_packages, "shard_selector", side_effect=ValueError("final sub-shard remedy")), \
             redirect_stderr(err):
            self.assertEqual(ci_test_packages.check_selectors(), 1)
        self.assertIn("final sub-shard remedy", err.getvalue())

    def test_byte_boundary_and_last_shard_remedy(self):
        names = ["Test" + "A" * 40, "TestB"]
        selector = ci_test_packages.tree_selector("example", 1, 2, names)
        with patch.object(ci_test_packages, "MAX_SELECTOR_BYTES", len(selector.encode())):
            self.assertEqual(ci_test_packages.tree_selector("example", 1, 2, names), selector)
        with patch.object(ci_test_packages, "MAX_SELECTOR_BYTES", len(selector.encode()) - 1):
            with self.assertRaisesRegex(ValueError, "final sub-shard skips every earlier bucket"):
                ci_test_packages.tree_selector("example", 1, 2, names)

    def test_budget_cli_checks_selectors(self):
        with patch.object(sys, "argv", ["ci_test_packages.py", "--check-budget"]), \
             patch.object(ci_test_packages, "check_budget", return_value=0), \
             patch.object(ci_test_packages, "check_selectors", return_value=1):
            self.assertEqual(ci_test_packages.main(), 1)


def _defines_unittest_testcase(path: Path) -> bool:
    """Report whether a module defines a unittest.TestCase subclass.

    Parses rather than imports, so surveying the tree cannot execute module-level
    code, and so a module that fails to import is still counted rather than
    silently dropped from the inventory.

    Deliberately errs toward INCLUDING a module. The two mistakes are not
    symmetric: over-including a non-test module fails this guard loudly with a
    message a human resolves in seconds, while under-including a real test module
    silently restores the bug the guard exists to catch. That is why the search
    walks the whole tree rather than only module-level classes: a TestCase
    subclass declared inside a module-level `if` is still collected by unittest
    at import time, but it does not appear in `tree.body`.
    """
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeError, ValueError):
        # Unreadable, undecodable, or unparseable: assume it may hold tests
        # rather than quietly shrinking the inventory this guard is built from.
        # UnicodeError matters because read_text raises it BEFORE ast.parse ever
        # runs, so a file that is not valid UTF-8 would otherwise abort the whole
        # CI check rather than fall back.
        return True

    # Resolve how this module refers to unittest.TestCase, so a class that merely
    # happens to be named TestCase, or a module that binds the name `unittest` to
    # something unrelated, is not mistaken for the standard library.
    testcase_names: set[str] = set()
    unittest_names: set[str] = set()
    for node in ast.walk(tree):
        # `node.level == 0` means an absolute import. `ImportFrom.module` is
        # "unittest" for both `from unittest import ...` and the relative
        # `from .unittest import ...`, so without the level check a package with
        # its own local unittest module would be read as importing the standard
        # library and could fail this guard for an unrelated reason.
        if isinstance(node, ast.ImportFrom) and node.module == "unittest" and node.level == 0:
            for alias in node.names:
                if alias.name == "TestCase":
                    testcase_names.add(alias.asname or alias.name)
                elif alias.name == "*":
                    # `from unittest import *` yields a single alias named "*",
                    # so which names it binds cannot be resolved statically. It
                    # may well bind TestCase. Include the module rather than let
                    # an unresolvable import silently drop a real test file,
                    # which is the exact under-inclusion this guard exists to
                    # prevent.
                    return True
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "unittest":
                    unittest_names.add(alias.asname or "unittest")
                elif alias.name.startswith("unittest.") and alias.asname is None:
                    # `import unittest.mock` also binds the name `unittest`.
                    unittest_names.add("unittest")

    def class_defs_in_module_scope(body: list[ast.stmt]):
        """Yield classes reachable in the module namespace at import time.

        Descends through module-level control flow, because a class declared
        inside `if`/`try`/`with` at module level IS bound in the module namespace
        and IS collected by unittest. Does NOT descend into class or function
        bodies, because a class nested there is not a module-level test case and
        counting it would put non-test helpers in the inventory.
        """
        for node in body:
            if isinstance(node, ast.ClassDef):
                yield node
            elif isinstance(node, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
                yield from class_defs_in_module_scope(node.body)
                yield from class_defs_in_module_scope(getattr(node, "orelse", []))
                yield from class_defs_in_module_scope(getattr(node, "finalbody", []))
                for handler in getattr(node, "handlers", []):
                    yield from class_defs_in_module_scope(handler.body)

    for node in class_defs_in_module_scope(tree.body):
        for base in node.bases:
            # `unittest.TestCase`, including an aliased `import unittest as ut`.
            if isinstance(base, ast.Attribute) and base.attr == "TestCase":
                value = base.value
                if isinstance(value, ast.Name) and value.id in unittest_names:
                    return True
            # A bare `TestCase` that this module actually imported from unittest.
            if isinstance(base, ast.Name) and base.id in testcase_names:
                return True
    return False


class ChangedRaceDeadlineTests(unittest.TestCase):
    def test_paused_tests_only_reported_when_all_paused(self):
        for all_paused in (True, False):
            with self.subTest(all_paused=all_paused), redirect_stdout(io.StringIO()) as out:
                events = [("TestWaiting", "run"), ("TestWaiting", "pause"), ("TestOther", "run")]
                if all_paused:
                    events.append(("TestOther", "pause"))
                status = ci_test_packages._check_race_test_ceilings(
                    [json.dumps(dict(Package="p", Test=name, Action=action)) for name, action in events],
                    max_test_seconds=300, warn_test_seconds=180, interrupted_elapsed=310,
                )
                self.assertEqual(status, 3)
                self.assertIn("TestOther", out.getvalue())
                self.assertEqual("TestWaiting" in out.getvalue(), all_paused)
                self.assertIn("individual test duration was not recorded", out.getvalue())

    def test_reserve_reclamation(self):
        for case in ("retry", "exhausted", "paired", "killed", "over", "failure",
                     "retry_fail", "paired_fail", "discovery_fail"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                self._check_reserve(case, Path(directory))

    def _check_reserve(self, case, root):
        ci = ci_test_packages
        pkg = "example.test/internal/proxy"
        direct = [dict(package="./internal/proxy", file="a_test.go", name="TestEdited", new=False)]
        impacted = [dict(package="./internal/proxy", file="b_test.go", name="TestImpact", reason="impl_impact")]
        now = 0
        calls = []
        deadline = ci.IMPACTED_RESERVE_SECONDS + (350 if case in ("killed", "over", "failure") else 10)
        summary = root / "summary.md"
        output = root / "changed.json"

        def run(command, stream, cwd, remaining):
            nonlocal now
            name = "TestImpact" if any("TestImpact" in arg for arg in command) else "TestEdited"
            calls.append((name, cwd))
            def emit(action, **extra):
                stream.write(json.dumps(dict(Package=pkg, Action=action, **extra)) + "\n")
            emit("run", Test=name)
            if name == "TestEdited" and len(calls) == 1:
                if case == "failure":
                    emit("fail", Test=name)
                now += remaining
                raise ci.MeasurementDeadline("reserved", elapsed=310 if case == "over" else 100)
            if case == "retry_fail" and name == "TestEdited" and cwd == ci.ROOT:
                emit("fail", Test=name, Elapsed=5)
                emit("fail", Elapsed=5)
                return 1
            if case == "paired_fail" and name == "TestEdited" and cwd == Path("base"):
                emit("fail", Test=name, Elapsed=5)
                emit("fail", Elapsed=5)
                return 1
            elapsed = 320 if case == "retry" and name == "TestEdited" else 5
            now += remaining if case == "exhausted" else elapsed
            emit("pass", Test=name, Elapsed=elapsed)
            emit("pass", Elapsed=elapsed)
            return 0

        if case == "paired":
            discovery = [ValueError("timeout: package discovery"), [pkg]]
        elif case == "discovery_fail":
            discovery = [ValueError("timeout: package discovery"), ValueError("base discovery failed")]
        else:
            discovery = [[pkg]]
        with (
            patch.object(ci, "measurement_base", return_value=nullcontext(Path("base"))),
            patch.object(ci, "runnable_changed_tests", side_effect=[{pkg: ["TestEdited"]}, {pkg: ["TestImpact"]}]),
            patch.object(ci, "prediction_plan", return_value={"trees": {}, "packages": {}}),
            patch.object(ci, "list_packages", side_effect=discovery) as listing,
            patch.object(ci, "run_measurement", side_effect=run),
            patch.object(ci, "base_pair_needed", return_value=case in ("paired", "killed", "paired_fail", "discovery_fail")),
            patch.object(ci, "check_budget", return_value=0) as budget,
            redirect_stdout(io.StringIO()) as out,
        ):
            def measure():
                return ci.measure_changed_tests(direct, "", output, "base", deadline_seconds=deadline,
                                                clock=lambda: now, impacted=impacted, summary_path=summary,
                                                max_test_seconds=300)
            if case == "failure":
                with self.assertRaisesRegex(ValueError, "changed-test race run failed"):
                    measure()
                self.assertEqual(len(calls), 1)
                return
            if case in ("retry_fail", "paired_fail", "discovery_fail"):
                with self.assertRaises(ValueError):
                    measure()
                text = summary.read_text()
                self.assertEqual(text.count("| Direct changed tests |"), 1)
                self.assertIn("| Direct changed tests | 1 | 1 | failed |", text)
                self.assertIn("| Intra-package impacted race | 1 | 1 | passed |", text)
                return
            status = measure()
        self.assertEqual(status, 3 if case in ("retry", "over") else 0)
        self.assertEqual(summary.read_text().count("| Direct changed tests |"), 1)
        if case in ("exhausted", "over"):
            self.assertIn("Changed test not re-measured", out.getvalue())
            self.assertEqual(calls[-1], ("TestImpact", ci.ROOT))
            return
        self.assertNotIn("not re-measured", out.getvalue())
        self.assertIn("TestEdited", output.read_text())
        self.assertEqual(budget.call_args.args[2]["trees"]["proxy"]["TestEdited"], 320 if case == "retry" else 5)
        if case == "paired":
            self.assertGreater(listing.call_args_list[1].kwargs["timeout"], 500)
        if case in ("paired", "killed"):
            self.assertEqual(calls[-1], ("TestEdited", Path("base")))
            self.assertEqual(budget.call_args.args[3]["trees"]["proxy"]["TestEdited"], 5)
            calls.pop()
        self.assertEqual(calls[-2:], [("TestImpact", ci.ROOT), ("TestEdited", ci.ROOT)])


class TestPackageSharding(unittest.TestCase):
    def test_release_cosign_matches_goreleaser_signature_format(self) -> None:
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/release.yaml").read_text(encoding="utf-8")
        goreleaser = (root / ".goreleaser.yaml").read_text(encoding="utf-8")

        version_match = re.search(r"^\s*COSIGN_VERSION:\s*v(\d+)\.", workflow, re.MULTILINE)
        self.assertIsNotNone(version_match, "release workflow COSIGN_VERSION not found")

        uses_legacy_outputs = (
            "--output-certificate=" in goreleaser and "--output-signature=" in goreleaser
        )
        if uses_legacy_outputs:
            self.assertLess(
                int(version_match.group(1)),
                3,
                "Cosign v3 requires bundle output; legacy .sig/.pem flags fail during release",
            )

    def test_release_workflow_checks_every_package_shard(self) -> None:
        # scripts/test_release_test_plan.py covers the shard matrix itself.
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/release-tests.yaml").read_text(
            encoding="utf-8",
        )

        loop_match = re.search(r"^\s*for shard in ([^;]+); do\s*$", workflow, re.MULTILINE)
        self.assertIsNotNone(loop_match, "release workflow coverage loop not found")
        loop_shards = tuple(loop_match.group(1).split())

        self.assertEqual(loop_shards, PACKAGE_SHARDS)

    def test_pr_ci_runs_all_script_unittests(self) -> None:
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github/workflows/ci.yaml").read_text(encoding="utf-8")

        command = "python3 scripts/run_script_tests.py"
        self.assertIn(command, workflow)

        # Build the inventory of real test modules INDEPENDENTLY of the naming
        # convention, by asking which files actually define a unittest.TestCase.
        # Deriving the inventory from a name filter makes the assertion vacuous:
        # every name matching `startswith("test")` or `endswith("_test.py")`
        # necessarily contains "test", so it always matches the CI pattern and
        # the check can never fail. A module named `TestHelpers.py` or
        # `helpers_check.py` is the case that actually matters, and a
        # name-derived inventory cannot see it.
        scripts_dir = root / "scripts"
        defines_tests = sorted(
            path.relative_to(scripts_dir).with_suffix("").as_posix().replace("/", ".")
            for path in scripts_dir.rglob("*.py")
            if _defines_unittest_testcase(path)
            and all((parent / "__init__.py").is_file() for parent in path.parents if parent != scripts_dir and scripts_dir in parent.parents)
        )
        self.assertTrue(
            defines_tests,
            "found no unittest.TestCase modules under scripts/, so this guard is inert",
        )
        from scripts import run_script_tests
        discovered = set(run_script_tests.discover(root / "scripts", "*test*.py"))
        missed = [name for name in defines_tests if name not in discovered]
        self.assertEqual(
            missed,
            [],
            "these modules define tests that CI discovery would never collect: "
            f"{missed}. Either rename them to match '*test*.py' or widen the "
            "discovery pattern in the CI lint job.",
        )

    def test_every_package_is_selected_exactly_once(self) -> None:
        packages = [
            "example.test/pipelock/cmd/pipelock",
            "example.test/pipelock/internal/proxy",
            "example.test/pipelock/internal/proxy/cache",
            "example.test/pipelock/internal/scanner",
            "example.test/pipelock/internal/mcp",
            "example.test/pipelock/internal/mcp/http",
            "example.test/pipelock/internal/cli/runtime",
            "example.test/pipelock/internal/config",
            "example.test/pipelock/enterprise/dashboard",
        ]

        selected = [
            package
            for shard in PACKAGE_SHARDS
            for package in select_packages(packages, shard)
        ]

        self.assertCountEqual(selected, packages)
        self.assertEqual(len(selected), len(set(selected)))

    def test_rest_shards_are_deterministic_and_balanced(self) -> None:
        packages = [
            "example.test/pipelock/internal/zeta",
            "example.test/pipelock/internal/proxy",
            "example.test/pipelock/internal/alpha",
            "example.test/pipelock/internal/scanner",
            "example.test/pipelock/internal/mcp",
            "example.test/pipelock/internal/beta",
            "example.test/pipelock/internal/delta",
            "example.test/pipelock/internal/gamma",
        ]

        # Exercise round-robin wrapping with a fixed fixture size rather
        # than tying this assertion to the measured production shard count.
        with patch.object(ci_test_packages, "REST_SHARDS", ("rest-0", "rest-1", "rest-2", "rest-3")):
            rest_shards = [select_packages(packages, shard) for shard in ci_test_packages.REST_SHARDS]

        self.assertEqual(
            rest_shards,
            [
                [
                    "example.test/pipelock/internal/alpha",
                    "example.test/pipelock/internal/zeta",
                ],
                ["example.test/pipelock/internal/beta"],
                ["example.test/pipelock/internal/delta"],
                ["example.test/pipelock/internal/gamma"],
            ],
        )
        self.assertLessEqual(
            max(len(shard) for shard in rest_shards) - min(len(shard) for shard in rest_shards),
            1,
        )

    def test_weighted_rest_shards_balance_time_and_cover_every_package_once(self) -> None:
        packages = [f"example.test/pipelock/internal/p{index}" for index in range(12)] + [
            "example.test/pipelock/internal/proxy",
            "example.test/pipelock/internal/scanner",
        ]
        weights = {"example.test/pipelock/internal/p0": 300.0, "example.test/pipelock/internal/p1": 290.0}
        weights.update({f"example.test/pipelock/internal/p{index}": 10.0 for index in range(2, 12)})
        shards = [select_packages(packages, shard, weights) for shard in ci_test_packages.REST_SHARDS]
        rest = [pkg for pkg in packages if pkg in weights]
        self.assertCountEqual([pkg for shard in shards for pkg in shard], rest)
        self.assertFalse(any("p0" in pkg for pkg in shards[0]) and any("p1" in pkg for pkg in shards[0]))
        loads = [sum(weights[pkg] for pkg in shard) for shard in shards]
        self.assertLessEqual(max(loads) - min(loads), 300.0)
        self.assertTrue(all(shards), shards)

    def test_predicted_loads_cover_every_shard_and_fail_over_budget(self) -> None:
        packages = [
            "example.test/pipelock/internal/proxy",
            "example.test/pipelock/internal/scanner",
            "example.test/pipelock/internal/mcp",
            "example.test/pipelock/internal/cli/runtime",
            "example.test/pipelock/internal/a",
            "example.test/pipelock/internal/b",
            "example.test/pipelock/internal/c",
        ]
        trees = {tree: {f"Test{tree}{index}": 10.0 for index in range(20)} for tree in TEST_SPLITS}
        with patch.object(ci_test_packages, "list_packages", return_value=packages), \
             patch.object(ci_test_packages, "load_durations", return_value=trees), \
             patch.object(ci_test_packages, "load_package_durations", return_value={pkg: 100.0 for pkg in packages}), \
             patch.object(ci_test_packages, "tree_test_names", side_effect=lambda root, scope="tree": list(next(
                 tests for tree, tests in trees.items() if str(root).endswith(HEAVY_TREES[tree]) and scope == ci_test_packages.TREE_SCOPE.get(tree, "tree")))):
            loads = predicted_loads("")
            self.assertEqual(set(loads), set(SHARDS))
            # 20 tests of 10s: every second is charged once and buckets differ by
            # at most one test. Rest packages run two at a time.
            for tree, count in TEST_SPLITS.items():
                tree_loads = [loads[f"{tree}-{index}"] for index in range(count)]
                self.assertAlmostEqual(sum(tree_loads), 200.0)
                self.assertLessEqual(max(tree_loads) - min(tree_loads), 10.0)
            self.assertEqual(sorted(loads[shard] for shard in ci_test_packages.REST_SHARDS), [0.0] * (len(ci_test_packages.REST_SHARDS) - 3) + [100.0, 100.0, 100.0])
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(ci_test_packages.check_budget("", SHARD_BUDGET_SECONDS), 0)
                self.assertEqual(ci_test_packages.check_budget("", 40.0), 1)
                # A non-finite or non-positive budget would pass every shard.
                for bad in (float("nan"), float("inf"), 0.0, -1.0):
                    self.assertEqual(ci_test_packages.check_budget("", bad), 2, bad)
            self.assertIn("over the 40s budget", err.getvalue())
            self.assertIn("positive finite", err.getvalue())

    def test_paired_budget_distinguishes_growth_from_inherited_debt(self) -> None:
        budget = SHARD_BUDGET_SECONDS
        # Only a change that takes a shard over budget fails. Growth of the same
        # measured tests on a base that is already over is variance-sized
        # evidence, so it warns. New names are covered separately.
        for base_seconds, head_seconds, want in (
            (budget + 100, budget + 100, 0),
            (budget + 100, budget + 50, 0),
            (budget + 100, budget + 101, 0),
            (budget - 10, budget + 1, 1),
            (budget, budget + 1, 1),
            (budget - 10, budget, 0),
        ):
            with self.subTest(base=base_seconds, head=head_seconds), \
                 patch.object(ci_test_packages, "prediction_plan", return_value={}), \
                 patch.object(ci_test_packages, "predicted_loads", side_effect=[
                     dict.fromkeys(SHARDS, head_seconds), dict.fromkeys(SHARDS, base_seconds)]), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                self.assertEqual(ci_test_packages.check_budget("", budget, {}, {}), want)
                self.assertIn(f"delta={head_seconds - base_seconds:+.3f}s", out.getvalue())
                if base_seconds > budget:
                    self.assertIn("inherited-debt=", out.getvalue())
                warned = "Shard already over budget" in out.getvalue()
                self.assertEqual(warned, base_seconds > budget and head_seconds > base_seconds)

    def test_inherited_debt_fails_on_new_work_not_on_remeasured_growth(self) -> None:
        budget = SHARD_BUDGET_SECONDS
        tree = "proxy"
        names = [f"TestDebt{index}" for index in range(TEST_SPLITS[tree])] + ["TestNew", "TestEdited"]
        baseline = {name: budget + 100 for name in names if name not in ("TestNew", "TestEdited")}
        baseline["TestEdited"] = 10.0
        packages = [f"example.test/debt{index}" for index in range(len(ci_test_packages.REST_SHARDS))]
        packages.append("example.test/new")
        package_weights = {package: budget + 100 for package in packages if package != "example.test/new"}
        package_weights["example.test/new"] = 0.0

        def names_for(path: object, scope: str = "tree") -> list[str]:
            return names if str(path).endswith(HEAVY_TREES[tree]) else ["TestA"]

        def budget_for(head: dict, base: dict, introduced: dict) -> tuple[int, str, str]:
            out, err = io.StringIO(), io.StringIO()
            with patch.object(ci_test_packages, "list_packages", return_value=packages), \
                 patch.object(ci_test_packages, "load_durations", return_value={tree: baseline}), \
                 patch.object(ci_test_packages, "load_package_durations", return_value=package_weights), \
                 patch.object(ci_test_packages, "tree_test_names", side_effect=names_for), \
                 redirect_stdout(out), redirect_stderr(err):
                status = ci_test_packages.check_budget("", budget, head, base, introduced=introduced)
            return status, out.getvalue(), err.getvalue()

        new_base = {"trees": {tree: {"TestNew": 0.0, "TestEdited": 10.0}}}
        status, out, err = budget_for(
            {"trees": {tree: {"TestNew": 25.0, "TestEdited": 10.0}}}, new_base,
            {"trees": {tree: ["TestNew"]}, "packages": []},
        )
        self.assertEqual(status, 1)
        self.assertIn("added measured tests", err)
        self.assertIn("  OVER", out)
        self.assertNotIn("::warning title=Shard already over budget::", out)
        status, out, err = budget_for(
            {"trees": {tree: {"TestNew": 0.0, "TestEdited": 40.0}}}, new_base,
            {"trees": {}, "packages": []},
        )
        self.assertEqual(status, 0, err)
        self.assertIn("::warning title=Shard already over budget::", out)
        self.assertNotIn("added measured tests", err)
        # A new test whose full cost still fits does not fail the shard.
        fitting_out, fitting_err = io.StringIO(), io.StringIO()
        with patch.object(ci_test_packages, "list_packages", return_value=[]), \
             patch.object(ci_test_packages, "load_durations", return_value={tree: {}}), \
             patch.object(ci_test_packages, "load_package_durations", return_value={}), \
             patch.object(ci_test_packages, "tree_test_names", return_value=["TestKept"]), \
             redirect_stdout(fitting_out), redirect_stderr(fitting_err):
            status = ci_test_packages.check_budget(
                "", budget,
                {"trees": {tree: {"TestKept": 25.0}}}, {"trees": {tree: {"TestKept": 0.0}}},
                introduced={"trees": {tree: ["TestKept"]}, "packages": []},
            )
        self.assertEqual(status, 0, fitting_err.getvalue())
        status, out, err = budget_for(
            {"packages": {"example.test/new": 30.0}}, {"packages": {"example.test/new": 0.0}},
            {"trees": {}, "packages": ["example.test/new"]},
        )
        self.assertEqual(status, 1, out)
        self.assertIn("added measured tests", err)
        status, out, err = budget_for(
            {"packages": {"example.test/debt0": budget + 130}}, {}, {"trees": {}, "packages": []},
        )
        self.assertEqual(status, 0, err)
        self.assertIn("::warning title=Shard already over budget::", out)

    def test_new_test_cost_is_not_discounted_by_the_unknown_weight_floor(self) -> None:
        # Both predictions use one fixed inventory, packing and unknown-name
        # default. A new name costs zero on base and its full head measurement.
        tree = "proxy"
        names = ["TestExisting", "TestNew", "TestUnmeasured"]
        with patch.object(ci_test_packages, "list_packages", return_value=[]), \
             patch.object(ci_test_packages, "load_durations", return_value={tree: {"TestExisting": 10}}), \
             patch.object(ci_test_packages, "load_package_durations", return_value={}), \
             patch.object(ci_test_packages, "tree_test_names", side_effect=lambda path, scope="tree":
                          names if str(path).endswith(HEAVY_TREES[tree]) else []):
            base = predicted_loads("", {"trees": {tree: {"TestNew": 0}}})
            head = predicted_loads("", {"trees": {tree: {"TestNew": SHARD_BUDGET_SECONDS + 1}}})
            self.assertEqual(sum(head.values()) - sum(base.values()), SHARD_BUDGET_SECONDS + 1)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(ci_test_packages.check_budget("", SHARD_BUDGET_SECONDS,
                    {"trees": {tree: {"TestNew": SHARD_BUDGET_SECONDS + 1}}},
                    {"trees": {tree: {"TestNew": 0}}}), 1)

    def test_measured_overrides_enforce_existing_budget(self) -> None:
        trees = {"proxy": {"TestChanged": 1.0, "TestKeep": 20.0}}
        with patch.object(ci_test_packages, "list_packages", return_value=[]), \
             patch.object(ci_test_packages, "load_durations", return_value=trees), \
             patch.object(ci_test_packages, "load_package_durations", return_value={}), \
             patch.object(ci_test_packages, "tree_test_names", return_value=["TestChanged", "TestKeep"]), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as error:
            under = {"trees": {"proxy": {"TestChanged": SHARD_BUDGET_SECONDS - 100.0}}}
            self.assertEqual(ci_test_packages.check_budget("", SHARD_BUDGET_SECONDS, under), 0)
            self.assertEqual(sum(predicted_loads("", under)[f"proxy-{i}"] for i in range(TEST_SPLITS["proxy"])), SHARD_BUDGET_SECONDS - 80.0)
            over = {"trees": {"proxy": {"TestChanged": SHARD_BUDGET_SECONDS + 100.0}}}
            self.assertEqual(ci_test_packages.check_budget("enterprise", SHARD_BUDGET_SECONDS, over), 1)
            self.assertIn(f"over the {SHARD_BUDGET_SECONDS:.0f}s budget", error.getvalue())
            # Parsed multiline declarations can be absent from the cheap shard
            # inventory; a real measurement still has to count toward budget.
            extra = {"trees": {"proxy": {"TestMultiline": SHARD_BUDGET_SECONDS + 100.0}}}
            self.assertEqual(ci_test_packages.check_budget("", SHARD_BUDGET_SECONDS, extra), 1)
        self.assertEqual(trees["proxy"]["TestChanged"], 1.0)

    def test_overrides_cost_real_buckets_without_silent_repacking(self) -> None:
        names = [f"Test{i}" for i in range(16)]
        baseline = dict.fromkeys(names, 1.0)
        bucket = ci_test_packages.partition_names(names, TEST_SPLITS["proxy"], baseline)[0]
        self.assertEqual(len(bucket), 2)
        overrides = {"trees": {"proxy": dict.fromkeys(bucket, SHARD_BUDGET_SECONDS)}}
        with patch.object(ci_test_packages, "load_durations", return_value={"proxy": baseline}), \
             patch.object(ci_test_packages, "load_package_durations", return_value={}), \
             patch.object(ci_test_packages, "tree_test_names", return_value=names), \
             patch.object(ci_test_packages, "list_packages", return_value=[]), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(predicted_loads("", overrides)["proxy-0"], 2 * SHARD_BUDGET_SECONDS)
            self.assertEqual(ci_test_packages.check_budget("", SHARD_BUDGET_SECONDS, overrides), 1)

    def test_unmeasured_tests_are_never_free_even_when_the_median_is_zero(self) -> None:
        trees = {tree: {f"Test{tree}{index}": 0.0 for index in range(20)} for tree in TEST_SPLITS}
        unmeasured = {tree: list(tests) + [f"TestNew{tree}{index}" for index in range(8)] for tree, tests in trees.items()}
        with patch.object(ci_test_packages, "list_packages", return_value=[]), \
             patch.object(ci_test_packages, "load_durations", return_value=trees), \
             patch.object(ci_test_packages, "load_package_durations", return_value={}), \
             patch.object(ci_test_packages, "tree_test_names", side_effect=lambda root, scope="tree": next(
                 names for tree, names in unmeasured.items() if str(root).endswith(HEAVY_TREES[tree]) and scope == ci_test_packages.TREE_SCOPE.get(tree, "tree"))):
            loads = predicted_loads("")
            for tree, count in TEST_SPLITS.items():
                total = sum(loads[f"{tree}-{index}"] for index in range(count))
                self.assertGreater(total, 0.0, f"{tree}: eight unmeasured tests predicted free")

    def test_rest_budget_cannot_divide_a_single_slow_package(self) -> None:
        with patch.object(ci_test_packages, "list_packages", return_value=["example.test/slow"]), \
             patch.object(ci_test_packages, "load_durations", return_value={}), \
             patch.object(ci_test_packages, "load_package_durations", return_value={"example.test/slow": SHARD_BUDGET_SECONDS + 1}), \
             patch.object(ci_test_packages, "tree_test_names", return_value=["TestA"]):
            self.assertEqual(predicted_loads("")["rest-0"], SHARD_BUDGET_SECONDS + 1)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(ci_test_packages.check_budget("", SHARD_BUDGET_SECONDS), 1)

    def test_rest_budget_counts_every_wave_of_whole_packages(self) -> None:
        self.assertEqual(ci_test_packages.package_makespan([350.0, 350.0, 350.0], 2), 700.0)
        self.assertEqual(ci_test_packages.package_makespan([100.0, 100.0, 100.0], 2), 200.0)
        self.assertEqual(ci_test_packages.package_makespan([700.0], 2), 700.0)
        self.assertEqual(ci_test_packages.package_makespan([], 2), 0.0)
        # go test does not start packages longest first. Longest-first packs
        # 300,200,200,100,100 into 450s; starting the 300s package last takes
        # 500s. The estimate must cover every order, not the best one.
        self.assertGreaterEqual(ci_test_packages.package_makespan([300.0, 200.0, 200.0, 100.0, 100.0], 2), 500.0)
        packages = [f"example.test/p{index}" for index in range(3)]
        with patch.object(ci_test_packages, "list_packages", return_value=packages), \
             patch.object(ci_test_packages, "load_durations", return_value={}), \
             patch.object(ci_test_packages, "load_package_durations", return_value=dict.fromkeys(packages, SHARD_BUDGET_SECONDS * 0.6)), \
             patch.object(ci_test_packages, "select_packages", return_value=packages), \
             patch.object(ci_test_packages, "tree_test_names", return_value=["TestA"]):
            # total/2 fits the budget but two waves of these packages do not.
            self.assertEqual(predicted_loads("")["rest-0"], SHARD_BUDGET_SECONDS * 1.2)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(ci_test_packages.check_budget("", SHARD_BUDGET_SECONDS), 1)

    def test_unmeasured_rest_packages_are_never_free(self) -> None:
        measured = {"example.test/a": 0.0, "example.test/b": 0.0}
        packages = [*measured, "example.test/new"]
        with patch.object(ci_test_packages, "list_packages", return_value=packages), \
             patch.object(ci_test_packages, "load_durations", return_value={}), \
             patch.object(ci_test_packages, "load_package_durations", return_value=measured), \
             patch.object(ci_test_packages, "select_packages", return_value=packages), \
             patch.object(ci_test_packages, "tree_test_names", return_value=["TestA"]):
            self.assertGreater(predicted_loads("")["rest-0"], 0.0)

    def test_check_measured_fails_when_a_split_tree_is_mostly_unmeasured(self) -> None:
        # The weekly shard drift job runs this check on the checked-in file. A
        # pull request that only adds tests must not fail it.
        names = [f"Test{index}" for index in range(100)]
        full = {tree: dict.fromkeys(names, 1.0) for tree in TEST_SPLITS}
        first = next(iter(TEST_SPLITS))
        with patch.object(ci_test_packages, "tree_test_names", return_value=names), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(ci_test_packages.check_measured(full), 0)
            self.assertEqual(ci_test_packages.check_measured({**full, first: dict.fromkeys(names[:90], 1.0)}), 0)
            self.assertNotIn("::error", out.getvalue())
            for stale in ({**full, first: dict.fromkeys(names[:89], 1.0)}, {**full, first: {}}, {}):
                self.assertEqual(ci_test_packages.check_measured(stale), 1)
        self.assertIn(f"::error title=Shard measurements are stale::{first} ", out.getvalue())

    def test_real_package_weights_load_and_are_valid(self) -> None:
        weights = load_package_durations()
        self.assertTrue(weights, "scripts/ci_test_durations.json has no rest package weights")
        self.assertTrue(all(value >= 0 for value in weights.values()))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "durations.json"
            path.write_text('{"trees": {}}', encoding="utf-8")
            self.assertEqual(load_package_durations(path), {})
            path.write_text('{"trees": {}, "packages": {"x": -1}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_package_durations(path)

    def test_nested_internal_directory_cannot_impersonate_heavy_shard(self) -> None:
        package = "example.test/pipelock/internal/config/internal/proxy"
        self.assertEqual(package_suffix(package), "internal/config/internal/proxy")
        self.assertFalse(package_in_tree(package, "internal/proxy"))
        selected = [
            selected_package
            for shard in ci_test_packages.REST_SHARDS
            for selected_package in select_packages([package], shard)
        ]
        self.assertEqual(selected, [package])

    def test_prefix_collision_is_not_a_tree_match(self) -> None:
        package = "example.test/pipelock/internal/proxying"
        self.assertFalse(package_in_tree(package, "internal/proxy"))
        selected = [
            selected_package
            for shard in ci_test_packages.REST_SHARDS
            for selected_package in select_packages([package], shard)
        ]
        self.assertEqual(selected, [package])

    def test_empty_heavy_shard_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "no packages matched shard"):
            select_packages(["example.test/pipelock/internal/config"], "proxy-0")


def _selected_by(selectors: dict[str, str], name: str) -> list[str]:
    return [shard for shard, selector in selectors.items() if selector_selects(selector, name)]


def _legacy_exact_names_regex(names: list[str]) -> str:
    """The original kind-prefix-only selector, for equivalence checks."""
    groups: dict[str, list[str]] = {}
    other: list[str] = []
    for name in sorted(set(names)):
        prefix = next((p for p in ci_test_packages.TEST_KIND_PREFIXES if name.startswith(p)), None)
        if prefix is None:
            other.append(re.escape(name))
        else:
            groups.setdefault(prefix, []).append(re.escape(name[len(prefix):]))
    alternatives = [f"{prefix}(?:{'|'.join(rests)})" for prefix, rests in groups.items()]
    alternatives.extend(other)
    return "^(?:" + "|".join(alternatives) + ")$"


def _incompressible_names(count: int) -> list[str]:
    """Deterministic long identifiers with little shared prefix after Test."""
    return [f"Test{hashlib.shake_256(str(i).encode()).hexdigest(100)}" for i in range(count)]


def _go_split_regexp(pattern: str) -> list[list[str]]:
    """Mirror testing.splitRegexp: alternatives of '/'-separated elements."""
    alternatives: list[list[str]] = []
    elements: list[str] = []
    start = paren = bracket = 0
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            index += 2
            continue
        if bracket > 0:
            if char == "]":
                bracket -= 1
        elif char == "[":
            bracket += 1
        elif char == "(":
            paren += 1
        elif char == ")":
            paren -= 1
        elif paren == 0 and char in "/|":
            elements.append(pattern[start:index])
            start = index + 1
            if char == "|":
                alternatives.append(elements)
                elements = []
        index += 1
    elements.append(pattern[start:])
    alternatives.append(elements)
    return alternatives


class TestTestNameSplit(unittest.TestCase):
    NAMES = [f"Test{word}{index}" for word in ("Scan", "Proxy", "Fetch") for index in range(40)] + [
        "TestScan",
        "TestScanTextForDLP",
        "FuzzScanResponseContent",
        "ExampleScanner",
        "Test",
    ]

    def selectors(self, tree: str, names: list[str]) -> dict[str, str]:
        return {
            f"{tree}-{index}": shard_selector(f"{tree}-{index}", names)
            for index in range(TEST_SPLITS[tree])
        }

    def test_split_trees_cover_every_package_exactly_once_per_sub_shard(self) -> None:
        packages = [
            "example.test/pipelock/internal/proxy",
            "example.test/pipelock/internal/proxy/baseline",
            "example.test/pipelock/internal/scanner",
            "example.test/pipelock/internal/mcp",
            "example.test/pipelock/internal/mcp/jsonrpc",
            "example.test/pipelock/internal/cli/runtime",
        ]
        for tree in TEST_SPLITS:
            expected = [pkg for pkg in packages if ci_test_packages.package_in_heavy_tree(pkg, tree)]
            for index in range(TEST_SPLITS[tree]):
                with self.subTest(shard=f"{tree}-{index}"):
                    self.assertEqual(select_packages(packages, f"{tree}-{index}"), expected)

    def test_partition_is_disjoint_and_complete(self) -> None:
        for tree in TEST_SPLITS:
            with self.subTest(tree=tree):
                selectors = self.selectors(tree, self.NAMES)
                self.assertEqual(partition_errors(self.NAMES, selectors), [])
                counts = [
                    sum(1 for name in self.NAMES if selector_selects(sel, name))
                    for sel in selectors.values()
                ]
                self.assertEqual(sum(counts), len(self.NAMES))
                self.assertTrue(all(counts), counts)

    def test_no_race_lane_partition_is_disjoint_and_complete(self) -> None:
        for tree in HEAVY_TREES:
            count = ci_test_packages.UNIT_SPLITS.get(tree, 1)
            shards = [tree] if count == 1 else [f"{tree}-{index}" for index in range(count)]
            with self.subTest(tree=tree):
                selectors = {shard: ci_test_packages.unit_shard_selector(shard, self.NAMES) for shard in shards}
                self.assertEqual(partition_errors(self.NAMES, selectors), [])
                for unseen in ("TestAddedLater", "FuzzNew"):
                    self.assertEqual(len(_selected_by(selectors, unseen)), 1)

    def test_no_race_lane_covers_every_package_once(self) -> None:
        packages = [
            "example.test/pipelock/internal/proxy",
            "example.test/pipelock/internal/proxy/baseline",
            "example.test/pipelock/internal/scanner",
            "example.test/pipelock/internal/mcp",
            "example.test/pipelock/internal/mcp/jsonrpc",
            "example.test/pipelock/internal/cli/runtime",
            "example.test/pipelock/internal/config",
            "example.test/pipelock/internal/receipt",
            "example.test/pipelock/cmd/pipelock",
        ]
        seen: dict[str, set[str]] = {}
        for shard in ci_test_packages.unit_shard_names():
            for pkg in ci_test_packages.unit_shard_packages(packages, shard):
                tree = ci_test_packages.unit_shard_tree(shard)
                # Sub-shards of one tree share its packages and split its tests.
                seen.setdefault(pkg, set()).add(tree[0] if tree else shard)
        self.assertEqual(set(seen), set(packages))
        self.assertTrue(all(len(owners) == 1 for owners in seen.values()), seen)

    def test_go_tool_scan_separates_library_from_test_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            files = {
                # Compiled into every importer's test binary.
                "lib/run.go": 'package lib\nimport "os/exec"\nfunc B() { _ = exec.Command("go", "build") }\n',
                # Compiled only into its own package's test binary.
                "own/x_test.go": 'package own\nimport "os/exec"\nfunc h() { _ = exec.CommandContext(nil, "go", "build") }\n',
                # Names "go" but runs nothing.
                "plain/p.go": 'package plain\nconst s = "go"\n',
                # Runs a different program.
                "other/o.go": 'package other\nimport "os/exec"\nfunc O() { _ = exec.Command("git", "status") }\n',
                # The go tool never compiles testdata.
                "own/testdata/f.go": 'package f\nfunc F() { exec.Command("go") }\n',
                # Non-project Go toolchains, nested modules, vendor, and _ dirs are skipped.
                "go/VERSION": "go1.27.3\n",
                "go/pkg/tool/linux_amd64/compile": "",
                "go/src/go.mod": "module std\n",
                "go/src/cmd/go/run.go": 'package main\nimport "os/exec"\nfunc B() { _ = exec.Command("go", "build") }\n',
                "tools/demo/go.mod": "module example.com/other/demo\n",
                "tools/demo/run.go": 'package demo\nimport "os/exec"\nfunc B() { _ = exec.Command("go", "build") }\n',
                "vendor/v/v.go": 'package v\nimport "os/exec"\nfunc B() { _ = exec.Command("go", "build") }\n',
                "_scratch/s.go": 'package s\nimport "os/exec"\nfunc B() { _ = exec.Command("go", "build") }\n',
            }
            for name, text in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            self.assertEqual(ci_test_packages.go_tool_dirs(root), ({"lib"}, {"own"}))

    def test_go_env_only_allows_literal_read_queries(self) -> None:
        safe = 'exec.CommandContext(b.Context(), "go", "env", "GOROOT")'
        self.assertFalse(ci_test_packages.runs_go_tool(safe))
        self.assertFalse(ci_test_packages.runs_external_program(safe))
        self.assertFalse(ci_test_packages.runs_go_tool('exec.Command("go", "env", `SOME-VAR`)'))
        self.assertFalse(ci_test_packages.runs_go_tool('// exec.Command("go", "build", "./...")\n'))
        self.assertTrue(ci_test_packages.runs_go_tool('exec.Command("go", "env", "GOROOT"'))
        self.assertTrue(ci_test_packages.runs_go_tool(safe + '\nexec.Command("go", "build", "./...")\n'))
        for args in ('"env", "-w", "X=1"', '"env", "-C", dir, "GOROOT"',
                     '"env", "\\x2dw"', '"env", varName', '"build", "./..."'):
            with self.subTest(args=args):
                call = f'exec.Command("go", {args})'
                self.assertTrue(ci_test_packages.runs_go_tool(call))
                self.assertTrue(ci_test_packages.runs_external_program(call))

    def test_real_repo_go_tool_exclusions_keep_cli_self_fresh(self) -> None:
        lib, test = ci_test_packages.go_tool_dirs()
        self.assertNotIn("internal/testreceipt", lib)
        self.assertNotIn("internal/scanner", lib)
        self.assertNotIn("internal/scanner", test)
        self.assertIn("internal/cli", test)

    def test_missing_env_dir_preserves_other_directory_checks(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            missing = root / "removed-cache"
            cache = root / "cache"
            project = root / "project"
            cache.mkdir()
            project.mkdir()
            skips = [missing, cache]
            self.assertFalse(ci_test_packages.should_skip_repo_dir(project, skips))
            self.assertTrue(ci_test_packages.should_skip_repo_dir(cache, skips))

    def test_unreadable_toolchain_module_is_not_scanned(self) -> None:
        if os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0):
            self.skipTest("chmod 0 does not deny file reads on Windows or as root")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            src = root / "go/src/go.mod"
            src.parent.mkdir(parents=True)
            src.write_text("module std\n", encoding="utf-8")
            tool = root / "go/src/cmd/go/run.go"
            tool.parent.mkdir(parents=True)
            tool.write_text(
                'package main\nimport "os/exec"\nfunc B() { _ = exec.Command("go", "build") }\n',
                encoding="utf-8",
            )
            os.chmod(src, 0)
            try:
                with self.assertRaises(OSError):
                    ci_test_packages.go_tool_dirs(root)
            finally:
                os.chmod(src, 0o600)
            (root / "go/pkg/tool").mkdir(parents=True)
            (root / "go/bin").mkdir(parents=True)
            (root / "go/bin/go").write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(src, 0)
            try:
                self.assertEqual(ci_test_packages.go_tool_dirs(root), (set(), set()))
            finally:
                os.chmod(src, 0o600)

    def test_unsearchable_toolchain_src_requires_another_marker(self) -> None:
        if os.name == "nt" or os.geteuid() == 0:
            self.skipTest("requires Unix directory search permissions")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            candidate = root / "candidate"
            src = candidate / "src"
            src.mkdir(parents=True)
            (src / "go.mod").write_text("module std\n", encoding="utf-8")
            src.chmod(0)
            try:
                with self.assertRaisesRegex(OSError, "src/go.mod"):
                    ci_test_packages.go_tool_dirs(root)
                (candidate / "pkg/tool").mkdir(parents=True)
                (candidate / "go.env").touch()
                self.assertTrue(ci_test_packages.should_skip_repo_dir(candidate, []))
            finally:
                src.chmod(0o700)

    def test_unsearchable_subdirectory_does_not_crash_go_tool_dirs(self) -> None:
        if os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0):
            self.skipTest("chmod 0 does not deny directory traversal on Windows or as root")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            lib = root / "lib/run.go"
            lib.parent.mkdir(parents=True)
            lib.write_text('package lib\nimport "os/exec"\nfunc B() { _ = exec.Command("go", "build") }\n', encoding="utf-8")
            locked = root / "locked"
            locked.mkdir()
            (locked / "secret.go").write_text("package secret\n", encoding="utf-8")
            os.chmod(locked, 0)
            try:
                self.assertEqual(ci_test_packages.go_tool_dirs(root), ({"lib"}, set()))
            finally:
                os.chmod(locked, 0o700)

    def test_symlinked_subdirectory_is_not_probed(self) -> None:
        if os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0):
            self.skipTest("chmod 0 does not deny file reads on Windows or as root")
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as temp:
            outside_mod = Path(outer) / "src" / "go.mod"
            outside_mod.parent.mkdir(parents=True)
            outside_mod.write_text("module std\n", encoding="utf-8")
            os.chmod(outside_mod, 0)
            root = Path(temp)
            lib = root / "lib/run.go"
            lib.parent.mkdir(parents=True)
            lib.write_text('package lib\nimport "os/exec"\nfunc B() { _ = exec.Command("go", "build") }\n', encoding="utf-8")
            os.symlink(outer, root / "linked")
            try:
                self.assertEqual(ci_test_packages.go_tool_dirs(root), ({"lib"}, set()))
            finally:
                os.chmod(outside_mod, 0o600)

    def test_test_files_that_start_other_programs_run_fresh(self) -> None:
        reads = ci_test_packages.runs_external_program
        # A program reading repository files outside the test process.
        self.assertTrue(reads('_ = exec.CommandContext(t.Context(), "helm", "template", "x", "../../charts/x")'))
        self.assertTrue(reads('_ = exec.Command("sh", "-c", strings.Repeat("\'", 2))'))
        # A program named only through a variable may read anything.
        self.assertTrue(reads('_ = exec.Command(bin, "run")'))
        self.assertTrue(reads('_ = exec.Command(fmt.Sprintf("%s", "true"))'))
        # Builtins that read nothing, and the test binary running itself.
        self.assertFalse(reads('_ = exec.Command("true")'))
        self.assertFalse(reads('_ = exec.Command("/proc/self/exe", "-test.run=X")'))
        self.assertFalse(reads('_ = exec.CommandContext(ctx, os.Args[0], "-test.run=^X$")'))
        self.assertFalse(reads('self, err := os.Executable()\n_ = exec.CommandContext(t.Context(), self, "-test.run=X")'))
        # Looking a program up runs nothing.
        self.assertFalse(reads('if _, err := exec.LookPath("curl"); err != nil { t.Skip() }'))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            files = {
                "chart/x_test.go": 'package chart\nimport "os/exec"\nfunc h() { _ = exec.CommandContext(nil, "helm", "template") }\n',
                "self/x_test.go": 'package self\nimport ("os"; "os/exec")\nfunc h() { _ = exec.Command(os.Args[0]) }\n',
                # Library code acting on the host keeps the go-tool rule.
                "host/h.go": 'package host\nimport "os/exec"\nfunc H() { _ = exec.Command("systemctl", "status") }\n',
            }
            for name, text in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            self.assertEqual(ci_test_packages.go_tool_dirs(root), (set(), {"chart"}))

    def test_external_program_comments_do_not_change_arguments(self) -> None:
        reads = ci_test_packages.runs_external_program
        for source in (
            'exec.CommandContext(ctx /*, "true", */, "sh", "-c", "cat value.txt")',
            'exec.CommandContext(ctx, // , "true", )\n "sh", "-c", "cat value.txt")',
            'exec.CommandContext(context.WithValue(ctx, rune(\',\'), []string{"x"}), `sh`, "-c", "cat value.txt")',
            'exec.CommandContext(ctx, "sh", "-c", `echo "/*"; cat value.txt`)',
            '// self := os.Executable()\nexec.Command(self)',
        ):
            with self.subTest(source=source):
                self.assertTrue(reads(source))
        for source in (
            '// exec.Command("sh")\nexec.Command("true")',
            '/* exec.Command("sh") */\nexec.CommandContext(ctx /* ) , */, "true")',
            'const example = `exec.Command("sh")`',
            'const example = "exec.Command(\\\"sh\\\")"',
            'exec.Command("echo", "/* not a comment */", `// literal`, \'\\\'\')',
        ):
            with self.subTest(source=source):
                self.assertFalse(reads(source))

    def test_real_external_program_packages_run_fresh(self) -> None:
        module = ci_test_packages.module_path()
        setup = f"{module}/internal/cli/setup"            # renders charts/ with helm
        cached = [f"{module}/internal/proxy", f"{module}/internal/cli/runtime"]  # re-exec only
        fresh = set(ci_test_packages.fresh_packages([setup, *cached], ""))
        self.assertEqual(fresh, {setup})

    def test_go_caches_a_stale_pass_for_files_read_through_another_program(self) -> None:
        # Why the rule exists: Go keys a cached result only on files the test
        # process itself opens, so a file read through sh can change under a
        # cached pass even after scripts/ci_stable_mtimes.py stamps the tree.
        if shutil.which("go") is None:
            self.skipTest("go is not on PATH")
        with tempfile.TemporaryDirectory() as temp:
            repo, cache = Path(temp) / "m", Path(temp) / "cache"
            repo.mkdir()
            (repo / "go.mod").write_text("module example.invalid/m\n", encoding="utf-8")
            (repo / "value.txt").write_text("good", encoding="utf-8")
            (repo / "m_test.go").write_text(
                'package m\nimport ("context"; "os/exec"; "testing")\n'
                'func TestValue(t *testing.T) {\n'
                '\tout, err := exec.CommandContext(context.Background() /*, "true", */, "sh", "-c", "cat value.txt").Output()\n'
                '\tif err != nil || string(out) != "good" { t.Fatalf("value = %q, %v", out, err) }\n}\n',
                encoding="utf-8")
            git = ["git", "-c", "user.name=ci", "-c", "user.email=ci@example.invalid"]
            subprocess.run([*git, "init", "-q"], cwd=repo, check=True)
            subprocess.run([*git, "add", "-A"], cwd=repo, check=True)
            subprocess.run([*git, "commit", "-q", "-m", "fixture"], cwd=repo, check=True)
            env = {**os.environ, "GOCACHE": str(cache), "GOFLAGS": "-mod=mod", "GOWORK": "off", "GOTOOLCHAIN": "local"}
            stamp = [sys.executable, str(Path(__file__).resolve().parent / "ci_stable_mtimes.py"), "--root", str(repo)]

            def run() -> subprocess.CompletedProcess[str]:
                subprocess.run(stamp, check=True, capture_output=True)
                return subprocess.run(["go", "test", "."], cwd=repo, env=env, capture_output=True, text=True)

            self.assertEqual(run().returncode, 0)
            (repo / "value.txt").write_text("evil", encoding="utf-8")   # same size
            subprocess.run([*git, "commit", "-q", "-am", "change"], cwd=repo, check=True)
            stale = run()
            self.assertEqual(stale.returncode, 0, "Go replayed the old pass: the classifier must run this fresh")
            self.assertIn("(cached)", stale.stdout)
            self.assertTrue(ci_test_packages.runs_external_program((repo / "m_test.go").read_text(encoding="utf-8")))
            fresh = subprocess.run(["go", "test", ".", "-count=1"], cwd=repo, env=env, capture_output=True, text=True)
            self.assertNotEqual(fresh.returncode, 0, fresh.stdout + fresh.stderr)
            self.assertIn('value = "evil"', fresh.stdout)

    def test_real_go_tool_packages_run_fresh(self) -> None:
        module = ci_test_packages.module_path()
        packages = [
            f"{module}/scripts/receipt-load",   # its test builds ./cmd/pipelock
            f"{module}/internal/playground",    # library code runs the go tool
            f"{module}/internal/normalize",
            f"{module}/internal/proxy",         # imports internal/sandbox, whose own tests build binaries
        ]
        fresh = set(ci_test_packages.fresh_packages(packages, ""))
        self.assertEqual(fresh, set(packages[:2]))

    def test_coverpkg_names_selected_packages_and_linked_helpers_only(self) -> None:
        module = ci_test_packages.module_path()
        helper, companion = ci_test_packages.shared_signing_coverage_imports()
        consumer = f"{module}/internal/coveragecertverify"
        other = f"{module}/internal/testport"
        self.assertEqual(ci_test_packages.coverpkg_from_deps([], {}), "")
        self.assertEqual(ci_test_packages.coverpkg_from_deps([other], {other: set()}), "")
        self.assertEqual(
            ci_test_packages.coverpkg_from_deps([helper], {helper: {companion}}),
            "",
        )
        self.assertEqual(
            ci_test_packages.coverpkg_from_deps([consumer], {consumer: {companion}}),
            f"{consumer},{companion}",
        )
        self.assertEqual(
            ci_test_packages.coverpkg_from_deps(
                [consumer, helper, other],
                {consumer: {helper, companion}, helper: set(), other: set()},
            ),
            f"{consumer},{helper},{other},{companion}",
        )

    def test_merge_cover_profiles_keeps_hits_over_zeros(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            hit = root / "hit.out"
            zero = root / "zero.out"
            out = root / "coverage.out"
            hit.write_text(
                "mode: set\n"
                "github.com/luckyPipewrench/pipelock/internal/signedexport/export.go:10.2,11.3 1 1\n"
                "github.com/luckyPipewrench/pipelock/internal/demo/demo.go:1.1,2.2 2 1\n",
                encoding="utf-8",
            )
            zero.write_text(
                "mode: set\n"
                "github.com/luckyPipewrench/pipelock/internal/signedexport/export.go:10.2,11.3 1 0\n"
                "github.com/luckyPipewrench/pipelock/internal/other/other.go:3.1,4.2 1 0\n",
                encoding="utf-8",
            )
            ci_test_packages.merge_cover_profiles([hit, zero, root / "missing.out"], out)
            self.assertEqual(
                out.read_text(encoding="utf-8"),
                "mode: set\n"
                "github.com/luckyPipewrench/pipelock/internal/demo/demo.go:1.1,2.2 2 1\n"
                "github.com/luckyPipewrench/pipelock/internal/other/other.go:3.1,4.2 1 0\n"
                "github.com/luckyPipewrench/pipelock/internal/signedexport/export.go:10.2,11.3 1 1\n",
            )
            zero.write_text("mode: count\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                ci_test_packages.merge_cover_profiles([zero], out)
            zero.write_text(
                "mode: set\n"
                "github.com/luckyPipewrench/pipelock/internal/signedexport/export.go:10.2,11.3 2 1\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                ci_test_packages.merge_cover_profiles([hit, zero], out)

    def test_merge_cli_rejects_a_malformed_profile(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bad = root / "bad.out"
            out = root / "coverage.out"
            bad.write_text("mode: set\nnot-a-block\n", encoding="utf-8")
            with patch.object(
                sys, "argv",
                ["ci_test_packages.py", "--merge-cover-profiles", str(out), "--profile", str(bad)],
            ):
                self.assertEqual(ci_test_packages.main(), 1)
            self.assertFalse(out.exists())

    def test_real_coverpkg_follows_the_test_binary(self) -> None:
        if shutil.which("go") is None:
            self.skipTest("go is not on PATH")
        module = ci_test_packages.module_path()
        consumer = f"{module}/internal/coveragecertverify"
        unrelated = f"{module}/internal/testport"
        helper, companion = ci_test_packages.shared_signing_coverage_imports()
        deps = ci_test_packages.test_binary_deps([consumer, unrelated], "")
        self.assertIn(helper, deps[consumer])
        self.assertIn(companion, deps[consumer])
        self.assertNotIn(helper, deps[unrelated])
        self.assertNotIn(companion, deps[unrelated])
        self.assertEqual(
            ci_test_packages.coverpkg_from_deps([unrelated], deps),
            "",
        )
        patterns = ci_test_packages.coverpkg_from_deps([consumer, unrelated], deps)
        self.assertEqual(patterns.split(","), [consumer, unrelated, helper, companion])

    def test_unknown_no_race_shard_is_refused(self) -> None:
        for shard in ("proxy-9", "scanner", "scanner-4", "runtime-0", "mcp", "rest-9", "nope"):
            with self.subTest(shard=shard), self.assertRaises(ValueError):
                ci_test_packages.unit_shard_tree(shard)
        self.assertEqual(ci_test_packages.unit_shard_tree("scanner-1"), ("scanner", 1, 4))
        self.assertEqual(ci_test_packages.unit_shard_tree("runtime"), ("runtime", 0, 1))

    def test_new_name_lands_in_exactly_one_sub_shard(self) -> None:
        # A test added after the inventory was taken, or one the inventory
        # cannot see, must still run exactly once.
        selectors = self.selectors("scanner", self.NAMES)
        for unseen in ("TestAddedLater", "TestScan2Extra", "FuzzNew", "ExampleLater"):
            with self.subTest(name=unseen):
                self.assertNotIn(unseen, self.NAMES)
                self.assertEqual(len(_selected_by(selectors, unseen)), 1)
                self.assertEqual(_selected_by(selectors, unseen), [f"scanner-{TEST_SPLITS['scanner'] - 1}"])

    def test_partition_is_stable_across_order_and_process(self) -> None:
        first = self.selectors("proxy", self.NAMES)
        self.assertEqual(first, self.selectors("proxy", list(reversed(self.NAMES))))
        self.assertEqual(first, self.selectors("proxy", self.NAMES + self.NAMES[:5]))
        # Python's str hash is randomized per process; the bucket must not be.
        code = (
            "from scripts.ci_test_packages import name_bucket;"
            "print([name_bucket(n, 2) for n in ('TestScan', 'TestProxy7', 'FuzzX')])"
        )
        outputs = {
            subprocess.run(
                [sys.executable, "-c", code],
                cwd=ci_test_packages.ROOT,
                env={**os.environ, "PYTHONHASHSEED": seed},
                check=True,
                text=True,
                capture_output=True,
            ).stdout
            for seed in ("0", "1", "12345")
        }
        self.assertEqual(len(outputs), 1, outputs)
        self.assertEqual(
            outputs.pop().strip(),
            str([name_bucket(n, 2) for n in ("TestScan", "TestProxy7", "FuzzX")]),
        )

    def test_regex_anchoring_rejects_prefix_and_suffix_collisions(self) -> None:
        pattern = exact_names_regex(["TestScan", "FuzzScan"])
        for name in ("TestScan", "FuzzScan"):
            self.assertIsNotNone(re.search(pattern, name), name)
        for name in ("TestScanTextForDLP", "XTestScan", "TestSca", "TestScanX", "FuzzScanner", "Test"):
            with self.subTest(name=name):
                self.assertIsNone(re.search(pattern, name))
        self.assertNotIn("/", pattern)

    def test_real_selectors_are_one_top_level_alternative(self) -> None:
        # go test splits -run/-skip on '|' and '/' outside parentheses and
        # brackets (splitRegexp in testing/match.go). A top-level '|' drops the
        # anchors from each piece, so `^(?:TestA)|^(?:TestB)$` also runs
        # TestAExtra. Every generated selector must stay one piece.
        for shard in (f"{tree}-{index}" for tree in TEST_SPLITS for index in range(TEST_SPLITS[tree])):
            with self.subTest(shard=shard):
                args = ci_test_packages.selector_args(shard_selector(shard))
                self.assertTrue(args)
                for arg in args:
                    pattern = arg.partition("=")[2]
                    self.assertEqual(_go_split_regexp(pattern), [[pattern]])
        self.assertEqual(len(_go_split_regexp("^(?:TestA)|^(?:TestB)$")), 2)
        self.assertEqual(_go_split_regexp("^(?:TestA)$/sub"), [["^(?:TestA)$", "sub"]])

    def test_compact_regex_preserves_literals_and_terminal_prefixes(self) -> None:
        names = ["", "Test", "TestA", "TestAx", "TestAy", "TestB", "FuzzA", "ExampleA",
                 "Other", "TestÅ", "Testλ", "Test.+", "Test[ab]", "Test(x|y)",
                 "Test$", "Test\\", "Test" + "Long" * 1000]
        pattern = exact_names_regex(names)
        self.assertEqual(pattern, exact_names_regex(list(reversed(names)) + names))
        self.assertEqual(_go_split_regexp(pattern), [[pattern]])
        probes = set(names) | {"TestAxExtra", "TestAz", "Testa", "Testx", "Testy", "Testab"}
        probes.update("X" + name for name in names)
        probes.update(name + "Extra" for name in names)
        probes.update(name[:-1] for name in names)
        for name in probes:
            with self.subTest(name=name):
                self.assertEqual(re.search(pattern, name) is not None, name in names)

    def test_real_race_and_unit_selectors_preserve_membership_and_have_headroom(self) -> None:
        for lane, splits, shard_names, selector_for in (
            ("race", TEST_SPLITS, SHARDS, shard_selector),
            ("unit", ci_test_packages.UNIT_SPLITS, ci_test_packages.unit_shard_names(),
             ci_test_packages.unit_shard_selector),
        ):
            heavy_shards: set[str] = set()
            for tree, root in HEAVY_TREES.items():
                names = tree_test_names(ci_test_packages.ROOT / root, ci_test_packages.TREE_SCOPE.get(tree, "tree"))
                self.assertTrue(names, tree)
                count = splits.get(tree, 1)
                shards = [tree] if count == 1 else [f"{tree}-{i}" for i in range(count)]
                heavy_shards.update(shards)
                selections: list[set[str]] = []
                for shard in shards:
                    with self.subTest(lane=lane, shard=shard):
                        self.assertIn(shard, shard_names)
                        selector = selector_for(shard)
                        with patch.object(ci_test_packages, "exact_names_regex", _legacy_exact_names_regex), \
                             patch.object(ci_test_packages, "MAX_SELECTOR_BYTES", sys.maxsize):
                            legacy = selector_for(shard)
                        # A single anchored component has identical Python and
                        # Go search semantics; subtests inherit its top-level match.
                        for arg in ci_test_packages.selector_args(selector):
                            pattern = arg.partition("=")[2]
                            self.assertEqual(_go_split_regexp(pattern), [[pattern]])
                        selected = {name for name in names if selector_selects(selector, name)}
                        self.assertEqual(selected, {name for name in names if selector_selects(legacy, name)})
                        self.assertTrue(selected)
                        selections.append(selected)
                        unseen = "TestNotInTheInventoryForSelectorEquivalence"
                        for name in (unseen, "TestAlphaUnseen", "TestHotelUnseen", names[0] + "Extra", "X" + names[-1]):
                            self.assertEqual(selector_selects(selector, name), selector_selects(legacy, name))
                self.assertEqual(set().union(*selections), set(names), (lane, tree))
                self.assertEqual(sum(map(len, selections)), len(names), (lane, tree))
                # Each band's catch-all skips earlier buckets in its own band,
                # so a durations refresh can grow it toward skipping the whole
                # band (plus short earlier band prefixes on the final band).
                # Bound every band's worst case by the real limit.
                prefixes = ci_test_packages.TREE_PREFIX_BANDS.get(tree, ())
                groups = (
                    ci_test_packages._band_groups(tree, names, prefixes)
                    if prefixes and count >= len(prefixes) + 1
                    else [names]
                )
                for band_idx, group in enumerate(groups):
                    if band_idx == len(groups) - 1 and prefixes and len(groups) > 1:
                        inner = ci_test_packages._unanchor_exact_names_regex(exact_names_regex(group))
                        worst_sel = "-skip=^(?:" + "|".join([*(f"{p}[\\s\\S]*" for p in prefixes), inner]) + ")$"
                    else:
                        worst_sel = "-skip=" + exact_names_regex(group)
                    worst = len(worst_sel.encode("utf-8"))
                    self.assertLess(
                        worst,
                        ci_test_packages.MAX_SELECTOR_BYTES,
                        f"{tree} band {band_idx}: skipping every test needs {worst} bytes; add TREE_PREFIX_BANDS or split packages",
                    )
            for shard in set(shard_names) - heavy_shards:
                self.assertEqual(selector_for(shard), "")

    def test_prefix_collision_across_sub_shards_selects_each_once(self) -> None:
        names = ["TestScan", "TestScanTextForDLP"]
        count = TEST_SPLITS["scanner"]
        last = count - 1
        # Find a pairing where the shorter name sits in a -run bucket, so an
        # unanchored -run would also claim the longer name from the -skip side.
        for suffix in range(2000):
            short, long_ = f"TestScan{suffix}", f"TestScan{suffix}TextForDLP"
            if name_bucket(short, count) == 0 and name_bucket(long_, count) == last:
                names = [short, long_, *(f"TestOther{index}" for index in range(40))]
                break
        else:
            self.fail("no colliding pair found")
        selectors = self.selectors("scanner", names)
        if not all(selectors.values()):
            self.skipTest("fixture produced an empty bucket")
        self.assertEqual(partition_errors(names, selectors), [])
        self.assertEqual(_selected_by(selectors, long_), [f"scanner-{last}"])

    def test_empty_bucket_and_oversize_selector_fail_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "would select no tests"):
            shard_selector("proxy-0", ["TestOnlyOne"])
        with self.assertRaisesRegex(ValueError, "empty name set"):
            exact_names_regex([])
        # Enough oversize names that even one bucket of the split overflows.
        huge = _incompressible_names(1000 * TEST_SPLITS["proxy"])
        with self.assertRaisesRegex(ValueError, "raise TEST_SPLITS"):
            shard_selector("proxy-0", huge)

    def test_weighted_partition_balances_time_not_count(self) -> None:
        # Two slow tests that a name hash could put together must land apart,
        # and the fast tests fill around them.
        weights = {"TestSlowA": 300.0, "TestSlowB": 290.0, **{f"TestFast{i}": 1.0 for i in range(40)}}
        buckets = partition_names(list(weights), 2, weights)
        loads = [sum(weights[name] for name in bucket) for bucket in buckets]
        self.assertNotEqual(
            "TestSlowA" in buckets[0], "TestSlowB" in buckets[0], "slow tests share a bucket"
        )
        self.assertLessEqual(max(loads) - min(loads), max(weights.values()))
        self.assertCountEqual([n for b in buckets for n in b], list(weights))

    def test_weighted_partition_is_deterministic_and_charges_unmeasured_the_median(self) -> None:
        weights = {"TestA": 10.0, "TestB": 20.0, "TestC": 30.0}
        names = ["TestA", "TestB", "TestC", "TestNew1", "TestNew2"]
        first = partition_names(names, 2, weights)
        self.assertEqual(first, partition_names(list(reversed(names)) + names[:2], 2, weights))
        # Median of measured names is 20s, so each unmeasured name weighs 20s.
        # Longest first: C(30)|B(20), New1->1, New2->0, A->1 gives 50 | 50.
        self.assertEqual(first, [["TestC", "TestNew2"], ["TestA", "TestB", "TestNew1"]])

    def test_unknown_names_use_one_second_floor_for_packing(self) -> None:
        weights = {"TestKnown": 0.0}
        names = ["TestKnown", "TestNewA", "TestNewB", "TestNewC"]
        buckets = partition_names(names, 2, weights)
        loads = [sum(weights.get(name, 1.0) for name in bucket) for bucket in buckets]
        self.assertEqual(sorted(loads), [1.0, 2.0])

    def test_weighted_selectors_stay_disjoint_and_complete(self) -> None:
        weights = {name: float(len(name) % 7 + 1) for name in self.NAMES}
        for tree in TEST_SPLITS:
            with self.subTest(tree=tree):
                selectors = {
                    f"{tree}-{index}": shard_selector(f"{tree}-{index}", self.NAMES, weights)
                    for index in range(TEST_SPLITS[tree])
                }
                self.assertEqual(partition_errors(self.NAMES, selectors), [])
                for unseen in ("TestAddedLater", "TestHotelLater", "TestZebraLater", "FuzzNew", "ExampleNew"):
                    picked = _selected_by(selectors, unseen)
                    self.assertEqual(len(picked), 1, (tree, unseen, picked))
                    if tree not in ci_test_packages.TREE_PREFIX_BANDS:
                        self.assertEqual(picked, [f"{tree}-{TEST_SPLITS[tree] - 1}"])

    def test_prefix_bands_keep_real_selectors_warning_free(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(ci_test_packages.check_selectors(), 0)
        self.assertNotIn("::warning", out.getvalue())

    def test_prefix_bands_cover_all_unseen_names_and_reject_bad_bands(self) -> None:
        names = [
            *(f"TestAlpha{i}" for i in range(6)),
            *(f"TestFoxtrot{i}" for i in range(6)),
            *(f"TestZulu{i}" for i in range(8)),
        ]
        selectors = {
            f"proxy-{i}": shard_selector(f"proxy-{i}", names)
            for i in range(TEST_SPLITS["proxy"])
        }
        self.assertEqual(partition_errors(names, selectors), [])
        for unseen in (
            "TestAddedLater",
            "TestAlpha\nMultiline",
            "TestGolfLater",
            "TestZuluLater",
            "FuzzNew",
            "ExampleNew",
            "OtherPrefix",
        ):
            with self.subTest(unseen=unseen):
                self.assertEqual(len(_selected_by(selectors, unseen)), 1)
        # Dual-flag catch-all selector appears on non-final multi-shard bands.
        self.assertTrue(
            any(len(ci_test_packages.selector_args(sel)) == 2 for sel in selectors.values()),
            selectors,
        )
        # Overlapping or malformed prefix bands fail closed.
        with patch.object(ci_test_packages, "TREE_PREFIX_BANDS", {"proxy": ("Test[A-G]", "Test[F-L]")}):
            with self.assertRaisesRegex(ValueError, "overlap"):
                shard_selector("proxy-0", names)
        # Neither the inventory nor the requested bucket witnesses the overlap.
        for bands in (("Test[A-C]", "Test[C-F]"), ("Test[A-E]", "TestDelta")):
            with self.subTest(bands=bands), patch.object(ci_test_packages, "TREE_PREFIX_BANDS", {"proxy": bands}):
                with self.assertRaisesRegex(ValueError, "overlap"):
                    shard_selector("proxy-0", names)
        self.assertFalse(selector_selects("-run=^(?:TestA)$", "TestA\n"))
        for bad in ("", "Test/A", "^TestA", "TestA$", "TestA|TestB", "Test[", "Test[Z-A]", "Test(?=A)", "TestA\n"):
            with self.subTest(bad=bad), patch.object(ci_test_packages, "TREE_PREFIX_BANDS", {"proxy": (bad,)}):
                with self.assertRaises(ValueError):
                    shard_selector("proxy-0", names)

    def test_prefix_bands_charge_uninventoried_overrides_to_matching_band(self) -> None:
        names = [
            *(f"TestAlpha{i}" for i in range(4)),
            *(f"TestFoxtrot{i}" for i in range(4)),
            *(f"TestZulu{i}" for i in range(6)),
        ]
        plan = {
            "trees": {"proxy": {n: 1.0 for n in names}},
            "packages": {},
            "names": {t: (names if t == "proxy" else [f"TestS{i}" for i in range(TEST_SPLITS[t])]) for t in HEAVY_TREES},
            "inventory": [],
        }
        selectors = {
            f"proxy-{i}": shard_selector(f"proxy-{i}", names, plan["trees"]["proxy"])
            for i in range(TEST_SPLITS["proxy"])
        }
        base = predicted_loads("", None, plan)
        for extra in ("TestAlphaHidden", "TestGolfHidden", "TestZuluHidden", "FuzzHidden"):
            with self.subTest(extra=extra):
                expected_shard = _selected_by(selectors, extra)
                self.assertEqual(len(expected_shard), 1)
                head = predicted_loads("", {"trees": {"proxy": {extra: 50.0}}}, plan)
                changed = [s for s in selectors if head[s] != base[s]]
                self.assertEqual(changed, expected_shard)
                self.assertAlmostEqual(head[expected_shard[0]] - base[expected_shard[0]], 50.0)

    def test_durations_file_is_valid_and_names_only_split_trees(self) -> None:
        durations = load_durations()
        self.assertTrue(durations, "scripts/ci_test_durations.json is missing or empty")
        self.assertLessEqual(set(durations), set(TEST_SPLITS))
        for tree in TEST_SPLITS:
            with self.subTest(tree=tree):
                self.assertIn(tree, durations, f"no measured durations for split tree {tree}")

    def test_zero_weights_still_fill_every_bucket(self) -> None:
        names = [f"TestZero{index}" for index in range(12)]
        buckets = partition_names(names, 4, dict.fromkeys(names, 0.0))
        self.assertTrue(all(buckets), buckets)
        self.assertEqual(sorted(len(bucket) for bucket in buckets), [3, 3, 3, 3])

    def test_zero_weights_spread_despite_unequal_loads(self) -> None:
        names = [f"TestZero{index:05d}_" + "x" * 40 for index in range(4000)]
        weights = {name: 0.0 for name in names}
        weights.update({"TestSlow": 10.0, "TestFast": 1.0})
        names += ["TestSlow", "TestFast"]
        buckets = partition_names(names, 4, weights)
        self.assertEqual(buckets, partition_names(list(reversed(names)), 4, weights))
        self.assertLessEqual(max(map(len, buckets)) - min(map(len, buckets)), 1)
        self.assertLess(max(len('|'.join(bucket).encode()) for bucket in buckets), 60000)

    def test_final_shard_oversize_names_a_remedy_that_shrinks_it(self) -> None:
        huge = _incompressible_names(2000)
        last = f"proxy-{TEST_SPLITS['proxy'] - 1}"
        with self.assertRaises(ValueError) as caught:
            shard_selector(last, huge)
        self.assertIn("lower TEST_SPLITS", str(caught.exception))
        self.assertNotIn("raise TEST_SPLITS", str(caught.exception))

    def test_duration_refresh_merges_per_name_and_drops_removed_tests(self) -> None:
        from scripts.ci_test_durations import merge

        previous = {"proxy": {"TestA": 10.0, "TestB": 20.0, "TestGone": 5.0}}
        measured = {"proxy": {"TestA": 3.0}}
        inventory = {"proxy": {"TestA", "TestB"}}
        merged = merge(previous, measured, inventory)["trees"]
        # TestA re-measured faster, TestB kept, TestGone no longer in the tree.
        self.assertEqual(merged["proxy"], {"TestA": 3.0, "TestB": 20.0})
        # A refresh that measured nothing in a tree keeps that tree intact.
        self.assertEqual(merge(previous, {}, None)["trees"]["proxy"], previous["proxy"])

    def test_malformed_durations_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "durations.json"
            self.assertEqual(load_durations(path), {})
            for bad in ('{"proxy": {}}', '{"trees": {"proxy": []}}', '{"trees": {"proxy": {"TestA": -1}}}',
                        '{"trees": {"proxy": {"TestA": "5"}}}', '{"trees": {"proxy": {"TestA": true}}}'):
                with self.subTest(bad=bad):
                    path.write_text(bad, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_durations(path)

    def test_nonfinite_tree_and_package_weights_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "durations.json"
            for value in ("NaN", "Infinity", "-Infinity", "1e999"):
                with self.subTest(value=value):
                    path.write_text('{"trees": {"scanner": {"TestA": ' + value + '}}}', encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_durations(path)
                    path.write_text('{"packages": {"example.test/slow": ' + value + '}}', encoding="utf-8")
                    with self.assertRaises(ValueError):
                        ci_test_packages.load_package_durations(path)

    def test_unsplit_shards_have_no_selector(self) -> None:
        for shard in ci_test_packages.REST_SHARDS:
            self.assertEqual(shard_selector(shard, self.NAMES), "")
        with self.assertRaisesRegex(ValueError, "unknown shard"):
            shard_selector("proxy", self.NAMES)

    def test_partition_errors_report_missing_and_duplicate(self) -> None:
        selectors = self.selectors("scanner", self.NAMES)
        dropped = dict(selectors)
        dropped["scanner-1"] = "-run=^(?:TestNothing)$"
        errors = partition_errors(self.NAMES, dropped)
        self.assertTrue(any("no sub-shard" in error for error in errors), errors)
        doubled = dict(selectors)
        doubled["scanner-1"] = ""
        errors = partition_errors(self.NAMES, doubled)
        self.assertTrue(any("scanner-0" in e and "scanner-1" in e for e in errors), errors)

    def test_inventory_reads_real_trees_and_ignores_methods(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sub").mkdir()
            (root / "testdata").mkdir()
            (root / "a_test.go").write_text(
                "package a\n"
                "func TestTop(t *testing.T) {}\n"
                "func (s suite) TestMethod(t *testing.T) {}\n"
                "func FuzzTop(f *testing.F) {}\n"
                "func ExampleTop() {}\n"
                "func BenchmarkTop(b *testing.B) {}\n"
                "func helper() {}\n"
            )
            (root / "sub" / "b_test.go").write_text("package sub\nfunc TestSub(t *testing.T) {}\n")
            (root / "testdata" / "c_test.go").write_text("func TestFixture(t *testing.T) {}\n")
            (root / "d.go").write_text("func TestNotATestFile(t *testing.T) {}\n")
            self.assertEqual(
                tree_test_names(root), ["ExampleTop", "FuzzTop", "TestSub", "TestTop"]
            )
        for tree in TEST_SPLITS:
            with self.subTest(tree=tree):
                names = tree_test_names(ci_test_packages.ROOT / HEAVY_TREES[tree], ci_test_packages.TREE_SCOPE.get(tree, "tree"))
                self.assertGreater(len(names), 100)
                selectors = self.selectors(tree, names)
                self.assertEqual(partition_errors(names, selectors), [])

class McpScopeRegressionTests(unittest.TestCase):
    def test_package_scope_separates_root_and_descendants(self):
        self.assertTrue(ci_test_packages.package_in_heavy_tree('github.com/x/internal/mcp', 'mcp'))
        self.assertFalse(ci_test_packages.package_in_heavy_tree('github.com/x/internal/mcp/policy', 'mcp'))
        self.assertTrue(ci_test_packages.package_in_heavy_tree('github.com/x/internal/mcp/policy', 'mcpsub'))
        self.assertFalse(ci_test_packages.package_in_heavy_tree('github.com/x/internal/mcp', 'mcpsub'))

    def test_scope_inventories_and_durations(self):
        from scripts import ci_test_durations
        root = ci_test_packages.ROOT / "internal/mcp"
        a = set(tree_test_names(root, "root"))
        b = set(tree_test_names(root, "descendants"))
        self.assertEqual(a | b, set(tree_test_names(root)))
        self.assertTrue(a and b)
        # The checked-in weights are not compared with these names: a pull request
        # that renames or deletes a test would fail, and an unmatched weight is
        # never used. tree_for_package below decides where each timing is filed.
        for tree, names in (("mcp", a), ("mcpsub", b)):
            for lane, count, selector in (("race", TEST_SPLITS[tree], shard_selector),
                                           ("unit", ci_test_packages.UNIT_SPLITS[tree], ci_test_packages.unit_shard_selector)):
                shards = [tree] if count == 1 else [f"{tree}-{i}" for i in range(count)]
                selectors = {shard: selector(shard) for shard in shards}
                self.assertEqual(partition_errors(list(names), selectors), [], (tree, lane))
                self.assertTrue(all(len(value.encode()) < ci_test_packages.MAX_SELECTOR_BYTES * 0.8 for value in selectors.values()))
        self.assertEqual(ci_test_durations.tree_for_package("example/internal/mcp"), "mcp")
        self.assertEqual(ci_test_durations.tree_for_package("example/internal/mcp/policy"), "mcpsub")

    def test_real_package_partitions(self):
        for tags in ("", "enterprise"):
            packages = ci_test_packages.list_packages(tags)
            for lane in ("race", "unit"):
                if lane == "race":
                    shards = PACKAGE_SHARDS
                    select = select_packages
                else:
                    shards = [s for s in ci_test_packages.unit_shard_names() if s in ci_test_packages.UNIT_REST_SHARDS or ci_test_packages.unit_shard_tree(s)[1] == 0]
                    select = ci_test_packages.unit_shard_packages
                selected = [pkg for shard in shards for pkg in select(packages, shard)]
                self.assertCountEqual(selected, packages, (tags, lane))
                self.assertEqual(len(selected), len(set(selected)))


if __name__ == "__main__":
    unittest.main()
