# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Exercise the AST selector against actual Git revisions and Go build tags."""

import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import nullcontext, redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from scripts import ci_test_packages as planner
from scripts.ci_test_durations import partial_overrides


class ChangedTestsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.capture = tempfile.TemporaryDirectory()
        cls.binary = Path(cls.capture.name) / "select-tests"
        subprocess.run(["go", "build", "-o", str(cls.binary),
                        str(planner.ROOT / "scripts/ci_changed_tests.go")], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.capture.cleanup()

    def test_implementation_change_selects_external_test(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.run(["git", "-c", "user.email=ci@example.invalid", "-c", "user.name=ci", *args],
                                      cwd=root, check=True, capture_output=True, text=True).stdout.strip()
            git("init", "-q")
            (root / "go.mod").write_text("module example.test/fixture\n\ngo 1.26\n")
            (root / "lib.go").write_text("package fixture\nfunc Value() int { return 1 }\n")
            (root / "lib_test.go").write_text('package fixture_test\nimport ("testing"; fixture "example.test/fixture")\nfunc TestValue(t *testing.T) { _ = fixture.Value() }\n')
            git("add", ".")
            git("commit", "-m", "base")
            (root / "lib.go").write_text("package fixture\nfunc Value() int { return 2 }\n")
            git("add", ".")
            git("commit", "-m", "head")
            result = subprocess.run([str(self.binary), "--base", "HEAD~1", "--include-impacted"],
                                    cwd=root, check=True, capture_output=True, text=True)
            selection = json.loads(result.stdout)
            self.assertEqual(selection["direct"], [])
            self.assertEqual([(x["name"], x["reason"]) for x in selection["impacted"]],
                             [("TestValue", "impl_impact")])

    def test_git_selection_and_build_constraints(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                # CI runners have no Git identity; fixture commits supply one.
                return subprocess.run(["git", "-c", "user.email=ci@example.invalid", "-c", "user.name=ci", *args],
                                      cwd=root, check=True,
                                      text=True, capture_output=True).stdout.strip()
            def commit():
                git("add", ".")
                git("commit", "-m", "test fixture")
                return git("rev-parse", "HEAD")
            git("init", "-q")
            (root / "go.mod").write_text("module example.test/fixture\n\ngo 1.26\n")
            (root / "lib.go").write_text("package fixture\n")
            source = root / "lib_test.go"
            source.write_text('''package fixture
import "testing"
func TestUnchanged(t *testing.T) { t.Log("keep") }
func TestBody(t *testing.T) { t.Log("before") }
func TestDeleted(t *testing.T) {}
func TestOldName(t *testing.T) {}
func TestMoved(t *testing.T) {}
// func TestComment(t *testing.T) {}
func Testhelper() {}
''')
            (root / "plat_windows_test.go").write_text(
                'package fixture\nimport "testing"\nfunc TestPlatform(t *testing.T) {}\n')
            base = commit()
            source.write_text('''package fixture
import "testing"
func TestUnchanged(t *testing.T) { t.Log("keep") }
func TestBody(t *testing.T) { t.Log("after") }
func TestRenamed(t *testing.T) {}
func TestNew(
 t *testing.T,
) { t.Log("new") }
// func TestComment(t *testing.T) { changed }
func TestMain(m *testing.M) { m.Run() }
func TestNotRunnable(value int) {}
type T = testing.T
func TestAlias(t *T) {}
func Testhelper() {}
''')
            (root / "moved_test.go").write_text(
                'package fixture\nimport "testing"\nfunc TestMoved(t *testing.T) {}\n')
            (root / "enterprise_test.go").write_text(
                '//go:build enterprise\n\npackage fixture\nimport "testing"\nfunc TestEnterprise(t *testing.T) {}\n')
            (root / "platform_windows_test.go").write_text(
                'package fixture\nimport "testing"\nfunc TestWindows(t *testing.T) {}\n')
            # Linux builds never saw the Windows-only TestPlatform, so it is new here.
            (root / "plat_linux_test.go").write_text(
                'package fixture\nimport "testing"\nfunc TestPlatform(t *testing.T) { t.Log("linux") }\n')
            (root / "race_test.go").write_text(
                '//go:build race\n\npackage fixture\nimport "testing"\nfunc TestRace(t *testing.T) {}\n')
            (root / "norace_test.go").write_text(
                '//go:build !race\n\npackage fixture\nimport "testing"\nfunc TestNoRace(t *testing.T) {}\n')
            (root / "testdata").mkdir()
            (root / "testdata" / "fixture_test.go").write_text("intentionally invalid fixture")
            (root / "_ignored_test.go").write_text("intentionally invalid fixture")
            head = commit()
            def select(tags):
                result = subprocess.run([str(self.binary), "--tags", tags, "--base", base, "--head", head],
                                        cwd=root, check=True, capture_output=True, text=True)
                return json.loads(result.stdout)
            common = {"TestAlias", "TestBody", "TestRenamed", "TestNew", "TestRace", "TestMoved", "TestPlatform"}
            oss_tests, enterprise_tests = select(""), select("enterprise")
            # Each variant sees only files it builds: no Windows file on Linux,
            # and the enterprise-tagged file only under -tags enterprise.
            self.assertEqual({test["name"] for test in oss_tests}, common)
            self.assertEqual({test["name"] for test in enterprise_tests}, common | {"TestEnterprise"})
            no_race = subprocess.run([str(self.binary), "--no-race", "--base", base, "--head", head],
                                     cwd=root, check=True, capture_output=True, text=True)
            self.assertEqual({test["name"] for test in json.loads(no_race.stdout)},
                             (common - {"TestRace"}) | {"TestNoRace"})
            # A body edit or a move to another file of the same package is not new;
            # a name only another platform's base file declared is.
            self.assertEqual({test["name"] for test in oss_tests if not test["new"]}, {"TestBody", "TestMoved"})
            tests = enterprise_tests
            with patch.object(planner, "ROOT", root):
                oss = planner.runnable_changed_tests(oss_tests, "")
                enterprise = planner.runnable_changed_tests(tests, "enterprise")
            self.assertEqual(oss, {"example.test/fixture": ["TestAlias", "TestBody", "TestMoved", "TestNew", "TestPlatform", "TestRace", "TestRenamed"]})
            self.assertEqual(enterprise, {"example.test/fixture": ["TestAlias", "TestBody", "TestEnterprise", "TestMoved", "TestNew", "TestPlatform", "TestRace", "TestRenamed"]})
            unchanged = subprocess.run([str(self.binary), "--tags", "", "--base", head, "--head", head],
                                      cwd=root, check=True, capture_output=True, text=True)
            self.assertEqual(json.loads(unchanged.stdout), [])
            invalid = subprocess.run([str(self.binary), "--base", "missing-ref", "--head", head],
                                    cwd=root, capture_output=True, text=True)
            self.assertNotEqual(invalid.returncode, 0)
            source.write_text("package fixture\nfunc TestBroken( {\n")
            broken = commit()
            result = subprocess.run([str(self.binary), "--base", head, "--head", broken],
                                    cwd=root, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("parse", result.stderr)

    def test_race_measurement_end_to_end(self):
        if os.environ.get("PIPELOCK_SKIP_SCRIPT_RACE_TESTS") == "1":
            self.skipTest("skipping indirect go test -race integration test")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                # CI runners have no Git identity; fixture commits supply one.
                return subprocess.run(["git", "-c", "user.email=ci@example.invalid", "-c", "user.name=ci", *args],
                                      cwd=root, check=True,
                                      text=True, capture_output=True).stdout.strip()
            git("init", "-q")
            (root / "go.mod").write_text("module example.test/fixture\n\ngo 1.26\n")
            (root / "lib.go").write_text("package fixture\n")
            (root / "lib_test.go").write_text(
                'package fixture\nimport "testing"\nfunc TestEdited(t *testing.T) { t.Log("before") }\n')
            git("add", ".")
            git("commit", "-m", "fixture base")
            (root / "lib_test.go").write_text(
                'package fixture\nimport "testing"\nfunc TestEdited(t *testing.T) { t.Log("after") }\n'
                'func TestNew(t *testing.T) { t.Log("selected") }\n')
            (root / "enterprise_test.go").write_text(
                '//go:build enterprise\n\npackage fixture\nimport "testing"\nfunc TestEnterprise(t *testing.T) {}\n')
            git("add", ".")
            git("commit", "-m", "fixture tests")
            # The fixture fits the real budget at head, so its base is skipped;
            # forcing the pairing decision covers the over-budget path.
            for paired in (False, True):
                with self.subTest(paired=paired), patch.object(planner, "ROOT", root), redirect_stdout(io.StringIO()), \
                     patch.object(planner, "base_pair_needed", wraps=planner.base_pair_needed,
                                  **({"return_value": True} if paired else {})) as decision:
                    for tags in ("", "enterprise"):
                        result = subprocess.run([str(self.binary), "--tags", tags, "--base", "HEAD~1", "--head", "HEAD"],
                                                cwd=root, check=True, capture_output=True, text=True)
                        tests = json.loads(result.stdout)
                        stream = root / f"{paired}-{tags or 'oss'}" / "changed.json"
                        self.assertEqual(planner.measure_changed_tests(tests, tags, stream, "HEAD~1"), 0)
                        events = [json.loads(line) for line in stream.read_text().splitlines()]
                        passed = {event["Test"] for event in events if event.get("Test") and event["Action"] == "pass"}
                        self.assertEqual(passed, {"TestEdited", "TestNew", "TestEnterprise"} if tags else {"TestEdited", "TestNew"})
                        selection = json.loads(stream.with_suffix(".selection.json").read_text())
                        self.assertEqual(selection["new"], {"example.test/fixture": sorted(passed - {"TestEdited"})})
                        base_events = [json.loads(line) for line in stream.with_suffix(".base.json").read_text().splitlines()]
                        self.assertEqual({event["Test"] for event in base_events
                                          if event.get("Test") and event["Action"] == "pass"},
                                         {"TestEdited"} if paired else set())
                        # A rest package (outside the split trees) runs whole.
                        self.assertEqual(selection["whole"], ["example.test/fixture"])
                        self.assertIn("example.test/fixture", partial_overrides([stream])["packages"])
                        base_packages = partial_overrides([stream.with_suffix(".base.json")])["packages"]
                        self.assertEqual("example.test/fixture" in base_packages, paired)
                    self.assertEqual(decision.call_count, 2)



class ChangedTestRunnerTest(unittest.TestCase):
    package = "example.test/internal/proxy"

    def setUp(self):
        # Most cases cover the paired path: a shard over budget at head needs
        # its base. The skip cases below patch this back or use real loads.
        self.pairing = patch.object(planner, "base_pair_needed", return_value=True)
        self.base_pair_needed = self.pairing.start()
        self.addCleanup(patch.stopall)

    def test_merge_overrides_keeps_slowest_shared_tree_name(self):
        # Split-tree keys omit the package. Match collect() when sibling
        # packages declare the same test name, regardless of package order.
        for weights in ((90, 1), (1, 90)):
            with self.subTest(weights=weights):
                combined = {"trees": {}, "packages": {}}
                for weight in weights:
                    planner.merge_overrides(combined, {"trees": {"runtime": {"TestShared": weight}}, "packages": {}})
                self.assertEqual(combined["trees"]["runtime"]["TestShared"], 90)

    def fixture_tests(self, new=False):
        return [{"package": "./internal/proxy", "file": "internal/proxy/lib_test.go",
                 "name": "TestChanged", "new": new}]

    def resolve(self, tests, tags, import_paths):
        import_paths.update({test["package"]: self.package for test in tests})
        return {self.package: [test["name"] for test in tests]}

    def scripted_run(self, commands, events=None, status=0):
        def run(command, stream, root, remaining):
            commands.append((command, root, remaining))
            output = events if events is not None else [
                {"Action": "run", "Test": "TestChanged"},
                {"Action": "pass", "Test": "TestChanged", "Elapsed": 1},
                {"Action": "pass", "Elapsed": 2},
            ]
            for event in output:
                stream.write(json.dumps({"Package": command[-1], **event}) + "\n")
            return status
        return run

    def test_base_worktree_cleanup_removes_untracked_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args, check=True):
                return subprocess.run(["git", "-c", "user.email=ci@example.invalid", "-c", "user.name=ci", *args],
                                      cwd=root, check=check, text=True, capture_output=True)
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "base")
            revision = git("rev-parse", "HEAD").stdout.strip()
            with patch.object(planner, "ROOT", root):
                with planner.measurement_base(revision) as base:
                    (base / "untracked.txt").write_text("dirt", encoding="utf-8")
                listed = git("worktree", "list", "--porcelain").stdout
                self.assertNotIn(str(base), listed)
                with self.assertRaisesRegex(ValueError, "boom"):
                    with planner.measurement_base(revision) as base:
                        (base / "untracked.txt").write_text("dirt", encoding="utf-8")
                        raise ValueError("boom")
                listed = git("worktree", "list", "--porcelain").stdout
                self.assertNotIn("untracked.txt", listed)
                self.assertEqual(listed.count("worktree "), 1)

    def test_empty_selection_still_resolves_base(self):
        with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))) as base, \
             patch.object(planner, "runnable_changed_tests") as resolve, redirect_stdout(io.StringIO()):
            self.assertEqual(planner.measure_changed_tests([], "", Path("unused.json"), "base-sha"), 0)
            base.assert_called_once_with("base-sha")
            resolve.assert_not_called()

    def test_unresolved_base_is_not_empty_selection(self):
        with patch.object(planner.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "git")):
            with self.assertRaises(subprocess.CalledProcessError):
                planner.measure_changed_tests([], "", Path("unused.json"), "missing-ref")

    def test_unknown_classifier_fails(self):
        for test in ({}, {**self.fixture_tests()[0], "new": "false"}):
            with self.subTest(test=test), \
                 patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))):
                with self.assertRaisesRegex(ValueError, "unknown changed-test classification"):
                    planner.measure_changed_tests([test], "", Path("unused.json"), "base-sha")

    def test_unknown_go_list_result_is_not_empty_selection(self):
        for info in ([], {}, {"ImportPath": self.package},
                     {"ImportPath": self.package, "TestGoFiles": ["other_test.go"]}):
            with self.subTest(info=info), patch.object(planner.subprocess, "run", return_value=
                    subprocess.CompletedProcess([], 0, stdout=json.dumps(info))):
                with self.assertRaises(ValueError):
                    planner.runnable_changed_tests(self.fixture_tests(), "")

    def test_file_excluded_by_this_build_is_left_to_the_other_edition(self):
        # An enterprise-only test file in a package that also builds without
        # tags is go list's IgnoredGoFiles in the OSS run, not unclassified.
        excluded = {**self.fixture_tests()[0], "file": "internal/proxy/lib_enterprise_test.go", "name": "TestEnterprise"}
        cases = (
            ([excluded], {}),
            ([self.fixture_tests()[0], excluded], {self.package: ["TestChanged"]}),
        )
        for tests, want in cases:
            info = {"ImportPath": self.package, "TestGoFiles": ["lib_test.go"],
                    "IgnoredGoFiles": ["lib_enterprise_test.go"]}
            with self.subTest(tests=[test["name"] for test in tests]), \
                 patch.object(planner.subprocess, "run", return_value=
                    subprocess.CompletedProcess([], 0, stdout=json.dumps(info))):
                self.assertEqual(planner.runnable_changed_tests(tests, ""), want)

    def test_existing_changed_test_requires_base_package(self):
        with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
             patch.object(planner, "runnable_changed_tests", side_effect=self.resolve), \
             patch.object(planner, "list_packages", return_value=[]):
            with self.assertRaisesRegex(ValueError, "no base package"):
                planner.measure_changed_tests(self.fixture_tests(), "", Path("unused.json"), "base-sha")

    def test_paired_invocation_and_overrides(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "changed.json"
            commands = []
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=self.resolve), \
                 patch.object(planner, "list_packages", return_value=[self.package]), \
                 patch.object(planner, "run_measurement", side_effect=self.scripted_run(commands)), \
                 patch.object(planner, "check_budget", return_value=0) as budget, redirect_stdout(io.StringIO()):
                self.assertEqual(planner.measure_changed_tests(self.fixture_tests(), "enterprise", target, "base-sha"), 0)
            self.assertEqual(len(commands), 2)
            self.assertEqual(commands[0][0], commands[1][0])
            self.assertEqual([root for _, root, _ in commands], [planner.ROOT, Path("base")])
            command = commands[0][0]
            for flag in ("-race", "-p=1", "-parallel=2", "-count=1", "-json", "-timeout=900s"):
                self.assertIn(flag, command)
            self.assertFalse(any(arg.startswith("-cover") for arg in command))
            self.assertEqual(command[command.index("-tags") + 1], "enterprise")
            self.assertEqual(budget.call_args.args[2], budget.call_args.args[3])
            self.assertEqual(budget.call_args.args[2]["trees"]["proxy"]["TestChanged"], 1)
            self.assertEqual(budget.call_args.kwargs["introduced"], {"trees": {}, "packages": []})

    def test_new_test_has_zero_base_and_full_head_cost(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "changed.json"
            commands = []
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=self.resolve), \
                 patch.object(planner, "list_packages", return_value=[self.package]), \
                 patch.object(planner, "run_measurement", side_effect=self.scripted_run(commands)), \
                 patch.object(planner, "check_budget", return_value=1) as budget, redirect_stdout(io.StringIO()):
                self.assertEqual(planner.measure_changed_tests(self.fixture_tests(new=True), "", target, "base-sha"), 1)
            self.assertEqual(len(commands), 1)
            self.assertEqual(budget.call_args.args[2]["trees"]["proxy"]["TestChanged"], 1)
            self.assertEqual(budget.call_args.args[3]["trees"]["proxy"]["TestChanged"], 0)
            self.assertEqual(budget.call_args.kwargs["introduced"],
                             {"trees": {"proxy": ["TestChanged"]}, "packages": []})

    def test_rest_packages_measure_whole_on_both_sides(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "changed.json"
            commands = []
            package = "example.test/internal/rest"
            tests = [{"package": "./internal/rest", "file": "internal/rest/lib_test.go",
                      "name": "TestChanged", "new": True}]
            with patch.object(self, "package", package), \
                 patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=self.resolve), \
                 patch.object(planner, "list_packages", return_value=[package]), \
                 patch.object(planner, "run_measurement", side_effect=self.scripted_run(commands)), \
                 patch.object(planner, "check_budget", return_value=0) as budget, redirect_stdout(io.StringIO()):
                self.assertEqual(planner.measure_changed_tests(tests, "", target, "base-sha"), 0)
            # Replay exactly the aggregate files uploaded by CI, including the
            # whole-package selection required by the partial timing reader.
            self.assertEqual(partial_overrides([target])["packages"], {package: 2})
            self.assertEqual(partial_overrides([target.with_suffix(".base.json")])["packages"], {package: 2})
            self.assertEqual(len(commands), 2)
            self.assertFalse(any(arg.startswith("-run=") for command, _, _ in commands for arg in command))
            self.assertEqual(budget.call_args.args[2]["packages"], {package: 2})
            self.assertEqual(budget.call_args.args[3]["packages"], {package: 2})
            # The package exists on the base, so its new test is inside the
            # paired whole-package total rather than a zero-base charge.
            self.assertEqual(budget.call_args.kwargs["introduced"], {"trees": {}, "packages": []})

    def test_bases_are_not_run_when_every_shard_fits_at_head(self):
        package = "example.test/internal/rest"
        tests = [{"package": "./internal/rest", "file": "internal/rest/lib_test.go", "name": "TestChanged", "new": False}]
        self.base_pair_needed.return_value = False
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "changed.json"
            commands = []
            with patch.object(self, "package", package), \
                 patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=self.resolve), \
                 patch.object(planner, "list_packages", return_value=[package]), \
                 patch.object(planner, "run_measurement", side_effect=self.scripted_run(commands)), \
                 patch.object(planner, "check_budget", return_value=0) as budget, \
                 redirect_stdout(io.StringIO()) as out:
                self.assertEqual(planner.measure_changed_tests(tests, "", target, "base-sha"), 0)
                self.assertEqual(target.with_suffix(".base.json").read_text(), "")
                self.assertEqual(partial_overrides([target.with_suffix(".base.json")]), {"trees": {}, "packages": {}})
                self.assertEqual(partial_overrides([target])["packages"], {package: 2})
            self.assertEqual([root for _, root, _ in commands], [planner.ROOT])
            # The decision saw the head measurement, and the gate gets no base.
            self.assertEqual(self.base_pair_needed.call_args.args[1]["packages"], {package: 2})
            self.assertEqual(budget.call_args.args[2]["packages"], {package: 2})
            self.assertIsNone(budget.call_args.args[3])
            self.assertIn("base measurement cannot change the verdict", out.getvalue())

    def test_base_is_needed_only_when_a_head_load_exceeds_the_budget(self):
        package = "example.test/internal/rest"
        plan = {"trees": {}, "names": {tree: [] for tree in planner.TEST_SPLITS},
                "packages": {package: 400.0}, "inventory": [package]}
        budget = planner.SHARD_BUDGET_SECONDS
        self.pairing.stop()
        for head, needed in ((budget - 1, False), (budget, False), (budget + 1, True)):
            with self.subTest(head=head):
                self.assertEqual(planner.base_pair_needed("", {"trees": {}, "packages": {package: head}}, plan), needed)
        # When the head fits, no base changes the verdict: a faster base, a base
        # with inherited debt, and no base all pass. Over budget, the base is
        # what separates inherited debt from this change's growth.
        fits = {"trees": {}, "packages": {package: budget - 1}}
        over = {"trees": {}, "packages": {package: budget + 1}}
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            for base in (None, {"trees": {}, "packages": {package: 0.0}},
                         {"trees": {}, "packages": {package: budget + 100}}):
                self.assertEqual(planner.check_budget("", budget, fits, base, plan,
                                                      introduced={"trees": {}, "packages": []}), 0)
            self.assertEqual(planner.check_budget("", budget, over, None, plan), 1)
            self.assertEqual(planner.check_budget("", budget, over, {"trees": {}, "packages": {package: budget + 100}},
                                                  plan, introduced={"trees": {}, "packages": []}), 0)

    def test_edited_head_over_budget_still_fails_when_its_base_cannot_start(self):
        # The head is the evidence the gate already paid for. A missed base
        # must not replace it with the recorded weight and pass.
        self.pairing.stop()
        budget = planner.SHARD_BUDGET_SECONDS
        cases = (
            ("rest", "example.test/internal/rest", False),
            ("tree", "example.test/internal/proxy", True),
        )
        for kind, package, tree in cases:
            for recorded, measured, expected in (
                (400.0, budget + 50, 1),
                (budget + 100, budget + 150, 0),
                (budget - 1, budget - 1, 0),
            ):
                with self.subTest(kind=kind, recorded=recorded, measured=measured):
                    now = [0.0]
                    names = {name: [] for name in planner.TEST_SPLITS}
                    plan = {"trees": {}, "names": names, "packages": {}, "inventory": []}
                    if tree:
                        plan["trees"] = {"proxy": {"TestChanged": recorded}}
                        plan["names"]["proxy"] = ["TestChanged"]
                    else:
                        plan["packages"] = {package: recorded}
                        plan["inventory"] = [package]
                    tests = [{"package": "./" + package.split("/", 1)[1], "file": "x_test.go",
                              "name": "TestChanged", "new": False}]

                    def resolve(tests, tags, import_paths, package=package):
                        import_paths[tests[0]["package"]] = package
                        return {package: ["TestChanged"]}

                    def run(command, stream, root, remaining, package=package, measured=measured):
                        for event in ({"Action": "run", "Test": "TestChanged"},
                                      {"Action": "pass", "Test": "TestChanged", "Elapsed": measured},
                                      {"Action": "pass", "Elapsed": measured}):
                            stream.write(json.dumps({"Package": package, **event}) + "\n")
                        now[0] += 50.0
                        return 0

                    with tempfile.TemporaryDirectory() as directory, \
                         patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                         patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
                         patch.object(planner, "prediction_plan", return_value=plan), \
                         patch.object(planner, "list_packages", return_value=[package]), \
                         patch.object(planner, "run_measurement", side_effect=run), \
                         redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                        target = Path(directory) / "changed.json"
                        # 100s runs the head (50s) and leaves the base short of the start floor.
                        # The under-budget case has the same clock; it must not run the base at all.
                        status = planner.measure_changed_tests(
                            tests, "", target, "base-sha", deadline_seconds=100, clock=lambda: now[0])
                        self.assertEqual(status, expected, out.getvalue())
                        if measured != recorded:
                            self.assertIn(f"{measured:.3f}s", out.getvalue())
                        if expected == 0 and measured <= budget:
                            self.assertIn("base measurement cannot change the verdict", out.getvalue())
                            self.assertEqual(target.with_suffix(".base.json").read_text(), "")
                        elif expected == 1:
                            self.assertIn("Changed test base not re-measured", out.getvalue())
                            self.assertGreater(target.stat().st_size, 0)
                            self.assertIn("OVER", out.getvalue())

    def test_skipped_selected_test_completes_and_keeps_recorded_weight(self):
        # An environment-gated test that always calls t.Skip in CI costs only
        # its skip there; editing it must not fail measurement, and a skip is
        # not a full measurement, so the recorded weight stays in place.
        events = [
            {"Action": "run", "Test": "TestChanged"},
            {"Action": "skip", "Test": "TestChanged", "Elapsed": 0},
            {"Action": "pass", "Elapsed": 1},
        ]
        for recorded in (0.0, 42.0):
            with self.subTest(recorded=recorded), tempfile.TemporaryDirectory() as directory, \
                 patch.object(planner, "run_measurement", side_effect=self.scripted_run([], events)), \
                 patch("scripts.ci_test_durations.load_durations", return_value={"proxy": {"TestChanged": recorded}}), \
                 redirect_stdout(io.StringIO()):
                overrides = planner.measured_selection({self.package: ["TestChanged"]}, [], "", Path(directory) / "run.json",
                                                       planner.ROOT, lambda: planner.MEASURE_DEADLINE_SECONDS)
            self.assertEqual(overrides["trees"]["proxy"]["TestChanged"], recorded)

    def test_unrecorded_skip_cannot_stand_in_for_a_race_shard_measurement(self):
        if os.environ.get("PIPELOCK_SKIP_SCRIPT_RACE_TESTS") == "1":
            self.skipTest("skipping indirect go test -race integration test")
        # The CI race jobs set TEST_SHARD; changed-test measurement does not.
        # Use real Go output to show why an unrecorded skip is not a zero-cost
        # measurement of what the shard will run.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.mod").write_text(f"module {self.package}\n\ngo 1.26\n")
            (root / "lib_test.go").write_text('''package proxy
import ("os"; "testing")
func TestChanged(t *testing.T) {
    if os.Getenv("TEST_SHARD") == "" { t.Skip("outside the race shard") }
    t.Log("race shard work")
}
''')
            target = root / "run.json"
            with patch.dict("os.environ", {"TEST_SHARD": ""}), \
                 patch("scripts.ci_test_durations.load_durations", return_value={}), \
                 redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "skipped without a recorded weight"):
                    planner.measured_selection({self.package: ["TestChanged"]}, [], "", target,
                                               root, lambda: planner.MEASURE_DEADLINE_SECONDS)
            events = [json.loads(line) for line in target.read_text().splitlines()]
            self.assertTrue(any(e.get("Test") == "TestChanged" and e["Action"] == "skip" for e in events))
            with patch.dict("os.environ", {"TEST_SHARD": "proxy-0"}):
                result = subprocess.run(
                    ["go", "test", "-race", "-p=1", "-parallel=2", "-timeout=15m", "-count=1", "-json", self.package],
                    cwd=root, check=True, capture_output=True, text=True,
                )
            events = [json.loads(line) for line in result.stdout.splitlines()]
            self.assertTrue(any(e.get("Test") == "TestChanged" and e["Action"] == "pass" for e in events))

    def test_skipped_subtest_charges_unmeasured_floor_and_cannot_bypass_the_gate(self):
        if os.environ.get("PIPELOCK_SKIP_SCRIPT_RACE_TESTS") == "1":
            self.skipTest("skipping indirect go test -race integration test")
        # Measurement accepts a platform subtest skip. An unrecorded parent must
        # still cost the unmeasured floor, or a zero weight passes the budget
        # gate that refuses an unmeasured new test.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.mod").write_text(f"module {self.package}\n\ngo 1.26\n")
            (root / "lib_test.go").write_text('''package proxy
import "testing"
func TestParent(t *testing.T) {
    t.Run("skipped", func(t *testing.T) { t.Skip("platform") })
}
''')
            target = root / "run.json"
            with patch("scripts.ci_test_durations.load_durations", return_value={}), \
                 redirect_stdout(io.StringIO()):
                overrides = planner.measured_selection(
                    {self.package: ["TestParent"]}, [], "", target, root,
                    lambda: planner.MEASURE_DEADLINE_SECONDS)
            events = [json.loads(line) for line in target.read_text().splitlines()]
            self.assertTrue(any(e.get("Test") == "TestParent/skipped" and e["Action"] == "skip" for e in events))
            self.assertTrue(any(e.get("Test") == "TestParent" and e["Action"] == "pass" for e in events))
        self.assertEqual(overrides["trees"]["proxy"]["TestParent"], planner.MIN_UNMEASURED_SECONDS)
        plan = {
            "trees": {},
            "packages": {},
            "names": {tree: ["TestParent"] if tree == "proxy" else [] for tree in planner.TEST_SPLITS},
            "inventory": [],
        }
        base = {"trees": {"proxy": {"TestParent": 0.0}}, "packages": {}}
        introduced = {"trees": {"proxy": ["TestParent"]}, "packages": []}
        below = planner.MIN_UNMEASURED_SECONDS - 0.1
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(planner.check_budget(
                "", below, overrides, base, plan, introduced=introduced), 1)
            free = {"trees": {"proxy": {"TestParent": 0.0}}, "packages": {}}
            self.assertEqual(planner.check_budget(
                "", below, free, base, plan, introduced=introduced), 0)
        # A recorded weight still wins, and the selection is not refused.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "go.mod").write_text(f"module {self.package}\n\ngo 1.26\n")
            (root / "lib_test.go").write_text('''package proxy
import "testing"
func TestParent(t *testing.T) {
    t.Run("skipped", func(t *testing.T) { t.Skip("platform") })
}
''')
            with patch("scripts.ci_test_durations.load_durations", return_value={"proxy": {"TestParent": 100}}), \
                 redirect_stdout(io.StringIO()):
                recorded = planner.measured_selection(
                    {self.package: ["TestParent"]}, [], "", Path(directory) / "run.json", root,
                    lambda: planner.MEASURE_DEADLINE_SECONDS)
        self.assertEqual(recorded["trees"]["proxy"]["TestParent"], 100)

    def test_missing_skipped_failed_or_invalid_terminal_events_fail_closed(self):
        cases = [
            [{"Action": "pass", "Elapsed": 1}],
            [{"Action": "pass", "Test": "TestChanged", "Elapsed": 1}],
            [{"Action": "run", "Test": "TestChanged"}, {"Action": "pass", "Elapsed": 1}],
            [{"Action": "fail", "Test": "TestChanged", "Elapsed": 1}],
            [{"Action": "pass", "Test": "TestChanged", "Elapsed": float("nan")}],
            [{"Action": "pass", "Test": "TestChanged", "Elapsed": -1}],
        ]
        for events in cases:
            with self.subTest(events=events), tempfile.TemporaryDirectory() as directory, \
                 patch.object(planner, "run_measurement", side_effect=self.scripted_run([], events)), \
                 redirect_stdout(io.StringIO()):
                with self.assertRaises(ValueError):
                    planner.measured_selection({self.package: ["TestChanged"]}, [], "", Path(directory) / "run.json",
                                               planner.ROOT, lambda: planner.MEASURE_DEADLINE_SECONDS)

    def test_build_output_and_subtest_skips_are_not_failures(self):
        # A successful build's toolchain output is a build event keyed by
        # ImportPath (go help buildjson), and a selected test may skip some
        # subtests; neither is a missing or skipped measurement.
        events = [
            {"Action": "run", "Test": "TestChanged"},
            {"Action": "run", "Test": "TestChanged/linux"},
            {"Action": "skip", "Test": "TestChanged/windows", "Elapsed": 0},
            {"Action": "pass", "Test": "TestChanged/linux", "Elapsed": 1},
            {"Action": "pass", "Test": "TestChanged", "Elapsed": 1},
            {"Action": "pass", "Elapsed": 2},
        ]
        def run(command, stream, root, remaining):
            stream.write(json.dumps({"ImportPath": command[-1], "Action": "build-output", "Output": "warning\n"}) + "\n")
            for event in events:
                stream.write(json.dumps({"Package": command[-1], **event}) + "\n")
            return 0
        with tempfile.TemporaryDirectory() as directory, patch.object(planner, "run_measurement", side_effect=run), \
             redirect_stdout(io.StringIO()):
            overrides = planner.measured_selection({self.package: ["TestChanged"]}, [], "", Path(directory) / "run.json",
                                                   planner.ROOT, lambda: planner.MEASURE_DEADLINE_SECONDS)
        self.assertEqual(overrides["trees"]["proxy"]["TestChanged"], 1)
        # A build failure still has no Package and is not a successful result.
        def failed(command, stream, root, remaining):
            stream.write(json.dumps({"ImportPath": command[-1], "Action": "build-fail"}) + "\n")
            return 0
        with tempfile.TemporaryDirectory() as directory, patch.object(planner, "run_measurement", side_effect=failed), \
             redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "unexpected measurement event"):
                planner.measured_selection({self.package: ["TestChanged"]}, [], "", Path(directory) / "run.json",
                                           planner.ROOT, lambda: planner.MEASURE_DEADLINE_SECONDS)

    def test_base_package_discovery_is_inside_the_deadline(self):
        with patch.object(planner.subprocess, "run", side_effect=subprocess.TimeoutExpired("go list", 1)) as run:
            with self.assertRaisesRegex(ValueError, "measurement timeout: package discovery"):
                planner.list_packages("race", root=Path("base"), tests_only=True, timeout=1)
        self.assertEqual(run.call_args.kwargs["timeout"], 1)

    def test_base_package_discovery_receives_remaining_pair_deadline(self):
        for elapsed in (2, 30):
            with self.subTest(elapsed=elapsed), \
                 patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=self.resolve), \
                 patch.object(planner, "prediction_plan", return_value={}), \
                 patch.object(planner, "list_packages", side_effect=ValueError("discovery timeout")) as discovery, \
                 patch.object(planner, "run_measurement") as run:
                # The first read checks expiry; the next read supplies the
                # subprocess timeout. Both share the pair's start time.
                ticks = iter([10, 10 + elapsed, 10 + elapsed + 1])
                message = "discovery timeout" if elapsed < 30 else "deadline reached before base package discovery"
                with self.assertRaisesRegex(ValueError, message):
                    planner.measure_changed_tests(self.fixture_tests(), "enterprise", Path("unused.json"), "base-sha",
                                                  deadline_seconds=30, clock=lambda: next(ticks))
                if elapsed < 30:
                    discovery.assert_called_once_with("race,enterprise", root=Path("base"),
                                                      tests_only=True, timeout=27)
                else:
                    discovery.assert_not_called()
                run.assert_not_called()

    def paired_deadline_run(self, new_second, step=50.0, deadline=150.0):
        """Measure two packages, every head before any base, on a clock each run advances."""
        first, second = "example.test/internal/proxy", "example.test/internal/scanner"
        tests = [
            {"package": "./internal/proxy", "file": "internal/proxy/a_test.go", "name": "TestFirst", "new": False},
            {"package": "./internal/scanner", "file": "internal/scanner/b_test.go", "name": "TestSecond", "new": new_second},
        ]
        def resolve(tests, tags, import_paths):
            import_paths.update({"./internal/proxy": first, "./internal/scanner": second})
            return {first: ["TestFirst"], second: ["TestSecond"]}
        now = [0.0]
        commands = []
        def run(command, stream, root, remaining):
            commands.append((command[-1], root))
            name = command[-2].split("(?:", 1)[-1].rstrip(")$").removeprefix("^")
            for event in ({"Action": "run", "Test": name}, {"Action": "pass", "Test": name, "Elapsed": 1},
                          {"Action": "pass", "Elapsed": 2}):
                stream.write(json.dumps({"Package": command[-1], **event}) + "\n")
            now[0] += step
            return 0
        return first, second, tests, resolve, now, commands, run, deadline

    def test_deadline_keeps_edited_head_when_its_base_cannot_start(self):
        first, second, tests, resolve, now, commands, run, deadline = self.paired_deadline_run(
            new_second=False, deadline=170.0)
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
             patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
             patch.object(planner, "prediction_plan", return_value={}), \
             patch.object(planner, "list_packages", return_value=[first, second]), \
             patch.object(planner, "exact_names_regex", side_effect=lambda names: "^(?:" + "|".join(names) + ")$"), \
             patch.object(planner, "run_measurement", side_effect=run), \
             patch.object(planner, "check_budget", return_value=0) as budget, \
             redirect_stdout(io.StringIO()) as out:
            target = Path(directory) / "changed.json"
            self.assertEqual(planner.measure_changed_tests(tests, "", target, "base-sha", deadline_seconds=deadline,
                                                           clock=lambda: now[0]), 0)
            selection = json.loads(target.with_suffix(".selection.json").read_text(encoding="utf-8"))
            base_selection = json.loads(target.with_suffix(".base.selection.json").read_text(encoding="utf-8"))
        self.assertEqual(selection["skipped"], [])
        self.assertEqual(base_selection["skipped"], [second])
        # Both heads run, then the first base (70s left). The second base cannot
        # start (20s left); its head stays, compared with the recorded base.
        self.assertEqual(commands, [(first, planner.ROOT), (second, planner.ROOT), (first, Path("base"))])
        self.assertIn(f"::warning title=Changed test base not re-measured::{second}", out.getvalue())
        self.assertNotIn("Changed test not re-measured", out.getvalue())
        head, base = budget.call_args.args[2], budget.call_args.args[3]
        self.assertEqual(head["trees"].get("proxy"), {"TestFirst": 1})
        self.assertEqual(base["trees"].get("proxy"), {"TestFirst": 1})
        self.assertEqual(head["trees"].get("scanner"), {"TestSecond": 1})
        self.assertNotIn("scanner", base["trees"])

    def test_deadline_refuses_unmeasured_new_tests(self):
        first, second, tests, resolve, now, commands, run, deadline = self.paired_deadline_run(new_second=True)
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
             patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
             patch.object(planner, "prediction_plan", return_value={}), \
             patch.object(planner, "list_packages", return_value=[first, second]), \
             patch.object(planner, "exact_names_regex", side_effect=lambda names: "^(?:" + "|".join(names) + ")$"), \
             patch.object(planner, "run_measurement", side_effect=run), \
             patch.object(planner, "check_budget", return_value=0), redirect_stdout(io.StringIO()):
            # New tests go first, so they are measured even though they sort later.
            self.assertEqual(planner.measure_changed_tests(tests, "", Path(directory) / "changed.json", "base-sha",
                                                           deadline_seconds=deadline, clock=lambda: now[0]), 0)
        self.assertEqual(commands[0], (second, planner.ROOT))
        now[0] = 0.0
        commands.clear()
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
             patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
             patch.object(planner, "prediction_plan", return_value={}), \
             patch.object(planner, "list_packages", return_value=[first, second]), \
             patch.object(planner, "exact_names_regex", side_effect=lambda names: "^(?:" + "|".join(names) + ")$"), \
             patch.object(planner, "run_measurement", side_effect=run), \
             patch.object(planner, "check_budget", return_value=0), redirect_stdout(io.StringIO()):
            # With no time left for the new-test package, the gate fails rather than skipping it.
            # The run starts at 0; every later reading has 30s left, under the start floor.
            readings = iter([0.0])
            with self.assertRaisesRegex(ValueError, "new tests have no recorded weight"):
                planner.measure_changed_tests(tests, "", Path(directory) / "changed.json", "base-sha",
                                              deadline_seconds=deadline,
                                              clock=lambda: next(readings, deadline - 30))
        self.assertEqual(commands, [])

    def deadline_killed_run(self, new_second, kill_root):
        """Like paired_deadline_run, but the second package's run on kill_root hits the deadline."""
        first, second, tests, resolve, now, commands, run, _ = self.paired_deadline_run(new_second=new_second)

        def killing(command, stream, root, remaining):
            if command[-1] == second and root == kill_root:
                commands.append((command[-1], root))
                now[0] += remaining
                raise planner.MeasurementDeadline("changed-test measurement timeout")
            return run(command, stream, root, remaining)
        return first, second, tests, resolve, now, commands, killing

    def measure_with(self, tests, resolve, run, now, deadline, directory):
        first, second = "example.test/internal/proxy", "example.test/internal/scanner"
        with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
             patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
             patch.object(planner, "prediction_plan", return_value={}), \
             patch.object(planner, "list_packages", return_value=[first, second]), \
             patch.object(planner, "exact_names_regex", side_effect=lambda names: "^(?:" + "|".join(names) + ")$"), \
             patch.object(planner, "run_measurement", side_effect=run), \
             patch.object(planner, "base_pair_needed", return_value=True), \
             patch.object(planner, "check_budget", return_value=0) as budget, \
             redirect_stdout(io.StringIO()) as out:
            status = planner.measure_changed_tests(tests, "", Path(directory) / "changed.json", "base-sha",
                                                   deadline_seconds=deadline, clock=lambda: now[0])
        return status, budget, out.getvalue()

    def test_deadline_mid_run_skips_an_edited_head_like_an_unstarted_one(self):
        # The second package starts with time left and is still running at the
        # deadline. It keeps its recorded weight with a warning instead of
        # failing the whole gate.
        first, second, tests, resolve, now, commands, run = self.deadline_killed_run(False, planner.ROOT)
        with tempfile.TemporaryDirectory() as directory:
            status, budget, out = self.measure_with(tests, resolve, run, now, 1000.0, directory)
            target = Path(directory) / "changed.json"
            selection = json.loads(target.with_suffix(".selection.json").read_text(encoding="utf-8"))
        self.assertEqual(status, 0)
        self.assertEqual(selection["skipped"], [second])
        self.assertIn("Changed test not re-measured::" + second, out)
        self.assertEqual(budget.call_args.args[2]["trees"].get("proxy"), {"TestFirst": 1})
        self.assertNotIn("scanner", budget.call_args.args[2]["trees"])

    def test_deadline_mid_run_still_fails_a_new_test_head(self):
        # A new test has no recorded weight to fall back on.
        first, second, tests, resolve, now, commands, run = self.deadline_killed_run(True, planner.ROOT)
        with tempfile.TemporaryDirectory() as directory, \
             self.assertRaisesRegex(ValueError, "changed-test measurement timeout"):
            self.measure_with(tests, resolve, run, now, 1000.0, directory)

    def test_deadline_mid_run_still_fails_when_the_killed_stream_recorded_a_failure(self):
        # The shared deadline SIGKILLs the process, so there is no exit code.
        # A fail event already flushed is the same failed measurement as a
        # nonzero exit and must not fall through to the recorded-weight skip.
        first, second, tests, resolve, now, commands, plain, _ = self.paired_deadline_run(new_second=False)

        def killing(command, stream, root, remaining):
            if command[-1] == second and root == planner.ROOT:
                commands.append((command[-1], root))
                stream.write(json.dumps({
                    "Package": command[-1], "Action": "fail", "Test": "TestSecond", "Elapsed": 1,
                }) + "\n")
                stream.flush()
                now[0] += remaining
                raise planner.MeasurementDeadline("changed-test measurement timeout")
            return plain(command, stream, root, remaining)

        with tempfile.TemporaryDirectory() as directory, \
             self.assertRaisesRegex(ValueError, "changed-test race run failed"):
            self.measure_with(tests, resolve, killing, now, 1000.0, directory)

    def test_deadline_mid_run_still_fails_after_a_recorded_build_failure(self):
        # go test -json reports a compile failure as build-fail, with no fail
        # event for the test. It is still a recorded failure.
        first, second, tests, resolve, now, commands, plain, _ = self.paired_deadline_run(new_second=False)

        def killing(command, stream, root, remaining):
            if command[-1] == second and root == planner.ROOT:
                stream.write(json.dumps({"ImportPath": command[-1] + ".test", "Action": "build-fail"}) + "\n")
                stream.flush()
                now[0] += remaining
                raise planner.MeasurementDeadline("changed-test measurement timeout")
            return plain(command, stream, root, remaining)

        with tempfile.TemporaryDirectory() as directory, \
             self.assertRaisesRegex(ValueError, "changed-test race run failed"):
            self.measure_with(tests, resolve, killing, now, 1000.0, directory)

    def test_deadline_mid_run_keeps_the_head_when_its_base_is_killed(self):
        first, second, tests, resolve, now, commands, run = self.deadline_killed_run(False, Path("base"))
        with tempfile.TemporaryDirectory() as directory:
            status, budget, out = self.measure_with(tests, resolve, run, now, 1000.0, directory)
            base = (Path(directory) / "changed.json").with_suffix(".base.json")
            base_selection = json.loads(base.with_suffix(".selection.json").read_text(encoding="utf-8"))
        self.assertEqual(status, 0)
        self.assertIn(second, base_selection["skipped"])
        self.assertIn("Changed test base not re-measured::" + second, out)
        self.assertEqual(budget.call_args.args[2]["trees"].get("scanner"), {"TestSecond": 1})

    def test_a_failing_measurement_still_fails_the_gate(self):
        first, second, tests, resolve, now, commands, run, _ = self.paired_deadline_run(new_second=False)

        def failing(command, stream, root, remaining):
            run(command, stream, root, remaining)
            return 1 if command[-1] == second else 0
        with tempfile.TemporaryDirectory() as directory, \
             self.assertRaisesRegex(ValueError, "changed-test race run failed"):
            self.measure_with(tests, resolve, failing, now, 1000.0, directory)

    def test_deadline_keeps_a_measured_head_when_no_base_can_start(self):
        first, second, tests, resolve, now, commands, run, deadline = self.paired_deadline_run(
            new_second=False, step=50.0, deadline=105.0)
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
             patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
             patch.object(planner, "prediction_plan", return_value={}), \
             patch.object(planner, "list_packages", return_value=[first, second]), \
             patch.object(planner, "exact_names_regex", side_effect=lambda names: "^(?:" + "|".join(names) + ")$"), \
             patch.object(planner, "run_measurement", side_effect=run), \
             patch.object(planner, "check_budget", return_value=0) as budget, redirect_stdout(io.StringIO()):
            planner.measure_changed_tests(tests, "", Path(directory) / "changed.json", "base-sha",
                                          deadline_seconds=deadline, clock=lambda: now[0])
            target = Path(directory) / "changed.json"
            base = target.with_suffix(".base.json")
            self.assertEqual(partial_overrides([target]), budget.call_args.args[2])
            self.assertEqual(partial_overrides([base]), budget.call_args.args[3])
            selection = json.loads(base.with_suffix(".selection.json").read_text())
            self.assertEqual(selection["selected"], {first: ["TestFirst"], second: ["TestSecond"]})
            self.assertEqual(selection["skipped"], [first, second])
            self.assertEqual(json.loads(target.with_suffix(".selection.json").read_text())["skipped"], [second])
        # The first head ran (105s left) and is kept. The second head could not
        # start (55s left). The first base could not start either.
        self.assertEqual(commands, [(first, planner.ROOT)])
        self.assertEqual(budget.call_args.args[2]["trees"].get("proxy"), {"TestFirst": 1})
        self.assertNotIn("proxy", budget.call_args.args[3]["trees"])
        self.assertNotIn("scanner", budget.call_args.args[2]["trees"])
        self.assertNotIn("scanner", budget.call_args.args[3]["trees"])

    def test_deadline_all_edited_packages_skipped_with_nested_output(self):
        first, second, tests, resolve, now, commands, run, _ = self.paired_deadline_run(new_second=False)
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
             patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
             patch.object(planner, "prediction_plan", return_value={}), \
             patch.object(planner, "list_packages", return_value=[first, second]), \
             patch.object(planner, "run_measurement", side_effect=run), \
             patch.object(planner, "check_budget", return_value=0) as budget, redirect_stdout(io.StringIO()):
            target = Path(directory) / "nested" / "changed.json"
            self.assertEqual(planner.measure_changed_tests(tests, "", target, "base-sha",
                                                           deadline_seconds=50, clock=lambda: now[0]), 0)
            self.assertEqual(target.read_text(), "")
            self.assertEqual(target.with_suffix(".base.json").read_text(), "")
            selection = json.loads(target.with_suffix(".selection.json").read_text())
            self.assertEqual(selection["skipped"], [first, second])
            # Both empty aggregates replay through the real reader as empty maps.
            self.assertEqual(partial_overrides([target]), {"trees": {}, "packages": {}})
            self.assertEqual(partial_overrides([target.with_suffix(".base.json")]), {"trees": {}, "packages": {}})
            # An empty stream whose selection names a package it did not skip is incomplete.
            selection["skipped"] = [first]
            target.with_suffix(".selection.json").write_text(json.dumps(selection))
            with self.assertRaisesRegex(ValueError, "incomplete or failed"):
                partial_overrides([target])
        self.assertEqual(commands, [])
        self.assertEqual(budget.call_args.args[2], {"trees": {}, "packages": {}})
        self.assertEqual(budget.call_args.args[3], {"trees": {}, "packages": {}})

    def test_skipped_package_keeps_recorded_weight_for_a_shared_test_name(self):
        # Tree weights are keyed by name. A measured package must not lower a
        # skipped package's recorded weight for the same name on either side.
        first, second = "example.test/internal/proxy", "example.test/internal/proxy/inner"
        tests = [
            {"package": "./internal/proxy", "file": "internal/proxy/a_test.go", "name": "TestShared", "new": False},
            {"package": "./internal/proxy/inner", "file": "internal/proxy/inner/b_test.go", "name": "TestShared", "new": False},
        ]
        def resolve(tests, tags, import_paths):
            import_paths.update({"./internal/proxy": first, "./internal/proxy/inner": second})
            return {first: ["TestShared"], second: ["TestShared"]}
        now = [0.0]
        def run(command, stream, root, remaining):
            for event in ({"Action": "run", "Test": "TestShared"},
                          {"Action": "pass", "Test": "TestShared", "Elapsed": 1},
                          {"Action": "pass", "Elapsed": 2}):
                stream.write(json.dumps({"Package": command[-1], **event}) + "\n")
            now[0] += 50.0
            return 0
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
             patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
             patch.object(planner, "prediction_plan", return_value={"trees": {"proxy": {"TestShared": 90.0}}}), \
             patch.object(planner, "list_packages", return_value=[first, second]), \
             patch.object(planner, "run_measurement", side_effect=run), \
             patch.object(planner, "check_budget", return_value=0) as budget, redirect_stdout(io.StringIO()):
            # 100s measures the first head only. The second head never starts, so
            # its recorded weight must survive the first package's measurement.
            planner.measure_changed_tests(tests, "", Path(directory) / "changed.json", "base-sha",
                                          deadline_seconds=100, clock=lambda: now[0])
        self.assertEqual(budget.call_args.args[2]["trees"]["proxy"]["TestShared"], 90.0)
        self.assertEqual(budget.call_args.args[3]["trees"]["proxy"]["TestShared"], 90.0)

    def test_skipped_base_keeps_shared_name_record_without_replacing_head(self):
        first, second = "example.test/internal/proxy", "example.test/internal/proxy/inner"
        for head, expected in ((1000.0, 0), (850.0, 0)):
            with self.subTest(head=head):
                tests = [{"package": "./" + pkg.split("/", 1)[1], "file": "x_test.go",
                          "name": "TestShared", "new": False} for pkg in (first, second)]
                plan = {"trees": {"proxy": {"TestShared": 900.0}},
                        "names": {tree: [] for tree in planner.TEST_SPLITS}, "packages": {}, "inventory": []}
                plan["names"]["proxy"] = ["TestShared"]
                now = [0.0]
                commands = []

                def resolve(tests, tags, import_paths):
                    import_paths.update({test["package"]: pkg for test, pkg in zip(tests, (first, second))})
                    return {first: ["TestShared"], second: ["TestShared"]}

                def run(command, stream, root, remaining):
                    package = command[-1]
                    commands.append((package, root))
                    seconds = head if package == second else 1.0
                    for event in ({"Action": "run", "Test": "TestShared"},
                                  {"Action": "pass", "Test": "TestShared", "Elapsed": seconds},
                                  {"Action": "pass", "Elapsed": seconds}):
                        stream.write(json.dumps({"Package": package, **event}) + "\n")
                    now[0] += 50.0
                    return 0

                with tempfile.TemporaryDirectory() as directory, \
                     patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                     patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
                     patch.object(planner, "prediction_plan", return_value=plan), \
                     patch.object(planner, "list_packages", return_value=[first, second]), \
                     patch.object(planner, "run_measurement", side_effect=run), \
                     patch("scripts.ci_test_durations.load_durations", return_value=plan["trees"]), \
                     patch.object(planner, "check_budget", wraps=planner.check_budget) as budget, \
                     redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
                    target = Path(directory) / "changed.json"
                    status = planner.measure_changed_tests(tests, "", target, "base-sha",
                                                           deadline_seconds=200, clock=lambda: now[0])
                    self.assertEqual(status, expected, output.getvalue())
                    measured_head, base = budget.call_args.args[2:4]
                    self.assertEqual(measured_head["trees"]["proxy"]["TestShared"], head)
                    self.assertEqual(base["trees"]["proxy"]["TestShared"], 900.0)
                    self.assertEqual(partial_overrides([target]), measured_head)
                    self.assertEqual(partial_overrides([target.with_suffix(".base.json")]), base)
                    selection = json.loads(target.with_suffix(".base.selection.json").read_text())
                    self.assertEqual(selection["selected"][second], ["TestShared"])
                    self.assertEqual(selection["skipped"], [second])
                    self.assertIn("Changed test base not re-measured", output.getvalue())
                    self.assertEqual("Shard already over budget" in output.getvalue(), head > 900.0)
                self.assertEqual(commands, [(first, planner.ROOT), (second, planner.ROOT), (first, Path("base"))])

    def test_skipped_name_keeps_recorded_weight_even_if_inventory_misses_it(self):
        # The declaration inventory can miss a name; a skipped package's
        # recorded weight is then carried as an explicit override on both sides.
        first, second, tests, resolve, now, commands, run, deadline = self.paired_deadline_run(new_second=False)
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
             patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
             patch.object(planner, "prediction_plan", return_value={"trees": {"scanner": {"TestSecond": 70.0}}}), \
             patch.object(planner, "list_packages", return_value=[first, second]), \
             patch.object(planner, "exact_names_regex", side_effect=lambda names: "^(?:" + "|".join(names) + ")$"), \
             patch.object(planner, "run_measurement", side_effect=run), \
             patch.object(planner, "check_budget", return_value=0) as budget, redirect_stdout(io.StringIO()):
            # 100s measures the first head only, so the skipped scanner test is
            # the one whose recorded weight has to be kept.
            planner.measure_changed_tests(tests, "", Path(directory) / "changed.json", "base-sha",
                                          deadline_seconds=100, clock=lambda: now[0])
        self.assertEqual(budget.call_args.args[2]["trees"]["scanner"], {"TestSecond": 70.0})
        self.assertEqual(budget.call_args.args[3]["trees"]["scanner"], {"TestSecond": 70.0})

    def test_new_test_zero_base_does_not_erase_a_skipped_shared_name(self):
        # A new test is charged against a zero base, but a skipped package's
        # existing test with the same name keeps its recorded base weight.
        first, second = "example.test/internal/proxy", "example.test/internal/proxy/inner"
        tests = [
            {"package": "./internal/proxy", "file": "internal/proxy/a_test.go", "name": "TestShared", "new": True},
            {"package": "./internal/proxy/inner", "file": "internal/proxy/inner/b_test.go", "name": "TestShared", "new": False},
        ]
        def resolve(tests, tags, import_paths):
            import_paths.update({"./internal/proxy": first, "./internal/proxy/inner": second})
            return {first: ["TestShared"], second: ["TestShared"]}
        now = [0.0]
        def run(command, stream, root, remaining):
            for event in ({"Action": "run", "Test": "TestShared"},
                          {"Action": "pass", "Test": "TestShared", "Elapsed": 1},
                          {"Action": "pass", "Elapsed": 2}):
                stream.write(json.dumps({"Package": command[-1], **event}) + "\n")
            now[0] += 100.0
            return 0
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
             patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
             patch.object(planner, "prediction_plan", return_value={"trees": {"proxy": {"TestShared": 90.0}}}), \
             patch.object(planner, "list_packages", return_value=[first, second]), \
             patch.object(planner, "run_measurement", side_effect=run), \
             patch.object(planner, "check_budget", return_value=0) as budget, redirect_stdout(io.StringIO()):
            planner.measure_changed_tests(tests, "", Path(directory) / "changed.json", "base-sha",
                                          deadline_seconds=150, clock=lambda: now[0])
        # The new-test package ran first (head only); the existing package was skipped.
        self.assertEqual(budget.call_args.args[3]["trees"]["proxy"]["TestShared"], 90.0)
        self.assertEqual(budget.call_args.args[2]["trees"]["proxy"]["TestShared"], 90.0)

    def test_new_test_heads_run_before_any_base_and_a_late_base_keeps_its_record(self):
        # Every package with new tests is measured at head before any base, so
        # whole-package bases can't use up the deadline before the last new
        # test runs. A base the deadline cuts keeps its recorded weight.
        first, second = "example.test/internal/proxy", "example.test/internal/scanner"
        tests = [
            {"package": "./internal/proxy", "file": "internal/proxy/a_test.go", "name": "TestNewA", "new": True},
            {"package": "./internal/proxy", "file": "internal/proxy/a_test.go", "name": "TestOldA", "new": False},
            {"package": "./internal/scanner", "file": "internal/scanner/b_test.go", "name": "TestNewB", "new": True},
            {"package": "./internal/scanner", "file": "internal/scanner/b_test.go", "name": "TestOldB", "new": False},
        ]
        def resolve(tests, tags, import_paths):
            import_paths.update({"./internal/proxy": first, "./internal/scanner": second})
            return {first: ["TestNewA", "TestOldA"], second: ["TestNewB", "TestOldB"]}
        now = [0.0]
        commands = []
        def run(command, stream, root, remaining):
            commands.append((command[-1], root))
            names = command[-2].split("(?:", 1)[-1].rstrip(")$").split("|")
            for name in names:
                for event in ({"Action": "run", "Test": name}, {"Action": "pass", "Test": name, "Elapsed": 1}):
                    stream.write(json.dumps({"Package": command[-1], **event}) + "\n")
            stream.write(json.dumps({"Package": command[-1], "Action": "pass", "Elapsed": 2}) + "\n")
            now[0] += 50.0
            return 0
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
             patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
             patch.object(planner, "prediction_plan", return_value={}), \
             patch.object(planner, "list_packages", return_value=[first, second]), \
             patch.object(planner, "exact_names_regex", side_effect=lambda names: "^(?:" + "|".join(names) + ")$"), \
             patch.object(planner, "run_measurement", side_effect=run), \
             patch.object(planner, "check_budget", return_value=0) as budget, \
             redirect_stdout(io.StringIO()) as out:
            target = Path(directory) / "changed.json"
            self.assertEqual(planner.measure_changed_tests(tests, "", target, "base-sha", deadline_seconds=200.0,
                                                           clock=lambda: now[0]), 0)
            base_selection = json.loads(target.with_suffix(".base.selection.json").read_text(encoding="utf-8"))
            replayed = partial_overrides([target.with_suffix(".base.json")])
        self.assertEqual(commands, [(first, planner.ROOT), (second, planner.ROOT), (first, Path("base"))])
        self.assertIn(f"::warning title=Changed test base not re-measured::{second}", out.getvalue())
        self.assertEqual(base_selection["selected"], {first: ["TestOldA"], second: ["TestOldB"]})
        self.assertEqual(base_selection["skipped"], [second])
        head, base = budget.call_args.args[2], budget.call_args.args[3]
        self.assertEqual(head["trees"]["proxy"], {"TestNewA": 1, "TestOldA": 1})
        self.assertEqual(head["trees"]["scanner"], {"TestNewB": 1, "TestOldB": 1})
        # New tests are charged against a zero base; the unmeasured base keeps
        # its edited test's recorded weight by carrying no override for it.
        self.assertEqual(base["trees"]["proxy"], {"TestNewA": 0.0, "TestOldA": 1})
        self.assertEqual(base["trees"]["scanner"], {"TestNewB": 0.0})
        # Replaying the base artifact likewise leaves the cut base unmeasured.
        self.assertEqual(replayed["trees"], {"proxy": {"TestOldA": 1.0}})

    def test_skipped_rest_base_cannot_hide_new_work_as_inherited_debt(self):
        package = "example.test/internal/rest"
        tests = [{"package": "./internal/rest", "file": "internal/rest/lib_test.go",
                  "name": "TestChanged", "new": True}]
        for recorded, head, expected in ((900.0, 1000.0, 1), (1000.0, 900.0, 0), (800.0, 1000.0, 1),
                                          (None, 1000.0, None)):
            with self.subTest(recorded=recorded, head=head), tempfile.TemporaryDirectory() as directory:
                now = [0.0]
                plan = {"trees": {}, "names": {tree: [] for tree in planner.TEST_SPLITS},
                        "packages": {} if recorded is None else {package: recorded}, "inventory": [package]}
                def run(command, stream, root, remaining):
                    for event in ({"Action": "run", "Test": "TestChanged"},
                                  {"Action": "pass", "Test": "TestChanged", "Elapsed": 100},
                                  {"Action": "pass", "Elapsed": head}):
                        stream.write(json.dumps({"Package": package, **event}) + "\n")
                    now[0] += 50.0
                    return 0
                with patch.object(self, "package", package), \
                     patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                     patch.object(planner, "runnable_changed_tests", side_effect=self.resolve), \
                     patch.object(planner, "prediction_plan", return_value=plan), \
                     patch.object(planner, "list_packages", return_value=[package]), \
                     patch.object(planner, "run_measurement", side_effect=run), \
                     redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
                    target = Path(directory) / "changed.json"
                    if recorded is None:
                        with self.assertRaisesRegex(ValueError, "unmeasured base has no recorded package weight"):
                            planner.measure_changed_tests(tests, "", target, "base-sha",
                                                          deadline_seconds=100, clock=lambda: now[0])
                        continue
                    status = planner.measure_changed_tests(tests, "", target, "base-sha",
                                                           deadline_seconds=100, clock=lambda: now[0])
                    self.assertEqual(partial_overrides([target])["packages"], {package: head})
                    self.assertEqual(partial_overrides([target.with_suffix(".base.json")]),
                                     {"trees": {}, "packages": {}})
                    self.assertEqual(status, expected, output.getvalue())

    def test_discovery_timeout_fallback_still_charges_new_rest_work(self):
        package = "example.test/internal/rest"
        tests = [{"package": "./internal/rest", "file": "internal/rest/lib_test.go",
                  "name": "TestChanged", "new": True}]
        impacted = [{"package": "./internal/rest", "file": "internal/rest/other_test.go",
                     "name": "TestImpacted", "reason": "impl_impact"}]
        for recorded, head, expected in ((900.0, 1000.0, 1), (1000.0, 900.0, 0)):
            with self.subTest(recorded=recorded, head=head), tempfile.TemporaryDirectory() as directory:
                plan = {"trees": {}, "names": {tree: [] for tree in planner.TEST_SPLITS},
                        "packages": {package: recorded}, "inventory": [package]}

                def resolve(items, tags, import_paths=None):
                    if import_paths is not None:
                        for item in items:
                            import_paths[item["package"]] = package
                    return {package: sorted({item["name"] for item in items})}

                def run(command, stream, root, remaining):
                    if any("TestImpacted" in arg for arg in command):
                        events = (
                            {"Action": "run", "Test": "TestImpacted"},
                            {"Action": "pass", "Test": "TestImpacted", "Elapsed": 1.0},
                            {"Action": "pass", "Elapsed": 1.0},
                        )
                    else:
                        events = (
                            {"Action": "run", "Test": "TestChanged"},
                            {"Action": "pass", "Test": "TestChanged", "Elapsed": 100.0},
                            {"Action": "pass", "Elapsed": head},
                        )
                    for event in events:
                        stream.write(json.dumps({"Package": package, **event}) + "\n")
                    return 0

                with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                     patch.object(planner, "runnable_changed_tests", side_effect=resolve), \
                     patch.object(planner, "prediction_plan", return_value=plan), \
                     patch.object(planner, "list_packages", side_effect=ValueError("changed-test measurement timeout: package discovery")), \
                     patch.object(planner, "run_measurement", side_effect=run), \
                     redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
                    status = planner.measure_changed_tests(
                        tests, "", Path(directory) / "changed.json", "base-sha",
                        deadline_seconds=planner.IMPACTED_RESERVE_SECONDS + 100.0,
                        clock=lambda: 0.0,
                        impacted=impacted, truncated=[],
                    )
                self.assertEqual(status, expected, output.getvalue())

    def test_deadline_refuses_edited_and_new_tests(self):
        for new in (False, True):
            with self.subTest(new=new), tempfile.TemporaryDirectory() as directory, \
                 patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=self.resolve), \
                 patch.object(planner, "list_packages", return_value=[self.package]), \
                 patch.object(planner, "run_measurement") as run:
                ticks = iter([0, planner.MEASURE_DEADLINE_SECONDS])
                with self.assertRaisesRegex(ValueError, "measurement deadline"):
                    planner.measure_changed_tests(self.fixture_tests(new=new), "", Path(directory) / "run.json", "base-sha",
                                                  clock=lambda: next(ticks, planner.MEASURE_DEADLINE_SECONDS))
                run.assert_not_called()

    def test_process_failure_and_timeout_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(planner, "run_measurement", side_effect=self.scripted_run([], status=1)), \
             redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "race run failed"):
                planner.measured_selection({self.package: ["TestChanged"]}, [], "", Path(directory) / "run.json",
                                           planner.ROOT, lambda: planner.MEASURE_DEADLINE_SECONDS)
        with patch.object(planner.subprocess, "Popen") as popen, patch.object(planner.os, "killpg") as kill:
            process = popen.return_value.__enter__.return_value
            process.wait.side_effect = [subprocess.TimeoutExpired("go test", 1), 0]
            with self.assertRaisesRegex(ValueError, "measurement timeout"):
                planner.run_measurement(["go", "test"], io.StringIO(), planner.ROOT, 1)
            kill.assert_called_once_with(process.pid, planner.signal.SIGKILL)


class ImpactedTestsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.capture = tempfile.TemporaryDirectory()
        cls.binary = Path(cls.capture.name) / "select-tests"
        subprocess.run(
            ["go", "build", "-o", str(cls.binary), str(planner.ROOT / "scripts/ci_changed_tests.go")],
            check=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls.capture.cleanup()

    def _init_repo(self, root: Path, files: dict[str, str]):
        def git(*args):
            return subprocess.run(
                ["git", "-c", "user.email=ci@example.invalid", "-c", "user.name=ci", *args],
                cwd=root, check=True, capture_output=True, text=True,
            ).stdout.strip()

        git("init", "-q")
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        git("add", ".")
        git("commit", "-m", "base")
        return git

    def _select(self, root: Path, *extra_args: str, check: bool = True):
        return subprocess.run(
            [str(self.binary), "--base", "HEAD~1", "--include-impacted", *extra_args],
            cwd=root, check=check, capture_output=True, text=True,
        )

    def test_direct_test_excluded_from_impacted_and_legacy_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "lib.go": "package fixture\nfunc Value() int { return 1 }\n",
                "lib_test.go": (
                    "package fixture\nimport \"testing\"\n"
                    "func TestDirect(t *testing.T) { _ = Value() }\n"
                    "func TestImpacted(t *testing.T) { _ = Value() }\n"
                ),
            })
            (root / "lib.go").write_text("package fixture\nfunc Value() int { return 2 }\n")
            (root / "lib_test.go").write_text(
                "package fixture\nimport \"testing\"\n"
                "func TestDirect(t *testing.T) { if Value() != 2 { t.Fail() } }\n"
                "func TestImpacted(t *testing.T) { _ = Value() }\n"
            )
            git("add", ".")
            git("commit", "-m", "head")

            legacy = json.loads(subprocess.run(
                [str(self.binary), "--base", "HEAD~1"], cwd=root, check=True, capture_output=True, text=True
            ).stdout)
            self.assertEqual([x["name"] for x in legacy], ["TestDirect"])

            selection = json.loads(self._select(root).stdout)
            self.assertEqual([x["name"] for x in selection["direct"]], ["TestDirect"])
            self.assertEqual([(x["name"], x["reason"]) for x in selection["impacted"]], [("TestImpacted", "impl_impact")])

    def test_build_tags_enterprise_and_norace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "ent.go": "//go:build enterprise\n\npackage fixture\nfunc EntValue() int { return 1 }\n",
                "ent_test.go": "//go:build enterprise\n\npackage fixture\nimport \"testing\"\nfunc TestEnt(t *testing.T) { _ = EntValue() }\n",
                "norace.go": "//go:build !race\n\npackage fixture\nfunc NoRaceValue() int { return 1 }\n",
                "norace_test.go": "//go:build !race\n\npackage fixture\nimport \"testing\"\nfunc TestNoRace(t *testing.T) { _ = NoRaceValue() }\n",
            })
            (root / "ent.go").write_text("//go:build enterprise\n\npackage fixture\nfunc EntValue() int { return 2 }\n")
            (root / "norace.go").write_text("//go:build !race\n\npackage fixture\nfunc NoRaceValue() int { return 2 }\n")
            git("add", ".")
            git("commit", "-m", "head")

            oss = json.loads(self._select(root).stdout)
            self.assertEqual(oss["impacted"], [])

            ent = json.loads(self._select(root, "--tags", "enterprise").stdout)
            self.assertEqual([(x["name"], x["reason"]) for x in ent["impacted"]], [("TestEnt", "impl_impact")])

            norace = json.loads(self._select(root, "--no-race").stdout)
            self.assertEqual([(x["name"], x["reason"]) for x in norace["impacted"]], [("TestNoRace", "impl_impact")])

    def test_companion_fallback_for_embedded_method_and_unexported_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "server.go": (
                    "package fixture\n"
                    "type base struct{}\n"
                    "func (base) Serve() int { return 1 }\n"
                    "type Server struct{ base }\n"
                ),
                "server_test.go": (
                    "package fixture_test\nimport \"testing\"\n"
                    "func TestServerBehavior(t *testing.T) {}\n"
                ),
                "other_test.go": (
                    "package fixture_test\nimport \"testing\"\n"
                    "func TestUnrelated(t *testing.T) {}\n"
                ),
            })
            (root / "server.go").write_text(
                "package fixture\n"
                "type base struct{}\n"
                "func (base) Serve() int { return 2 }\n"
                "type Server struct{ base }\n"
            )
            git("add", ".")
            git("commit", "-m", "head")

            selection = json.loads(self._select(root).stdout)
            self.assertEqual(
                [(x["name"], x["reason"]) for x in selection["impacted"]],
                [("TestServerBehavior", "companion_impact")],
            )

    def test_mixed_matched_and_unmatched_funcs_in_same_file_keep_companion(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "server.go": (
                    "package fixture\n"
                    "func Value() int { return 1 }\n"
                    "type base struct{}\n"
                    "func (base) Serve() int { return 1 }\n"
                ),
                "value_test.go": (
                    "package fixture_test\nimport (\"testing\"; fixture \"example.test/fixture\")\n"
                    "func TestValue(t *testing.T) { _ = fixture.Value() }\n"
                ),
                "server_test.go": (
                    "package fixture_test\nimport \"testing\"\n"
                    "func TestServerBehavior(t *testing.T) {}\n"
                ),
            })
            (root / "server.go").write_text(
                "package fixture\n"
                "func Value() int { return 2 }\n"
                "type base struct{}\n"
                "func (base) Serve() int { return 2 }\n"
            )
            git("add", ".")
            git("commit", "-m", "head")
            selection = json.loads(self._select(root).stdout)
            self.assertEqual(
                sorted((x["name"], x["reason"]) for x in selection["impacted"]),
                [("TestServerBehavior", "companion_impact"), ("TestValue", "impl_impact")],
            )

    def test_equal_hop_shared_helper_selection_is_deterministic_across_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "a.go": "package fixture\nfunc A() int { return 1 }\n",
                "b.go": "package fixture\nfunc B() int { return 1 }\n",
                "shared_test.go": "package fixture\nfunc sharedHelper() int { return A() + B() }\n",
                "a_test.go": "package fixture\nimport \"testing\"\nfunc TestA(t *testing.T) { _ = sharedHelper() }\n",
                "b_test.go": "package fixture\nimport \"testing\"\nfunc TestB(t *testing.T) { _ = sharedHelper() }\n",
            })
            (root / "a.go").write_text("package fixture\nfunc A() int { return 2 }\n")
            (root / "b.go").write_text("package fixture\nfunc B() int { return 2 }\n")
            git("add", ".")
            git("commit", "-m", "head")

            winners = set()
            for _ in range(15):
                selection = json.loads(self._select(
                    root, "--max-impacted-per-package", "1", "--max-impacted-total", "1",
                ).stdout)
                winners.add(tuple(x["name"] for x in selection["impacted"]))
            self.assertEqual(winners, {("TestA",)})

    def test_hop_ceiling_stops_deep_helper_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "lib.go": "package fixture\nfunc Root() int { return 1 }\n",
                "helpers_test.go": (
                    "package fixture\n"
                    "func h1() int { return Root() }\n"
                    "func h2() int { return h1() }\n"
                    "func h3() int { return h2() }\n"
                ),
                "other_test.go": (
                    "package fixture\nimport \"testing\"\n"
                    "func TestAtHop2(t *testing.T) { _ = h2() }\n"
                    "func TestAtHop3(t *testing.T) { _ = h3() }\n"
                ),
            })
            (root / "lib.go").write_text("package fixture\nfunc Root() int { return 2 }\n")
            git("add", ".")
            git("commit", "-m", "head")
            selection = json.loads(self._select(root).stdout)
            self.assertEqual([x["name"] for x in selection["impacted"]], ["TestAtHop2"])

    def test_deleted_helper_and_transitive_helper_impact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "lib.go": "package fixture\nfunc Work() int { return 1 }\n",
                "helpers_test.go": (
                    "package fixture\n"
                    "func deletedHelper() int { return 1 }\n"
                    "func leafHelper() int { return Work() }\n"
                    "func midHelper() int { return leafHelper() }\n"
                ),
                "lib_test.go": (
                    "package fixture\nimport \"testing\"\n"
                    "func TestUsesMid(t *testing.T) { _ = midHelper() }\n"
                    "func TestOther(t *testing.T) {}\n"
                ),
            })
            (root / "helpers_test.go").write_text(
                "package fixture\n"
                "func leafHelper() int { return Work() + 1 }\n"
                "func midHelper() int { return leafHelper() }\n"
            )
            git("add", ".")
            git("commit", "-m", "head")

            selection = json.loads(self._select(root).stdout)
            self.assertEqual(selection["direct"], [])
            self.assertEqual(
                [(x["name"], x["reason"]) for x in selection["impacted"]],
                [("TestUsesMid", "helper_impact")],
            )

            # Now delete leafHelper while midHelper still references a shared name in another file.
            (root / "helpers_test.go").write_text("package fixture\n")
            (root / "helpers2_test.go").write_text(
                "package fixture\nfunc midHelper() int { return 0 }\n"
            )
            git("add", ".")
            git("commit", "-m", "delete-helper")
            selection2 = json.loads(self._select(root).stdout)
            self.assertEqual(
                [(x["name"], x["reason"]) for x in selection2["impacted"]],
                [("TestUsesMid", "helper_impact")],
            )

    def test_moving_initialization_between_file_local_aliases(self):
        for suffix, body, reason in (
            (".go", "func init() { local.Setup() }", "init_impact"),
            ("_test.go", "func TestMain(m *testing.M) { local.Setup(); m.Run() }", "testmain_impact"),
            (".go", 'import _ "example.test/fixture/internal/side"', "init_impact"),
        ):
            with self.subTest(body=body), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                files = {
                    "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                    "internal/lib/lib.go": "package lib\n",
                    "internal/lib/lib_test.go": 'package lib\nimport "testing"\nfunc TestLocal(t *testing.T) {}\n',
                    "internal/mcp/consumer_test.go": (
                        'package mcp\nimport "testing"\nimport _ "example.test/fixture/internal/lib"\n'
                        'func TestSlowConsumer(t *testing.T) {}\n'
                    ),
                    "internal/side/side.go": "package side\n",
                }
                paths = []
                for name in ("a", "b"):
                    files[f"internal/{name}/lib.go"] = f"package {name}\nfunc Setup() {{}}\n"
                    path = f"internal/lib/{name}{suffix}"
                    paths.append(path)
                    files[path] = f'package lib\nimport local "example.test/fixture/internal/{name}"\n'
                    if suffix == "_test.go":
                        files[path] += 'import "testing"\nvar _ *testing.M\n'
                    files[path] += "var _ = local.Setup\n"
                a, b = paths
                def with_body(source):
                    if body.startswith("import"):
                        return source.replace("package lib\n", f"package lib\n{body}\n")
                    return source + body + "\n"

                git = self._init_repo(root, {**files, a: with_body(files[a])})
                (root / a).write_text(files[a])
                (root / b).write_text(with_body(files[b]))
                git("add", ".")
                git("commit", "-m", "move initialization")
                durations = root / "durations.json"
                durations.write_text(json.dumps({"trees": {"mcp": {"TestSlowConsumer": 220}}}))
                selected = json.loads(self._select(root, "--durations-file", str(durations)).stdout)
                expected = [("TestLocal", reason)]
                if suffix == ".go":
                    expected.append(("TestSlowConsumer", "near_ceiling_consumer"))
                self.assertCountEqual([(x["name"], x["reason"]) for x in selected["impacted"]], expected)

    def test_repointing_same_file_import_selects_init_and_testmain(self):
        for suffix, body, reason in (
            (".go", "func init() { local.Setup() }", "init_impact"),
            ("_test.go", "func TestMain(m *testing.M) { local.Setup(); m.Run() }", "testmain_impact"),
        ):
            with self.subTest(body=body), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = f"internal/lib/init{suffix}"
                base_src = 'package lib\nimport local "example.test/fixture/internal/a"\n'
                head_src = 'package lib\nimport local "example.test/fixture/internal/b"\n'
                if suffix == "_test.go":
                    base_src += 'import "testing"\n'
                    head_src += 'import "testing"\n'
                base_src += body + "\n"
                head_src += body + "\n"
                files = {
                    "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                    "internal/a/lib.go": "package a\nfunc Setup() {}\n",
                    "internal/b/lib.go": "package b\nfunc Setup() {}\n",
                    "internal/lib/lib.go": "package lib\n",
                    "internal/lib/lib_test.go": 'package lib\nimport "testing"\nfunc TestLocal(t *testing.T) {}\n',
                    "internal/mcp/consumer_test.go": (
                        'package mcp\nimport "testing"\nimport _ "example.test/fixture/internal/lib"\n'
                        'func TestSlowConsumer(t *testing.T) {}\n'
                    ),
                    target: base_src,
                }
                git = self._init_repo(root, files)
                (root / target).write_text(head_src)
                git("add", ".")
                git("commit", "-m", "repoint import")
                durations = root / "durations.json"
                durations.write_text(json.dumps({"trees": {"mcp": {"TestSlowConsumer": 220}}}))
                selected = json.loads(self._select(root, "--durations-file", str(durations)).stdout)
                expected = [("TestLocal", reason)]
                if suffix == ".go":
                    expected.append(("TestSlowConsumer", "near_ceiling_consumer"))
                self.assertCountEqual([(x["name"], x["reason"]) for x in selected["impacted"]], expected)

    def test_unrelated_helper_alias_rename_does_not_flood_init_or_testmain(self):
        for name, suffix, init_decl, expected_reason in (
            ("init_plain", ".go", "func init() { ready = true }", "impl_impact"),
            ("testmain_plain", "_test.go", "func TestMain(m *testing.M) { ready = true; m.Run() }", "helper_impact"),
            ("init_shadowed_local", ".go", "func init() { out := struct{ X bool }{X: true}; ready = out.X }", "impl_impact"),
            (
                "testmain_shadowed_local",
                "_test.go",
                "func TestMain(m *testing.M) { out := struct{ X bool }{X: true}; ready = out.X; m.Run() }",
                "helper_impact",
            ),
        ):
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = f"internal/lib/init{suffix}"
                base_src = 'package lib\nimport "fmt"\n'
                head_src = 'package lib\nimport out "fmt"\n'
                if suffix == "_test.go":
                    base_src += 'import "testing"\n'
                    head_src += 'import "testing"\n'
                base_src += f"{init_decl}\nfunc Helper() string {{ return fmt.Sprint(1) }}\n"
                head_src += f"{init_decl}\nfunc Helper() string {{ return out.Sprint(1) }}\n"
                many_tests = "\n".join(
                    f"func TestA{i:02d}(t *testing.T) {{}}" for i in range(25)
                )
                files = {
                    "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                    "internal/lib/lib.go": "package lib\nvar ready bool\n",
                    "internal/lib/lib_test.go": (
                        'package lib\nimport "testing"\n'
                        f"{many_tests}\n"
                        "func TestZ(t *testing.T) { _ = Helper() }\n"
                    ),
                    target: base_src,
                }
                git = self._init_repo(root, files)
                (root / target).write_text(head_src)
                git("add", ".")
                git("commit", "-m", "rename helper import alias")
                selected = json.loads(self._select(root).stdout)
                self.assertEqual([(x["name"], x["reason"]) for x in selected["impacted"]], [("TestZ", expected_reason)])
                self.assertEqual(selected["truncated"], [])

        # Swapping two aliases used by init() must still trigger init_impact even
        # when the set of imported paths in the file is unchanged.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "internal/a/lib.go": "package a\nfunc Setup() {}\n",
                "internal/b/lib.go": "package b\nfunc Setup() {}\n",
                "internal/lib/init.go": (
                    'package lib\n'
                    'import (\n\tfirst "example.test/fixture/internal/a"\n\tsecond "example.test/fixture/internal/b"\n)\n'
                    'func init() { first.Setup() }\nfunc Other() { second.Setup() }\n'
                ),
                "internal/lib/lib_test.go": 'package lib\nimport "testing"\nfunc TestLocal(t *testing.T) {}\n',
            }
            git = self._init_repo(root, files)
            (root / "internal/lib/init.go").write_text(
                'package lib\n'
                'import (\n\tsecond "example.test/fixture/internal/a"\n\tfirst "example.test/fixture/internal/b"\n)\n'
                'func init() { first.Setup() }\nfunc Other() { second.Setup() }\n'
            )
            git("add", ".")
            git("commit", "-m", "swap aliases")
            selected = json.loads(self._select(root).stdout)
            self.assertEqual([(x["name"], x["reason"]) for x in selected["impacted"]], [("TestLocal", "init_impact")])

        # Swapping a default import whose declared package name differs from its
        # path basename against an aliased import of the same package name must
        # still trigger init_impact and testmain_impact.
        for suffix, init_decl, expected_reason in (
            (".go", "func init() { ready = dep.Value() }", "init_impact"),
            ("_test.go", "func TestMain(m *testing.M) { ready = dep.Value(); m.Run() }", "testmain_impact"),
        ):
            with self.subTest(mismatched_default=suffix), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = f"internal/lib/init{suffix}"
                extra_import = '\t"testing"\n' if suffix == "_test.go" else ""
                base_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\t"example.test/fixture/internal/a"\n'
                    '\tother "example.test/fixture/internal/b"\n'
                    f")\n{init_decl}\nfunc Other() bool {{ return other.Value() }}\n"
                )
                head_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\tother "example.test/fixture/internal/a"\n'
                    '\t"example.test/fixture/internal/b"\n'
                    f")\n{init_decl}\nfunc Other() bool {{ return other.Value() }}\n"
                )
                files = {
                    "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                    "internal/a/dep.go": "package dep\nfunc Value() bool { return true }\n",
                    "internal/b/dep.go": "package dep\nfunc Value() bool { return false }\n",
                    "internal/lib/lib.go": "package lib\nvar ready bool\n",
                    "internal/lib/lib_test.go": 'package lib\nimport "testing"\nfunc TestLocal(t *testing.T) {}\n',
                    target: base_src,
                }
                git = self._init_repo(root, files)
                (root / target).write_text(head_src)
                git("add", ".")
                git("commit", "-m", "swap mismatched-basename default import")
                selected = json.loads(self._select(root).stdout)
                self.assertEqual([(x["name"], x["reason"]) for x in selected["impacted"]], [("TestLocal", expected_reason)])

        # Type-switch guard variables only shadow inside case bodies, not in
        # case type expressions (`switch dep := x.(type) { case dep.T: _ = dep }`).
        for suffix, init_decl, expected_reason in (
            (".go", "func init() { switch dep := any(1).(type) { case dep.T: _ = dep } }", "init_impact"),
            (
                "_test.go",
                "func TestMain(m *testing.M) { switch dep := any(1).(type) { case dep.T: _ = dep }; m.Run() }",
                "testmain_impact",
            ),
        ):
            with self.subTest(type_switch_guard=suffix), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = f"internal/lib/init{suffix}"
                extra_import = '\t"testing"\n' if suffix == "_test.go" else ""
                base_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\tdep "example.test/fixture/internal/a"\n'
                    '\tother "example.test/fixture/internal/b"\n'
                    f")\n{init_decl}\nfunc Other() other.T {{ return 0 }}\n"
                )
                head_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\tother "example.test/fixture/internal/a"\n'
                    '\tdep "example.test/fixture/internal/b"\n'
                    f")\n{init_decl}\nfunc Other() other.T {{ return 0 }}\n"
                )
                files = {
                    "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                    "internal/a/dep.go": "package a\ntype T int\n",
                    "internal/b/dep.go": "package b\ntype T int\n",
                    "internal/lib/lib.go": "package lib\n",
                    "internal/lib/lib_test.go": 'package lib\nimport "testing"\nfunc TestLocal(t *testing.T) {}\n',
                    target: base_src,
                }
                git = self._init_repo(root, files)
                (root / target).write_text(head_src)
                git("add", ".")
                git("commit", "-m", "swap type-switch case package")
                selected = json.loads(self._select(root).stdout)
                self.assertEqual([(x["name"], x["reason"]) for x in selected["impacted"]], [("TestLocal", expected_reason)])

        # Resolved in-repo package names prevent both: (1) flooding init_impact
        # when init uses a mismatched-basename package and a helper renames an
        # unrelated stdlib import, and (2) suppressing swap detection when a
        # third import happens to share the path basename `dep` (`package odd`).
        for suffix, init_decl, expected_reason in (
            (".go", "func init() { ready = dep.Value() }", "impl_impact"),
            ("_test.go", "func TestMain(m *testing.M) { ready = dep.Value(); m.Run() }", "helper_impact"),
        ):
            with self.subTest(mismatched_no_flood=suffix), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = f"internal/lib/init{suffix}"
                extra_import = '\t"testing"\n' if suffix == "_test.go" else ""
                base_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\t"fmt"\n'
                    '\t"example.test/fixture/internal/a"\n'
                    f")\n{init_decl}\nfunc Helper() string {{ return fmt.Sprint(1) }}\n"
                )
                head_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\tout "fmt"\n'
                    '\t"example.test/fixture/internal/a"\n'
                    f")\n{init_decl}\nfunc Helper() string {{ return out.Sprint(1) }}\n"
                )
                many_tests = "\n".join(f"func TestA{i:02d}(t *testing.T) {{}}" for i in range(25))
                files = {
                    "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                    "internal/a/dep.go": "package dep\nfunc Value() bool { return true }\n",
                    "internal/lib/lib.go": "package lib\nvar ready bool\n",
                    "internal/lib/lib_test.go": (
                        'package lib\nimport "testing"\n'
                        f"{many_tests}\n"
                        "func TestZ(t *testing.T) { _ = Helper() }\n"
                    ),
                    target: base_src,
                }
                git = self._init_repo(root, files)
                (root / target).write_text(head_src)
                git("add", ".")
                git("commit", "-m", "rename helper stdlib alias with mismatched init import")
                selected = json.loads(self._select(root).stdout)
                self.assertEqual([(x["name"], x["reason"]) for x in selected["impacted"]], [("TestZ", expected_reason)])
                self.assertEqual(selected["truncated"], [])

        for suffix, init_decl, expected_reason in (
            (".go", "func init() { ready = dep.Value() }", "init_impact"),
            ("_test.go", "func TestMain(m *testing.M) { ready = dep.Value(); m.Run() }", "testmain_impact"),
        ):
            with self.subTest(coincidental_basename_swap=suffix), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = f"internal/lib/init{suffix}"
                extra_import = '\t"testing"\n' if suffix == "_test.go" else ""
                base_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\t"example.test/fixture/internal/a"\n'
                    '\tother "example.test/fixture/internal/b"\n'
                    '\t"example.test/fixture/internal/dep"\n'
                    f")\n{init_decl}\nfunc Other() bool {{ return other.Value() && odd.Value() }}\n"
                )
                head_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\tother "example.test/fixture/internal/a"\n'
                    '\t"example.test/fixture/internal/b"\n'
                    '\t"example.test/fixture/internal/dep"\n'
                    f")\n{init_decl}\nfunc Other() bool {{ return other.Value() && odd.Value() }}\n"
                )
                files = {
                    "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                    "internal/a/dep.go": "package dep\nfunc Value() bool { return true }\n",
                    "internal/b/dep.go": "package dep\nfunc Value() bool { return false }\n",
                    "internal/dep/odd.go": "package odd\nfunc Value() bool { return true }\n",
                    "internal/lib/lib.go": "package lib\nvar ready bool\n",
                    "internal/lib/lib_test.go": 'package lib\nimport "testing"\nfunc TestLocal(t *testing.T) {}\n',
                    target: base_src,
                }
                git = self._init_repo(root, files)
                (root / target).write_text(head_src)
                git("add", ".")
                git("commit", "-m", "swap default import with coincidental basename sibling")
                selected = json.loads(self._select(root).stdout)
                self.assertEqual([(x["name"], x["reason"]) for x in selected["impacted"]], [("TestLocal", expected_reason)])

        # Standard library packages whose declared name differs from their path
        # basename (such as math/rand/v2 declaring package rand, not v2) must
        # not falsely match a `v2` selector root and suppress external swap
        # detection.
        for suffix, init_decl, expected_reason in (
            (".go", "func init() { ready = v2.Value() }", "init_impact"),
            ("_test.go", "func TestMain(m *testing.M) { ready = v2.Value(); m.Run() }", "testmain_impact"),
        ):
            with self.subTest(stdlib_v2_collision=suffix), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = f"internal/lib/init{suffix}"
                extra_import = '\t"testing"\n' if suffix == "_test.go" else ""
                base_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\t"math/rand/v2"\n'
                    '\t"outside.test/pkg/a"\n'
                    '\tother "outside.test/pkg/b"\n'
                    f")\n{init_decl}\nfunc Helper() int {{ return other.Value() + rand.IntN(2) }}\n"
                )
                head_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\t"math/rand/v2"\n'
                    '\tother "outside.test/pkg/a"\n'
                    '\t"outside.test/pkg/b"\n'
                    f")\n{init_decl}\nfunc Helper() int {{ return other.Value() + rand.IntN(2) }}\n"
                )
                files = {
                    "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                    "internal/lib/lib.go": "package lib\nvar ready int\n",
                    "internal/lib/lib_test.go": 'package lib\nimport "testing"\nfunc TestLocal(t *testing.T) {}\n',
                    target: base_src,
                }
                git = self._init_repo(root, files)
                (root / target).write_text(head_src)
                git("add", ".")
                git("commit", "-m", "swap external v2 packages alongside math/rand/v2")
                selected = json.loads(self._select(root).stdout)
                self.assertEqual([(x["name"], x["reason"]) for x in selected["impacted"]], [("TestLocal", expected_reason)])

        # A dotless non-stdlib module present in the current checkout must never
        # be treated as a stdlib package when comparing earlier Git revisions.
        for suffix, init_decl, expected_reason in (
            (".go", "func init() { ready = v2.Value() }", "init_impact"),
            ("_test.go", "func TestMain(m *testing.M) { ready = v2.Value(); m.Run() }", "testmain_impact"),
        ):
            with self.subTest(dotless_non_goroot_checkout=suffix), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = f"internal/lib/init{suffix}"
                extra_import = '\t"testing"\n' if suffix == "_test.go" else ""
                base_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\t"localdep"\n'
                    '\t"outside.test/pkg/a"\n'
                    '\tother "outside.test/pkg/b"\n'
                    f")\n{init_decl}\nfunc Helper() int {{ return other.Value() + odd.Value() }}\n"
                )
                head_src = (
                    "package lib\nimport (\n"
                    f"{extra_import}"
                    '\t"localdep"\n'
                    '\tother "outside.test/pkg/a"\n'
                    '\t"outside.test/pkg/b"\n'
                    f")\n{init_decl}\nfunc Helper() int {{ return other.Value() + odd.Value() }}\n"
                )
                files = {
                    "go.mod": (
                        "module example.test/fixture\n\ngo 1.26\n\n"
                        "require localdep v0.0.0\n\nreplace localdep => ./thirdparty/localdep\n"
                    ),
                    "thirdparty/localdep/go.mod": "module localdep\n\ngo 1.26\n",
                    "thirdparty/localdep/dep.go": "package odd\nfunc Value() int { return 1 }\n",
                    "internal/lib/lib.go": "package lib\nvar ready int\n",
                    "internal/lib/lib_test.go": 'package lib\nimport "testing"\nfunc TestLocal(t *testing.T) {}\n',
                    target: base_src,
                }
                git = self._init_repo(root, files)
                rev_base = git("rev-parse", "HEAD").strip()
                (root / target).write_text(head_src)
                git("add", ".")
                git("commit", "-m", "swap external v2 packages alongside dotless localdep")
                rev_head = git("rev-parse", "HEAD").strip()
                # Advance the working checkout so localdep now declares package v2.
                (root / "thirdparty/localdep/dep.go").write_text("package v2\nfunc Value() int { return 9 }\n")
                git("add", ".")
                git("commit", "-m", "change localdep package name to v2 in later checkout")
                selected = json.loads(
                    self._select(root, "--base", rev_base, "--head", rev_head).stdout
                )
                self.assertEqual([(x["name"], x["reason"]) for x in selected["impacted"]], [("TestLocal", expected_reason)])

    def test_testmain_and_init_changes_select_package_tests(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "lib.go": "package fixture\nvar v = 1\nfunc init() { v = 2 }\n",
                "main_test.go": (
                    "package fixture\nimport \"testing\"\n"
                    "func TestMain(m *testing.M) { m.Run() }\n"
                    "func TestOne(t *testing.T) {}\n"
                ),
                "ext_test.go": "package fixture_test\nimport \"testing\"\nfunc TestExt(t *testing.T) {}\n",
            })
            (root / "main_test.go").write_text(
                "package fixture\nimport \"testing\"\n"
                "func TestMain(m *testing.M) { _ = v; m.Run() }\n"
                "func TestOne(t *testing.T) {}\n"
            )
            git("add", ".")
            git("commit", "-m", "edit-testmain")
            tm = json.loads(self._select(root).stdout)
            self.assertEqual(
                [(x["name"], x["reason"]) for x in tm["impacted"]],
                [("TestExt", "testmain_impact"), ("TestOne", "testmain_impact")],
            )

            (root / "lib.go").write_text("package fixture\nvar v = 1\nfunc init() { v = 3 }\n")
            git("add", ".")
            git("commit", "-m", "edit-init")
            ini = json.loads(self._select(root).stdout)
            self.assertEqual(
                [(x["name"], x["reason"]) for x in ini["impacted"]],
                [("TestExt", "init_impact"), ("TestOne", "init_impact")],
            )

    def test_comment_only_and_unused_const_select_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "lib.go": "package fixture\nconst (\n\tUsed = 1\n)\nfunc F() int { return Used }\n",
                "lib_test.go": "package fixture\nimport \"testing\"\nfunc TestF(t *testing.T) { _ = F() }\n",
            })
            (root / "lib.go").write_text(
                "package fixture\n// comment-only addition\nconst (\n\tUsed = 1\n\tUnused = 2\n)\n"
                "func F() int { return Used }\n"
            )
            git("add", ".")
            git("commit", "-m", "head")
            selection = json.loads(self._select(root).stdout)
            self.assertEqual(selection["direct"], [])
            self.assertEqual(selection["impacted"], [])

    def test_file_rename_ignored_paths_and_nested_module(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "a.go": "package fixture\nfunc Renamed() int { return 1 }\n",
                "a_test.go": "package fixture\nimport \"testing\"\nfunc TestRenamed(t *testing.T) { _ = Renamed() }\n",
                "scripts/tool.go": "//go:build ignore\n\npackage main\nfunc main() {}\n",
                "testdata/fixture.go": "package testdata\nfunc Fixture() {}\n",
                "submod/go.mod": "module example.test/submod\n\ngo 1.26\n",
                "submod/sub.go": "package submod\nfunc Sub() int { return 1 }\n",
                "submod/sub_test.go": "package submod\nimport \"testing\"\nfunc TestSub(t *testing.T) { _ = Sub() }\n",
            })
            git("mv", "a.go", "b.go")
            (root / "scripts/tool.go").write_text("//go:build ignore\n\npackage main\nfunc main() { _ = 1 }\n")
            (root / "testdata/fixture.go").write_text("package testdata\nfunc Fixture() { _ = 1 }\n")
            (root / "submod/sub.go").write_text("package submod\nfunc Sub() int { return 2 }\n")
            git("add", ".")
            git("commit", "-m", "pure-rename-and-ignored")
            pure = json.loads(self._select(root).stdout)
            self.assertEqual(pure["direct"], [])
            self.assertEqual(pure["impacted"], [])

            (root / "b.go").write_text("package fixture\nfunc Renamed() int { return 2 }\n")
            git("add", ".")
            git("commit", "-m", "edit-renamed")
            edited = json.loads(self._select(root).stdout)
            self.assertEqual(
                [(x["name"], x["reason"]) for x in edited["impacted"]],
                [("TestRenamed", "impl_impact")],
            )

    def test_parse_error_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "lib.go": "package fixture\nfunc Value() int { return 1 }\n",
                "lib_test.go": "package fixture\nimport \"testing\"\nfunc TestValue(t *testing.T) { _ = Value() }\n",
            })
            (root / "lib.go").write_text("package fixture\nfunc Value( { broken\n")
            git("add", ".")
            git("commit", "-m", "broken")
            proc = self._select(root, check=False)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("parse", proc.stderr)

    def test_cap_truncations_are_deterministic_and_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {"go.mod": "module example.test/fixture\n\ngo 1.26\n"}
            for pkg in ("p1", "p2", "p3"):
                files[f"{pkg}/lib.go"] = f"package {pkg}\nfunc V() int {{ return 1 }}\n"
                tests = "\n".join(f"func Test{i}(t *testing.T) {{ _ = V() }}" for i in range(4))
                files[f"{pkg}/lib_test.go"] = f"package {pkg}\nimport \"testing\"\n{tests}\n"
            git = self._init_repo(root, files)
            for pkg in ("p1", "p2", "p3"):
                (root / f"{pkg}/lib.go").write_text(f"package {pkg}\nfunc V() int {{ return 2 }}\n")
            git("add", ".")
            git("commit", "-m", "head")

            # Round-robin total cap gives every admitted package a fair share before
            # giving any package a second slot, and drops packages past maxPackages.
            selection = json.loads(self._select(
                root,
                "--max-impacted-per-package", "2",
                "--max-impacted-packages", "2",
                "--max-impacted-total", "3",
            ).stdout)
            self.assertEqual(len(selection["impacted"]), 3)
            self.assertEqual(
                selection["truncated"],
                [
                    {"package": "./p1", "reason": "per_package_cap", "total_candidates": 4, "selected": 2},
                    {"package": "./p2", "reason": "total_cap", "total_candidates": 4, "selected": 1},
                    {"package": "./p3", "reason": "package_cap", "total_candidates": 4, "selected": 0},
                ],
            )

            # Across 3 admitted packages with total cap 3, each package receives 1 test.
            fair = json.loads(self._select(
                root,
                "--max-impacted-per-package", "2",
                "--max-impacted-packages", "3",
                "--max-impacted-total", "3",
            ).stdout)
            self.assertEqual([x["package"] for x in fair["impacted"]], ["./p1", "./p2", "./p3"])
            self.assertEqual(
                fair["truncated"],
                [
                    {"package": "./p1", "reason": "total_cap", "total_candidates": 4, "selected": 1},
                    {"package": "./p2", "reason": "total_cap", "total_candidates": 4, "selected": 1},
                    {"package": "./p3", "reason": "total_cap", "total_candidates": 4, "selected": 1},
                ],
            )

    def test_ranking_prefers_companion_file_and_direct_symbol_hits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "zeta.go": "package fixture\nfunc Target() int { return 1 }\n",
                "alpha_test.go": (
                    "package fixture\nimport \"testing\"\n"
                    "func wrapHelper() int { return Target() }\n"
                    "func TestAlphaIndirect(t *testing.T) { _ = wrapHelper() }\n"
                    "func TestAlphaDirect(t *testing.T) { _ = Target() }\n"
                ),
                "zeta_test.go": (
                    "package fixture\nimport \"testing\"\n"
                    "func TestZetaCompanion(t *testing.T) { _ = Target() }\n"
                ),
            })
            (root / "zeta.go").write_text("package fixture\nfunc Target() int { return 2 }\n")
            git("add", ".")
            git("commit", "-m", "head")

            selection = json.loads(self._select(root, "--max-impacted-per-package", "2").stdout)
            self.assertEqual(
                [x["name"] for x in selection["impacted"]],
                ["TestZetaCompanion", "TestAlphaDirect"],
            )

    def test_asymmetric_nested_module_is_skipped_symmetrically(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "submod/sub.go": "package submod\nfunc Sub() int { return 1 }\n",
                "submod/sub_test.go": "package submod\nimport \"testing\"\nfunc TestSub(t *testing.T) { _ = Sub() }\n",
            })
            (root / "submod/go.mod").write_text("module example.test/submod\n\ngo 1.26\n")
            (root / "submod/sub.go").write_text("package submod\nfunc Sub() int { return 2 }\n")
            git("add", ".")
            git("commit", "-m", "add-nested-go-mod")
            selection = json.loads(self._select(root).stdout)
            self.assertEqual(selection["direct"], [])
            self.assertEqual(selection["impacted"], [])

    def test_inherited_const_expression_and_reordered_init_and_competing_origin(self):
        # 1. Inherited constant expression: changing A changes B even though B has no explicit value.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "consts.go": "package fixture\nconst (\n\tA = 1\n\tB\n\tExplicit = 9\n)\n",
                "consts_test.go": (
                    "package fixture\nimport \"testing\"\n"
                    "func TestB(t *testing.T) { _ = B }\n"
                    "func TestExplicit(t *testing.T) { _ = Explicit }\n"
                ),
            })
            (root / "consts.go").write_text("package fixture\nconst (\n\tA = 2\n\tB\n\tExplicit = 9\n)\n")
            git("add", ".")
            git("commit", "-m", "change-inherited-const")
            sel = json.loads(self._select(root).stdout)
            self.assertEqual([x["name"] for x in sel["impacted"]], ["TestB"])

        # 2. Reordered init functions change execution order and must trigger init_impact.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "init.go": "package fixture\nvar mode int\nfunc init() { mode = 1 }\nfunc init() { mode = 2 }\n",
                "init_test.go": "package fixture\nimport \"testing\"\nfunc TestMode(t *testing.T) { _ = mode }\n",
            })
            (root / "init.go").write_text("package fixture\nvar mode int\nfunc init() { mode = 2 }\nfunc init() { mode = 1 }\n")
            git("add", ".")
            git("commit", "-m", "reorder-init")
            sel = json.loads(self._select(root).stdout)
            self.assertEqual([(x["name"], x["reason"]) for x in sel["impacted"]], [("TestMode", "init_impact")])

        # 3. Competing reference paths: zero-hop helper edit must not erase companion credit from zeta.go.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "zeta.go": "package fixture\nfunc Value() int { return 1 }\n",
                "shared_test.go": "package fixture\nfunc shared() int { return Value() }\n",
                "alpha_test.go": "package fixture\nimport \"testing\"\nfunc TestAlpha(t *testing.T) { _ = shared() }\n",
                "zeta_test.go": "package fixture\nimport \"testing\"\nfunc TestZeta(t *testing.T) { _ = shared() }\n",
            })
            (root / "zeta.go").write_text("package fixture\nfunc Value() int { return 2 }\n")
            (root / "shared_test.go").write_text("package fixture\nfunc shared() int { return Value() + 1 }\n")
            git("add", ".")
            git("commit", "-m", "competing-paths")
            sel = json.loads(self._select(root, "--max-impacted-per-package", "1", "--max-impacted-total", "1").stdout)
            self.assertEqual([x["name"] for x in sel["impacted"]], ["TestZeta"])

    def test_measure_changed_tests_runs_impacted_without_direct_and_handles_summary(self):
        impacted = [{"package": "./internal/foo", "file": "internal/foo/a_test.go", "name": "TestImpacted", "reason": "impl_impact"}]
        truncated = [{"package": "./internal/foo", "reason": "per_package_cap", "total_candidates": 25, "selected": 20}]
        resolved = {"example.test/internal/foo": ["TestImpacted"]}

        def write_pass_events(command, stream, root, remaining):
            pkg = command[-1]
            for event in (
                {"Action": "run", "Test": "TestImpacted"},
                {"Action": "pass", "Test": "TestImpacted", "Elapsed": 0.1},
                {"Action": "pass", "Elapsed": 0.1},
            ):
                stream.write(json.dumps({"Package": pkg, **event}) + "\n")
            return 0

        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "summary.md"
            calls = []
            def fake_run(command, stream, root, remaining):
                calls.append(command)
                return write_pass_events(command, stream, root, remaining)
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", return_value=resolved), \
                 patch.object(planner, "run_measurement", side_effect=fake_run), \
                 patch.object(planner, "check_budget") as budget, \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                status = planner.measure_changed_tests(
                    [], "", Path(directory) / "changed.json", "base-sha",
                    impacted=impacted, truncated=truncated, summary_path=summary_file,
                )
            self.assertEqual(status, 0)
            budget.assert_not_called()
            self.assertEqual(len(calls), 1)
            self.assertIn("-race", calls[0])
            self.assertIn("-json", calls[0])
            self.assertIn("-run=^(?:TestImpacted)$", calls[0])
            self.assertIn("::notice title=Impacted race selection capped::", out.getvalue())
            summary_text = summary_file.read_text(encoding="utf-8")
            self.assertIn("Intra-package impacted race", summary_text)
            self.assertIn("per_package_cap", summary_text)

        # Unset GITHUB_STEP_SUMMARY skips writing cleanly.
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(planner.os.environ, {"GITHUB_STEP_SUMMARY": ""}, clear=False), \
                 patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", return_value=resolved), \
                 patch.object(planner, "run_measurement", side_effect=write_pass_events), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                status = planner.measure_changed_tests(
                    [], "", Path(directory) / "changed.json", "base-sha",
                    impacted=impacted, truncated=[],
                )
            self.assertEqual(status, 0)

        # Exit 0 without terminal test events (e.g. TestMain skipping m.Run) fails closed as incomplete.
        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "unexecuted-summary.md"
            with patch.object(planner, "run_measurement", return_value=0), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                status = planner.run_impacted_race_tests(
                    resolved, [], "", lambda: 300.0, summary_path=summary_file,
                )
            self.assertEqual(status, 1)
            self.assertIn("without terminal test results", err.getvalue())
            self.assertIn("incomplete", summary_file.read_text(encoding="utf-8"))

    def test_impacted_race_failure_and_deadline_fail_closed(self):
        resolved = {"example.test/internal/foo": ["TestImpacted"]}
        # Non-zero exit code fails closed.
        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "fail-summary.md"
            with patch.object(planner, "run_measurement", return_value=1), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                status = planner.run_impacted_race_tests(
                    resolved, [], "", lambda: 300.0, summary_path=summary_file,
                )
            self.assertEqual(status, 1)
            self.assertIn("Impacted race test failed", err.getvalue())
            self.assertIn("failed", summary_file.read_text(encoding="utf-8"))

        # Insufficient remaining deadline fails closed.
        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "deadline-summary.md"
            with patch.object(planner, "run_measurement") as run, \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                status = planner.run_impacted_race_tests(
                    resolved, [], "", lambda: 10.0, summary_path=summary_file,
                )
            self.assertEqual(status, 1)
            run.assert_not_called()
            self.assertIn("Impacted race pass incomplete", err.getvalue())
            self.assertIn("incomplete", summary_file.read_text(encoding="utf-8"))

        # MeasurementDeadline mid-run fails closed.
        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "midrun-summary.md"
            with patch.object(planner, "run_measurement", side_effect=planner.MeasurementDeadline("timeout")), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                status = planner.run_impacted_race_tests(
                    resolved, [], "", lambda: 300.0, summary_path=summary_file,
                )
            self.assertEqual(status, 1)
            self.assertIn("Impacted race pass incomplete", err.getvalue())
            self.assertIn("Split the pull request", err.getvalue())
            self.assertIn("incomplete", summary_file.read_text(encoding="utf-8"))
            self.assertGreater(planner.IMPACTED_RESERVE_SECONDS, planner.IMPACTED_PACKAGE_TIMEOUT_SECONDS)

    def test_paired_base_respects_impacted_reserve_so_impacted_still_runs(self):
        package = "example.test/internal/proxy"
        direct = [{"package": "./internal/proxy", "file": "internal/proxy/a_test.go", "name": "TestNew", "new": True}]
        impacted = [{"package": "./internal/proxy", "file": "internal/proxy/b_test.go", "name": "TestImpacted", "reason": "impl_impact"}]
        plan = {
            "trees": {"proxy": {"TestOld": 850.0}},
            "names": {tree: ([] if tree != "proxy" else ["TestOld", "TestNew"]) for tree in planner.TEST_SPLITS},
            "packages": {},
            "inventory": [package],
        }
        now = [0.0]
        deadline = planner.IMPACTED_RESERVE_SECONDS + 200.0
        commands = []

        def fake_run(command, stream, root, remaining):
            commands.append((list(command), root, remaining))
            if any("TestNew" in arg for arg in command):
                # Direct head run consumes 170s, leaving IMPACTED_RESERVE_SECONDS + 30s
                # (< IMPACTED_RESERVE_SECONDS + MEASURE_MIN_START_SECONDS), so paired base
                # must wait until after impacted gets the full reserve.
                for event in (
                    {"Action": "run", "Test": "TestNew"},
                    {"Action": "pass", "Test": "TestNew", "Elapsed": 10.0},
                    {"Action": "pass", "Elapsed": 10.0},
                ):
                    stream.write(json.dumps({"Package": package, **event}) + "\n")
                now[0] += 170.0
            else:
                for event in (
                    {"Action": "run", "Test": "TestImpacted"},
                    {"Action": "pass", "Test": "TestImpacted", "Elapsed": 1.0},
                    {"Action": "pass", "Elapsed": 1.0},
                ):
                    stream.write(json.dumps({"Package": package, **event}) + "\n")
                now[0] += 10.0
            return 0

        def fake_resolve(items, tags, import_paths=None):
            if import_paths is not None:
                for item in items:
                    import_paths[item["package"]] = package
            return {package: sorted({item["name"] for item in items})}

        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "summary.md"
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=fake_resolve), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[package]), \
                 patch.object(planner, "run_measurement", side_effect=fake_run), \
                 patch.object(planner, "base_pair_needed", return_value=True), \
                 patch.object(planner, "check_budget", return_value=0), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                status = planner.measure_changed_tests(
                    direct, "", Path(directory) / "changed.json", "base-sha",
                    deadline_seconds=deadline, clock=lambda: now[0],
                    impacted=impacted, truncated=[], summary_path=summary_file,
                )
            self.assertEqual(status, 0)
            # A new tree test has no existing base test to measure.
            self.assertEqual(len(commands), 2)
            self.assertEqual(commands[0][1], planner.ROOT)
            self.assertIn("-run=^(?:TestNew)$", commands[0][0])
            self.assertIn("-run=^(?:TestImpacted)$", commands[1][0])
            self.assertGreaterEqual(commands[1][2], planner.IMPACTED_RESERVE_SECONDS)
            summary_text = summary_file.read_text(encoding="utf-8")
            self.assertIn("| Direct changed tests | 1 | 1 | passed |", summary_text)
            self.assertIn("| Intra-package impacted race | 1 | 1 | passed |", summary_text)

    def test_escaping_and_include_impacted_cli_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "esc.md"
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                status = planner.run_impacted_race_tests(
                    {},
                    [{"package": "./pkg|bad\n%evil", "reason": "per_package_cap", "selected": 1, "total_candidates": 2}],
                    "",
                    lambda: 300.0,
                    summary_path=summary_file,
                )
            self.assertEqual(status, 0)
            self.assertIn("%0A%25evil", out.getvalue())
            self.assertNotIn("\n%evil", out.getvalue())
            summary_text = summary_file.read_text(encoding="utf-8")
            self.assertIn("\\|bad", summary_text)
            self.assertIn("| Direct changed tests | 0 | 0 | none |", summary_text)
            self.assertIn("| Intra-package impacted race | 0 | 0 | capped (0 runnable) |", summary_text)

    def test_edited_only_head_respects_impacted_reserve(self):
        package = "example.test/internal/proxy"
        direct = [{"package": "./internal/proxy", "file": "internal/proxy/a_test.go", "name": "TestEdited", "new": False}]
        impacted = [{"package": "./internal/proxy", "file": "internal/proxy/b_test.go", "name": "TestImpacted", "reason": "impl_impact"}]
        plan = {
            "trees": {"proxy": {"TestEdited": 10.0}},
            "names": {tree: ([] if tree != "proxy" else ["TestEdited"]) for tree in planner.TEST_SPLITS},
            "packages": {},
            "inventory": [package],
        }
        commands = []

        def fake_run(command, stream, root, remaining):
            commands.append(list(command))
            name = "TestImpacted" if any("TestImpacted" in arg for arg in command) else "TestEdited"
            for event in (
                {"Action": "run", "Test": name},
                {"Action": "pass", "Test": name, "Elapsed": 1.0},
                {"Action": "pass", "Elapsed": 1.0},
            ):
                stream.write(json.dumps({"Package": package, **event}) + "\n")
            return 0

        def fake_resolve(items, tags, import_paths=None):
            if import_paths is not None:
                for item in items:
                    import_paths[item["package"]] = package
            return {package: sorted({item["name"] for item in items})}

        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "edited-reserve.md"
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=fake_resolve), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[package]) as list_pkgs, \
                 patch.object(planner, "run_measurement", side_effect=fake_run), \
                 patch.object(planner, "base_pair_needed", return_value=False), \
                 patch.object(planner, "check_budget", return_value=0), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                # Remaining time equals IMPACTED_RESERVE_SECONDS + 10s, so edited-only
                # direct head waits until impacted has run with the full reserve.
                status = planner.measure_changed_tests(
                    direct, "", Path(directory) / "changed.json", "base-sha",
                    deadline_seconds=planner.IMPACTED_RESERVE_SECONDS + 10.0,
                    clock=lambda: 0.0,
                    impacted=impacted, truncated=[], summary_path=summary_file,
                )
            self.assertEqual(status, 0)
            self.assertEqual(len(commands), 2)
            self.assertIn("-run=^(?:TestEdited)$", commands[1])
            self.assertIn("-run=^(?:TestImpacted)$", commands[0])
            self.assertLessEqual(list_pkgs.call_args.kwargs["timeout"], 10.0)
            self.assertIn("| Direct changed tests | 1 | 1 | passed |", summary_file.read_text(encoding="utf-8"))

        # Base discovery timeout with impacted tests falls back to recorded weights
        # and still runs impacted tests cleanly.
        commands.clear()
        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "discovery-timeout.md"
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=fake_resolve), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", side_effect=ValueError("changed-test measurement timeout: package discovery")), \
                 patch.object(planner, "run_measurement", side_effect=fake_run), \
                 patch.object(planner, "base_pair_needed", return_value=False), \
                 patch.object(planner, "check_budget", return_value=0), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                status = planner.measure_changed_tests(
                    direct, "", Path(directory) / "changed.json", "base-sha",
                    deadline_seconds=planner.IMPACTED_RESERVE_SECONDS + 10.0,
                    clock=lambda: 0.0,
                    impacted=impacted, truncated=[], summary_path=summary_file,
                )
            self.assertEqual(status, 0)
            self.assertEqual(len(commands), 2)
            self.assertIn("-run=^(?:TestEdited)$", commands[1])
            self.assertIn("-run=^(?:TestImpacted)$", commands[0])

        # Crossing the start floor between the outer check and measured_selection defers
        # optional edited-only measurements rather than failing the job.
        commands.clear()
        ticks = iter([0.0, 0.0, 0.0, 5.0, 15.0, 15.0, 15.0, 15.0, 15.0])
        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "clock-cross.md"
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=fake_resolve), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[package]), \
                 patch.object(planner, "run_measurement", side_effect=fake_run), \
                 patch.object(planner, "base_pair_needed", return_value=False), \
                 patch.object(planner, "check_budget", return_value=0), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                status = planner.measure_changed_tests(
                    direct, "", Path(directory) / "changed.json", "base-sha",
                    deadline_seconds=planner.IMPACTED_RESERVE_SECONDS + planner.MEASURE_MIN_START_SECONDS + 10.0,
                    clock=lambda: next(ticks, 15.0),
                    impacted=impacted, truncated=[], summary_path=summary_file,
                )
            self.assertEqual(status, 0)
            self.assertEqual(len(commands), 2)
            self.assertIn("-run=^(?:TestEdited)$", commands[1])
            self.assertIn("-run=^(?:TestImpacted)$", commands[0])

        with patch.object(planner.sys, "argv", ["ci_test_packages.py", "--include-impacted"]), \
             redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as ctx:
                planner.main()
            self.assertEqual(ctx.exception.code, 2)
            self.assertIn("--include-impacted needs --changed-tests-base", err.getvalue())

    def test_workflow_wires_go_diff_and_include_impacted(self):
        workflow = (planner.ROOT / ".github/workflows/ci.yaml").read_text(encoding="utf-8")
        self.assertIn("-- '*.go'", workflow)
        self.assertIn("--include-impacted --measure-changed-tests", workflow)
        self.assertIn('--max-test-seconds "$TEST_CEILING_SECONDS"', workflow)
        self.assertIn('--warn-test-seconds "$EARLY_CEILING_SECONDS"', workflow)
        self.assertIn("EARLY_CEILING_SECONDS: '180'", workflow)
        shard_script = (planner.ROOT / "scripts/ci_race_shard.sh").read_text(encoding="utf-8")
        self.assertIn('early_ceiling="${EARLY_CEILING_SECONDS:-180}"', shard_script)
        self.assertIn('--warn-test-seconds "$early_ceiling"', shard_script)

    def test_near_ceiling_heavy_tree_map_matches_planner(self):
        source = (planner.ROOT / "scripts/ci_changed_tests.go").read_text(encoding="utf-8")
        for tree, root_dir in planner.HEAVY_TREES.items():
            scope = planner.TREE_SCOPE.get(tree, "tree")
            pattern = f'"{tree}":'
            self.assertIn(pattern, source)
            self.assertIn(f'root: "{root_dir}", scope: "{scope}"', source)

    def test_near_ceiling_consumer_selected_only_for_semantic_dep_changes_and_capped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            durations_path = root / "durations.json"
            durations_path.write_text(json.dumps({
                "trees": {
                    "mcp": {
                        "TestSlowestConsumer": 271.9,
                        "TestSecondSlowConsumer": 220.0,
                        "TestBelowThreshold": 179.9,
                    },
                    "proxy": {
                        "TestProxySlowConsumer": 205.0,
                    },
                    "runtime": {
                        "TestRuntimeSlowConsumer": 190.0,
                    },
                }
            }), encoding="utf-8")
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "internal/scanner/scan.go": "package scanner\nfunc Scan() int { return 1 }\n",
                "internal/scanner/scan_test.go": "package scanner\nimport \"testing\"\nfunc TestScan(t *testing.T) { _ = Scan() }\n",
                "internal/unrelated/other.go": "package unrelated\nfunc Other() int { return 1 }\n",
                "internal/mcp/a2a_test.go": (
                    "package mcp\nimport (\n\t\"testing\"\n\t\"example.test/fixture/internal/scanner\"\n)\n"
                    "func TestSlowestConsumer(t *testing.T) { _ = scanner.Scan() }\n"
                    "func TestSecondSlowConsumer(t *testing.T) { _ = scanner.Scan() }\n"
                    "func TestBelowThreshold(t *testing.T) { _ = scanner.Scan() }\n"
                ),
                "internal/proxy/proxy_test.go": (
                    "package proxy\nimport (\n\t\"testing\"\n\t\"example.test/fixture/internal/scanner\"\n)\n"
                    "func TestProxySlowConsumer(t *testing.T) { _ = scanner.Scan() }\n"
                ),
                "internal/cli/runtime/rt_test.go": (
                    "package runtime\nimport (\n\t\"testing\"\n\t\"example.test/fixture/internal/scanner\"\n)\n"
                    "func TestRuntimeSlowConsumer(t *testing.T) { _ = scanner.Scan() }\n"
                ),
            })

            # 1. Comment-only edit in dependency selects no near-ceiling consumer.
            (root / "internal/scanner/scan.go").write_text("package scanner\n// comment only\nfunc Scan() int { return 1 }\n")
            git("add", ".")
            git("commit", "-m", "comment-only")
            sel = json.loads(self._select(root, "--durations-file", str(durations_path)).stdout)
            self.assertEqual([x for x in sel["impacted"] if x["reason"] == "near_ceiling_consumer"], [])

            # 2. Test-only edit in dependency selects no near-ceiling consumer.
            (root / "internal/scanner/scan_test.go").write_text(
                "package scanner\nimport \"testing\"\nfunc TestScan(t *testing.T) { if Scan() != 1 { t.Fail() } }\n"
            )
            git("add", ".")
            git("commit", "-m", "test-only")
            sel = json.loads(self._select(root, "--durations-file", str(durations_path)).stdout)
            self.assertEqual([x for x in sel["impacted"] if x["reason"] == "near_ceiling_consumer"], [])

            # 3. Unrelated package impl edit selects no near-ceiling consumer.
            (root / "internal/unrelated/other.go").write_text("package unrelated\nfunc Other() int { return 2 }\n")
            git("add", ".")
            git("commit", "-m", "unrelated")
            sel = json.loads(self._select(root, "--durations-file", str(durations_path)).stdout)
            self.assertEqual([x for x in sel["impacted"] if x["reason"] == "near_ceiling_consumer"], [])

            # 4. Semantic impl edit in scanner selects slowest near-ceiling consumers
            # respecting per-package (1) and total (2) caps and reporting near_ceiling_cap.
            (root / "internal/scanner/scan.go").write_text("package scanner\nfunc Scan() int { return 2 }\n")
            git("add", ".")
            git("commit", "-m", "scanner-impl")
            sel = json.loads(self._select(root, "--durations-file", str(durations_path)).stdout)
            near = [x for x in sel["impacted"] if x["reason"] == "near_ceiling_consumer"]
            self.assertEqual(
                [(x["package"], x["name"]) for x in near],
                [("./internal/mcp", "TestSlowestConsumer"), ("./internal/proxy", "TestProxySlowConsumer")],
            )
            near_trunc = [x for x in sel["truncated"] if x["reason"] == "near_ceiling_cap"]
            self.assertEqual(
                [(x["package"], x["selected"], x["total_candidates"]) for x in near_trunc],
                [("./internal/cli/runtime", 0, 1), ("./internal/mcp", 1, 2)],
            )

            # 5. Malformed or negative weights fail closed.
            bad_path = root / "bad.json"
            bad_path.write_text('{"trees": {"mcp": {"TestSlowestConsumer": -5}}}', encoding="utf-8")
            bad = self._select(root, "--durations-file", str(bad_path), check=False)
            self.assertNotEqual(bad.returncode, 0)

    def test_near_ceiling_consumer_respects_build_tags_and_dedupes_direct(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            durations_path = root / "durations.json"
            durations_path.write_text(json.dumps({
                "trees": {
                    "mcp": {
                        "TestEnterpriseSlow": 250.0,
                        "TestSharedSlow": 240.0,
                    },
                }
            }), encoding="utf-8")
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "internal/scanner/scan.go": "package scanner\nfunc Scan() int { return 1 }\n",
                "internal/mcp/ent_test.go": (
                    "//go:build enterprise\n\npackage mcp\nimport (\n\t\"testing\"\n\t\"example.test/fixture/internal/scanner\"\n)\n"
                    "func TestEnterpriseSlow(t *testing.T) { _ = scanner.Scan() }\n"
                ),
                "internal/mcp/oss_test.go": (
                    "package mcp\nimport (\n\t\"testing\"\n\t\"example.test/fixture/internal/scanner\"\n)\n"
                    "func TestSharedSlow(t *testing.T) { _ = scanner.Scan() }\n"
                ),
            })
            (root / "internal/scanner/scan.go").write_text("package scanner\nfunc Scan() int { return 2 }\n")
            (root / "internal/mcp/oss_test.go").write_text(
                "package mcp\nimport (\n\t\"testing\"\n\t\"example.test/fixture/internal/scanner\"\n)\n"
                "func TestSharedSlow(t *testing.T) { if scanner.Scan() != 2 { t.Fail() } }\n"
            )
            git("add", ".")
            git("commit", "-m", "scanner-and-direct")

            # OSS excludes enterprise test and does not duplicate direct TestSharedSlow.
            oss = json.loads(self._select(root, "--durations-file", str(durations_path)).stdout)
            self.assertEqual([x["name"] for x in oss["direct"]], ["TestSharedSlow"])
            self.assertEqual([x for x in oss["impacted"] if x["reason"] == "near_ceiling_consumer"], [])

            # Enterprise selects TestEnterpriseSlow without duplicating TestSharedSlow.
            ent = json.loads(self._select(root, "--tags", "enterprise", "--durations-file", str(durations_path)).stdout)
            self.assertEqual(
                [(x["name"], x["reason"]) for x in ent["impacted"] if x["reason"] == "near_ceiling_consumer"],
                [("TestEnterpriseSlow", "near_ceiling_consumer")],
            )

    def test_near_ceiling_consumer_detects_blank_import_and_initializer_changes(self):
        for changed_source in (
            "package lib\nimport _ \"example.test/fixture/internal/side\"\nfunc F() int { return 1 }\n",
            "package lib\nimport \"example.test/fixture/internal/side\"\nvar _ = side.Init()\nfunc F() int { return 1 }\n",
        ):
            with self.subTest(changed_source=changed_source), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                durations_path = root / "durations.json"
                durations_path.write_text(json.dumps({
                    "trees": {"mcp": {"TestSlowConsumer": 220.0}},
                }), encoding="utf-8")
                git = self._init_repo(root, {
                    "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                    "internal/lib/lib.go": "package lib\nfunc F() int { return 1 }\n",
                    "internal/side/side.go": "package side\nfunc Init() int { return 1 }\n",
                    "internal/mcp/consumer_test.go": (
                        "package mcp\nimport (\n\t\"testing\"\n"
                        "\t\"example.test/fixture/internal/lib\"\n)\n"
                        "func TestSlowConsumer(t *testing.T) { if lib.F() != 1 { t.Fatal(\"bad\") } }\n"
                    ),
                })
                (root / "internal/lib/lib.go").write_text(changed_source, encoding="utf-8")
                git("add", ".")
                git("commit", "-m", "package initialization changed")
                selected = json.loads(
                    self._select(root, "--durations-file", str(durations_path)).stdout
                )
                self.assertEqual(
                    [(item["package"], item["name"], item["reason"])
                     for item in selected["impacted"]],
                    [("./internal/mcp", "TestSlowConsumer", "near_ceiling_consumer")],
                )

    def test_compile_time_blank_var_assertion_does_not_flood_init_impact_and_runtime_blank_vars_trigger_consumers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            durations_path = root / "durations.json"
            durations_path.write_text(json.dumps({
                "trees": {"mcp": {"TestSlowConsumer": 220.0}},
            }), encoding="utf-8")
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "internal/lib/lib.go": (
                    "package lib\ntype I interface{ F() int }\ntype T struct{}\n"
                    "var fn = func(*int) int { return 9 }\n"
                    "var ptr = &fn\n"
                    "func (*T) F() int { return 1 }\n"
                ),
                "internal/lib/lib_test.go": (
                    "package lib\nimport \"testing\"\nfunc TestUnrelated(t *testing.T) {}\n"
                ),
                "internal/mcp/consumer_test.go": (
                    "package mcp\nimport (\n\t\"testing\"\n"
                    "\t\"example.test/fixture/internal/lib\"\n)\n"
                    "func TestSlowConsumer(t *testing.T) { var x lib.T; _ = x.F() }\n"
                ),
            })
            # Adding `var _ I = (*T)(nil)` must NEVER flood intra-package init_impact.
            (root / "internal/lib/lib.go").write_text(
                "package lib\ntype I interface{ F() int }\ntype T struct{}\n"
                "var fn = func(*int) int { return 9 }\n"
                "var ptr = &fn\n"
                "var _ I = (*T)(nil)\nfunc (*T) F() int { return 1 }\n"
            )
            git("add", ".")
            git("commit", "-m", "add compile-time interface check")
            selected = json.loads(
                self._select(root, "--durations-file", str(durations_path)).stdout
            )
            self.assertEqual(selected["direct"], [])
            self.assertEqual(
                [x for x in selected["impacted"] if x["package"] == "./internal/lib"],
                [],
            )

            # Adding ONLY `var _ int = (*ptr)(nil)` (with ptr already declared in base)
            # must trigger near_ceiling_consumer without flooding intra-package init_impact.
            (root / "internal/lib/lib.go").write_text(
                "package lib\ntype I interface{ F() int }\ntype T struct{}\n"
                "var fn = func(*int) int { return 9 }\n"
                "var ptr = &fn\n"
                "var _ I = (*T)(nil)\nvar _ int = (*ptr)(nil)\nfunc (*T) F() int { return 1 }\n"
            )
            git("add", ".")
            git("commit", "-m", "add typed deref runtime blank var only")
            selected = json.loads(
                self._select(root, "--durations-file", str(durations_path)).stdout
            )
            self.assertEqual(
                [x for x in selected["impacted"] if x["package"] == "./internal/lib"],
                [],
            )
            self.assertEqual(
                [(item["package"], item["name"], item["reason"])
                 for item in selected["impacted"] if item["reason"] == "near_ceiling_consumer"],
                [("./internal/mcp", "TestSlowConsumer", "near_ceiling_consumer")],
            )

            # Swapping declaration order of package-level blank and named initializers
            # changes Go init execution order and must trigger near_ceiling_consumer.
            (root / "internal/lib/lib.go").write_text(
                "package lib\ntype I interface{ F() int }\ntype T struct{}\n"
                "var state int\n"
                "func set(v int) int { state = v; return v }\n"
                "var _ = set(1)\n"
                "var other = set(2)\n"
                "func (*T) F() int { return state }\n"
            )
            git("add", ".")
            git("commit", "-m", "ordered initializers base")
            (root / "internal/lib/lib.go").write_text(
                "package lib\ntype I interface{ F() int }\ntype T struct{}\n"
                "var state int\n"
                "func set(v int) int { state = v; return v }\n"
                "var other = set(2)\n"
                "var _ = set(1)\n"
                "func (*T) F() int { return state }\n"
            )
            git("add", ".")
            git("commit", "-m", "swap blank and named initializer order")
            selected = json.loads(
                self._select(root, "--durations-file", str(durations_path)).stdout
            )
            self.assertEqual(
                [(item["package"], item["name"], item["reason"])
                 for item in selected["impacted"] if item["reason"] == "near_ceiling_consumer"],
                [("./internal/mcp", "TestSlowConsumer", "near_ceiling_consumer")],
            )

    def test_named_import_retargeting_triggers_near_ceiling_without_init_flood(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            durations_path = root / "durations.json"
            durations_path.write_text(json.dumps({
                "trees": {"mcp": {"TestSlowConsumer": 220.0}},
            }), encoding="utf-8")
            git = self._init_repo(root, {
                "go.mod": "module example.test/fixture\n\ngo 1.26\n",
                "internal/v1/b.go": "package backend\nfunc F() int { return 1 }\n",
                "internal/v2/b.go": "package backend\nfunc F() int { return 2 }\n",
                "internal/lib/lib.go": (
                    "package lib\nimport backend \"example.test/fixture/internal/v1\"\n"
                    "func F() int { return backend.F() }\n"
                ),
                "internal/lib/other.go": (
                    "package lib\nimport backend \"example.test/fixture/internal/v2\"\n"
                    "func G() int { return backend.F() }\n"
                ),
                "internal/lib/lib_test.go": (
                    "package lib\nimport \"testing\"\nfunc TestUnrelated(t *testing.T) {}\n"
                ),
                "internal/mcp/consumer_test.go": (
                    "package mcp\nimport (\n\t\"testing\"\n"
                    "\t\"example.test/fixture/internal/lib\"\n)\n"
                    "func TestSlowConsumer(t *testing.T) { _ = lib.F() }\n"
                ),
            })
            # Swapping file-local imports preserves the package-wide multiset but changes F()/G().
            (root / "internal/lib/lib.go").write_text(
                "package lib\nimport backend \"example.test/fixture/internal/v2\"\n"
                "func F() int { return backend.F() }\n"
            )
            (root / "internal/lib/other.go").write_text(
                "package lib\nimport backend \"example.test/fixture/internal/v1\"\n"
                "func G() int { return backend.F() }\n"
            )
            git("add", ".")
            git("commit", "-m", "swap file-local named imports")
            selected = json.loads(
                self._select(root, "--durations-file", str(durations_path)).stdout
            )
            self.assertEqual(
                [(item["package"], item["name"], item["reason"])
                 for item in selected["impacted"]],
                [("./internal/mcp", "TestSlowConsumer", "near_ceiling_consumer")],
            )

    def test_deadline_killed_partial_head_stream_still_enforces_per_test_ceiling(self):
        pkg = "example.test/internal/mcp"
        direct = [
            {"package": "./internal/mcp", "file": "internal/mcp/a_test.go", "name": "TestOver", "new": False},
            {"package": "./internal/mcp", "file": "internal/mcp/a_test.go", "name": "TestStillRunning", "new": False},
        ]
        plan = {
            "trees": {"mcp": {"TestOver": 100.0, "TestStillRunning": 10.0}},
            "names": {tree: (["TestOver", "TestStillRunning"] if tree == "mcp" else []) for tree in planner.TEST_SPLITS},
            "packages": {},
            "inventory": [pkg],
        }

        def resolve_direct(tests, tags, import_paths):
            import_paths["./internal/mcp"] = pkg
            return {pkg: ["TestOver", "TestStillRunning"]}

        def run_partial_then_timeout(command, stream, root, remaining):
            # TestOver completes over 300s before SIGKILL truncates the stream mid-UTF-8.
            for event in (
                {"Action": "run", "Test": "TestOver"},
                {"Action": "pass", "Test": "TestOver", "Elapsed": 325.0},
                {"Action": "run", "Test": "TestStillRunning"},
            ):
                stream.write(json.dumps({"Package": pkg, **event}) + "\n")
            stream.flush()
            with open(stream.name, "ab") as raw:
                raw.write(b'{"Action":"output","Output":"\xe2\x82')
            raise planner.MeasurementDeadline("changed-test measurement timeout")

        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "partial-summary.md"
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=resolve_direct), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[pkg]), \
                 patch.object(planner, "run_measurement", side_effect=run_partial_then_timeout), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                status = planner.measure_changed_tests(
                    direct, "", Path(directory) / "changed.json", "base-sha",
                    summary_path=summary_file,
                    max_test_seconds=300.0,
                    warn_test_seconds=180.0,
                )
            self.assertEqual(status, 3)
            self.assertIn("::error title=Test over its time ceiling::", out.getvalue())
            self.assertIn("over test ceiling", summary_file.read_text(encoding="utf-8"))

        # Impacted-run deadline kill mid-UTF-8 still emits incomplete diagnosis cleanly.
        def run_impacted_utf8_timeout(command, stream, root, remaining):
            stream.write(json.dumps({"Package": pkg, "Action": "run", "Test": "TestOver"}) + "\n")
            stream.flush()
            with open(stream.fileno(), "ab", closefd=False) as raw:
                raw.write(b'{"Action":"output","Output":"\xe2\x82')
            raise planner.MeasurementDeadline("changed-test measurement timeout")

        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "impacted-utf8-summary.md"
            with patch.object(planner, "run_measurement", side_effect=run_impacted_utf8_timeout), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                status = planner.run_impacted_race_tests(
                    {pkg: ["TestOver"]}, [], "", lambda: 300.0,
                    summary_path=summary_file,
                    max_test_seconds=300.0,
                    warn_test_seconds=180.0,
                )
            self.assertEqual(status, 1)
            self.assertIn("Impacted race pass incomplete", err.getvalue())
            self.assertIn("incomplete", summary_file.read_text(encoding="utf-8"))

    def test_measure_and_impacted_enforce_per_test_ceiling_and_early_warning(self):
        # Impacted test over 300s fails closed; 210s warns and passes.
        resolved = {"example.test/internal/mcp": ["TestSlowConsumer"]}
        for elapsed, expected_status, expected_marker in (
            (327.3, 1, "::error title=Test over its time ceiling::"),
            (210.0, 0, "::warning title=Test nearing its time ceiling::"),
        ):
            def write_events(command, stream, root, remaining, elapsed=elapsed):
                pkg = command[-1]
                for event in (
                    {"Action": "run", "Test": "TestSlowConsumer"},
                    {"Action": "pass", "Test": "TestSlowConsumer", "Elapsed": elapsed},
                    {"Action": "pass", "Elapsed": elapsed},
                ):
                    stream.write(json.dumps({"Package": pkg, **event}) + "\n")
                return 0

            with tempfile.TemporaryDirectory() as directory:
                summary_file = Path(directory) / "summary.md"
                with patch.object(planner, "run_measurement", side_effect=write_events), \
                     redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                    status = planner.run_impacted_race_tests(
                        resolved, [], "", lambda: 400.0,
                        summary_path=summary_file,
                        max_test_seconds=300.0,
                        warn_test_seconds=180.0,
                    )
                self.assertEqual(status, expected_status)
                self.assertIn(expected_marker, out.getvalue())

        # Direct head test over 300s fails closed even when shard budget fits.
        pkg = "example.test/internal/mcp"
        direct = [{"package": "./internal/mcp", "file": "internal/mcp/a_test.go", "name": "TestDirectSlow", "new": False}]
        plan = {
            "trees": {"mcp": {"TestDirectSlow": 350.0}},
            "names": {tree: (["TestDirectSlow"] if tree == "mcp" else []) for tree in planner.TEST_SPLITS},
            "packages": {},
            "inventory": [pkg],
        }

        def resolve_direct(tests, tags, import_paths):
            import_paths["./internal/mcp"] = pkg
            return {pkg: ["TestDirectSlow"]}

        def run_direct(command, stream, root, remaining):
            for event in (
                {"Action": "run", "Test": "TestDirectSlow"},
                {"Action": "pass", "Test": "TestDirectSlow", "Elapsed": 325.0},
                {"Action": "pass", "Elapsed": 325.0},
            ):
                stream.write(json.dumps({"Package": pkg, **event}) + "\n")
            return 0

        with tempfile.TemporaryDirectory() as directory:
            summary_file = Path(directory) / "direct-summary.md"
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=resolve_direct), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[pkg]), \
                 patch.object(planner, "run_measurement", side_effect=run_direct), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                status = planner.measure_changed_tests(
                    direct, "", Path(directory) / "changed.json", "base-sha",
                    summary_path=summary_file,
                    max_test_seconds=300.0,
                    warn_test_seconds=180.0,
                )
            self.assertEqual(status, 3)
            self.assertIn("::error title=Test over its time ceiling::", out.getvalue())
            self.assertIn("over test ceiling", summary_file.read_text(encoding="utf-8"))

    def test_deadline_killed_started_head_test_enforces_ceiling_without_blocking_fast_timeout(self):
        pkg = "example.test/internal/mcp"
        direct = [
            {"package": "./internal/mcp", "file": "internal/mcp/a_test.go", "name": "TestHung", "new": False},
            {"package": "./internal/mcp", "file": "internal/mcp/a_test.go", "name": "TestPaused", "new": False},
        ]
        plan = {
            "trees": {"mcp": {"TestHung": 100.0, "TestPaused": 10.0}},
            "names": {tree: (["TestHung", "TestPaused"] if tree == "mcp" else []) for tree in planner.TEST_SPLITS},
            "packages": {},
            "inventory": [pkg],
        }

        def resolve_direct(tests, tags, import_paths):
            import_paths["./internal/mcp"] = pkg
            return {pkg: ["TestHung", "TestPaused"]}

        # Case 1: started test killed after >300s monotonic subprocess lifetime fails closed
        # (including when parallel grandchildren or parent cleanup are still active).
        now = [0.0]

        def run_hung_clock(command, stream, root, remaining):
            for event in (
                {"Action": "run", "Test": "TestHung"},
                {"Action": "run", "Test": "TestHung/serial"},
                {"Action": "run", "Test": "TestHung/serial/grandchild"},
                {"Action": "pause", "Test": "TestHung/serial/grandchild"},
                {"Action": "cont", "Test": "TestHung/serial/grandchild"},
            ):
                stream.write(json.dumps({"Package": pkg, **event}) + "\n")
            stream.flush()
            now[0] += 325.0
            raise planner.MeasurementDeadline("changed-test measurement timeout")

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=resolve_direct), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[pkg]), \
                 patch.object(planner, "run_measurement", side_effect=run_hung_clock), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                status = planner.measure_changed_tests(
                    direct, "", Path(directory) / "changed.json", "base-sha",
                    clock=lambda: now[0],
                    max_test_seconds=300.0,
                    warn_test_seconds=180.0,
                )
            self.assertEqual(status, 3)
            self.assertIn("::error title=Unfinished test killed after package deadline::", out.getvalue())
            self.assertIn("TestHung", out.getvalue())

        # Case 2: compilation-only deadline (>300s, no test started) preserves recorded-weight fallback.
        compile_now = [0.0]

        def run_compile_timeout(command, stream, root, remaining):
            stream.write(json.dumps({"Package": pkg, "Action": "start"}) + "\n")
            stream.flush()
            compile_now[0] += 325.0
            raise planner.MeasurementDeadline("changed-test measurement timeout")

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=resolve_direct), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[pkg]), \
                 patch.object(planner, "run_measurement", side_effect=run_compile_timeout), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                status = planner.measure_changed_tests(
                    direct, "", Path(directory) / "changed.json", "base-sha",
                    clock=lambda: compile_now[0],
                    max_test_seconds=300.0,
                    warn_test_seconds=180.0,
                )
            self.assertEqual(status, 0)
            self.assertNotIn("Unfinished test killed after package deadline", out.getvalue())

        # Case 3 (R8 F4): pre-launch work + 298s subprocess lifetime + forward JSON Time jump
        # stays <= 300s and preserves recorded-weight fallback.
        jump_now = [0.0]

        def run_under_ceiling_with_clock_jump(command, stream, root, remaining):
            for event in (
                {"Action": "run", "Test": "TestHung", "Time": "2026-01-01T00:00:00.000000000Z"},
                {"Action": "output", "Test": "TestHung", "Time": "2026-01-01T00:08:24.000000000Z", "Output": "clock jumped\n"},
            ):
                stream.write(json.dumps({"Package": pkg, **event}) + "\n")
            stream.flush()
            jump_now[0] += 298.0
            raise planner.MeasurementDeadline("changed-test measurement timeout", elapsed=298.0)

        def slow_prelaunch_clock():
            # Simulate pre-launch work consuming 4s before run_measurement starts.
            if jump_now[0] < 4.0:
                jump_now[0] += 2.0
            return jump_now[0]

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=resolve_direct), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[pkg]), \
                 patch.object(planner, "run_measurement", side_effect=run_under_ceiling_with_clock_jump), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                status = planner.measure_changed_tests(
                    direct, "", Path(directory) / "changed.json", "base-sha",
                    clock=slow_prelaunch_clock,
                    max_test_seconds=300.0,
                    warn_test_seconds=180.0,
                )
            self.assertEqual(status, 0)
            self.assertNotIn("Unfinished test killed after package deadline", out.getvalue())

        # Case 4 (R8 F3): an earlier direct head package completing over 300s emits its ceiling
        # error immediately even when a later direct head package fails.
        pkg2 = "example.test/internal/proxy"
        two_direct = [
            {"package": "./internal/mcp", "file": "internal/mcp/a_test.go", "name": "TestHung", "new": False},
            {"package": "./internal/proxy", "file": "internal/proxy/b_test.go", "name": "TestLaterFail", "new": False},
        ]
        two_plan = {
            "trees": {"mcp": {"TestHung": 100.0}, "proxy": {"TestLaterFail": 10.0}},
            "names": {
                tree: (["TestHung"] if tree == "mcp" else (["TestLaterFail"] if tree == "proxy" else []))
                for tree in planner.TEST_SPLITS
            },
            "packages": {},
            "inventory": [pkg, pkg2],
        }

        def resolve_two(tests, tags, import_paths):
            import_paths["./internal/mcp"] = pkg
            import_paths["./internal/proxy"] = pkg2
            return {pkg: ["TestHung"], pkg2: ["TestLaterFail"]}

        def run_first_slow_second_fail(command, stream, root, remaining):
            target = command[-1]
            if target == pkg:
                for event in (
                    {"Action": "run", "Test": "TestHung"},
                    {"Action": "pass", "Test": "TestHung", "Elapsed": 325.0},
                    {"Action": "pass", "Elapsed": 325.0},
                ):
                    stream.write(json.dumps({"Package": pkg, **event}) + "\n")
                return 0
            stream.write(json.dumps({"Package": pkg2, "Action": "fail", "Test": "TestLaterFail", "Elapsed": 1.0}) + "\n")
            stream.write(json.dumps({"Package": pkg2, "Action": "fail", "Elapsed": 1.0}) + "\n")
            return 1

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=resolve_two), \
                 patch.object(planner, "prediction_plan", return_value=two_plan), \
                 patch.object(planner, "list_packages", return_value=[pkg, pkg2]), \
                 patch.object(planner, "run_measurement", side_effect=run_first_slow_second_fail), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                with self.assertRaises(ValueError):
                    planner.measure_changed_tests(
                        two_direct, "", Path(directory) / "changed.json", "base-sha",
                        max_test_seconds=300.0,
                        warn_test_seconds=180.0,
                    )
            self.assertIn("::error title=Test over its time ceiling::", out.getvalue())
            self.assertIn("TestHung", out.getvalue())

        # Case 5 (R9 F1): unfinished test killed between 180s warning and 300s ceiling warns and preserves fallback.
        warn_now = [0.0]

        def run_warn_timeout(command, stream, root, remaining):
            stream.write(json.dumps({"Package": pkg, "Action": "run", "Test": "TestHung"}) + "\n")
            stream.flush()
            warn_now[0] += 240.0
            raise planner.MeasurementDeadline("changed-test measurement timeout", elapsed=240.0)

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=resolve_direct), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[pkg]), \
                 patch.object(planner, "run_measurement", side_effect=run_warn_timeout), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                status = planner.measure_changed_tests(
                    direct, "", Path(directory) / "changed.json", "base-sha",
                    clock=lambda: warn_now[0],
                    max_test_seconds=300.0,
                    warn_test_seconds=180.0,
                )
            self.assertEqual(status, 0)
            self.assertIn("::warning title=Unfinished test killed after package early warning::", out.getvalue())
            self.assertIn("TestHung", out.getvalue())
            self.assertNotIn("Unfinished test killed after package deadline", out.getvalue())

        # Case 6 (R9 F2): run_measurement captures elapsed at SIGKILL before process.wait() reap latency.
        clock_ticks = iter([100.0, 398.0, 402.0])

        class _FakeProc:
            pid = 424242

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def wait(self, timeout=None):
                if timeout is not None:
                    raise subprocess.TimeoutExpired(["go", "test"], timeout)
                # Simulate reap wait consuming extra time after SIGKILL.
                next(clock_ticks)
                return -9

        with patch.object(planner.subprocess, "Popen", return_value=_FakeProc()), \
             patch.object(planner.os, "killpg") as mock_killpg, \
             patch.object(planner.time, "monotonic", side_effect=lambda: next(clock_ticks)):
            with self.assertRaises(planner.MeasurementDeadline) as raised:
                planner.run_measurement(["go", "test"], io.StringIO(), Path("."), 298.0)
        mock_killpg.assert_called_once_with(424242, planner.signal.SIGKILL)
        self.assertEqual(raised.exception.elapsed, 298.0)

    def test_direct_head_failure_and_new_test_deadline_still_emit_timing_annotations(self):
        pkg = "example.test/internal/mcp"
        direct_edited = [
            {"package": "./internal/mcp", "file": "internal/mcp/a_test.go", "name": "TestNearCeiling", "new": False},
            {"package": "./internal/mcp", "file": "internal/mcp/a_test.go", "name": "TestBroken", "new": False},
        ]
        plan = {
            "trees": {"mcp": {"TestNearCeiling": 100.0, "TestBroken": 10.0}},
            "names": {tree: (["TestNearCeiling", "TestBroken"] if tree == "mcp" else []) for tree in planner.TEST_SPLITS},
            "packages": {},
            "inventory": [pkg],
        }

        def resolve_edited(tests, tags, import_paths):
            import_paths["./internal/mcp"] = pkg
            return {pkg: ["TestNearCeiling", "TestBroken"]}

        # Nonzero exit still emits early warning for completed 210s test before raising.
        def run_nonzero(command, stream, root, remaining):
            for event in (
                {"Action": "run", "Test": "TestNearCeiling"},
                {"Action": "pass", "Test": "TestNearCeiling", "Elapsed": 210.0},
                {"Action": "run", "Test": "TestBroken"},
                {"Action": "fail", "Test": "TestBroken", "Elapsed": 1.0},
                {"Action": "fail", "Elapsed": 211.0},
            ):
                stream.write(json.dumps({"Package": pkg, **event}) + "\n")
            return 1

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=resolve_edited), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[pkg]), \
                 patch.object(planner, "run_measurement", side_effect=run_nonzero), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                with self.assertRaises(ValueError):
                    planner.measure_changed_tests(
                        direct_edited, "", Path(directory) / "changed.json", "base-sha",
                        max_test_seconds=300.0,
                        warn_test_seconds=180.0,
                    )
            self.assertIn("::warning title=Test nearing its time ceiling::", out.getvalue())
            self.assertIn("TestNearCeiling", out.getvalue())

        # Exit-0 missing package terminal still emits ceiling annotation for completed 325s test.
        def run_missing_pkg_terminal(command, stream, root, remaining):
            for event in (
                {"Action": "run", "Test": "TestNearCeiling"},
                {"Action": "pass", "Test": "TestNearCeiling", "Elapsed": 325.0},
                {"Action": "run", "Test": "TestBroken"},
                {"Action": "pass", "Test": "TestBroken", "Elapsed": 1.0},
            ):
                stream.write(json.dumps({"Package": pkg, **event}) + "\n")
            return 0

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=resolve_edited), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[pkg]), \
                 patch.object(planner, "run_measurement", side_effect=run_missing_pkg_terminal), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                with self.assertRaises(ValueError):
                    planner.measure_changed_tests(
                        direct_edited, "", Path(directory) / "changed.json", "base-sha",
                        max_test_seconds=300.0,
                        warn_test_seconds=180.0,
                    )
            self.assertIn("::error title=Test over its time ceiling::", out.getvalue())
            self.assertIn("TestNearCeiling", out.getvalue())

        # Deadline after flushed failure still emits early warning before raising.
        def run_flushed_fail_then_deadline(command, stream, root, remaining):
            for event in (
                {"Action": "run", "Test": "TestNearCeiling"},
                {"Action": "pass", "Test": "TestNearCeiling", "Elapsed": 210.0},
                {"Action": "run", "Test": "TestBroken"},
                {"Action": "fail", "Test": "TestBroken", "Elapsed": 1.0},
            ):
                stream.write(json.dumps({"Package": pkg, **event}) + "\n")
            stream.flush()
            raise planner.MeasurementDeadline("changed-test measurement timeout")

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=resolve_edited), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[pkg]), \
                 patch.object(planner, "run_measurement", side_effect=run_flushed_fail_then_deadline), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                with self.assertRaises(ValueError):
                    planner.measure_changed_tests(
                        direct_edited, "", Path(directory) / "changed.json", "base-sha",
                        max_test_seconds=300.0,
                        warn_test_seconds=180.0,
                    )
            self.assertIn("::warning title=Test nearing its time ceiling::", out.getvalue())

        # New-test deadline still emits ceiling annotation for started >300s test before propagating.
        direct_new = [{"package": "./internal/mcp", "file": "internal/mcp/a_test.go", "name": "TestNewSlow", "new": True}]
        new_now = [0.0]

        def resolve_new(tests, tags, import_paths):
            import_paths["./internal/mcp"] = pkg
            return {pkg: ["TestNewSlow"]}

        def run_new_deadline(command, stream, root, remaining):
            stream.write(json.dumps({"Package": pkg, "Action": "run", "Test": "TestNewSlow"}) + "\n")
            stream.flush()
            new_now[0] += 325.0
            raise planner.MeasurementDeadline("changed-test measurement timeout")

        with tempfile.TemporaryDirectory() as directory:
            with patch.object(planner, "measurement_base", return_value=nullcontext(Path("base"))), \
                 patch.object(planner, "runnable_changed_tests", side_effect=resolve_new), \
                 patch.object(planner, "prediction_plan", return_value=plan), \
                 patch.object(planner, "list_packages", return_value=[pkg]), \
                 patch.object(planner, "run_measurement", side_effect=run_new_deadline), \
                 redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
                with self.assertRaises(planner.MeasurementDeadline):
                    planner.measure_changed_tests(
                        direct_new, "", Path(directory) / "changed.json", "base-sha",
                        clock=lambda: new_now[0],
                        max_test_seconds=300.0,
                        warn_test_seconds=180.0,
                    )
            self.assertIn("::error title=Unfinished test killed after package deadline::", out.getvalue())
            self.assertIn("TestNewSlow", out.getvalue())

    def test_impacted_failure_deadline_and_skip_paths_enforce_duration_checks(self):
        pkg = "example.test/internal/mcp"

        # Failure exit still emits early warning for a completed 210s test.
        def run_fail_with_slow_pass(command, stream, root, remaining):
            for event in (
                {"Action": "run", "Test": "TestNearCeiling"},
                {"Action": "pass", "Test": "TestNearCeiling", "Elapsed": 210.0},
                {"Action": "run", "Test": "TestBroken"},
                {"Action": "fail", "Test": "TestBroken", "Elapsed": 1.0},
                {"Action": "fail", "Elapsed": 211.0},
            ):
                stream.write(json.dumps({"Package": pkg, **event}) + "\n")
            return 1

        with patch.object(planner, "run_measurement", side_effect=run_fail_with_slow_pass), \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            status = planner.run_impacted_race_tests(
                {pkg: ["TestNearCeiling", "TestBroken"]}, [], "", lambda: 400.0,
                max_test_seconds=300.0,
                warn_test_seconds=180.0,
            )
        self.assertEqual(status, 1)
        self.assertIn("::warning title=Test nearing its time ceiling::", out.getvalue())
        self.assertIn("TestNearCeiling", out.getvalue())

        # Deadline exit still emits early warning for a completed 210s test.
        def run_deadline_with_slow_pass(command, stream, root, remaining):
            for event in (
                {"Action": "run", "Test": "TestNearCeiling"},
                {"Action": "pass", "Test": "TestNearCeiling", "Elapsed": 210.0},
                {"Action": "run", "Test": "TestStillRunning"},
            ):
                stream.write(json.dumps({"Package": pkg, **event}) + "\n")
            raise planner.MeasurementDeadline("changed-test measurement timeout")

        with patch.object(planner, "run_measurement", side_effect=run_deadline_with_slow_pass), \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            status = planner.run_impacted_race_tests(
                {pkg: ["TestNearCeiling", "TestStillRunning"]}, [], "", lambda: 400.0,
                max_test_seconds=300.0,
                warn_test_seconds=180.0,
            )
        self.assertEqual(status, 1)
        self.assertIn("::warning title=Test nearing its time ceiling::", out.getvalue())
        self.assertIn("Impacted race pass incomplete", err.getvalue())

        # Skipped top-level impacted test over 300s still fails the ceiling.
        def run_slow_skip(command, stream, root, remaining):
            for event in (
                {"Action": "run", "Test": "TestSlowSkip"},
                {"Action": "skip", "Test": "TestSlowSkip", "Elapsed": 325.0},
                {"Action": "pass", "Elapsed": 325.0},
            ):
                stream.write(json.dumps({"Package": pkg, **event}) + "\n")
            return 0

        with patch.object(planner, "run_measurement", side_effect=run_slow_skip), \
             redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            status = planner.run_impacted_race_tests(
                {pkg: ["TestSlowSkip"]}, [], "", lambda: 400.0,
                max_test_seconds=300.0,
                warn_test_seconds=180.0,
            )
        self.assertEqual(status, 1)
        self.assertIn("::error title=Test over its time ceiling::", out.getvalue())
        self.assertIn("TestSlowSkip", out.getvalue())


if __name__ == "__main__":
    unittest.main()
