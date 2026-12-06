# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Behavioral and contract tests for scripts/ci_preflight.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
        ).stdout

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
        self.assertEqual(labels, ["script unit tests"])

    def test_invalid_base_ref_fails_closed(self) -> None:
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "ci_preflight.py"), "--repo", str(self.repo), "--base", "refs/nonexistent", "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ci_preflight:", result.stderr)

    def test_dry_run_exits_zero(self) -> None:
        (self.repo / "README.md").write_text("# changed\n", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "ci_preflight.py"), "--repo", str(self.repo), "--base", self.base, "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("docs check: make docs-check", result.stdout)


if __name__ == "__main__":
    unittest.main()
