#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Contract for reusing a release test run: only a clean, complete first pass on the tag's exact commit counts."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import re
import unittest
from pathlib import Path
from unittest import mock

if __package__:
    from . import release_test_plan as rp
else:
    import release_test_plan as rp

ROOT = Path(__file__).resolve().parents[1]
REPO, SHA, TAG = "pipelab-org/pipelock", "c" * 40, "refs/tags/v3.9.1"
RUN = {"id": 7, "path": rp.WORKFLOW, "event": "push", "head_sha": SHA, "status": "completed", "conclusion": "success", "run_attempt": 1,
       "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO}}
JOBS = [{"name": rp.job_name(s, g, n), "conclusion": "success", "head_sha": SHA} for s in rp.SUITES for g in rp.GO_VERSIONS for n in rp.SHARDS]


def api(runs=(RUN,), jobs=JOBS, short_listing=False):
    def get(path):
        found = re.fullmatch(r"repos/pipelab-org/pipelock/actions/runs(\?head_sha=c{40}&|/7/attempts/1/jobs\?|/8/attempts/1/jobs\?)per_page=50&page=(\d+)", path)
        assert found, path
        key, entries = ("workflow_runs", list(runs)) if "head_sha" in found[1] else ("jobs", jobs)
        page = int(found[2])
        return {"total_count": len(entries) + short_listing, key: copy.deepcopy(entries[(page - 1) * 50:page * 50])}
    return get


def shards(event="push", ref=TAG, sha=SHA, get=None):
    return rp.plan(event, ref, sha, REPO, get or api())[0]


class Plan(unittest.TestCase):
    def test_a_clean_complete_run_on_the_same_commit_leaves_the_short_set(self):
        self.assertEqual(shards(), rp.SHORT)
        self.assertEqual(shards(get=api([dict(RUN, event="workflow_dispatch")])), rp.SHORT)
        self.assertIn("/actions/runs/7 already tested", rp.plan("push", TAG, SHA, REPO, api())[1])

    def test_only_a_tag_looks_for_proof(self):
        looked = []
        for event, ref in (("push", "refs/heads/main"), ("workflow_dispatch", "refs/heads/main"), ("workflow_dispatch", TAG), ("schedule", TAG)):
            self.assertEqual(shards(event, ref, get=looked.append), rp.SHARDS, (event, ref))
        self.assertEqual(shards("pull_request", "refs/pull/1/merge", get=looked.append), rp.SHORT)
        self.assertEqual(looked, [])
        shards(get=looked.append)
        self.assertEqual(len(looked), 1)

    def test_any_other_run_tests_every_shard(self):
        changes = [{"path": ".github/workflows/ci.yaml"}, {"path": ".github/workflows/release.yaml"}, {"event": "pull_request"}, {"event": "schedule"},
                   {"head_sha": "d" * 40}, {"repository": {"full_name": "x/pipelock"}}, {"head_repository": {"full_name": "x/pipelock"}},
                   {"conclusion": "failure"}, {"conclusion": "cancelled"}, {"conclusion": "timed_out"}, {"conclusion": "skipped"},
                   {"status": "in_progress", "conclusion": None}, {"run_attempt": 2}]
        for change in changes:
            self.assertEqual(shards(get=api([dict(RUN, **change)])), rp.SHARDS, change)
        self.assertEqual(shards(get=api([])), rp.SHARDS)
        self.assertEqual(shards(sha="main"), rp.SHARDS)

    def test_a_failure_on_the_commit_is_not_hidden_by_another_green_run(self):
        for other in ({"conclusion": "failure"}, {"conclusion": "cancelled"}, {"run_attempt": 2}, {"status": "queued", "conclusion": None}):
            bad = dict(RUN, id=8, event="workflow_dispatch", **other)
            for order in ([RUN, bad], [bad, RUN]):
                self.assertEqual(shards(get=api(order)), rp.SHARDS, other)

    def test_every_job_must_have_passed_on_this_commit(self):
        for i in (0, len(JOBS) // 2, len(JOBS) - 1):
            for change in ({"conclusion": "failure"}, {"conclusion": "skipped"}, {"conclusion": None}, {"name": "other"}, {"head_sha": "d" * 40}):
                jobs = copy.deepcopy(JOBS)
                jobs[i].update(change)
                self.assertEqual(shards(get=api(jobs=jobs)), rp.SHARDS, (i, change))
            self.assertEqual(shards(get=api(jobs=JOBS[:i] + JOBS[i + 1:])), rp.SHARDS, i)

    def test_lookup_trouble_tests_every_shard(self):
        self.assertEqual(shards(get=api(short_listing=True)), rp.SHARDS)
        for reply in ({}, [], None, {"workflow_runs": [{}], "total_count": 1}):
            self.assertEqual(shards(get=lambda _, r=reply: r), rp.SHARDS, reply)

        def broken(_):
            raise OSError("offline")
        self.assertEqual(shards(get=broken), rp.SHARDS)

    def test_output_is_one_json_line(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), mock.patch.object(rp, "gh_api", side_effect=OSError):
            self.assertEqual(rp.main(["--event", "push", "--ref", TAG, "--sha", SHA, "--repo", REPO]), 0)
        self.assertEqual(json.loads(out.getvalue().removeprefix("shards=")), list(rp.SHARDS))
        self.assertEqual(out.getvalue().count("\n"), 1)


class Wiring(unittest.TestCase):
    def setUp(self):
        import yaml
        load = lambda name: yaml.safe_load((ROOT / ".github/workflows" / name).read_text())  # noqa: E731
        self.tests, self.release = load("release-tests.yaml"), load("release.yaml")["jobs"]
        self.job = self.tests["jobs"]["release-tests"]

    def test_the_matrix_and_job_names_are_the_ones_proof_looks_for(self):
        matrix = self.job["strategy"]["matrix"]
        self.assertEqual(tuple(s["name"] for s in matrix["suite"]), rp.SUITES)
        self.assertEqual([s["tags"] for s in matrix["suite"]], ["", "enterprise"])
        self.assertEqual(tuple(g["version"] for g in matrix["go"]), rp.GO_VERSIONS)
        self.assertEqual(matrix["shard"], "${{ fromJSON(needs.plan.outputs.shards) }}")
        self.assertFalse({"include", "exclude"} & set(matrix))
        self.assertEqual(self.job["name"], "release-tests (${{ matrix.suite.name }}, go${{ matrix.go.version }}, ${{ matrix.shard }})")
        self.assertTrue(set(rp.SHORT) < set(rp.SHARDS))

    def test_no_job_can_be_skipped_or_forgiven(self):
        self.assertEqual(self.job["needs"], ["plan"])
        for job in self.tests["jobs"].values():
            self.assertNotIn("if", job)
            self.assertNotIn("continue-on-error", job)
            for step in job["steps"]:
                self.assertFalse({"if", "continue-on-error"} & set(step), step)

    def test_it_runs_on_release_preparation_commits_and_holds_no_secrets(self):
        on = self.tests.get("on", self.tests.get(True))
        self.assertEqual(on["push"], {"branches": ["main"], "paths": ["charts/pipelock/Chart.yaml"]})
        self.assertEqual(set(on), {"push", "workflow_dispatch", "pull_request", "workflow_call"})
        self.assertEqual(self.tests["permissions"], {"contents": "read"})
        self.assertEqual(self.tests["jobs"]["plan"]["permissions"], {"contents": "read", "actions": "read"})
        self.assertEqual(self.job["permissions"], {"contents": "read"})
        self.assertNotIn("secrets.", json.dumps(self.tests))

    def test_no_release_is_built_without_it(self):
        call = self.release["release-tests"]
        self.assertEqual(call, {"needs": ["release-preflight"], "permissions": {"contents": "read", "actions": "read"},
                                "uses": "./.github/workflows/release-tests.yaml"})
        build = self.release["release-build"]
        self.assertLessEqual({"release-tests", "release-verifier-install"}, set(build["needs"]))
        self.assertNotIn("if", build)


if __name__ == "__main__":
    unittest.main()
