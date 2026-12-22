#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Contract for reusing a release test run: only a clean, complete first pass on the tag's exact commit counts."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if __package__:
    from . import release_test_plan as rp
    from .yaml_contracts import WorkflowLoader
else:
    import release_test_plan as rp
    from yaml_contracts import WorkflowLoader

ROOT = Path(__file__).resolve().parents[1]
REPO, SHA, TAG = "pipelab-org/pipelock", "c" * 40, "refs/tags/v3.9.1"
RUN = {"id": 7, "path": rp.WORKFLOW, "event": "push", "head_sha": SHA, "status": "completed", "conclusion": "success", "run_attempt": 1,
       "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO}}
JOBS = [
    {"id": index + 1, "name": rp.job_name(s, g, n), "status": "completed", "conclusion": "success", "head_sha": SHA, "run_attempt": 1}
    for index, (s, g, n) in enumerate((s, g, n) for s in rp.SUITES for g in rp.GO_VERSIONS for n in rp.SHARDS)
]


def api(runs=(RUN,), jobs=JOBS, short_listing=False, jobs_by_run=None):
    def get(path):
        found = re.fullmatch(r"repos/pipelab-org/pipelock/actions/runs(\?head_sha=c{40}&|/(\d+)/attempts/1/jobs\?|/(\d+)/jobs\?filter=all&)per_page=50&page=(\d+)", path)
        assert found, path
        if "head_sha" in found[1]:
            key, entries = "workflow_runs", list(runs)
        else:
            run_id = int(found[2] or found[3])
            key, entries = "jobs", list(jobs_by_run[run_id] if jobs_by_run and run_id in jobs_by_run else jobs)
        page = int(found[4])
        return {"total_count": len(entries) + short_listing, key: copy.deepcopy(entries[(page - 1) * 50:page * 50])}
    return get


def shards(event="push", ref=TAG, sha=SHA, get=None):
    return rp.plan(event, ref, sha, REPO, get or api())[0]


class Plan(unittest.TestCase):
    def test_a_clean_complete_run_on_the_same_commit_leaves_the_short_set(self):
        self.assertEqual(shards(), rp.SHORT)
        self.assertEqual(shards(get=api([dict(RUN, event="workflow_dispatch")])), rp.SHORT)
        self.assertEqual(shards(get=api([dict(RUN, path=rp.WORKFLOW + "@refs/heads/main")])), rp.SHORT)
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
        changes = [{"path": ".github/workflows/ci.yaml"}, {"path": ".github/workflows/ci.yaml@refs/heads/main"}, {"path": "x" + rp.WORKFLOW}, {"path": ".github/workflows/release.yaml"}, {"event": "pull_request"}, {"event": "schedule"},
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
            for order in ([RUN, bad], [bad, RUN], [RUN, dict(bad, path=rp.WORKFLOW + "@refs/heads/main")]):
                self.assertEqual(shards(get=api(order)), rp.SHARDS, other)

    def test_a_run_that_changes_during_the_lookup_stops_reuse(self):
        release = dict(RUN, id=9, path=rp.RELEASE_WORKFLOW, status="in_progress", conclusion=None)

        def then(after):
            """The first listing shows a clean run; the one after its jobs were read shows `after`."""
            lists = [[RUN, release], after]
            return lambda path: api(lists.pop(0) if "head_sha" in path else (), jobs_by_run={7: JOBS, 9: []})(path)
        started = dict(RUN, id=8, event="workflow_dispatch", status="queued", conclusion=None)
        for after in ([dict(RUN, status="queued", conclusion=None, run_attempt=2), release], [dict(RUN, run_attempt=2), release],
                      [dict(RUN, conclusion="failure"), release], [RUN, started, release], [dict(RUN, id=8), release], [release]):
            self.assertEqual(shards(get=then(after)), rp.SHARDS, after)
        # Runs that are not test runs come and go, and this release moves on.
        other = dict(RUN, id=10, path=".github/workflows/ci.yaml", status="queued", conclusion=None)
        self.assertEqual(shards(get=then([RUN, other, dict(release, status="completed")])), rp.SHORT)

    def test_a_release_run_of_the_commit_that_failed_a_test_is_not_hidden(self):
        release = dict(RUN, id=9, path=rp.RELEASE_WORKFLOW, status="in_progress", conclusion=None)
        name = "release-tests / " + rp.job_name("default", "1.27.5", "proxy-3")

        def job(conclusion, job_name=name, attempt=1):
            return {"id": 1, "name": job_name, "conclusion": conclusion, "run_attempt": attempt}
        for conclusion in ("failure", "cancelled", "timed_out", "startup_failure", "action_required"):
            for runs in ([release, RUN], [RUN, release]):
                self.assertEqual(shards(get=api(runs, jobs_by_run={9: [job(conclusion)]})), rp.SHARDS, conclusion)
        # GitHub documents run paths that end in the ref.
        suffixed = dict(release, path=rp.RELEASE_WORKFLOW + "@" + TAG)
        self.assertEqual(shards(get=api([RUN, suffixed], jobs_by_run={9: [job("failure")]})), rp.SHARDS)
        self.assertEqual(shards(get=api([RUN, suffixed], jobs_by_run={9: [job("success")]})), rp.SHORT)
        # An earlier attempt counts although a later one passed.
        self.assertEqual(shards(get=api([RUN, release], jobs_by_run={9: [job("failure"), dict(job("success", attempt=2), id=2)]})), rp.SHARDS)
        # Other jobs, and tests that passed or have not run, change nothing.
        for fine in ([], [job("success")], [job(None)], [job("skipped", "release-tests / release-tests (${{ matrix.suite.name }})")], [job("failure", "release-build")]):
            self.assertEqual(shards(get=api([RUN, release], jobs_by_run={9: fine})), rp.SHORT, fine)

    def test_every_job_must_have_passed_on_this_commit(self):
        for i in (0, len(JOBS) // 2, len(JOBS) - 1):
            for change in ({"conclusion": "failure"}, {"conclusion": "skipped"}, {"conclusion": None}, {"status": "in_progress"},
                           {"run_attempt": 2}, {"name": "other"}, {"head_sha": "d" * 40}):
                jobs = copy.deepcopy(JOBS)
                jobs[i].update(change)
                self.assertEqual(shards(get=api(jobs=jobs)), rp.SHARDS, (i, change))
            self.assertEqual(shards(get=api(jobs=JOBS[:i] + JOBS[i + 1:])), rp.SHARDS, i)
        extra_failed = copy.deepcopy(JOBS) + [{"id": 9999, "name": "plan", "status": "completed", "conclusion": "failure", "head_sha": SHA, "run_attempt": 1}]
        self.assertEqual(shards(get=api(jobs=extra_failed)), rp.SHARDS)
        second = dict(RUN, id=8, event="workflow_dispatch")
        self.assertEqual(shards(get=api([RUN, second], jobs_by_run={7: JOBS, 8: extra_failed})), rp.SHARDS)

    def test_pagination_shifts_and_malformed_counts_fail_closed(self):
        other = lambda i: dict(RUN, id=i, path=".github/workflows/ci.yaml", event="schedule")  # noqa: E731
        good = dict(RUN, id=101)

        def insert_shift(path):
            if "head_sha" in path:
                if "&page=1" in path:
                    return {"total_count": 51, "workflow_runs": [other(i) for i in range(150, 101, -1)] + [good]}
                return {"total_count": 52, "workflow_runs": [good, other(100)]}
            return api([good])(path)

        def delete_shift(path):
            if "head_sha" in path:
                if "&page=1" in path:
                    return {"total_count": 51, "workflow_runs": [other(i) for i in range(150, 101, -1)] + [good]}
                return {"total_count": 50, "workflow_runs": []}
            return api([good])(path)

        def same_total_shift(path):
            if "head_sha" in path:
                if "&page=1" in path:
                    return {"total_count": 51, "workflow_runs": [other(i) for i in range(150, 101, -1)] + [good]}
                return {"total_count": 51, "workflow_runs": [good, other(100)]}
            return api([good])(path)

        def total_grew(path):
            if "head_sha" in path:
                if "&page=1" in path:
                    return {"total_count": 51, "workflow_runs": [other(i) for i in range(150, 101, -1)] + [good]}
                return {"total_count": 52, "workflow_runs": [other(100)]}
            return api([good])(path)

        for shifted in (insert_shift, delete_shift, same_total_shift, total_grew):
            self.assertEqual(shards(get=shifted), rp.SHARDS, shifted.__name__)

        for bad_total in (False, True, -1, "1", None):
            self.assertEqual(
                shards(get=lambda p, t=bad_total: {"total_count": t, "workflow_runs": [RUN]} if "head_sha" in p else api([RUN])(p)),
                rp.SHARDS,
                bad_total,
            )
        for bad_id in (True, 0, -1, "7", None):
            self.assertEqual(shards(get=api([dict(RUN, id=bad_id)])), rp.SHARDS, bad_id)

    def test_lookup_trouble_tests_every_shard(self):
        self.assertEqual(shards(get=api(short_listing=True)), rp.SHARDS)
        for reply in ({}, [], None, {"workflow_runs": [{}], "total_count": 1}):
            self.assertEqual(shards(get=lambda _, r=reply: r), rp.SHARDS, reply)

        def broken(_):
            raise OSError("offline")
        self.assertEqual(shards(get=broken), rp.SHARDS)

    def test_a_slow_lookup_tests_every_shard_in_time(self):
        clock = [0.0]

        def slow(path):
            clock[0] += rp.REQUEST_SECONDS
            return api()(path)
        with mock.patch.object(rp.time, "monotonic", lambda: clock[0]), mock.patch.object(rp, "LOOKUP_SECONDS", 45):
            chosen, reason = rp.plan("push", TAG, SHA, REPO, slow)
        self.assertEqual(chosen, rp.SHARDS)
        self.assertIn("longer than", reason)
        self.assertLessEqual(clock[0], 45 + rp.REQUEST_SECONDS)
        # The real limits fit in the plan job with time left for its other steps.
        self.assertLessEqual(rp.LOOKUP_SECONDS + rp.REQUEST_SECONDS, 60 * Wiring.load("release-tests.yaml")["jobs"]["plan"]["timeout-minutes"] / 2)

    def test_output_names_the_shards_and_whether_a_run_was_reused(self):
        def offline(_):
            raise OSError("offline")
        for event, ref, get, want, reused in (("push", TAG, api(), rp.SHORT, "true"), ("push", TAG, offline, rp.SHARDS, "false"),
                                              ("push", "refs/heads/main", offline, rp.SHARDS, "false"), ("pull_request", "refs/pull/1/merge", offline, rp.SHORT, "false")):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), mock.patch.object(rp, "gh_api", get):
                self.assertEqual(rp.main(["--event", event, "--ref", ref, "--sha", SHA, "--repo", REPO]), 0)
            self.assertEqual(out.getvalue(), f"shards={json.dumps(want)}\nreused={reused}\n", (event, ref))

    def test_confirming_fails_once_the_reused_run_no_longer_counts(self):
        def confirm(get):
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(err):
                code = rp.main(["--confirm", "--sha", SHA, "--repo", REPO], get)
            self.assertEqual(out.getvalue(), "")
            return code, err.getvalue()

        def offline(_):
            raise OSError("offline")
        # The release itself is still running, and its own tests passed.
        release = dict(RUN, id=9, path=rp.RELEASE_WORKFLOW, status="in_progress", conclusion=None)
        own = [{"id": 1, "name": "release-tests / " + rp.job_name("default", "1.27.5", "mcpsub-1"), "conclusion": "success", "run_attempt": 1},
               {"id": 2, "name": "release-promote", "conclusion": None, "run_attempt": 1}]
        self.assertEqual(confirm(api([RUN, release], jobs_by_run={9: own}))[0], 0)
        later = dict(RUN, id=8, event="workflow_dispatch")
        for runs in ([dict(RUN, status="in_progress", conclusion=None, run_attempt=2)], [dict(RUN, run_attempt=2)], [], [RUN, dict(later, conclusion="failure")],
                     [RUN, dict(later, status="queued", conclusion=None)]):
            code, said = confirm(api([*runs, release], jobs_by_run={9: own}))
            self.assertEqual(code, 1, runs)
            self.assertIn("::error::", said)
            self.assertRegex(said, "still going has passed, re-run the failed jobs.*delete this tag's draft release, .*re-run all jobs.*already promoted, .*release a new version")
        self.assertEqual(confirm(offline)[0], 1)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            rp.main(["--sha", SHA, "--repo", REPO], api())


class Wiring(unittest.TestCase):
    @staticmethod
    def load(name):
        import yaml
        return yaml.load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"), Loader=WorkflowLoader)

    def setUp(self):
        self.tests, self.release = self.load("release-tests.yaml"), self.load("release.yaml")["jobs"]
        self.job = self.tests["jobs"]["release-tests"]

    def test_the_matrix_and_job_names_are_the_ones_proof_looks_for(self):
        matrix = self.job["strategy"]["matrix"]
        self.assertEqual(tuple(s["name"] for s in matrix["suite"]), rp.SUITES)
        self.assertEqual([s["tags"] for s in matrix["suite"]], ["", "enterprise"])
        self.assertEqual(tuple(g["version"] for g in matrix["go"]), rp.GO_VERSIONS)
        self.assertEqual([g["expected"] for g in matrix["go"]], [f"go{v}" for v in rp.GO_VERSIONS])
        verify_go = next(step for step in self.job["steps"] if step.get("name") == "Verify Go version")["run"]
        self.assertIn("go env GOVERSION", verify_go)
        self.assertIn('test "$got" = "${{ matrix.go.expected }}"', verify_go)
        self.assertEqual(matrix["shard"], "${{ fromJSON(needs.plan.outputs.shards) }}")
        self.assertFalse({"include", "exclude"} & set(matrix))
        self.assertEqual(self.job["name"], "release-tests (${{ matrix.suite.name }}, go${{ matrix.go.version }}, ${{ matrix.shard }})")
        self.assertTrue(set(rp.SHORT) < set(rp.SHARDS))

    def test_no_job_can_be_skipped_or_forgiven(self):
        self.assertEqual(self.job["needs"], ["plan"])
        self.assertNotIn("concurrency", self.tests)
        for job in self.tests["jobs"].values():
            self.assertNotIn("if", job)
            self.assertNotIn("continue-on-error", job)
            for step in job["steps"]:
                self.assertFalse({"if", "continue-on-error"} & set(step), step)

    def test_it_runs_on_release_preparation_commits_and_holds_no_secrets(self):
        on = self.tests["on"]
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
        preflight = (ROOT / "scripts/check-release-ready.sh").read_text(encoding="utf-8")
        self.assertIn("scripts.test_release_test_plan", preflight)

    @unittest.skipIf(os.name == "nt", "workflow plan step requires bash")
    def test_a_failed_test_after_reuse_cannot_be_retried_alone(self):
        self.assertEqual(self.tests["jobs"]["plan"]["outputs"], {
            "shards": "${{ steps.plan.outputs.shards }}", "reused": "${{ steps.plan.outputs.reused }}", "attempt": "${{ github.run_attempt }}"})
        step = self.job["steps"][0]
        self.assertEqual(step["env"], {"REUSED": "${{ needs.plan.outputs.reused }}", "PLANNED_IN": "${{ needs.plan.outputs.attempt }}"})
        for reused, planned, attempt, allowed in (("true", "1", "1", True), ("true", "2", "2", True), ("true", "1", "2", False), ("false", "1", "2", True),
                                                  ("false", "1", "1", True), ("", "1", "2", False), ("true", "", "1", False)):
            env = {"PATH": os.environ["PATH"], "REUSED": reused, "PLANNED_IN": planned, "GITHUB_RUN_ATTEMPT": attempt}
            code = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, timeout=15).returncode
            self.assertEqual(code == 0, allowed, (reused, planned, attempt))

    @unittest.skipIf(os.name == "nt", "workflow step requires bash")
    def test_nothing_is_promoted_on_a_reused_run_that_no_longer_counts(self):
        self.assertEqual(self.tests["on"]["workflow_call"]["outputs"]["reused"]["value"], "${{ jobs.plan.outputs.reused }}")
        promote = self.release["release-promote"]
        self.assertIn("release-tests", promote["needs"])
        self.assertEqual(promote["permissions"]["actions"], "read")
        checkout, step = promote["steps"][:2]
        self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
        self.assertEqual(step["env"], {"GH_TOKEN": "${{ github.token }}", "REUSED": "${{ needs.release-tests.outputs.reused }}"})
        self.assertFalse({"if", "continue-on-error"} & set(step))
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory, "python3")
            fake.write_text('#!/bin/bash\necho "$*"\nexit "$PROOF"\n', encoding="utf-8")
            fake.chmod(0o700)
            for reused, proof, allowed, asked in (("false", "1", True, False), ("true", "0", True, True), ("true", "1", False, True), ("", "1", False, True)):
                env = {"PATH": f"{directory}:{os.environ['PATH']}", "REUSED": reused, "PROOF": proof, "GITHUB_SHA": SHA, "GITHUB_REPOSITORY": REPO}
                ran = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(ran.returncode == 0, allowed, (reused, proof))
                self.assertEqual(f"scripts/release_test_plan.py --confirm --sha {SHA} --repo {REPO}" in ran.stdout, asked, (reused, proof))

    def test_only_a_tag_lookup_gets_a_token(self):
        plan = next(step for step in self.tests["jobs"]["plan"]["steps"] if step.get("id") == "plan")
        self.assertEqual(plan["env"], {"GH_TOKEN": "${{ github.ref_type == 'tag' && github.token || '' }}"})

    @unittest.skipIf(os.name == "nt", "workflow plan step requires bash")
    def test_plan_step_surfaces_reason_and_crash_stderr_without_partial_output(self):
        script = next(step for step in self.tests["jobs"]["plan"]["steps"] if step.get("id") == "plan")["run"]
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            output = temp / "output"
            summary = temp / "summary"
            env = {**os.environ, "RUNNER_TEMP": str(temp), "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary),
                   "GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": SHA, "GITHUB_REPOSITORY": REPO}
            ok = subprocess.run(["bash", "-c", script], cwd=ROOT, env=env, capture_output=True, text=True, timeout=15)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(output.read_text(encoding="utf-8"), f"shards={json.dumps(rp.SHARDS)}\nreused=false\n")
            self.assertIn("testing every shard", summary.read_text(encoding="utf-8"))
            self.assertIn("testing every shard", ok.stderr)

            output.write_text("", encoding="utf-8")
            summary.write_text("", encoding="utf-8")
            bad = subprocess.run(["bash", "-c", script.replace("scripts/release_test_plan.py", "scripts/no_such_plan.py")],
                                 cwd=ROOT, env=env, capture_output=True, text=True, timeout=15)
            self.assertNotEqual(bad.returncode, 0)
            self.assertEqual(output.read_text(encoding="utf-8"), "")
            self.assertIn("no_such_plan.py", bad.stderr)
            self.assertIn("no_such_plan.py", summary.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
