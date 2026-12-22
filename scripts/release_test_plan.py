#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Choose which shards release-tests.yaml runs.

A push to main that changes the chart (a release preparation commit) and a
manual run test every shard. A release tag tests every shard too, unless
release-tests.yaml already passed on the tag's exact commit. Then the tag runs
one short shard per suite and Go version, and the earlier run is the proof for
the rest: same commit, so same tests, same workflow and same pinned Go.

The earlier run counts only if all of this holds:

* it is this repository's release-tests.yaml, started by a push or by hand,
  on exactly the tag's commit;
* its first attempt succeeded, and no other run or attempt on that commit
  ended any other way, so a rerun never hides a failure;
* every suite, Go version and shard has its own successful job in it;
* no release run of this commit, this one's earlier attempts included, had one
  of these test jobs end any other way. A release that failed elsewhere, such as
  in packaging, says nothing about the tests.

Anything else, including any API or parse error, runs every shard. The reason
goes to stderr. release.yaml asks again with --confirm just before it promotes
anything, on every attempt, so a run of this commit that was retried, started or
failed since then stops the release. Promotion is the last decision: the jobs
after it finish a release whose images are already out, and don't ask again.

The record is GitHub's run history. A deleted run can't be seen, and deleting
one takes write access to this repository. A pull request that edits this workflow runs the short set,
which is never accepted as proof.

  release_test_plan.py --event NAME --ref REF --sha SHA --repo OWNER/NAME
  release_test_plan.py --confirm --sha SHA --repo OWNER/NAME
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_test_packages import SHARDS  # noqa: E402

WORKFLOW = ".github/workflows/release-tests.yaml"
RELEASE_WORKFLOW = ".github/workflows/release.yaml"  # calls WORKFLOW for every tag
# The job names of the matrix in WORKFLOW. scripts/test_release_test_plan.py
# keeps these equal to it.
SUITES = ("default", "enterprise")
GO_VERSIONS = ("1.26.12", "1.27.5")
# The quickest shard on hosted runners.
SHORT = ("mcpsub-1",)
PROOF_EVENTS = ("push", "workflow_dispatch")
PAGE = 50
# Slow answers must leave the plan job time to choose every shard instead: the
# whole lookup and its last request together stay well inside its five minutes.
LOOKUP_SECONDS = 120
REQUEST_SECONDS = 30

Api = Callable[[str], object]


class Refusal(Exception):
    """A reason every shard must run."""


def gh_api(path: str) -> object:
    completed = subprocess.run(["gh", "api", "-X", "GET", path], check=True, capture_output=True, timeout=REQUEST_SECONDS)
    return json.loads(completed.stdout)


def job_name(suite: str, go: str, shard: str) -> str:
    return f"release-tests ({suite}, go{go}, {shard})"


def workflow_file(run: dict) -> str:
    """The run's workflow file. GitHub documents that its path can end in @<ref>."""
    return run["path"].split("@", 1)[0]


def listing(api: Api, path: str, key: str) -> list[dict]:
    """Every entry of a paged listing, or a refusal if it is incomplete or shifted."""
    entries: list[dict] = []
    seen: set[int] = set()
    expected: int | None = None
    for page in range(1, 21):
        value = api(f"{path}{'&' if '?' in path else '?'}per_page={PAGE}&page={page}")
        if not isinstance(value, dict):
            raise Refusal(f"the {key} listing is malformed")
        total = value["total_count"]
        got = value[key]
        if type(total) is not int or total < 0 or not isinstance(got, list):
            raise Refusal(f"the {key} listing is malformed")
        if expected is None:
            expected = total
        elif total != expected:
            raise Refusal(f"the {key} listing changed while paging")
        for entry in got:
            if not isinstance(entry, dict) or type(entry.get("id")) is not int or entry["id"] <= 0:
                raise Refusal(f"the {key} listing has a malformed entry")
            if entry["id"] in seen:
                raise Refusal(f"the {key} listing shifted while paging")
            seen.add(entry["id"])
            entries.append(entry)
        if len(seen) > expected:
            raise Refusal(f"the {key} listing exceeded total_count")
        if len(seen) == expected:
            return entries
        if not got:
            break
    raise Refusal(f"the {key} listing is incomplete")


def test_runs(repo: str, sha: str, on_commit: list[dict]) -> list[dict]:
    """The runs of WORKFLOW that tested this commit in this repository."""
    return [
        run for run in on_commit
        if workflow_file(run) == WORKFLOW and run["event"] in PROOF_EVENTS and run["head_sha"] == sha
        and run["repository"]["full_name"] == repo and run["head_repository"]["full_name"] == repo
    ]


def states(runs: list[dict]) -> set[tuple]:
    return {(run["id"], run["status"], run["conclusion"], run["run_attempt"]) for run in runs}


def proof(repo: str, sha: str, api: Api) -> int:
    """The run that already tested this commit completely, or a refusal."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise Refusal("the commit is malformed")
    on_commit = listing(api, f"repos/{repo}/actions/runs?head_sha={sha}", "workflow_runs")
    runs = test_runs(repo, sha, on_commit)
    if not runs:
        raise Refusal("no earlier release test run on this commit")
    for run in runs:
        if (run["status"], run["conclusion"], run["run_attempt"]) != ("completed", "success", 1):
            raise Refusal(f"run {run['id']} on this commit is {run['status']}/{run['conclusion']}, attempt {run['run_attempt']}")
    want = {job_name(suite, go, shard) for suite in SUITES for go in GO_VERSIONS for shard in SHARDS}
    complete: int | None = None
    for run in runs:
        jobs = listing(api, f"repos/{repo}/actions/runs/{run['id']}/attempts/1/jobs", "jobs")
        passed: set[str] = set()
        for job in jobs:
            if (job["status"], job["conclusion"], job["head_sha"], job["run_attempt"]) != ("completed", "success", sha, 1):
                raise Refusal(f"job {job.get('name')!r} in run {run['id']} is {job.get('status')}/{job.get('conclusion')}, attempt {job.get('run_attempt')}")
            passed.add(job["name"])
        if complete is None and want <= passed:
            complete = run["id"]
    if complete is None:
        raise Refusal("no earlier run on this commit tested every shard")
    for run in on_commit:
        if workflow_file(run) != RELEASE_WORKFLOW:
            continue
        for job in listing(api, f"repos/{repo}/actions/runs/{run['id']}/jobs?filter=all", "jobs"):
            # In a called workflow the name is "release-tests / release-tests (...)". Unfinished and never-started jobs say nothing yet.
            if "release-tests (" in job["name"] and job["conclusion"] not in ("success", "skipped", None):
                raise Refusal(f"job {job['name']!r} in release run {run['id']} is {job['conclusion']}, attempt {job['run_attempt']}")
    # A run can start or be retried while its jobs are being read.
    if states(test_runs(repo, sha, listing(api, f"repos/{repo}/actions/runs?head_sha={sha}", "workflow_runs"))) != states(runs):
        raise Refusal("a test run on this commit changed during the lookup")
    return complete


def find_proof(repo: str, sha: str, api: Api) -> tuple[bool, str]:
    """Whether an earlier run tested this commit completely, and which one or why not."""
    deadline = time.monotonic() + LOOKUP_SECONDS

    def timed(path: str) -> object:
        if time.monotonic() > deadline:
            raise Refusal(f"GitHub took longer than {LOOKUP_SECONDS} seconds to answer")
        return api(path)
    try:
        run = proof(repo, sha, timed)
    except Refusal as refusal:
        return False, str(refusal)
    except Exception as error:  # noqa: BLE001 - any lookup failure means there is no proof
        return False, f"the lookup failed ({type(error).__name__})"
    return True, f"https://github.com/{repo}/actions/runs/{run} already tested every shard of {sha}"


def plan(event: str, ref: str, sha: str, repo: str, api: Api) -> tuple[tuple[str, ...], str]:
    """The shards to run and why."""
    if event == "pull_request":
        return SHORT, "a pull request checks this workflow with the short set"
    if event != "push" or not ref.startswith("refs/tags/"):
        return SHARDS, "testing every shard of this commit"
    found, reason = find_proof(repo, sha, api)
    return (SHORT, reason) if found else (SHARDS, f"testing every shard: {reason}")


def main(argv: list[str] | None = None, api: Api | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("sha", "repo"):
        parser.add_argument(f"--{name}", required=True)
    for name in ("event", "ref"):
        parser.add_argument(f"--{name}")
    parser.add_argument("--confirm", action="store_true", help="fail unless an earlier run still proves this commit")
    args = parser.parse_args(argv)
    if args.confirm:
        found, reason = find_proof(args.repo, args.sha, api or gh_api)
        print(reason if found else f"::error::the test run this release reused no longer counts: {reason}. "
              "If GitHub could not be read, or once a test run that is still going has passed, re-run the failed jobs. "
              "Otherwise delete this tag's draft release, which a new build does not replace, and re-run all jobs. If images with this version "
              "are already promoted, they can't be replaced: release a new version instead.", file=sys.stderr)
        return 0 if found else 1
    if args.event is None or args.ref is None:
        parser.error("--event and --ref are required without --confirm")
    shards, reason = plan(args.event, args.ref, args.sha, args.repo, api or gh_api)
    print(reason, file=sys.stderr)
    print("shards=" + json.dumps(shards))
    # On a tag, the short set stands for an earlier run's proof.
    print("reused=" + json.dumps(shards == SHORT and args.event != "pull_request"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
