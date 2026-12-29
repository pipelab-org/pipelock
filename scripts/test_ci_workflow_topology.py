#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Regression contract for CI's required-test topology.

The required check display names are a public merge contract. More importantly,
each Go-minor aggregate must only consume evidence from that minor; otherwise a
failure in one matrix cell is reported as a failure in both required checks.
"""

from __future__ import annotations

import copy
import json
import os
import select
import shutil
import signal
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import yaml

from scripts import ci_test_packages


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yaml"
SHARDS = {
    "proxy-0", "proxy-1", "proxy-2", "proxy-3", "proxy-4", "proxy-5", "proxy-6", "proxy-7", "proxy-8",
    "scanner-0", "scanner-1", "scanner-2", "scanner-3", "scanner-4", "scanner-5",
    "mcp-0", "mcp-1", "mcp-2", "mcp-3", "mcp-4", "mcp-5", "mcpsub-0", "mcpsub-1",
    "runtime-0", "runtime-1",
    "rest-0", "rest-1", "rest-2", "rest-3", "rest-4", "rest-5", "rest-6",
}
MINORS = ("126", "127")
POLICY_OUTPUT = "${{ needs.changed-files.outputs.go_toolchain }}"
DOCS_OUTPUT = "${{ needs.changed-files.outputs.docs_only }}"
# Set only on a merge group whose candidate tree a green pull request run of
# this workflow already tested (scripts/ci_queue_reuse.py decides).
TREE_OUTPUT = "${{ needs.changed-files.outputs.queue_tree_tested }}"
SCAN_SUCCESS_CONDITION = "${{ needs.security-scan.result == 'success' }}"
ALWAYS_CONDITION = "${{ always() }}"
REQUIRED_GATE_CONDITION = "${{ always() && (github.event_name != 'push' || !cancelled()) }}"
NEEDS_RESULT_RE = re.compile(r"\$\{\{\s*needs\.([A-Za-z0-9_-]+)\.result\s*\}\}")

# The one aggregate gate that tolerates a skipped producer, the producers it
# tolerates, and the producer-side condition that makes tolerating them correct.
# Named once so the gate's expectation and its justification cannot drift apart.
EVENT_NAMES = ("push", "pull_request", "merge_group")
SKIP_CARVEOUT_AGGREGATE = "test-go127"
SKIP_CARVEOUT_PRODUCERS = {"test-oss-go127", "test-enterprise-go127"}
# The COMPLETE approved predicate, not a fragment of it. A substring test here
# is the weak form and was reproduced as a bypass: appending
# `&& github.event.action != 'opened'` keeps the fragment, still skips an opened
# pull request whose Go toolchain DID change, and the aggregate gate accepts any
# skipped producer on a pull request. Compare the whole normalized string so a
# broadened predicate cannot keep the approved words while changing when the
# producer actually skips.
SKIP_CARVEOUT_CONDITION = (
    "${{ !cancelled() && needs.security-scan.result == 'success' "
    "&& (github.event_name == 'pull_request' || github.event_name == 'merge_group') "
    "&& needs.changed-files.outputs.go_toolchain == 'true' "
    "&& needs.changed-files.outputs.queue_tree_tested != 'true' }}"
)
# Go 1.26 race lane: main pushes only, never merge-group validation.
RACE_PRODUCERS = {"test-oss-go126", "test-enterprise-go126"}
RACE_AGGREGATE = "race-go126"
RACE_LANE_CONDITION = "${{ github.event_name == 'push' }}"
RACE_AGGREGATE_CONDITION = "${{ !cancelled() && github.event_name == 'push' }}"
# Concurrent-job cap per race matrix. The main race lane gets sixteen per build
# variant, 32 of the 60-job GitHub Team limit; the Go 1.27 matrix, which runs
# beside a pull request's own no-race lane, gets ten.
RACE_MAX_PARALLEL = {
    "test-oss-go126": 16,
    "test-enterprise-go126": 16,
    "test-oss-go127": 10,
    "test-enterprise-go127": 10,
}
# The no-race lane every pull request waits on. Heavy trees run whole; the rest
# shards are the planner's rest buckets.
UNIT_PRODUCER = "test-unit-go126"
# The no-race lane's Go cache is pruned and saved only on a successful push to
# main that did not already restore today's exact entry.
UNIT_CACHE_SAVE_CONDITION = (
    "${{ success() && github.event_name == 'push' && github.ref == 'refs/heads/main' "
    "&& steps.go-cache.outputs.cache-hit != 'true' }}"
)
# A documentation-only pull request skips these Go producers; test (1.26)
# accepts the skip only with a successful classifier that said docs_only.
DOCS_CARVEOUT_AGGREGATE = "test-go126"
DOCS_CARVEOUT_PRODUCERS = {UNIT_PRODUCER, "test-subprocess-coverage", "guard-conformance", "test-changed-race-go126"}
DOCS_SKIP_CONDITION = (
    "${{ !cancelled() && needs.security-scan.result == 'success' "
    "&& needs.changed-files.outputs.docs_only != 'true' "
    "&& needs.changed-files.outputs.queue_tree_tested != 'true' }}"
)
# The planner owns the shard list; the workflow matrix must match it exactly.
UNIT_SHARDS = set(json.loads(subprocess.run(
    ["python3", str(ROOT / "scripts" / "ci_test_packages.py"), "--list-unit-shards"],
    check=True, capture_output=True, text=True,
).stdout))
REQUIRED_PRODUCERS = {
    "security-scan",
    "test-go126",
    "test-go127",
    "test-macos",
    "lint",
    "build",
    "govulncheck",
}


def substitute_needs_results(run: str, results: dict[str, str]) -> str:
    """Replace GitHub-only needs expressions with fixed synthetic result values.

    GitHub expands these expressions before handing the script to bash.  The
    topology test performs that expansion itself, but only from its fixed
    result table: workflow text cannot select a shell value or inject syntax.
    """

    def replacement(match: re.Match[str]) -> str:
        dependency = match.group(1)
        if dependency not in results:
            raise ValueError(f"gate references undeclared dependency {dependency}")
        return results[dependency]

    return NEEDS_RESULT_RE.sub(replacement, run)


def gate_script_is_safe(run: str) -> bool:
    """Allow only the tiny shell subset used by aggregate compatibility gates.

    The execution harness has an empty PATH and a temporary working directory.
    This additional grammar fence rejects command substitution, redirection,
    absolute paths, and commands other than shell builtins before bash sees a
    workflow change.  A gate that needs a broader shell program must gain a
    purpose-built harness instead of silently acquiring CI-environment access.
    """
    allowed_line = re.compile(
        r'''^(?:
            set\ -u|
            echo\ "[^"]*"|
            test\ "[^"]*"\ =\ "(?:success|true|false)"(?:\ \|\|\ \{)?|
            if\ \[\ "\$EVENT_NAME"\ (?:=|!=)\ "(?:pull_request|push)"\ \];\ then|
            if\ \[\ "[^"]*"\ !=\ "false"\ \];\ then|
            if\ !\ test\ "[^"]*"\ =\ "success";\ then|
            if\ \[\ "\$EVENT_NAME"\ (?:=|!=)\ "(?:pull_request|push)"\ \]\ \|\|\ \[\ "[^"]*"\ !=\ "skipped"\ \];\ then|
            if\ \[\ "[^"]*"\ !=\ "skipped"\ \];\ then|
            if\ \[\ "\$EVENT_NAME"\ !=\ "merge_group"\ \]\ \|\|\ \[\ "[^"]*"\ !=\ "true"\ \];\ then|
            \[\ "\$EVENT_NAME"\ (?:=|!=)\ "pull_request"\ \]\ \&\&|
            \[\ "[^"]*"\ (?:=|!=)\ "skipped"\ \]|
            exit\ 1|fi|\}
        )$''',
        re.VERBOSE,
    )
    if not isinstance(run, str):
        return False
    # Neutralize the GitHub-only needs expressions FIRST, then refuse any other
    # dollar expansion or backtick. Without this the line grammar below is much
    # weaker than it reads: `$(...)` contains no double quote, so it matches the
    # `[^"]*` inside an otherwise-legitimate `test "..." = "success"` line and
    # sails through. Proven by reproduction before this guard existed --
    # `test "$(/usr/bin/touch FILE)" = "success"` was reported safe AND created
    # the file, because an absolute path needs no PATH lookup. The empty PATH in
    # execute_gate is therefore not the backstop it appears to be, and the
    # docstring above was claiming a property the grammar did not hold.
    neutralized = NEEDS_RESULT_RE.sub(
        "success",
        run.replace(POLICY_OUTPUT, "false").replace(DOCS_OUTPUT, "false").replace(TREE_OUTPUT, "false"),
    )
    # Then refuse the backslash. `echo "x\"` satisfies the `echo\ "[^"]*"`
    # alternative below -- the escaped quote is just another `[^"]` byte -- while
    # bash reads it as an OPEN string, so the next line is string content rather
    # than the comment this validator skips it as. Proven by reproduction:
    # `echo "x\"` followed by `# "; /usr/bin/touch FILE` was reported safe AND
    # created the file. This is the same shape as the `$(...)` bypass guarded
    # above, and it is the second form of it found, so the rule is the list:
    # every quoting form bash treats specially must be named here, because the
    # grammar's coverage is exactly the set someone thought to enumerate --
    # command substitution `$(...)`, backtick, and now backslash continuation.
    if "\\" in neutralized:
        return False
    for line in neutralized.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        without_event = stripped.replace('"$EVENT_NAME"', '"pull_request"')
        if "$" in without_event or "`" in without_event:
            return False
    return all(
        allowed_line.fullmatch(line.strip())
        for line in neutralized.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


def execute_gate(
    run: str, results: dict[str, str], event_name: str, go_toolchain: str = "false", docs_only: str = "false",
    queue_tree: str = "false",
) -> int:
    """Run a safe aggregate gate as GitHub's bash shell would run it."""
    if not gate_script_is_safe(run):
        raise ValueError("aggregate gate contains shell outside the safe execution subset")
    with tempfile.TemporaryDirectory(prefix="pipelock-ci-gate-") as temp_dir:
        completed = subprocess.run(
            [
                str(Path(shutil.which("bash") or "/bin/bash").resolve()), "-eo", "pipefail", "-c",
                substitute_needs_results(
                    run.replace(POLICY_OUTPUT, go_toolchain).replace(DOCS_OUTPUT, docs_only).replace(TREE_OUTPUT, queue_tree),
                    results,
                ),
            ],
            cwd=temp_dir,
            env={
                "EVENT_NAME": event_name,
                "HOME": temp_dir,
                "PATH": "",
                "TMPDIR": temp_dir,
            },
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    return completed.returncode


def gate_execution_errors(aggregate: str, run: str, dependencies: set[str]) -> list[str]:
    """Return failures from executing every aggregate result state.

    Go 1.27 may accept a skipped shard producer, which runs only on a pull
    request that changes the Go toolchain.  Every other omitted, unknown, cancelled,
    or failed producer result must red the aggregate required check.
    """
    errors = []
    successful = {dependency: "success" for dependency in dependencies}
    cases = [
        ("all producers succeed", successful, event_name, "false", 0)
        for event_name in EVENT_NAMES
    ]
    for dependency in sorted(dependencies):
        for result in ("failure", "cancelled", "", "unknown", "skipped"):
            values = successful | {dependency: result}
            for event_name in EVENT_NAMES:
                legitimate_skip = (
                    aggregate == SKIP_CARVEOUT_AGGREGATE
                    and dependency in SKIP_CARVEOUT_PRODUCERS
                    and result == "skipped"
                )
                # Policy detection intentionally does not run on pushes.
                ignored_policy = dependency == "changed-files" and event_name == "push"
                cases.append((
                    f"{dependency}={result or 'empty'}", values, event_name, "false",
                    0 if legitimate_skip or ignored_policy else 1,
                ))
    if aggregate == SKIP_CARVEOUT_AGGREGATE:
        skipped = successful | dict.fromkeys(SKIP_CARVEOUT_PRODUCERS, "skipped")
        for policy in ("true", "", "unknown", "TRUE"):
            cases.append((f"skipped race producers, go_toolchain={policy!r}",
                          skipped, "pull_request", policy, 1))
        for producer in sorted(SKIP_CARVEOUT_PRODUCERS):
            cases.append((f"{producer}=skipped with go_toolchain=true",
                          successful | {producer: "skipped"}, "pull_request", "true", 1))
        cases.append(("Go toolchain change proved", successful, "pull_request", "true", 0))
        for policy in ("", "unknown", "TRUE"):
            cases.append((f"invalid go_toolchain={policy!r}", successful, "pull_request", policy, 1))
        for result in ("failure", "cancelled", "", "unknown", "skipped"):
            cases.append((f"skipped race producers, changed-files={result!r}",
                          skipped | {"changed-files": result}, "pull_request", "false", 1))
        cases.append(("intentional push skips", skipped | {"changed-files": "skipped"},
                      "push", "", 0))
    docs_cases = []
    if aggregate == DOCS_CARVEOUT_AGGREGATE:
        skipped = successful | dict.fromkeys(DOCS_CARVEOUT_PRODUCERS, "skipped")
        docs_cases.append(("documentation-only skips", skipped, "pull_request", "true", 0))
        for docs in ("false", "", "TRUE", "unknown"):
            docs_cases.append((f"skipped Go producers, docs_only={docs!r}", skipped, "pull_request", docs, 1))
        docs_cases.append(("documentation-only skips on push", skipped, "push", "true", 1))
        for result in ("failure", "cancelled", "", "unknown", "skipped"):
            docs_cases.append((f"documentation-only skips, changed-files={result!r}",
                               skipped | {"changed-files": result}, "pull_request", "true", 1))
        for producer in sorted(DOCS_CARVEOUT_PRODUCERS):
            for result in ("failure", "cancelled", "", "unknown"):
                docs_cases.append((f"{producer}={result or 'empty'} on a documentation-only change",
                                   skipped | {producer: result}, "pull_request", "true", 1))
        for producer in sorted(dependencies - DOCS_CARVEOUT_PRODUCERS - {"changed-files"}):
            docs_cases.append((f"{producer}=skipped on a documentation-only change",
                               skipped | {producer: "skipped"}, "pull_request", "true", 1))
    # Ordinary cases run with docs_only false; docs cases with the Go toolchain unchanged.
    all_cases = [(d, v, e, p, x, "false") for d, v, e, p, x in cases]
    all_cases += [(d, v, e, "false", x, docs) for d, v, e, docs, x in docs_cases]
    all_cases += [
        (d, v, "merge_group", p, x, docs)
        for d, v, e, p, x, docs in all_cases if e == "pull_request"
    ]
    # Queue-tree reuse: a merge group may skip the same producers the docs or
    # Go toolchain carve-out covers, but only on an exact "true" from a successful
    # classifier, and never on a pull request or push.
    reuse_producers = (
        SKIP_CARVEOUT_PRODUCERS if aggregate == SKIP_CARVEOUT_AGGREGATE
        else DOCS_CARVEOUT_PRODUCERS if aggregate == DOCS_CARVEOUT_AGGREGATE
        else set()
    )
    tree_cases = []
    if reuse_producers:
        skipped = successful | dict.fromkeys(reuse_producers, "skipped")
        # The policy value the producers' own predicate would have run under.
        policy = "true" if aggregate == SKIP_CARVEOUT_AGGREGATE else "false"
        tree_cases.append(("tree already tested", skipped, "merge_group", policy, 0, "false", "true"))
        for tree in ("false", "", "TRUE", "unknown", "true "):
            tree_cases.append((f"tree reuse skips, queue_tree_tested={tree!r}",
                               skipped, "merge_group", policy, 1, "false", tree))
        tree_cases.append(("tree reuse claimed on a pull request", skipped, "pull_request", policy, 1, "false", "true"))
        # test (1.27) accepts skipped producers on every push by design (that
        # lane never runs there), so only test (1.26) can prove a push refusal.
        if aggregate == DOCS_CARVEOUT_AGGREGATE:
            tree_cases.append(("tree reuse claimed on a push", skipped, "push", policy, 1, "false", "true"))
        for result in ("failure", "cancelled", "", "unknown", "skipped"):
            tree_cases.append((f"tree reuse skips, changed-files={result!r}",
                               skipped | {"changed-files": result}, "merge_group", policy, 1, "false", "true"))
        for producer in sorted(reuse_producers):
            for result in ("failure", "cancelled", "", "unknown"):
                tree_cases.append((f"{producer}={result or 'empty'} with the tree already tested",
                                   skipped | {producer: result}, "merge_group", policy, 1, "false", "true"))
        # Producers a reused queue run still needs (replay, changed-test race)
        # get no reuse exemption, including a skip.
        for producer in sorted(dependencies - reuse_producers - {"changed-files"}):
            for result in ("failure", "cancelled", "", "unknown", "skipped"):
                tree_cases.append((f"{producer}={result or 'empty'} with the tree already tested",
                                   skipped | {producer: result}, "merge_group", policy, 1, "false", "true"))
    all_cases = [case + ("false",) for case in all_cases] + tree_cases
    for description, values, event_name, policy, expected, docs, tree in all_cases:
        try:
            actual = execute_gate(run, values, event_name, policy, docs, tree)
        except (subprocess.TimeoutExpired, ValueError) as error:
            errors.append(f"{aggregate} gate cannot safely execute: {error}")
            break
        if (actual == 0) != (expected == 0):
            errors.append(
                f"{aggregate} gate returned {actual} for {description} on {event_name}; "
                f"expected {'zero' if expected == 0 else 'non-zero'}"
            )
    return errors


def skip_carveout_errors(jobs: dict) -> list[str]:
    """Pin the race producers to the approved event and policy predicate.

    The aggregate independently checks detector success and an explicit false
    output on pull requests before accepting a skip. Pinning this predicate
    prevents an additional producer-side condition from skipping a required
    Go toolchain run.
    """
    errors = []
    approved = " ".join(SKIP_CARVEOUT_CONDITION.split())
    for producer in sorted(SKIP_CARVEOUT_PRODUCERS):
        condition = jobs.get(producer, {}).get("if")
        normalized = " ".join(condition.split()) if isinstance(condition, str) else None
        if normalized != approved:
            errors.append(
                f"{producer} changed its approved event / Go toolchain predicate, "
                f"so the {SKIP_CARVEOUT_AGGREGATE} gate's skipped "
                f"carve-out is unjustified"
            )
    return errors



def matrix_shards(job: dict) -> list[str]:
    """Every shard a matrix runs, in order, whether listed or paired per runner."""
    matrix = job.get("strategy", {}).get("matrix", {})
    if "shard" in matrix:
        return list(matrix["shard"])
    shards = []
    for entry in matrix.get("include", []) or []:
        shards.append(entry.get("shard"))
        if "partner" in entry:
            shards.append(entry["partner"])
    return shards


def race_pair_errors(jobs: dict) -> list[str]:
    """Paired race matrices run every planner shard exactly once, two per runner."""
    errors = []
    for producer in sorted(RACE_PRODUCERS):
        matrix = jobs.get(producer, {}).get("strategy", {}).get("matrix", {})
        if set(matrix) != {"include"}:
            errors.append(f"{producer} must use only an include matrix")
        include = matrix.get("include")
        if not isinstance(include, list) or not include:
            errors.append(f"{producer} must pair its shards two per runner")
            continue
        for entry in include:
            if not isinstance(entry, dict) or set(entry) != {"shard", "partner"}:
                errors.append(f"{producer} has a malformed shard pair {entry!r}")
            elif entry["shard"].startswith("proxy-") and entry["partner"].startswith("proxy-"):
                errors.append(f"{producer} pairs two proxy shards on one runner")
        shards = matrix_shards(jobs[producer])
        if sorted(shards) != sorted(SHARDS) or len(shards) != len(set(shards)):
            errors.append(f"{producer} does not run every planner shard exactly once")
    return errors

def race_lane_errors(jobs: dict) -> list[str]:
    """Pin the Go 1.26 race lane to main-side events and a bounded footprint.

    The race producers are skipped on every pull request by design, so they
    must not feed a required check; they roll up into race (1.26), which itself
    does not run on pull requests and fails closed on any non-success result.
    """
    errors = []
    for producer in sorted(RACE_PRODUCERS):
        if jobs.get(producer, {}).get("if") != RACE_LANE_CONDITION:
            errors.append(f"{producer} must run on main pushes only")
    # Every race matrix, including the Go 1.27 one Go toolchain pull requests run,
    # shares the account's runners with pull requests that are waiting.
    for producer in sorted(RACE_PRODUCERS | SKIP_CARVEOUT_PRODUCERS):
        job = jobs.get(producer, {})
        cap = RACE_MAX_PARALLEL[producer]
        max_parallel = job.get("strategy", {}).get("max-parallel")
        if isinstance(max_parallel, bool) or not isinstance(max_parallel, int) or not 1 <= max_parallel <= cap:
            errors.append(
                f"{producer} must cap max-parallel at {cap} so a race matrix cannot "
                f"take the runners pull requests are waiting on"
            )
    for aggregate, job in jobs.items():
        if aggregate != RACE_AGGREGATE and RACE_PRODUCERS & set(job.get("needs", []) or []):
            errors.append(f"{aggregate} consumes race-lane evidence that pull requests never produce")
    race = jobs.get(RACE_AGGREGATE)
    if race is None:
        errors.append(f"missing {RACE_AGGREGATE}")
        return errors
    if race.get("name") != "race (1.26)":
        errors.append(f"{RACE_AGGREGATE} changed its display name")
    if race.get("if") != RACE_AGGREGATE_CONDITION:
        errors.append(f"{RACE_AGGREGATE} must run after failed producers and never on pull requests")
    dependencies = set(race.get("needs", []) or [])
    if dependencies != {"security-scan", *RACE_PRODUCERS}:
        errors.append(f"{RACE_AGGREGATE} needs {sorted(dependencies)}")
    steps = race.get("steps", [])
    if len(steps) != 1 or not step_runs_unconditionally(steps[0]):
        errors.append(f"{RACE_AGGREGATE} gate can skip and green after failed evidence")
        return errors
    successful = dict.fromkeys(dependencies, "success")
    try:
        if execute_gate(steps[0].get("run", ""), successful, "push") != 0:
            errors.append(f"{RACE_AGGREGATE} gate fails when every producer succeeds")
        for dependency in sorted(dependencies):
            for result in ("failure", "cancelled", "", "unknown", "skipped"):
                if execute_gate(steps[0].get("run", ""), successful | {dependency: result}, "push") == 0:
                    errors.append(f"{RACE_AGGREGATE} gate passes with {dependency}={result or 'empty'}")
    except (subprocess.TimeoutExpired, ValueError) as error:
        errors.append(f"{RACE_AGGREGATE} gate cannot safely execute: {error}")
    return errors


def unit_lane_errors(jobs: dict) -> list[str]:
    """The no-race lane is what pull requests wait on: it must run everywhere."""
    errors = []
    unit = jobs.get(UNIT_PRODUCER)
    if unit is None:
        return [f"missing {UNIT_PRODUCER}"]
    condition = unit.get("if")
    if not isinstance(condition, str) or " ".join(condition.split()) != " ".join(DOCS_SKIP_CONDITION.split()):
        errors.append(f"{UNIT_PRODUCER} must run on every event except a documentation-only pull request")
    if set(unit.get("needs", []) or []) != {"security-scan", "changed-files"}:
        errors.append(f"{UNIT_PRODUCER} can execute PR code before a successful security scan")
    matrix = unit.get("strategy", {}).get("matrix", {})
    if matrix.get("variant") != ["oss", "enterprise"]:
        errors.append(f"{UNIT_PRODUCER} must test both build variants")
    if set(matrix.get("shard", [])) != UNIT_SHARDS:
        errors.append(f"{UNIT_PRODUCER} does not cover every package shard")
    run = "\n".join(step.get("run", "") for step in unit.get("steps", []))
    go_tests = [line for line in run.splitlines() if line.strip().startswith("go test ")]
    if not go_tests:
        errors.append(f"{UNIT_PRODUCER} runs no go test command")
    if any(re.search(r"(?:^|\s)-race(?:\s|$)", line) for line in go_tests):
        errors.append(f"{UNIT_PRODUCER} runs the race detector; that belongs to the race lane")
    # Both spellings: -count=1 and -count 1 each disable result caching. Only
    # the pass over packages whose tests run the go tool may set it.
    count_re = re.compile(r"(?:^|\s)--?count(?:=|\s|$)")
    cached = [line for line in go_tests if "$cached_packages" in line]
    fresh = [line for line in go_tests if "$fresh_packages" in line]
    if len(cached) != 1 or len(fresh) != 1 or len(go_tests) != 2:
        errors.append(f"{UNIT_PRODUCER} must run one cached pass and one fresh pass")
    if any(count_re.search(line) for line in cached) or any(
        count_re.search(line) for line in go_tests if "$fresh_packages" not in line
    ):
        errors.append(f"{UNIT_PRODUCER} sets -count, which disables Go's test-result cache")
    if fresh and "-count=1" not in fresh[0]:
        errors.append(f"{UNIT_PRODUCER} must run go-tool packages fresh with -count=1")
    errors.extend(unit_cache_errors(unit))
    return errors


def unit_cache_errors(unit: dict) -> list[str]:
    """The no-race lane's Go cache: restored everywhere, saved only by main.

    The combined actions/cache action saves from every event, so pull requests
    would spend the repository's cache allowance on entries main never reads.
    """
    errors = []
    steps = unit.get("steps", [])
    uses = [str(step.get("uses", "")) for step in steps]
    if any(re.match(r"actions/cache@", value) for value in uses):
        errors.append(f"{UNIT_PRODUCER} uses the combined cache action, which saves from pull requests")
    restores = [step for step in steps if str(step.get("uses", "")).startswith("actions/cache/restore@")]
    saves = [step for step in steps if str(step.get("uses", "")).startswith("actions/cache/save@")]
    if len(restores) != 1 or len(saves) != 1:
        errors.append(f"{UNIT_PRODUCER} must restore and save its Go cache exactly once each")
        return errors
    if restores[0].get("with", {}).get("key") != saves[0].get("with", {}).get("key"):
        errors.append(f"{UNIT_PRODUCER} saves its Go cache under a different key than it restores")
    # The whole condition, normalized, not its words: an added "|| ..." keeps
    # every approved fragment while letting pull requests save.
    approved = " ".join(UNIT_CACHE_SAVE_CONDITION.split())
    prunes = [s for s in steps if s.get("name") == "Prune unused Go cache entries"]
    if len(prunes) != 1:
        errors.append(f"{UNIT_PRODUCER} must prune unused Go cache entries before saving")
    for step in saves + prunes:
        condition = step.get("if")
        if not isinstance(condition, str) or " ".join(condition.split()) != approved:
            errors.append(f"{UNIT_PRODUCER} step {step.get('name') or step.get('uses')} must run only on a push to main")
    test_steps = [i for i, s in enumerate(steps) if s.get("name") == "Run tests (no race)"]
    if len(test_steps) != 1:
        errors.append(f"{UNIT_PRODUCER} must have exactly one 'Run tests (no race)' step")
    elif len(prunes) == 1 and not test_steps[0] < steps.index(prunes[0]) < steps.index(saves[0]):
        # Pruning before the tests would delete every restored entry: nothing
        # restored is newer than the start marker until a test run touches it.
        errors.append(f"{UNIT_PRODUCER} must run its tests, then prune, then save its Go cache")
    return errors


# Stops a hung subprocess. Passing runs finish far sooner; a tighter value would
# only fail tests on a busy machine.
HANG_GUARD = 60


def wait_until_gone(pid: int, deadline: float = HANG_GUARD) -> bool:
    """True once pid no longer exists; a killed process can linger briefly as a zombie."""
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def step_runs_unconditionally(step: dict) -> bool:
    """Return True when a step cannot skip after its job has already started.

    A skipped compatibility or summary step can report success:
    prior steps were skipped, not failed, so GitHub reports the job green.
    """
    return step.get("if") in (None, ALWAYS_CONDITION, "always()")


def workflow_jobs(workflow: Path = WORKFLOW) -> dict:
    """Load CI jobs, refusing malformed or structurally incomplete workflows."""
    try:
        document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise ValueError(f"cannot parse CI workflow: {error}") from error
    if not isinstance(document, dict) or not isinstance(document.get("jobs"), dict):
        raise ValueError("CI workflow has no jobs mapping")
    return document["jobs"]


def topology_errors(jobs: dict) -> list[str]:
    """Return every broken topology invariant for useful negative fixtures."""
    errors = []
    for name in ("test-go126", "test-go127", "build", "pipelock-ci-summary"):
        if jobs.get(name, {}).get("if") != REQUIRED_GATE_CONDITION:
            errors.append(f"{name} must run unless the whole push run was cancelled")
    for minor in MINORS:
        oss = f"test-oss-go{minor}"
        enterprise = f"test-enterprise-go{minor}"
        replay = f"test-replay-go{minor}"
        aggregate = f"test-go{minor}"
        for producer in (oss, enterprise, replay, aggregate):
            if producer not in jobs:
                errors.append(f"missing {producer}")
        if any(producer not in jobs for producer in (oss, enterprise, replay, aggregate)):
            continue

        if set(matrix_shards(jobs[oss])) != SHARDS:
            errors.append(f"{oss} does not preserve the shard set")
        if set(matrix_shards(jobs[enterprise])) != SHARDS:
            errors.append(f"{enterprise} does not preserve the shard set")

        aggregate_needs = set(jobs[aggregate].get("needs", []))
        if minor == "126":
            # Pull requests wait on the no-race lane; the race producers prove
            # the same tests on main and roll up into race (1.26) instead.
            expected = {
                "security-scan", "changed-files", "test-changed-race-go126", UNIT_PRODUCER,
                "test-subprocess-coverage", "guard-conformance", replay,
            }
        else:
            expected = {"security-scan", oss, enterprise, replay, "changed-files"}
        if aggregate_needs != expected:
            errors.append(f"{aggregate} needs {sorted(aggregate_needs)}, expected {sorted(expected)}")
        opposite = "127" if minor == "126" else "126"
        if any(f"go{opposite}" in dependency for dependency in aggregate_needs):
            errors.append(f"{aggregate} consumes Go {opposite} evidence")
        if jobs[aggregate].get("name") != f"test (1.{minor[1:]})":
            errors.append(f"{aggregate} changed its required display name")

        replay_needs = set(jobs[replay].get("needs", []))
        if replay_needs != {"security-scan"}:
            errors.append(f"{replay} can execute PR code before a successful security scan")
        replay_steps = jobs[replay].get("steps", [])
        if sum(step.get("run") == "make test-replay-harness" for step in replay_steps) != 1:
            errors.append(f"{replay} is not a singleton replay producer")
        setup_steps = [step for step in replay_steps if step.get("name") == "Set up Go"]
        if len(setup_steps) != 1 or setup_steps[0].get("with", {}).get("go-version") != f"1.{minor[1:]}":
            errors.append(f"{replay} does not run replay under Go 1.{minor[1:]}")
        aggregate_steps = jobs[aggregate].get("steps", [])
        if any("uses" in step or step.get("run") == "make test-replay-harness" for step in aggregate_steps):
            errors.append(f"{aggregate} still executes replay after matrix completion")
        gate_steps = [
            step for step in aggregate_steps if step.get("name") == "Required check compatibility gate"
        ]
        if len(gate_steps) != 1:
            errors.append(f"{aggregate} does not have exactly one compatibility gate")
        elif not step_runs_unconditionally(gate_steps[0]):
            errors.append(f"{aggregate} compatibility gate can skip and green after failed evidence")
        # These gates run even if a dependency failed. Execute the gate with every
        # producer state instead of treating a matching shell substring as proof
        # that the runner's bash control flow will return failure.
        if minor == "127" and len(gate_steps) == 1:
            if gate_steps[0].get("env", {}).get("EVENT_NAME") != "${{ github.event_name }}":
                errors.append(f"{aggregate} does not bind the actual event name")
        gate_run = gate_steps[0].get("run", "") if len(gate_steps) == 1 else ""
        errors.extend(gate_execution_errors(aggregate, gate_run, expected))
        for producer in (oss, enterprise):
            if any(step.get("run") == "make test-replay-harness" for step in jobs[producer].get("steps", [])):
                errors.append(f"{producer} runs replay inside every shard")

    errors.extend(skip_carveout_errors(jobs))
    errors.extend(race_lane_errors(jobs))
    errors.extend(race_pair_errors(jobs))
    errors.extend(unit_lane_errors(jobs))

    missing_required = REQUIRED_PRODUCERS - jobs.keys()
    if missing_required:
        errors.append(f"missing required producers: {sorted(missing_required)}")

    summary = jobs.get("pipelock-ci-summary")
    if summary is None:
        errors.append("missing advisory summary")
    else:
        if summary.get("name") != "Pipelock CI Summary":
            errors.append("summary changed its operator-facing name")
        summary_needs = set(summary.get("needs", []))
        if not REQUIRED_PRODUCERS <= summary_needs:
            errors.append("summary does not consume every in-workflow required producer")
        summary_steps = summary.get("steps", [])
        if not summary_steps:
            errors.append("summary has no reporting step")
            return errors
        report_step = summary_steps[0]
        if not step_runs_unconditionally(report_step):
            errors.append("summary reporting step can skip and green after failed evidence")
        summary_run = report_step.get("run", "")
        for required_context in (
            "security-scan",
            "test (1.26)",
            "test (1.27)",
            "test-macos",
            "lint",
            "build",
            "govulncheck",
        ):
            if f"record_result '{required_context}'" not in summary_run:
                errors.append(f"summary does not report {required_context}")
        if "*) failed=1 ;;" not in summary_run:
            errors.append("summary does not fail closed on non-success evidence")
        if "CodeQL is separately required" not in summary_run:
            errors.append("summary does not explain its CodeQL boundary")
    return errors


class CIWorkflowTopologyTest(unittest.TestCase):
    def test_lint_and_native_smoke_checkout_inputs(self):
        jobs = workflow_jobs()
        for name in ("lint", "lint-enterprise", "artifact-smoke"):
            with self.subTest(job=name):
                checkout, = (s["with"] for s in jobs[name]["steps"]
                             if s.get("uses", "").startswith("actions/checkout@"))
                self.assertEqual(checkout.get("fetch-depth", 1), 1)
                self.assertIs(checkout["persist-credentials"], False)
                if name == "artifact-smoke":
                    self.assertIs(checkout.get("sparse-checkout-cone-mode"), False)
                    self.assertEqual(set(checkout["sparse-checkout"].splitlines()), {
                        "/configs/*.yaml", "/scripts/first_run_smoke.py", "/scripts/frozen_artifact.py",
                    })

    def test_evidence_report_is_independent(self):
        jobs = workflow_jobs()
        job = jobs['test-evidence-report']
        self.assertIs(job['continue-on-error'], True)
        self.assertEqual(job['needs'], ['security-scan', 'changed-files'])
        self.assertEqual(job['if'], "${{ !cancelled() && needs.security-scan.result == 'success' && github.event_name == 'pull_request' && needs.changed-files.outputs.test_evidence != 'false' }}")
        self.assertEqual(jobs['changed-files']['outputs']['test_evidence'], '${{ steps.evidence_paths.outputs.changed }}')
        for name, other in jobs.items():
            needs = other.get('needs', [])
            if isinstance(needs, str):
                needs = [needs]
            self.assertNotIn('test-evidence-report', needs, name)

    def test_evidence_report_covers_both_builds_and_publishes_failures(self):
        jobs = workflow_jobs()
        job = jobs['test-evidence-report']
        self.assertEqual({(e['variant'], e['tags']) for e in job['strategy']['matrix']['include']},
                         {('oss', ''), ('enterprise', 'enterprise')})
        steps = {s.get('name'): s for s in job['steps']}
        self.assertEqual(steps['Produce test evidence']['env']['TAGS'], '${{ matrix.tags }}')
        detect = next(s for s in jobs['changed-files']['steps'] if s.get('id') == 'evidence_paths')
        self.assertEqual(detect['if'], "${{ github.event_name == 'pull_request' }}")
        with tempfile.TemporaryDirectory() as temp:
            cwd = Path(temp)
            # The detect step, as written, on a path named exactly testdata
            # (a symlink to a fixture tree changes no file below it).
            fake_git = cwd / 'bin' / 'git'
            fake_git.parent.mkdir()
            fake_git.write_text('#!/bin/sh\nif [ "$1" = merge-base ]; then echo base; else printf "p/testdata\\0"; fi\n')
            fake_git.chmod(0o700)
            out = cwd / 'out'
            env = {'PATH': f'{fake_git.parent}:/usr/bin:/bin', 'BASE_SHA': 'b', 'HEAD_SHA': 'h',
                   'RUNNER_TEMP': temp, 'GITHUB_OUTPUT': str(out)}
            subprocess.run(['bash', '-c', detect['run']], cwd=cwd, env=env, check=True, timeout=60)
            self.assertIn('changed=true', out.read_text(encoding='utf-8'))
            # The report step, as written: a failing report still lands in the
            # job summary, and the step keeps the failing exit status.
            (cwd / 'scripts').mkdir()
            (cwd / 'scripts' / 'ci_test_evidence.py').write_text(
                'import sys\nopen("test-evidence.md", "w").write("partial summary\\n")\nsys.exit(1)\n')
            summary = cwd / 'summary.md'
            env.update(GITHUB_STEP_SUMMARY=str(summary), TAGS='enterprise')
            result = subprocess.run(['bash', '-c', steps['Produce test evidence']['run']], cwd=cwd, env=env, timeout=60)
            self.assertEqual(result.returncode, 1)
            self.assertIn('partial summary', summary.read_text(encoding='utf-8'))

    def test_evidence_fallback_never_reads_as_clean(self):
        # Execute the workflow's fallback shell exactly as written. A report
        # survives only when the step succeeded, or when the script itself
        # recorded an incomplete run (its stage names what failed).
        step = next(s for s in workflow_jobs()['test-evidence-report']['steps']
                    if s.get('name') == 'Ensure incomplete report exists')
        # The shell below is run with these values injected, so the workflow
        # must bind each one the same way, or the injection proves nothing.
        self.assertEqual(step['env'], {
            'REPORT_OUTCOME': '${{ steps.report.outcome }}',
            'MATRIX_VARIANT': '${{ matrix.variant }}',
            'TAGS': '${{ matrix.tags }}',
            'BASE_SHA': '${{ github.event.pull_request.base.sha }}',
            'HEAD_SHA': '${{ github.event.pull_request.head.sha }}',
        })
        script = ROOT / 'scripts' / 'ci_test_evidence.py'
        good = {'schema': 'test-evidence-report/v1', 'incomplete': False, 'tests': []}
        own = {'schema': 'test-evidence-report/v1', 'incomplete': True, 'stage': 'changed-tests'}
        cases = [
            ('missing', 'success', None, 'workflow'),
            ('kept on success', 'success', json.dumps(good), None),
            ('script incomplete kept', 'failure', json.dumps(own), 'changed-tests'),
            ('complete-looking after failure', 'failure', json.dumps(good), 'workflow'),
            ('garbage', 'failure', '{trunc', 'workflow'),
            ('wrong schema on success', 'success', json.dumps({'schema': 'other', 'incomplete': False}), 'workflow'),
        ]
        for label, outcome, content, stage in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as temp:
                cwd = Path(temp)
                (cwd / 'scripts').mkdir()
                (cwd / 'scripts' / 'ci_test_evidence.py').symlink_to(script)
                if content is not None:
                    (cwd / 'test-evidence.json').write_text(content, encoding='utf-8')
                env = {'PATH': '/usr/bin:/bin', 'REPORT_OUTCOME': outcome, 'BASE_SHA': 'b', 'HEAD_SHA': 'h',
                       'TAGS': 'enterprise', 'MATRIX_VARIANT': 'enterprise'}
                subprocess.run(['bash', '-e', '-c', step['run']], cwd=cwd, env=env, check=True, timeout=60)
                data = json.loads((cwd / 'test-evidence.json').read_text(encoding='utf-8'))
                if stage is None:
                    self.assertEqual(data, good)
                else:
                    self.assertIs(data['incomplete'], True)
                    self.assertEqual(data['stage'], stage)
                    if stage == 'workflow':
                        # The enterprise leg's fallback must not label itself OSS.
                        self.assertEqual(data['tags'], 'enterprise')

    def test_receipt_load_failure_artifacts(self):
        jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]
        for name in ("test-unit-go126", "test-oss-go126", "test-oss-go127", "test-enterprise-go126", "test-enterprise-go127", "test-changed-race-go126"):
            with self.subTest(job=name):
                job = jobs[name]
                # runner is not an allowed context in job-level env; GitHub rejects
                # the whole workflow, so the setting must live on the test step.
                self.assertNotIn("RECEIPT_LOAD_EVIDENCE_DIR", job.get("env", {}))
                tests = [s for s in job["steps"] if "RECEIPT_LOAD_EVIDENCE_DIR" in s.get("env", {})]
                self.assertEqual(len(tests), 1)
                self.assertEqual(tests[0]["env"]["RECEIPT_LOAD_EVIDENCE_DIR"], "${{ runner.temp }}/receipt-load-evidence")
                steps = [s for s in job["steps"] if s.get("name") == "Upload receipt-load failure evidence"]
                self.assertEqual(len(steps), 1)
                # A paired race shard can fail while its partner runs on; if the
                # job is then cancelled, failure() never fires for that shard.
                paired = name in RACE_PRODUCERS
                self.assertEqual(steps[0]["if"], "${{ failure() || cancelled() }}" if paired else "${{ failure() }}")
                matrix = job["strategy"]["matrix"]
                self.assertTrue(all("${{ matrix.%s }}" % key in steps[0]["with"]["name"] for key in matrix if key != "include"))
                self.assertEqual(steps[0]["with"]["retention-days"], 7)

    def setUp(self):
        self.jobs = workflow_jobs()

    def test_required_workflows_run_on_the_combined_queue_commit(self):
        for name in ("ci.yaml", "security.yaml"):
            with self.subTest(workflow=name):
                document = yaml.safe_load((ROOT / ".github/workflows" / name).read_text())
                self.assertEqual(
                    {"types": ["checks_requested"], "branches": ["main"]},
                    document[True]["merge_group"],
                )
                if name == "security.yaml":
                    codeql = document["jobs"]["codeql"]
                    self.assertNotIn("if", codeql)
                    self.assertNotIn("ref", codeql["steps"][0]["with"])
        detector = self.jobs["changed-files"]
        self.assertEqual(
            "${{ (github.event_name == 'pull_request' || github.event_name == 'merge_group') }}",
            detector["if"],
        )
        for step in detector["steps"]:
            if step.get("id") in ("check", "docs"):
                for endpoint in ("BASE", "HEAD"):
                    field = endpoint.lower()
                    self.assertEqual(
                        "${{ github.event_name == 'pull_request' && "
                        f"github.event.pull_request.{field}.sha || "
                        f"github.event.merge_group.{field}_sha }}}}",
                        step["env"][f"{endpoint}_SHA"],
                    )
        # Default checkout must test the synthetic group commit, not a PR head.
        for job in self.jobs.values():
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    if step.get("with", {}).get("path") in ("engine", "base"):
                        continue
                    self.assertNotIn("ref", step.get("with", {}))

    def test_topology_is_truthful_and_complete(self):
        self.assertEqual(topology_errors(self.jobs), [])

    def test_local_sharded_targets_run_every_ci_shard(self):
        # `make test` and `make test-sharded-enterprise` loop over TEST_SHARDS; a
        # shard missing there silently drops that slice of the suite locally.
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        declaration = re.search(r"^TEST_SHARDS := (.+)$", makefile, re.MULTILINE)
        self.assertIsNotNone(declaration)
        listed = declaration.group(1).split()
        self.assertEqual(len(listed), len(set(listed)))
        self.assertEqual(set(listed), SHARDS)

    def test_failed_policy_detection_cannot_green_skipped_race_producers(self):
        gate = self.jobs["test-go127"]["steps"][0]["run"]
        results = dict.fromkeys(self.jobs["test-go127"]["needs"], "success")
        results.update(dict.fromkeys(SKIP_CARVEOUT_PRODUCERS, "skipped"))
        for result in ("failure", "cancelled", "skipped", "", "unknown"):
            with self.subTest(result=result):
                self.assertNotEqual(execute_gate(
                    gate, results | {"changed-files": result}, "pull_request"), 0)
        self.assertEqual(execute_gate(gate, results, "pull_request", "false"), 0)
        for policy in ("true", "", "unknown", "TRUE"):
            with self.subTest(policy=policy):
                self.assertNotEqual(execute_gate(gate, results, "pull_request", policy), 0)
        self.assertEqual(execute_gate(
            gate, results | {"changed-files": "skipped"}, "push", ""), 0)

    def test_missing_event_binding_fails_the_contract(self):
        broken = copy.deepcopy(self.jobs)
        broken["test-go127"]["steps"][0]["env"]["EVENT_NAME"] = "push"
        self.assertIn("test-go127 does not bind the actual event name", topology_errors(broken))

    def test_unparseable_workflow_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="pipelock-invalid-workflow-") as temp_dir:
            workflow = Path(temp_dir) / "ci.yaml"
            workflow.write_text("jobs: [", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "cannot parse CI workflow"):
                workflow_jobs(workflow)

    def test_escaped_quote_continuation_is_rejected(self):
        # Positive control first: the same line without the backslash is real
        # gate syntax and must stay accepted, so a FAIL below means the new
        # backslash rule fired and not that the grammar broke outright.
        self.assertTrue(gate_script_is_safe('echo "x"'))
        unsafe = 'echo "x\\"\n# "; /usr/bin/touch /tmp/pipelock-fence-probe'
        self.assertFalse(
            gate_script_is_safe(unsafe),
            "an escaped quote leaves bash inside a string, so the following line "
            "is content rather than the comment this validator skips",
        )
        with self.assertRaisesRegex(ValueError, "outside the safe execution subset"):
            execute_gate(unsafe, {}, "push")

    def test_unjustified_producer_skip_fails_the_contract(self):
        # Positive control: the real workflow justifies the carve-out today.
        self.assertEqual(skip_carveout_errors(self.jobs), [])
        broken = copy.deepcopy(self.jobs)
        original = broken["test-oss-go127"]["if"]
        broken["test-oss-go127"]["if"] = "${{ always() }}"
        self.assertNotEqual(original, broken["test-oss-go127"]["if"], "mutation did not change the fixture")
        errors = skip_carveout_errors(broken)
        self.assertEqual(len(errors), 1)
        self.assertIn("test-oss-go127", errors[0])
        self.assertIn("Go toolchain predicate", errors[0])

    def test_pull_request_only_swallow_fails_the_contract(self):
        # A gate that reds every failure on a push and returns zero for the SAME
        # failure on a pull request, using only syntax the fence accepts: the
        # skip test compares two literals, so it is false on every event and the
        # `exit 1` becomes reachable only when the event is not a pull request.
        swallows_on_pull_request = """set -u
test "${{ needs.security-scan.result }}" = "success"
echo "test-oss-go127 result: ${{ needs.test-oss-go127.result }}"
if ! test "${{ needs.test-oss-go127.result }}" = "success"; then
  if [ "$EVENT_NAME" != "pull_request" ] || [ "skipped" != "skipped" ]; then
    exit 1
  fi
fi
echo "test-enterprise-go127 result: ${{ needs.test-enterprise-go127.result }}"
if ! test "${{ needs.test-enterprise-go127.result }}" = "success"; then
  if [ "$EVENT_NAME" != "pull_request" ] || [ "${{ needs.test-enterprise-go127.result }}" != "skipped" ]; then
    exit 1
  fi
fi
echo "test-replay-go127 result: ${{ needs.test-replay-go127.result }}"
test "${{ needs.test-replay-go127.result }}" = "success"
"""
        dependencies = set(self.jobs["test-go127"]["needs"])
        # Positive control: the gate the workflow actually ships passes.
        real_gate = next(
            step["run"]
            for step in self.jobs["test-go127"]["steps"]
            if step.get("name") == "Required check compatibility gate"
        )
        self.assertEqual(gate_execution_errors("test-go127", real_gate, dependencies), [])
        self.assertTrue(
            gate_script_is_safe(swallows_on_pull_request),
            "the fixture must pass the fence, or it proves nothing about event coverage",
        )
        self.assertEqual(
            execute_gate(swallows_on_pull_request, dict.fromkeys(dependencies, "success"), "push"),
            0,
            "the fixture must green a wholly successful run",
        )
        errors = gate_execution_errors("test-go127", swallows_on_pull_request, dependencies)
        self.assertTrue(
            any("test-oss-go127=failure on pull_request" in error for error in errors),
            f"a pull-request-only swallow went unreported: {errors}",
        )

    def test_broadened_skip_predicate_fails_the_contract(self):
        broken = copy.deepcopy(self.jobs)
        original = broken["test-oss-go127"]["if"]
        broadened = original.replace("}}", "&& github.event.action != 'opened' }}")
        self.assertNotEqual(original, broadened, "mutation did not change the fixture")
        self.assertIn(
            "needs.changed-files.outputs.go_toolchain == 'true'",
            broadened,
            "the mutation must KEEP the approved words, or it does not test the substring weakness",
        )
        broken["test-oss-go127"]["if"] = broadened
        errors = skip_carveout_errors(broken)
        self.assertEqual(len(errors), 1)
        self.assertIn("test-oss-go127", errors[0])

    def test_changed_race_measurements_feed_required_check_on_every_event(self):
        job = self.jobs["test-changed-race-go126"]
        self.assertIn("github.event_name == 'push'", job["if"])
        self.assertEqual(job["needs"], ["security-scan", "changed-files"])
        self.assertEqual(job["strategy"]["matrix"], {"variant": ["oss", "enterprise"]})
        self.assertIn("test-changed-race-go126", self.jobs["test-go126"]["needs"])
        run = "\n".join(step.get("run", "") for step in job["steps"])
        self.assertIn("--measure-changed-tests", run)
        self.assertIn("--changed-tests-base", run)
        self.assertIn("scripts/ci_diff_range.py", run)
        self.assertIn("--tags enterprise", run)
        self.assertIn("No test source changes", run)
        self.assertIn("weekly ci-shard-drift.yaml", WORKFLOW.read_text())
        self.assertEqual(job["timeout-minutes"], 48)
        setup = next(step for step in job["steps"] if step.get("name") == "Set up Go")
        self.assertEqual(setup["with"]["go-version"], "1.26")
        measure = next(step for step in job["steps"] if step.get("name") == "Measure changed tests and check shard budget")
        self.assertEqual(measure["env"]["GOTOOLCHAIN"], "local")
        self.assertFalse(any("codecov-action" in step.get("uses", "") for step in job["steps"]))
        upload = next(step for step in job["steps"] if step.get("name") == "Upload changed-test race timing")
        self.assertIn(".base.json", upload["with"]["path"])
        self.assertIn(".base.selection.json", upload["with"]["path"])

    def test_shard_requires_requested_session_record_before_planning(self):
        with tempfile.TemporaryDirectory() as tmp:
            scripts = Path(tmp) / "scripts"
            scripts.mkdir()
            (scripts / "ci_test_packages.py").write_text(
                'from pathlib import Path\nPath("planned").touch()\nraise SystemExit(42)\n'
            )
            for variant in ("oss", "enterprise"):
                with self.subTest(variant=variant):
                    (Path(tmp) / "planned").unlink(missing_ok=True)
                    result = subprocess.run(
                        ["bash", str(ROOT / "scripts/ci_race_shard.sh"), "--variant", variant,
                         "--shard", "proxy-0", "--session-file", tmp, "--json-out", "out.json"],
                        cwd=tmp, capture_output=True, timeout=HANG_GUARD,
                    )
                    self.assertFalse((Path(tmp) / "planned").exists(), result.stderr)
                    self.assertEqual(result.returncode, 3)

    def test_shard_reserves_status_three_for_session_failure(self):
        # Status 3 makes the pair step stop the partner, so an ordinary failure
        # that happens to exit 3 must not be reported as 3.
        with tempfile.TemporaryDirectory() as tmp:
            scripts = Path(tmp) / "scripts"
            scripts.mkdir()
            (scripts / "ci_test_packages.py").write_text("raise SystemExit(3)\n")
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/ci_race_shard.sh"), "--variant", "oss",
                 "--shard", "proxy-0", "--session-file", str(Path(tmp) / "session"), "--json-out", "out.json"],
                cwd=tmp, capture_output=True, timeout=HANG_GUARD,
            )
            self.assertEqual(result.returncode, 1, result.stderr)

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("setsid", "pkill", "pgrep")),
                         "pair cancellation needs util-linux setsid and procps pkill/pgrep (GitHub's Ubuntu runners have them)")
    def test_pair_cancellation_stops_both_shards(self):
        for producer in sorted(RACE_PRODUCERS):
            step = next(s for s in self.jobs[producer]["steps"] if "ci_race_shard.sh" in s.get("run", ""))
            with self.subTest(producer=producer), tempfile.TemporaryDirectory() as tmp:
                scripts = Path(tmp) / "scripts"
                scripts.mkdir()
                # Each stub shard writes its summary, leaves one ordinary and one
                # TERM-resistant grandchild in its session, and waits.
                (scripts / "ci_race_shard.sh").write_text(
                    'while [ "$#" -gt 0 ]; do [ "$1" = --session-file ] && echo "$$" > "$2"; shift; done\n'
                    'echo "section $$" > "$GITHUB_STEP_SUMMARY"\n'
                    'sleep 600 & echo $! > "$GITHUB_STEP_SUMMARY.child"\n'
                    "bash -c 'trap \"\" TERM; sleep 600' & echo $! > \"$GITHUB_STEP_SUMMARY.stubborn\"\n"
                    'trap \'echo stopped; exit 143\' TERM\necho ready\nsleep 600\n'
                )
                env = dict(os.environ, SHARD="a", PARTNER="b", RUNNER_TEMP=tmp,
                           RECEIPT_LOAD_EVIDENCE_DIR=tmp, GITHUB_STEP_SUMMARY=str(Path(tmp) / "step-summary.md"))
                with subprocess.Popen(
                    ["bash", "-e", "-c", step["run"]], cwd=tmp, env=env,
                    stdout=subprocess.PIPE, bufsize=0,
                ) as proc:
                    try:
                        for _ in range(2):
                            self.assertTrue(select.select([proc.stdout], [], [], HANG_GUARD)[0])
                            self.assertEqual(proc.stdout.readline(), b"ready\n")
                        proc.terminate()
                        output, _ = proc.communicate(timeout=HANG_GUARD)
                        self.assertNotEqual(proc.returncode, 0)
                        self.assertEqual(output.splitlines(), [b"stopped", b"stopped"])
                        for shard in ("a", "b"):
                            base = Path(tmp) / "race" / shard
                            self.assertTrue((base / "summary.md").read_text().startswith("section "))
                            for name in ("summary.md.child", "summary.md.stubborn"):
                                child = int((base / name).read_text())
                                self.assertTrue(wait_until_gone(child), f"{shard} {name} still alive")
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                        # A failed assertion can leave both sleepers behind.
                        for record in Path(tmp).glob("race/*/session"):
                            try:
                                os.killpg(int(record.read_text()), signal.SIGKILL)
                            except (ProcessLookupError, ValueError):
                                pass

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("setsid", "pkill", "pgrep")),
                         "pair cancellation needs util-linux setsid and procps pkill/pgrep (GitHub's Ubuntu runners have them)")
    def test_pair_cancellation_signals_recorded_session_once(self):
        # When setsid execs in place, jobs -p and the recorded session id are
        # the same PID. Trace actual pkill and kill invocations directly so
        # signal coalescing or scheduler timing cannot hide duplicate sends.
        for producer in sorted(RACE_PRODUCERS):
            step = next(s for s in self.jobs[producer]["steps"] if "ci_race_shard.sh" in s.get("run", ""))
            with self.subTest(producer=producer), tempfile.TemporaryDirectory() as tmp:
                scripts = Path(tmp) / "scripts"
                scripts.mkdir()
                trace_file = Path(tmp) / "signal-trace.log"
                hold_fifo = Path(tmp) / "hold.fifo"
                os.mkfifo(hold_fifo)
                (scripts / "ci_race_shard.sh").write_text(
                    'while [ "$#" -gt 0 ]; do [ "$1" = --session-file ] && echo "$$" > "$2"; shift; done\n'
                    'trap \'echo stopped; exit 143\' TERM\n'
                    'echo ready\n'
                    'cat "$HOLD_FIFO" &\n'
                    'wait $!\n'
                )
                wrapper = (
                    'pkill() { printf "pkill %s\\n" "$*" >> "$SIGNAL_TRACE_FILE"; command pkill "$@"; }\n'
                    'kill() { printf "kill %s\\n" "$*" >> "$SIGNAL_TRACE_FILE"; builtin kill "$@"; }\n'
                ) + step["run"]
                env = dict(os.environ, SHARD="a", PARTNER="b", RUNNER_TEMP=tmp,
                           RECEIPT_LOAD_EVIDENCE_DIR=tmp, GITHUB_STEP_SUMMARY=str(Path(tmp) / "step-summary.md"),
                           SIGNAL_TRACE_FILE=str(trace_file), HOLD_FIFO=str(hold_fifo))
                hold_fd = os.open(hold_fifo, os.O_RDWR)
                try:
                    with subprocess.Popen(
                        ["bash", "-e", "-c", wrapper], cwd=tmp, env=env,
                        stdout=subprocess.PIPE, bufsize=0,
                    ) as proc:
                        try:
                            for _ in range(2):
                                self.assertTrue(select.select([proc.stdout], [], [], HANG_GUARD)[0])
                                self.assertEqual(proc.stdout.readline(), b"ready\n")
                            proc.terminate()
                            output, _ = proc.communicate(timeout=HANG_GUARD)
                            self.assertNotEqual(proc.returncode, 0)
                            self.assertEqual(output.splitlines(), [b"stopped", b"stopped"])
                            sids = [
                                (Path(tmp) / "race" / shard / "session").read_text().strip()
                                for shard in ("a", "b")
                            ]
                            trace = trace_file.read_text().splitlines()
                            for sid in sids:
                                self.assertEqual(trace.count(f"pkill -TERM -s {sid}"), 1, trace)
                                self.assertNotIn(f"kill -TERM {sid}", trace)
                        finally:
                            if proc.poll() is None:
                                proc.kill()
                            for record in Path(tmp).glob("race/*/session"):
                                try:
                                    os.killpg(int(record.read_text()), signal.SIGKILL)
                                except (ProcessLookupError, ValueError):
                                    pass
                finally:
                    os.close(hold_fd)

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("setsid", "pkill", "pgrep")),
                         "pair cancellation needs util-linux setsid and procps pkill/pgrep (GitHub's Ubuntu runners have them)")
    def test_pair_cancellation_falls_back_to_direct_kill_when_pkill_fails(self):
        # If pkill fails for a recorded session, signal_pair must still fall
        # back to signaling the background job directly so cancellation never
        # hangs waiting on a TERM-resistant leader.
        for producer in sorted(RACE_PRODUCERS):
            step = next(s for s in self.jobs[producer]["steps"] if "ci_race_shard.sh" in s.get("run", ""))
            with self.subTest(producer=producer), tempfile.TemporaryDirectory() as tmp:
                scripts = Path(tmp) / "scripts"
                scripts.mkdir()
                (scripts / "ci_race_shard.sh").write_text(
                    'while [ "$#" -gt 0 ]; do [ "$1" = --session-file ] && echo "$$" > "$2"; shift; done\n'
                    "trap '' TERM\n"
                    'echo "$$" > "$GITHUB_STEP_SUMMARY.pid"\n'
                    'echo ready\n'
                    'while :; do :; done\n'
                )
                wrapper = 'pkill() { return 3; }\n' + step["run"]
                env = dict(os.environ, SHARD="a", PARTNER="b", RUNNER_TEMP=tmp,
                           RECEIPT_LOAD_EVIDENCE_DIR=tmp, GITHUB_STEP_SUMMARY=str(Path(tmp) / "step-summary.md"))
                with subprocess.Popen(
                    ["bash", "-e", "-c", wrapper], cwd=tmp, env=env,
                    stdout=subprocess.PIPE, bufsize=0,
                ) as proc:
                    try:
                        for _ in range(2):
                            self.assertTrue(select.select([proc.stdout], [], [], HANG_GUARD)[0])
                            self.assertEqual(proc.stdout.readline(), b"ready\n")
                        proc.terminate()
                        proc.communicate(timeout=HANG_GUARD)
                        self.assertNotEqual(proc.returncode, 0)
                        for shard in ("a", "b"):
                            pid = int((Path(tmp) / "race" / shard / "summary.md.pid").read_text())
                            self.assertTrue(wait_until_gone(pid), f"{shard} leader still alive after failed pkill")
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                        for pid_file in Path(tmp).glob("race/*/summary.md.pid"):
                            try:
                                os.kill(int(pid_file.read_text()), signal.SIGKILL)
                            except (ProcessLookupError, ValueError):
                                pass

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("setsid", "pkill", "pgrep")),
                         "pair cancellation needs util-linux setsid and procps pkill/pgrep (GitHub's Ubuntu runners have them)")
    def test_pair_cancellation_stops_shards_still_starting(self):
        # Cancellation can arrive before a shard records its session. A shard
        # stuck there, ignoring TERM, must still be killed in time.
        for producer in sorted(RACE_PRODUCERS):
            step = next(s for s in self.jobs[producer]["steps"] if "ci_race_shard.sh" in s.get("run", ""))
            with self.subTest(producer=producer), tempfile.TemporaryDirectory() as tmp:
                scripts = Path(tmp) / "scripts"
                scripts.mkdir()
                (scripts / "ci_race_shard.sh").write_text(
                    "trap '' TERM\n"
                    'echo "$$" > "$GITHUB_STEP_SUMMARY.pid"\n'
                    "echo ready\n"
                    "while :; do :; done\n"
                )
                env = dict(os.environ, SHARD="a", PARTNER="b", RUNNER_TEMP=tmp,
                           RECEIPT_LOAD_EVIDENCE_DIR=tmp, GITHUB_STEP_SUMMARY=str(Path(tmp) / "step-summary.md"))
                with subprocess.Popen(
                    ["bash", "-e", "-c", step["run"]], cwd=tmp, env=env,
                    stdout=subprocess.PIPE, bufsize=0,
                ) as proc:
                    try:
                        for _ in range(2):
                            self.assertTrue(select.select([proc.stdout], [], [], HANG_GUARD)[0])
                            self.assertEqual(proc.stdout.readline(), b"ready\n")
                        proc.terminate()
                        proc.communicate(timeout=HANG_GUARD)
                        self.assertNotEqual(proc.returncode, 0)
                        for shard in ("a", "b"):
                            base = Path(tmp) / "race" / shard
                            self.assertFalse((base / "session").exists())
                            stub = int((base / "summary.md.pid").read_text())
                            self.assertTrue(wait_until_gone(stub), f"{shard} stub still alive")
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                        # A regression leaves the stubs spinning; never leak them.
                        for pid_file in Path(tmp).glob("race/*/summary.md.pid"):
                            try:
                                os.kill(int(pid_file.read_text()), signal.SIGKILL)
                            except (ProcessLookupError, ValueError):
                                pass

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("setsid", "pkill", "pgrep")),
                         "pair cancellation needs util-linux setsid and procps pkill/pgrep (GitHub's Ubuntu runners have them)")
    def test_pair_cancellation_drain_is_bounded_by_elapsed_time(self):
        # Give the force-kill time to run before GitHub sends SIGTERM.
        # Advance Bash's clock by a simulated second per poll to verify the
        # five-second drain deadline without a wall-clock assertion.
        for producer in sorted(RACE_PRODUCERS):
            step = next(s for s in self.jobs[producer]["steps"] if "ci_race_shard.sh" in s.get("run", ""))
            with self.subTest(producer=producer), tempfile.TemporaryDirectory() as tmp:
                scripts = Path(tmp) / "scripts"
                scripts.mkdir()
                polls = Path(tmp) / "polls"
                (scripts / "ci_race_shard.sh").write_text(
                    'while [ "$#" -gt 0 ]; do [ "$1" = --session-file ] && echo "$$" > "$2"; shift; done\n'
                    "trap '' TERM\necho ready\nsleep 600\n"
                )
                wrapper = (
                    'sleep() {\n'
                    '  [ "${FUNCNAME[1]:-}" = stop_pair ] || { command sleep "$@"; return; }\n'
                    '  echo poll >> "$POLLS"; SECONDS=$((SECONDS + 1))\n'
                    '}\n'
                ) + step["run"]
                env = dict(os.environ, SHARD="a", PARTNER="b", RUNNER_TEMP=tmp, POLLS=str(polls),
                           RECEIPT_LOAD_EVIDENCE_DIR=tmp, GITHUB_STEP_SUMMARY=str(Path(tmp) / "step-summary.md"))
                with subprocess.Popen(
                    ["bash", "-e", "-c", wrapper], cwd=tmp, env=env,
                    stdout=subprocess.PIPE, bufsize=0,
                ) as proc:
                    try:
                        for _ in range(2):
                            self.assertTrue(select.select([proc.stdout], [], [], HANG_GUARD)[0])
                            self.assertEqual(proc.stdout.readline(), b"ready\n")
                        proc.terminate()
                        proc.communicate(timeout=HANG_GUARD)
                        self.assertNotEqual(proc.returncode, 0)
                        self.assertIn(len(polls.read_text().splitlines()), range(1, 6))
                        for shard in ("a", "b"):
                            leader = int((Path(tmp) / "race" / shard / "session").read_text())
                            self.assertTrue(wait_until_gone(leader), f"{shard} survived the drain")
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                        for record in Path(tmp).glob("race/*/session"):
                            try:
                                os.killpg(int(record.read_text()), signal.SIGKILL)
                            except (ProcessLookupError, ValueError):
                                pass

    def run_pair_with_first_shard_status(
        self,
        producer: str,
        first_status: int,
        partner_seconds: int,
        *,
        wait_for_partner_ready: bool = True,
        partner_status: int | None = None,
    ):
        """Run the pair step with stub shards: shard a exits first_status,
        shard b runs partner_seconds (or exits partner_status at once) and
        records whether it finished or was stopped."""
        step = next(s for s in self.jobs[producer]["steps"] if "ci_race_shard.sh" in s.get("run", ""))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        scripts = Path(tmp.name) / "scripts"
        scripts.mkdir()
        wait_ready = (
            '  until [ -f "$RUNNER_TEMP/b-ready" ]; do sleep 0.05; done\n'
            if wait_for_partner_ready else ""
        )
        partner_body = (
            f'echo finished > "$GITHUB_STEP_SUMMARY"\nexit {partner_status}\n'
            if partner_status is not None else
            'trap \'echo stopped > "$GITHUB_STEP_SUMMARY"; exit 143\' TERM\n'
            'echo "$$" > "$session"\n'
            f'sleep {partner_seconds} &\n'
            ': > "$RUNNER_TEMP/b-ready"\n'
            'wait $!\n'
            'echo finished > "$GITHUB_STEP_SUMMARY"\n'
        )
        (scripts / "ci_race_shard.sh").write_text(
            'while [ "$#" -gt 0 ]; do case "$1" in --session-file) session="$2" ;; --shard) shard="$2" ;; esac; shift; done\n'
            'if [ "$shard" = a ]; then\n'
            f'{wait_ready}'
            f'  exit {first_status}\n'
            'fi\n'
            f'{partner_body}'
        )
        env = dict(os.environ, SHARD="a", PARTNER="b", RUNNER_TEMP=tmp.name,
                   RECEIPT_LOAD_EVIDENCE_DIR=tmp.name, GITHUB_STEP_SUMMARY=str(Path(tmp.name) / "step-summary.md"))
        try:
            result = subprocess.run(["bash", "-e", "-u", "-c", step["run"]], cwd=tmp.name, env=env,
                                    capture_output=True, timeout=partner_seconds + HANG_GUARD)
        finally:
            record = Path(tmp.name) / "race" / "b" / "session"
            if record.exists():
                try:
                    os.killpg(int(record.read_text()), signal.SIGKILL)
                except (ProcessLookupError, ValueError):
                    pass
        summary_path = Path(tmp.name) / "race" / "b" / "summary.md"
        partner = summary_path.read_text().strip() if summary_path.exists() else ""
        return result, partner

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("setsid", "pkill", "pgrep")),
                         "pair step needs util-linux setsid and procps pkill/pgrep (GitHub's Ubuntu runners have them)")
    def test_pair_session_failure_stops_partner(self):
        for producer in sorted(RACE_PRODUCERS):
            with self.subTest(producer=producer):
                result, partner = self.run_pair_with_first_shard_status(producer, 3, 30)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(partner, "stopped")
                self.assertIn(b"Race shard setup failed", result.stdout)

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("setsid", "pkill", "pgrep")),
                         "pair step needs util-linux setsid and procps pkill/pgrep (GitHub's Ubuntu runners have them)")
    def test_pair_fast_completion_collects_every_shard_status(self):
        for producer in sorted(RACE_PRODUCERS):
            with self.subTest(producer=producer, case="both-pass-immediately"):
                result, partner = self.run_pair_with_first_shard_status(
                    producer, 0, 1, wait_for_partner_ready=False, partner_status=0
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(partner, "finished")
            with self.subTest(producer=producer, case="immediate-session-failure-stops-partner"):
                result, partner = self.run_pair_with_first_shard_status(
                    producer, 3, 30, wait_for_partner_ready=False
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(b"Race shard setup failed", result.stdout)
                self.assertNotEqual(partner, "finished")

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("setsid", "pkill", "pgrep")),
                         "pair step needs util-linux setsid and procps pkill/pgrep (GitHub's Ubuntu runners have them)")
    def test_pair_test_failure_lets_partner_finish(self):
        for producer in sorted(RACE_PRODUCERS):
            for first_status in (1, 2):
                with self.subTest(producer=producer, first_status=first_status):
                    result, partner = self.run_pair_with_first_shard_status(producer, first_status, 2)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(partner, "finished")
                    self.assertNotIn(b"Race shard setup failed", result.stdout)
            with self.subTest(producer=producer, first_status=0):
                result, partner = self.run_pair_with_first_shard_status(producer, 0, 1)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(partner, "finished")

    def test_pair_summaries_publish_on_every_outcome(self):
        for producer in sorted(RACE_PRODUCERS):
            steps = self.jobs[producer]["steps"]
            run_index = next(i for i, s in enumerate(steps) if "ci_race_shard.sh" in s.get("run", ""))
            publish = steps[run_index + 1]
            with self.subTest(producer=producer):
                self.assertEqual(publish.get("name"), "Publish race shard summaries")
                self.assertEqual(publish.get("if"), "${{ always() }}")
                self.assertEqual(publish["env"], {"SHARD": "${{ matrix.shard }}", "PARTNER": "${{ matrix.partner }}"})
                self.assertIn('for shard in "$SHARD" "$PARTNER"', publish["run"])
                self.assertIn('>> "$GITHUB_STEP_SUMMARY"', publish["run"])
                self.assertNotIn("GITHUB_STEP_SUMMARY\" >>", steps[run_index]["run"])

    def test_race_pairs_cover_every_shard_exactly_once(self):
        def pair_proxies(entries):
            first, second = [e for e in entries if e["shard"].startswith("proxy-")][:2]
            first["partner"], second["shard"] = second["shard"], first["partner"]

        self.assertEqual(SHARDS, set(ci_test_packages.SHARDS))
        self.assertEqual(race_pair_errors(self.jobs), [])
        for producer in sorted(RACE_PRODUCERS):
            broken = copy.deepcopy(self.jobs)
            broken[producer]["strategy"]["matrix"]["repeat"] = [1, 2]
            self.assertNotEqual(race_pair_errors(broken), [])
            cases = {
                "dropped shard": lambda inc: inc.pop(),
                "duplicated shard": lambda inc: inc.__setitem__(0, {"shard": inc[1]["shard"], "partner": inc[0]["partner"]}),
                "proxy pair": pair_proxies,
                "extra key": lambda inc: inc[0].__setitem__("third", "rest-0"),
                "unpaired": lambda inc: inc[0].pop("partner"),
            }
            for name, mutate in cases.items():
                with self.subTest(producer=producer, case=name):
                    broken = copy.deepcopy(self.jobs)
                    mutate(broken[producer]["strategy"]["matrix"]["include"])
                    self.assertNotEqual(race_pair_errors(broken), [], name)

    def test_race_lane_on_pull_requests_fails_the_contract(self):
        self.assertEqual(race_lane_errors(self.jobs), [])
        broken = copy.deepcopy(self.jobs)
        broken["test-oss-go126"].pop("if")
        errors = race_lane_errors(broken)
        self.assertEqual(len(errors), 1)
        self.assertIn("test-oss-go126 must run on main pushes only", errors[0])

    def test_uncapped_race_lane_fails_the_contract(self):
        for producer, value in (
            ("test-enterprise-go126", None),
            ("test-enterprise-go126", RACE_MAX_PARALLEL["test-enterprise-go126"] + 1),
            ("test-oss-go127", None),
            ("test-oss-go127", RACE_MAX_PARALLEL["test-oss-go127"] + 1),
            ("test-oss-go126", 0),
            ("test-oss-go126", True),
        ):
            with self.subTest(producer=producer, value=value):
                broken = copy.deepcopy(self.jobs)
                if value is None:
                    broken[producer]["strategy"].pop("max-parallel")
                else:
                    broken[producer]["strategy"]["max-parallel"] = value
                errors = race_lane_errors(broken)
                self.assertEqual(len(errors), 1)
                self.assertIn(f"{producer} must cap max-parallel at {RACE_MAX_PARALLEL[producer]}", errors[0])

    def test_required_check_consuming_race_evidence_fails_the_contract(self):
        # A pull request never produces race evidence, so a required aggregate
        # that needs it would either stall or learn to accept skips.
        broken = copy.deepcopy(self.jobs)
        broken["test-go126"]["needs"].append("test-oss-go126")
        self.assertIn(
            "test-go126 consumes race-lane evidence that pull requests never produce",
            race_lane_errors(broken),
        )

    def test_race_rollup_that_accepts_skips_fails_the_contract(self):
        broken = copy.deepcopy(self.jobs)
        broken["race-go126"]["steps"][0]["run"] = 'set -u\ntest "${{ needs.security-scan.result }}" = "success"\n'
        errors = race_lane_errors(broken)
        self.assertIn("race-go126 gate passes with test-oss-go126=failure", errors)

    def test_unit_lane_shape_drift_fails_the_contract(self):
        self.assertEqual(unit_lane_errors(self.jobs), [])
        broken = copy.deepcopy(self.jobs)
        broken["test-unit-go126"]["strategy"]["matrix"]["variant"] = ["oss"]
        broken["test-unit-go126"]["strategy"]["matrix"]["shard"].pop()
        broken["test-unit-go126"]["if"] = "${{ github.event_name == 'push' }}"
        errors = unit_lane_errors(broken)
        self.assertIn("test-unit-go126 must test both build variants", errors)
        self.assertIn("test-unit-go126 does not cover every package shard", errors)
        self.assertIn("test-unit-go126 must run on every event except a documentation-only pull request", errors)

    def test_unit_lane_cache_drift_fails_the_contract(self):
        self.assertEqual(unit_cache_errors(self.jobs[UNIT_PRODUCER]), [])
        steps = self.jobs[UNIT_PRODUCER]["steps"]
        save = next(i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/cache/save@"))

        broken = copy.deepcopy(self.jobs)
        broken[UNIT_PRODUCER]["steps"][save]["if"] = "${{ success() }}"
        self.assertTrue(any("must run only on a push to main" in e for e in unit_cache_errors(broken[UNIT_PRODUCER])))

        broken = copy.deepcopy(self.jobs)
        restore = next(i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/cache/restore@"))
        broken[UNIT_PRODUCER]["steps"][restore]["uses"] = steps[restore]["uses"].replace("actions/cache/restore@", "actions/cache@")
        errors = unit_cache_errors(broken[UNIT_PRODUCER])
        self.assertIn(f"{UNIT_PRODUCER} uses the combined cache action, which saves from pull requests", errors)

        # A broadened condition keeps every approved fragment and still fails.
        broken = copy.deepcopy(self.jobs)
        original = broken[UNIT_PRODUCER]["steps"][save]["if"]
        broken[UNIT_PRODUCER]["steps"][save]["if"] = original.replace("}}", "|| github.event_name == 'pull_request' }}")
        self.assertIn("github.ref == 'refs/heads/main'", broken[UNIT_PRODUCER]["steps"][save]["if"])
        self.assertTrue(any("must run only on a push to main" in e for e in unit_cache_errors(broken[UNIT_PRODUCER])))

        for spelling in ("-count=1 ", "-count 1 ", "--count=1 "):
            with self.subTest(spelling=spelling):
                broken = copy.deepcopy(self.jobs)
                run = next(s for s in broken[UNIT_PRODUCER]["steps"] if s.get("name") == "Run tests (no race)")
                lines = run["run"].splitlines()
                at = next(i for i, line in enumerate(lines) if line.strip().startswith("go test ") and "$cached_packages" in line)
                lines[at] = lines[at].replace("go test ", "go test " + spelling, 1)
                run["run"] = "\n".join(lines)
                self.assertIn(f"{UNIT_PRODUCER} sets -count, which disables Go's test-result cache", unit_lane_errors(broken))

        # The go-tool packages must keep running fresh.
        broken = copy.deepcopy(self.jobs)
        run = next(s for s in broken[UNIT_PRODUCER]["steps"] if s.get("name") == "Run tests (no race)")
        run["run"] = run["run"].replace(" -count=1 ", " ", 1)
        self.assertIn(f"{UNIT_PRODUCER} must run go-tool packages fresh with -count=1", unit_lane_errors(broken))

        # Every out-of-order arrangement of test, prune and save fails.
        order_error = f"{UNIT_PRODUCER} must run its tests, then prune, then save its Go cache"
        names = ("Run tests (no race)", "Prune unused Go cache entries")
        for moved, before in ((names[1], names[0]), ("save", names[0]), ("save", names[1])):
            with self.subTest(moved=moved, before=before):
                broken = copy.deepcopy(self.jobs)
                job_steps = broken[UNIT_PRODUCER]["steps"]
                pick = (lambda s: str(s.get("uses", "")).startswith("actions/cache/save@")) if moved == "save" else (lambda s, n=moved: s.get("name") == n)
                step = job_steps.pop(next(i for i, s in enumerate(job_steps) if pick(s)))
                job_steps.insert(next(i for i, s in enumerate(job_steps) if s.get("name") == before), step)
                self.assertIn(order_error, unit_cache_errors(broken[UNIT_PRODUCER]))

        # A renamed test step is reported, not raised.
        broken = copy.deepcopy(self.jobs)
        run = next(s for s in broken[UNIT_PRODUCER]["steps"] if s.get("name") == "Run tests (no race)")
        run["name"] = "Run tests"
        self.assertIn(
            f"{UNIT_PRODUCER} must have exactly one 'Run tests (no race)' step",
            unit_cache_errors(broken[UNIT_PRODUCER]),
        )

    def test_docs_only_skip_requires_classifier_proof(self):
        gate = next(
            step["run"] for step in self.jobs["test-go126"]["steps"]
            if step.get("name") == "Required check compatibility gate"
        )
        dependencies = set(self.jobs["test-go126"]["needs"])
        self.assertEqual(gate_execution_errors("test-go126", gate, dependencies), [])
        # A gate that accepts a skipped fast lane without checking docs_only
        # would green a pull request whose Go tests never ran.
        lax = gate.replace('test "${{ needs.changed-files.outputs.docs_only }}" = "true"', 'echo "docs"')
        self.assertNotEqual(lax, gate, "mutation did not change the fixture")
        errors = gate_execution_errors("test-go126", lax, dependencies)
        self.assertTrue(
            any("docs_only='false'" in error for error in errors),
            f"a skip without the docs-only proof went unreported: {errors}",
        )

    def test_queue_reuse_policy_gates_and_wiring(self):
        gate = next(step for step in self.jobs["build"]["steps"] if step.get("name") == "Report required build evidence")
        base = {key: "success" for key in gate["env"]}
        base.update(EVENT_NAME="merge_group", DOCS_ONLY="false", QUEUE_TREE_TESTED="true", BENCHMARK_SMOKE_REQUIRED="true")
        for producer in ("LINT_POLICY_RESULT", "CONFIG_EXAMPLES_RESULT"):
            for event, classifier, tree, docs, expected in (
                ("merge_group", "success", "true", "false", 0),
                ("merge_group", "success", "false", "false", 1),
                ("merge_group", "failure", "true", "false", 1),
                ("pull_request", "success", "false", "true", 1),
                ("pull_request", "success", "true", "false", 1),
                ("push", "success", "true", "false", 1),
            ):
                with self.subTest(producer=producer, event=event, classifier=classifier, tree=tree, docs=docs):
                    env = base | {producer: "skipped", "EVENT_NAME": event, "CHANGED_FILES_RESULT": classifier,
                                  "QUEUE_TREE_TESTED": tree, "DOCS_ONLY": docs}
                    result = subprocess.run(["bash", "-e", "-c", gate["run"]], env=env, capture_output=True, text=True)
                    self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        for name in ("test-changed-race-go126", "benchmark-allocations", "benchmark-throughput"):
            self.assertIn("scripts/ci_diff_range.py", "\n".join(step.get("run", "") for step in self.jobs[name]["steps"]))
        self.assertIn("scripts/run_script_tests.py", "\n".join(step.get("run", "") for step in self.jobs["lint-policy"]["steps"]))
        for name in ("security-scan", "govulncheck", "agent-review-contract", "test-replay-go126", "test-replay-go127"):
            self.assertNotIn("queue_tree_tested", self.jobs[name].get("if", ""))

    def test_resolved_range_and_skip_conditions_are_pinned(self):
        def squash(text):
            return " ".join(text.split())

        def run_text(name):
            return "\n".join(step.get("run", "") for step in self.jobs[name]["steps"])

        # lint-policy and config-examples read docs, so only a verified identical
        # queue tree may skip them; never a documentation-only change.
        tree_only = (
            "${{ !cancelled() && needs.security-scan.result == 'success' "
            "&& (github.event_name == 'push' || needs.changed-files.outputs.queue_tree_tested != 'true') }}"
        )
        for name in ("lint-policy", "config-examples"):
            self.assertEqual(squash(self.jobs[name]["if"]), tree_only, name)
        self.assertEqual(
            squash(self.jobs["test-changed-race-go126"]["if"]),
            "${{ !cancelled() && needs.security-scan.result == 'success' "
            "&& (github.event_name == 'push' || (needs.changed-files.outputs.docs_only != 'true' "
            "&& needs.changed-files.outputs.queue_tree_tested != 'true')) }}",
        )
        reproducible = next(step for step in self.jobs["config-examples"]["steps"] if step.get("name") == "Reproducible OSS build")
        self.assertEqual(
            reproducible["if"],
            "${{ github.event_name == 'push' || needs.changed-files.outputs.docs_only != 'true' }}",
        )
        # Every comparison base comes from the resolved range, never from the
        # event payload's base or a fresh merge-base against it.
        for name in ("benchmark-allocations", "benchmark-throughput"):
            text = run_text(name)
            adds = [line for line in text.splitlines() if "worktree add" in line]
            self.assertEqual(len(adds), 1, name)
            self.assertIn('"$resolved_base"', adds[0], name)
            self.assertNotIn("BASE_SHA", adds[0], name)
        changed_race = self.jobs["test-changed-race-go126"]["steps"]
        self.assertNotIn("git merge-base", run_text("test-changed-race-go126"))
        measure = next(step for step in changed_race if step.get("name") == "Measure changed tests and check shard budget")
        self.assertEqual(measure["env"]["BASE_SHA"], "${{ steps.sources.outputs.base }}")
        self.assertEqual(measure["env"]["HEAD_SHA"], "${{ steps.sources.outputs.head }}")

    def test_go127_failure_cannot_red_go126_aggregate(self):
        aggregate_needs = set(self.jobs["test-go126"]["needs"])
        self.assertFalse(
            any("go127" in dependency for dependency in aggregate_needs),
            "a Go 1.27-only failure must not reach test (1.26)",
        )

    def test_cross_minor_wiring_fails_the_contract(self):
        broken = copy.deepcopy(self.jobs)
        broken["test-go126"]["needs"].append("test-oss-go127")
        self.assertIn("test-go126 consumes Go 127 evidence", topology_errors(broken))

    def test_missing_replay_step_fails_the_contract(self):
        broken = copy.deepcopy(self.jobs)
        broken["test-replay-go127"]["steps"] = [
            step
            for step in broken["test-replay-go127"]["steps"]
            if step.get("run") != "make test-replay-harness"
        ]
        errors = topology_errors(broken)
        self.assertIn("test-replay-go127 is not a singleton replay producer", errors)

    def test_replay_inside_a_shard_fails_the_contract(self):
        broken = copy.deepcopy(self.jobs)
        broken["test-oss-go126"]["steps"].append(
            {"name": "Replay harness", "run": "make test-replay-harness"}
        )
        self.assertIn("test-oss-go126 runs replay inside every shard", topology_errors(broken))

    def test_unguarded_replay_fails_the_contract(self):
        broken = copy.deepcopy(self.jobs)
        del broken["test-replay-go127"]["needs"]
        self.assertIn(
            "test-replay-go127 can execute PR code before a successful security scan",
            topology_errors(broken),
        )

    def test_gate_skips_only_cancelled_pushes(self):
        # A required check skipped on a pull request or in the queue can count as green.
        for condition in (None, ALWAYS_CONDITION, "${{ !cancelled() }}", "${{ always() && !cancelled() }}",
                          "${{ github.event_name == 'pull_request' || !cancelled() }}"):
            with self.subTest(condition=condition):
                broken = copy.deepcopy(self.jobs)
                gates = ("test-go126", "test-go127", "build", "pipelock-ci-summary")
                for gate in gates:
                    broken[gate]["if"] = condition
                errors = topology_errors(broken)
                for gate in gates:
                    self.assertIn(f"{gate} must run unless the whole push run was cancelled", errors)

    def test_skip_gated_compatibility_gate_fails_the_contract(self):
        broken = copy.deepcopy(self.jobs)
        for step in broken["test-go127"]["steps"]:
            if step.get("name") == "Required check compatibility gate":
                step["if"] = SCAN_SUCCESS_CONDITION
        self.assertIn(
            "test-go127 compatibility gate can skip and green after failed evidence",
            topology_errors(broken),
        )

    def test_aggregate_gate_dropping_replay_result_fails_the_contract(self):
        broken = copy.deepcopy(self.jobs)
        gate = next(
            step
            for step in broken["test-go127"]["steps"]
            if step.get("name") == "Required check compatibility gate"
        )
        gate["run"] = "\n".join(
            line
            for line in gate["run"].splitlines()
            if "needs.test-replay-go127.result" not in line
        )
        self.assertTrue(
            any(
                "test-replay-go127=failure" in error
                for error in topology_errors(broken)
            )
        )

    def test_reintroduced_and_or_defect_is_detected_by_execution(self):
        """A #1592-shaped compound preserves literals but swallows a failure."""
        broken = copy.deepcopy(self.jobs)
        gate = next(
            step
            for step in broken["test-go127"]["steps"]
            if step.get("name") == "Required check compatibility gate"
        )
        gate["run"] = """\
test "${{ needs.security-scan.result }}" = "success"
test "${{ needs.test-oss-go127.result }}" = "success" || {
  [ "$EVENT_NAME" != "pull_request" ] &&
  [ "${{ needs.test-oss-go127.result }}" != "skipped" ]
}
test "${{ needs.test-enterprise-go127.result }}" = "success"
test "${{ needs.test-replay-go127.result }}" = "success"
"""
        gate_run = gate["run"]
        self.assertIn('test "${{ needs.test-oss-go127.result }}" = "success"', gate_run)
        self.assertEqual(
            execute_gate(
                gate_run,
                {
                    "security-scan": "success",
                    "test-oss-go127": "failure",
                    "test-enterprise-go127": "success",
                    "test-replay-go127": "success",
                },
                "push",
            ),
            0,
        )
        self.assertTrue(
            any("test-oss-go127=failure" in error for error in topology_errors(broken))
        )

    def test_execution_fence_refuses_shell_expansion(self):
        """The fence must reject expansion, not merely look like it does.

        Before this regression existed the grammar accepted
        `test "$(/usr/bin/touch FILE)" = "success"`: a command substitution
        carries no double quote, so it matched the `[^"]*` span inside an
        otherwise-legitimate gate line. It then EXECUTED and created the file,
        because an absolute path needs no PATH lookup and the harness's empty
        PATH stops nothing. A fence whose docstring claims to reject command
        substitution and absolute paths has to actually reject them.
        """
        for unsafe in (
            'test "$(whoami)" = "success"',
            'test "$(/usr/bin/touch /tmp/pipelock-fence-probe)" = "success"',
            'test "`whoami`" = "success"',
            'test "${HOME}" = "success"',
            'echo "$(id)"',
        ):
            with self.subTest(unsafe=unsafe):
                self.assertFalse(
                    gate_script_is_safe(unsafe),
                    f"fence accepted shell expansion: {unsafe}",
                )
                with self.assertRaises(ValueError):
                    execute_gate(unsafe, {}, "push")

        for safe in (
            'test "success" = "success"',
            '[ "$EVENT_NAME" = "pull_request" ] &&',
            'exit 1',
            'set -u',
        ):
            with self.subTest(safe=safe):
                self.assertTrue(gate_script_is_safe(safe), f"fence rejected a real gate line: {safe}")

    def test_skip_gated_summary_step_fails_the_contract(self):
        broken = copy.deepcopy(self.jobs)
        broken["pipelock-ci-summary"]["steps"][0]["if"] = SCAN_SUCCESS_CONDITION
        self.assertIn(
            "summary reporting step can skip and green after failed evidence",
            topology_errors(broken),
        )


class ShardCountAndReleasePartitionTests(unittest.TestCase):
    def test_counts_and_release_partition_trees(self):
        from scripts.ci_test_packages import HEAVY_TREES
        self.assertEqual(len(SHARDS), 32)
        self.assertEqual(len(UNIT_SHARDS), 14)
        release = (ROOT / ".github/workflows/release-tests.yaml").read_text()
        loop = re.search(r"for shard in ([^;]+); do", release)
        self.assertIsNotNone(loop)
        self.assertTrue({f"{tree}-0" for tree in HEAVY_TREES}.issubset(set(loop.group(1).split())))


if __name__ == "__main__":
    unittest.main()
