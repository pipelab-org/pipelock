#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

# Run one Go 1.26 race-lane shard: the planner's packages and test selector for
# the shard, under the retry wrapper, streamed to JSON, summarized against the
# per-test ceiling, and classified on failure. The main-push race lane in
# .github/workflows/ci.yaml runs two of these at once on one runner.
#
# usage: ci_race_shard.sh --variant oss|enterprise --shard NAME --json-out FILE [--session-file FILE]
#
# --session-file records this process id. Started under setsid, that is the id
# of the shard's session, which the pair step signals on cancellation.
#
# Exit status is the shard's: a test failure, a summary failure (a top-level
# test over TEST_CEILING_SECONDS) or a planner error is non-zero. Status 3 is
# reserved for a shard that could not record its session: the pair step stops
# the partner only on that status, so every other failure is reported as 1
# instead of 3 and the partner still finishes and publishes its summary.
set -uo pipefail

finish() {
  if [ "$1" -eq 3 ]; then
    exit 1
  fi
  exit "$1"
}

variant="" shard="" json_out="" session_file=""
while [ "$#" -gt 0 ]; do
  if [ "$#" -lt 2 ]; then
    echo "ci_race_shard: missing value for $1" >&2
    exit 2
  fi
  case "$1" in
    --variant) variant="${2:-}"; shift 2 ;;
    --shard) shard="${2:-}"; shift 2 ;;
    --json-out) json_out="${2:-}"; shift 2 ;;
    --session-file) session_file="${2:-}"; shift 2 ;;
    *) echo "ci_race_shard: unknown argument $1" >&2; exit 2 ;;
  esac
done
case "$variant" in
  oss) tags=(); label_variant="OSS"; flake_tags=() ;;
  enterprise) tags=(-tags enterprise); label_variant="enterprise"; flake_tags=(--tags enterprise) ;;
  *) echo "ci_race_shard: --variant must be oss or enterprise" >&2; exit 2 ;;
esac
if [[ ! "$shard" =~ ^[a-z]+-[0-9]+$ ]] || [ -z "$json_out" ]; then
  echo "ci_race_shard: --shard NAME and --json-out FILE are required" >&2
  exit 2
fi

if [ -n "$session_file" ]; then
  echo "$$" > "$session_file" || exit 3
fi

label="${label_variant} race Go 1.26 ${shard}"
budget="${SHARD_BUDGET_SECONDS:-600}"
ceiling="${TEST_CEILING_SECONDS:-300}"
early_ceiling="${EARLY_CEILING_SECONDS:-180}"
started=$SECONDS

planner_tags=()
[ "$variant" = enterprise ] && planner_tags=(--tags enterprise)
packages="$(python3 scripts/ci_test_packages.py ${planner_tags[@]+"${planner_tags[@]}"} --shard "$shard")" || finish $?
# proxy-N and scanner-N run disjoint halves of one package tree's tests.
test_selector="$(python3 scripts/ci_test_packages.py ${planner_tags[@]+"${planner_tags[@]}"} --shard "$shard" --selector)" || finish $?
selector_args=()
if [ -n "$test_selector" ]; then
  while IFS= read -r flag; do
    [ -n "$flag" ] && selector_args+=("$flag")
  done <<< "$test_selector"
fi
# Public runners are 4 vCPU, and -race multiplies scheduler pressure. The
# main-push race lane runs two of these shards on one runner, so a pair can
# reach 8 concurrent race tests (6 with a proxy shard) against the 4 this
# fan-out was sized for. Measured shards average 1.1 to 1.4 active top-level
# tests (main run 50322597237), so the pair usually stays under the CPU count;
# deadline and timer tests are where contention would show first. Recheck
# hosted pass rates and per-test times before raising either value.
package_parallelism=2
if [[ "$shard" == proxy-* ]]; then
  # The proxy shard has two race-instrumented packages. Running them
  # sequentially lowers peak memory without serializing t.Parallel tests
  # inside either package.
  package_parallelism=1
fi
# go test's own -timeout must fire well inside the whole-command attempt
# deadline: only go test's timeout panic names the test that hung. The package
# timeout is a hang detector, not a performance gate.
bash scripts/ci-test-with-retry.sh --packages "$packages" --attempt-timeout-seconds 1860 -- \
  go test ${tags[@]+"${tags[@]}"} -race -p="$package_parallelism" -parallel=2 -timeout=25m -count=1 ${selector_args[@]+"${selector_args[@]}"} -json \
  | python3 scripts/stream_go_test_json.py --label "$label" --json-out "$json_out"
test_status=$?
python3 scripts/summarize_go_test_json.py --label "$label" --max-test-seconds "$ceiling" --warn-test-seconds "$early_ceiling" < "$json_out"
summary_status=$?
if [ "$test_status" -ne 0 ]; then
  # Diagnostic only: rerun the failed tests and label each flaky or
  # deterministic. The shard keeps its failing status either way.
  timeout --kill-after=10s 900 python3 scripts/ci_flake_report.py ${flake_tags[@]+"${flake_tags[@]}"} --label "$label" < "$json_out" \
    || echo "::warning title=Failure classification incomplete::the rerun of failed tests did not finish"
fi
elapsed=$((SECONDS - started))
if [ "$elapsed" -gt "$budget" ]; then
  echo "::warning title=CI shard over time budget::${label} took ${elapsed}s, over the ${budget}s budget. Refresh scripts/ci_test_durations.json from the go-test-json artifacts or raise TEST_SPLITS for the tree."
fi
if [ "$summary_status" -ne 0 ]; then
  finish "$summary_status"
fi
finish "$test_status"
