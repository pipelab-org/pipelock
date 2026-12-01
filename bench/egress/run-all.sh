#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

# bench/egress/run-all.sh - run the agent-egress overhead benchmark.
#
# Defaults to quick mode (usually 1-3 minutes). Use --release to run the full suite
# with 30-minute memory sampling (used to generate numbers for the public
# /learn/performance/ page).

set -euo pipefail

cd "$(dirname "$0")/../.."

mode="quick"
output="bench/egress/results.json"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      mode="release"
      shift
      ;;
    --long)
      # --long enables steady-state memory measurement at default duration
      # (30 min) without bumping iteration counts. Useful when you want
      # memory numbers but the same latency precision as quick mode.
      mode="long"
      shift
      ;;
    --output)
      if [[ $# -lt 2 ]]; then
        echo "missing or invalid value for --output" >&2
        exit 1
      fi
      case "$2" in
        ""|--release|--long|--output|-h|--help)
          echo "missing or invalid value for --output" >&2
          exit 1
          ;;
      esac
      output="$2"
      shift 2
      ;;
    -h|--help)
      cat <<EOF
Usage: $0 [--release|--long] [--output PATH]

  --release   full iteration counts + 30 min memory sampling
  --long      quick latency + 30 min memory sampling
  --output    JSON output path (default: bench/egress/results.json)
EOF
      exit 0
      ;;
    *)
      echo "unknown flag: $1" >&2
      exit 1
      ;;
  esac
done

make_exec_build_dir() {
  local base dir probe
  for base in "$PWD" "${TMPDIR:-/tmp}"; do
    [[ -d "$base" && -w "$base" ]] || continue
    if [[ "$base" == "$PWD" ]]; then
      dir="$(mktemp -d "$base/.bench-egress-build.XXXXXX" 2>/dev/null || true)"
    else
      dir="$(mktemp -d "$base/pipelock-bench-egress.XXXXXX" 2>/dev/null || true)"
    fi
    [[ -n "$dir" ]] || continue
    probe="$dir/.exec-probe"
    if printf '#!/bin/sh\nexit 0\n' > "$probe" 2>/dev/null \
      && chmod +x "$probe" 2>/dev/null \
      && "$probe" >/dev/null 2>&1; then
      rm -f "$probe"
      printf '%s\n' "$dir"
      return 0
    fi
    rm -rf "$dir"
  done
  echo "could not create an executable temporary build directory" >&2
  return 1
}

build_dir="$(make_exec_build_dir)"
cleanup() {
  rm -rf "$build_dir"
}
trap cleanup EXIT

go_tmpdir="${GOTMPDIR:-}"
if [[ -z "$go_tmpdir" || ! -d "$go_tmpdir" || ! -w "$go_tmpdir" ]]; then
  if [[ -n "${TMPDIR:-}" && -d "$TMPDIR" && -w "$TMPDIR" ]]; then
    go_tmpdir="$TMPDIR"
  else
    go_tmpdir="$build_dir"
  fi
fi

echo "[run-all] building pipelock binary"
GOTMPDIR="$go_tmpdir" go build -o "$build_dir/pipelock" ./cmd/pipelock

echo "[run-all] building bench-egress binary"
GOTMPDIR="$go_tmpdir" go build -o "$build_dir/bench-egress" ./bench/egress/cmd/bench-egress

echo "[run-all] building mcpstdio mock binary"
GOTMPDIR="$go_tmpdir" go build -o "$build_dir/bench-mcpstdio" ./bench/egress/mocks/mcpstdio

bench_args=(
  --pipelock-binary "$build_dir/pipelock"
  --mcpstdio-binary "$build_dir/bench-mcpstdio"
  --config-dir bench/egress/configs
  --output "$output"
)

case "$mode" in
  release)
    bench_args+=(--release)
    ;;
  long)
    bench_args+=(--memory-duration 30m)
    ;;
esac

echo "[run-all] running bench-egress (mode=$mode)"
"$build_dir/bench-egress" "${bench_args[@]}"

echo "[run-all] results written to $output"
