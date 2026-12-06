#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
if [[ "${PRE_COMMIT_RUNNING_LEGACY:-}" == "1" ]]; then
  exec python3 "$ROOT/scripts/ci_preflight.py" --pre-push --refs-only
fi
exec python3 "$ROOT/scripts/ci_preflight.py" --pre-push
