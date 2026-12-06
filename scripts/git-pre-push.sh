#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
# pipelock-managed-pre-push-hook
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
HOOK_DIR="$(cd "$(dirname "$0")" && pwd)"
tmp_dir="${TMPDIR:-/tmp}"
tmp_dir="${tmp_dir%/}"
tmp_stdin="$(mktemp "${tmp_dir:-/tmp}/pipelock-pre-push.XXXXXX")"
trap 'rm -f "$tmp_stdin"' EXIT
cat > "$tmp_stdin"

python3 "$ROOT/scripts/ci_preflight.py" --pre-push < "$tmp_stdin"

user_hook="$HOOK_DIR/pre-push.user"
if [ -x "$user_hook" ]; then
  "$user_hook" "$@" < "$tmp_stdin"
fi
