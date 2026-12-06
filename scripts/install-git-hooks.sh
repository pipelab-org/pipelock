#!/bin/sh
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
# Safely install scripts/git-pre-push.sh without overwriting an existing pre-push hook.
set -eu

MARKER="pipelock-managed-pre-push-hook"
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

hooks_path="$(git config --get core.hooksPath || true)"
if [ -n "$hooks_path" ]; then
  cat >&2 <<EOF
install-git-hooks: core.hooksPath is set to '$hooks_path'; refusing to modify a custom hooks directory.
To enable Pipelock pre-push checks, add this line to your pre-push hook:
  "$ROOT/scripts/git-pre-push.sh" "\$@"
EOF
  exit 1
fi

src="$ROOT/scripts/git-pre-push.sh"
hooks_dir="$(git rev-parse --git-path hooks)"
mkdir -p "$hooks_dir"

target="$hooks_dir/pre-push"
legacy="$hooks_dir/pre-push.legacy"
user_hook="$hooks_dir/pre-push.user"

has_marker() {
  [ -f "$1" ] && grep -q "$MARKER" "$1" 2>/dev/null
}

if has_marker "$target"; then
  install -m 0755 "$src" "$target"
  echo "Updated Pipelock pre-push hook at $target"
  exit 0
fi

if has_marker "$legacy"; then
  install -m 0755 "$src" "$legacy"
  echo "Updated Pipelock pre-push hook at $legacy (keeping existing $target)"
  exit 0
fi

if [ -e "$target" ] || [ -L "$target" ]; then
  if [ -e "$user_hook" ] || [ -L "$user_hook" ]; then
    echo "install-git-hooks: both $target and $user_hook already exist; inspect them manually so nothing is overwritten" >&2
    exit 1
  fi
  mv "$target" "$user_hook"
  install -m 0755 "$src" "$target"
  echo "Installed Pipelock pre-push hook at $target (preserved existing hook at $user_hook)"
  exit 0
fi

install -m 0755 "$src" "$target"
echo "Installed Pipelock pre-push hook at $target"
