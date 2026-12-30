#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
#
# Version for ci.yaml's frozen build of one commit: the next patch after the
# last stable release, then "snapshot", the number of commits, and the commit.
# For example 3.9.1-snapshot.2553.gc3d9b71a6.
#
# scripts/git-version.sh's "3.9.0-185-gc3d9b71a6" is a fine label but can't be
# ordered: SemVer puts it below 3.9.0, and compares "185-gc3d9b71a6" as text.
# Here the commit count grows with every commit on main, so a later main build
# always sorts above an earlier one, below the release it leads to.
#
# It fails instead of guessing. A build whose place in the order is unknown must
# not look like an old one or a new one.

set -euo pipefail

if [ "$(git rev-parse --is-shallow-repository)" != false ]; then
	echo "snapshot-version: a shallow clone has no commit count; fetch the full history" >&2
	exit 1
fi

# Stable tags only: no Preview, release candidate, verifier or floating v3 tag.
tag="$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*')"
if ! [[ "$tag" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
	echo "snapshot-version: $tag is not a stable release tag" >&2
	exit 1
fi
major="${BASH_REMATCH[1]}" minor="${BASH_REMATCH[2]}" patch="${BASH_REMATCH[3]}"

# Not --short: its length can differ between clones, and this is one label.
commit="$(git rev-parse HEAD)"
printf '%s.%s.%s-snapshot.%s.g%s\n' "$major" "$minor" "$((10#$patch + 1))" "$(git rev-list --count HEAD)" "${commit:0:12}"
