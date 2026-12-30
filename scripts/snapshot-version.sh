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
# Here the commit count grows with every commit on main, and the base is the
# highest stable release in the history, so a later main build always sorts above
# an earlier one, below the release it leads to. git describe would pick the
# nearest tag instead: after v3.10.0, merging a v3.9.1 hotfix back would send the
# version from 3.10.1 down to 3.9.2.
#
# To rebuild an accepted commit, take the version from its manifest.json. This
# script answers differently once the commit itself has a release tag.
#
# It fails instead of guessing. A build whose place in the order is unknown must
# not look like an old one or a new one.

set -euo pipefail

if [ "$(git rev-parse --is-shallow-repository)" != false ]; then
	echo "snapshot-version: a shallow clone has no commit count; fetch the full history" >&2
	exit 1
fi

# Exact stable tags only: no Preview, release candidate, verifier or floating v3
# tag, no leading zeros, which SemVer refuses, and no number too long for the
# arithmetic below.
tags="$(git tag --merged HEAD --list 'v*')"
stable="$(printf '%s\n' "$tags" | sed -nE 's/^v((0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8}))$/\1/p')"
if [ -z "$stable" ]; then
	echo "snapshot-version: no stable release tag in this history" >&2
	exit 1
fi
IFS=. read -r major minor patch <<<"$(printf '%s\n' "$stable" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)"

# Not --short: its length can differ between clones, and this is one label.
commit="$(git rev-parse --verify HEAD)"
count="$(git rev-list --count HEAD)"
version="$major.$minor.$((patch + 1))-snapshot.$count.g${commit:0:12}"
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[1-9][0-9]*-snapshot\.[1-9][0-9]*\.g[0-9a-f]{12}$ ]]; then
	echo "snapshot-version: git gave an unusable answer: $version" >&2
	exit 1
fi
printf '%s\n' "$version"
