#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
#
# Print true when TAG is a stable version and no newer stable version is public,
# otherwise false.
#
#   scripts/release-is-newest.sh TAG
#
# release.yaml asks this before it moves a pointer customers follow: GitHub's
# latest release (self-update), the Homebrew formula and container :latest.
# Public releases decide, not tags: a newer tag whose release never went public
# must not keep an urgent patch from customers. A failed or unreadable listing
# exits nonzero and prints nothing.

set -euo pipefail

tag="${1:?usage: release-is-newest.sh TAG}"
stable='^v[0-9]+\.[0-9]+\.[0-9]+$'
if ! [[ "$tag" =~ $stable ]]; then
	echo false
	exit 0
fi
releases="$(gh api --paginate "repos/${GITHUB_REPOSITORY:?}/releases?per_page=100")"
public="$(jq -rs 'if all(.[]; type == "array") and length > 0 then add[] else error("not a release listing") end
	| select(.draft == false and .prerelease == false) | .tag_name' <<<"$releases")"
newest="$(printf '%s\n' "$public" "$tag" | grep -E "$stable" | sort -V | tail -n 1)"
if [ "$newest" = "$tag" ]; then echo true; else echo false; fi
