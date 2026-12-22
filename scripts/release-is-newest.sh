#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
#
# Print true when TAG is a stable version and no newer stable version is public,
# otherwise false. With --same-major, only versions of TAG's major line count.
#
#   scripts/release-is-newest.sh TAG [--same-major]
#
# release.yaml asks this before it moves a pointer customers follow: GitHub's
# latest release (self-update), the Homebrew formula, container :latest and, for
# one major line, the floating tag the GitHub Action is used by.
# Public releases decide, not tags: a newer tag whose release never went public
# must not keep an urgent patch from customers. A failed or unreadable listing
# exits nonzero and prints nothing.

set -euo pipefail

tag="${1:?usage: release-is-newest.sh TAG [--same-major]}"
stable='^v[0-9]+\.[0-9]+\.[0-9]+$'
if ! [[ "$tag" =~ $stable ]]; then
	echo false
	exit 0
fi
case "${2:-}" in
"") line="$stable" ;;
--same-major) line="^${tag%%.*}\.[0-9]+\.[0-9]+$" ;;
*)
	echo "release-is-newest: unknown option $2" >&2
	exit 2
	;;
esac
releases="$(gh api --paginate "repos/${GITHUB_REPOSITORY:?}/releases?per_page=100")"
public="$(jq -rs 'if all(.[]; type == "array") and length > 0 then add[] else error("not a release listing") end
	| if [.draft, .prerelease] | all(type == "boolean") then . else error("a release without its draft or prerelease state") end
	| select(.draft == false and .prerelease == false) | .tag_name
	| if type == "string" and . != "" then . else error("a public release without a tag") end' <<<"$releases")"
newest="$(printf '%s\n' "$public" "$tag" | grep -E "$line" | sort -V | tail -n 1)"
if [ "$newest" = "$tag" ]; then echo true; else echo false; fi
