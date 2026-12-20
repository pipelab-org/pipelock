#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
#
# Bind a draft GitHub Release to the frozen, smoke-tested build.
#
#   scripts/release-bind-draft.sh TAG FROZEN_DIR
#
# Downloads the draft's signed release.json and signature, every archive and
# checksums.txt into a fresh directory, verifies the manifest signature and tag,
# then requires checksums.txt to be the one the signed manifest names and every
# archive to carry exactly the frozen executable (scripts/frozen_artifact.py
# bind). release.yaml runs it before the first consumer write and again in the
# step that leaves draft, because draft assets stay mutable until then.

set -euo pipefail

tag="${1:?usage: release-bind-draft.sh TAG FROZEN_DIR}"
frozen="${2:?usage: release-bind-draft.sh TAG FROZEN_DIR}"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/release-bind.XXXXXX")"
trap 'rm -rf "$work"' EXIT

gh release download "$tag" \
	--pattern release.json --pattern release.json.sig \
	--pattern '*.tar.gz' --pattern '*.tgz' --pattern '*.zip' --pattern checksums.txt \
	--dir "$work" --clobber
go run ./cmd/pipelock-release-manifest --verify --manifest "$work/release.json"
manifest_tag="$(jq -r .tag "$work/release.json")"
if [ "$manifest_tag" != "$tag" ]; then
	echo "release-bind-draft: signed release manifest is for ${manifest_tag}, not ${tag}" >&2
	exit 1
fi
checksums_sha256="$(jq -r .checksum_file_sha256 "$work/release.json")"
if ! [[ "$checksums_sha256" =~ ^[0-9a-f]{64}$ ]]; then
	echo "release-bind-draft: signed release manifest names no checksums.txt digest" >&2
	exit 1
fi
python3 scripts/frozen_artifact.py bind "$work" "$frozen" --checksums-sha256 "$checksums_sha256" --exact-inventory
