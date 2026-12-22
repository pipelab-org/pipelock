#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
#
# Bind a draft GitHub Release to the frozen, smoke-tested build.
#
#   scripts/release-bind-draft.sh TAG FROZEN_DIR [ASSET_SNAPSHOT]
#
# Downloads the draft's release.json, release.json.sig, checksums.txt and every
# .tar.gz, .tgz and .zip archive into a fresh directory, verifies the manifest
# signature, tag and commit (the one the tag points at), then requires
# checksums.txt to be the one the signed manifest names, each pipelock and
# pipelock-verifier archive to carry exactly the frozen executable, and no other
# such archive (scripts/frozen_artifact.py bind --exact-inventory). The
# linux/amd64 pipelock archive must also be the exact file that passed the
# receipt check, whose digest the caller gives in RECEIPT_ARCHIVE_SHA256.
#
# With ASSET_SNAPSHOT (the publish step's asset list for the release, read by
# its ID through the REST API), each of those downloaded files must also hash to that snapshot's
# GitHub-computed digest, so the bytes checked here are the assets the step
# compares again after publication. Other draft assets are not downloaded.
#
# release.yaml runs it before promoting images, before updating Homebrew and in
# the step that leaves draft, because draft assets stay mutable until then.

set -euo pipefail

tag="${1:?usage: release-bind-draft.sh TAG FROZEN_DIR}"
frozen="${2:?usage: release-bind-draft.sh TAG FROZEN_DIR}"
snapshot="${3:-}"
if ! [[ "${RECEIPT_ARCHIVE_SHA256:-}" =~ ^[0-9a-f]{64}$ ]]; then
	echo "release-bind-draft: no digest of a receipt-checked archive given in RECEIPT_ARCHIVE_SHA256" >&2
	exit 1
fi
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/release-bind.XXXXXX")"
trap 'rm -rf "$work"' EXIT

gh release download "$tag" \
	--pattern release.json --pattern release.json.sig \
	--pattern '*.tar.gz' --pattern '*.tgz' --pattern '*.zip' --pattern checksums.txt \
	--dir "$work" --clobber
if [ -n "$snapshot" ]; then
	python3 scripts/frozen_artifact.py match-assets "$work" "$snapshot"
fi
go run ./cmd/pipelock-release-manifest --verify --manifest "$work/release.json"
manifest_tag="$(jq -r .tag "$work/release.json")"
if [ "$manifest_tag" != "$tag" ]; then
	echo "release-bind-draft: signed release manifest is for ${manifest_tag}, not ${tag}" >&2
	exit 1
fi
# The signed manifest must name the commit the tag points at: two validly
# signed manifests for one tag can name different commits, and this is the
# copy whose bytes are bound below (and, with ASSET_SNAPSHOT, published).
manifest_commit="$(jq -r .commit "$work/release.json")"
tag_commit="$(git rev-parse --verify "${tag}^{commit}")"
if [ "$manifest_commit" != "$tag_commit" ]; then
	echo "release-bind-draft: signed release manifest names commit ${manifest_commit}, not ${tag}'s ${tag_commit}" >&2
	exit 1
fi
echo "bound signed manifest for ${tag} at ${tag_commit}:"
sha256sum "$work/release.json" "$work/release.json.sig"
checksums_sha256="$(jq -r .checksum_file_sha256 "$work/release.json")"
if ! [[ "$checksums_sha256" =~ ^[0-9a-f]{64}$ ]]; then
	echo "release-bind-draft: signed release manifest names no checksums.txt digest" >&2
	exit 1
fi
python3 scripts/frozen_artifact.py bind "$work" "$frozen" --checksums-sha256 "$checksums_sha256" --exact-inventory
archive="pipelock_$(jq -er .version "$frozen/manifest.json")_linux_amd64.tar.gz"
archive_sha256="$(sha256sum "$work/$archive" | cut -d' ' -f1)"
if [ "$archive_sha256" != "$RECEIPT_ARCHIVE_SHA256" ]; then
	echo "release-bind-draft: ${archive} is ${archive_sha256}, not the archive the receipt check passed (${RECEIPT_ARCHIVE_SHA256})" >&2
	echo "release-bind-draft: if ${tag} is already public, withdraw it with: gh release edit ${tag} --draft" >&2
	exit 1
fi
