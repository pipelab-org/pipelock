#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
#
# Write and sign release.json for a Preview, then prove who trusts it.
#
#   TAG=v1.2.4-preview.N COMMIT=SHA CHECKED_ARCHIVE=SHA256 preview-sign.sh DIST
#
# PUBLISH=true signs with SIGNING_KEY, the Preview key. Anything else makes a key,
# uses it once and forgets it. STABLE_KEYRING is what Stable binaries embed: it must
# not contain the Preview key and must refuse the signature.
# CHECKED_ARCHIVE is the archive the receipt check ran; it must be the one in DIST.

set -euo pipefail

dist="${1:?usage: preview-sign.sh DIST}"
: "${TAG:?}" "${COMMIT:?}" "${CHECKED_ARCHIVE:?}"
fail() { echo "::error::preview-sign: $1" >&2; exit 1; }
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+-preview\.[0-9]{12}$ ]] || fail "not a Preview tag: $TAG"

got="$(sha256sum "$dist/pipelock_${TAG#v}_linux_amd64.tar.gz" | cut -d' ' -f1)"
[ "$got" = "$CHECKED_ARCHIVE" ] || fail "the linux/amd64 archive is not the one the receipt check ran"

tool="$(mktemp -d)"
trap 'rm -rf "$tool"' EXIT
go build -o "$tool/manifest" ./cmd/pipelock-release-manifest
field() { sed -n "s/^$1=//p" <<<"$2"; }

if [ "${PUBLISH:-}" = true ]; then
	[ -n "${SIGNING_KEY:-}" ] && [ -n "${PREVIEW_KEYRING:-}" ] && [ -n "${STABLE_KEYRING:-}" ] || fail "a Preview key, Preview keyring or Stable keyring is not configured"
	[[ "$PREVIEW_KEYRING" =~ ^[0-9a-fA-F]{64}(,[0-9a-fA-F]{64})*$ ]] || fail "the Preview keyring is malformed"
	[[ "$STABLE_KEYRING" =~ ^[0-9a-fA-F]{64}(,[0-9a-fA-F]{64})*$ ]] || fail "the Stable keyring is malformed"
	private="$SIGNING_KEY"
	public="${PREVIEW_KEYRING%%,*}"
	IFS=',' read -r -a stable_keys <<< "$STABLE_KEYRING"
	for key in "${stable_keys[@]}"; do
		[[ ",${PREVIEW_KEYRING,,}," == *",${key,,},"* ]] || fail "the Preview keyring does not also trust the Stable key, so a Preview could never move to Stable"
	done
	# Updaters treat every key after the first as a Stable key.
	IFS=',' read -r -a other_keys <<< "${PREVIEW_KEYRING#*,}"
	for key in "${other_keys[@]}"; do
		[[ ",${STABLE_KEYRING,,}," == *",${key,,},"* ]] || fail "the Preview keyring must be the Preview key and then only Stable keys"
	done
	stable="$STABLE_KEYRING"
else
	pair="$("$tool/manifest" -gen-key 2>/dev/null)"
	private="$(field private_hex "$pair")"
	public="$(field public_hex "$pair")"
	stable="${STABLE_KEYRING:-$(field public_hex "$("$tool/manifest" -gen-key 2>/dev/null)")}"
	[[ "$stable" =~ ^[0-9a-fA-F]{64}(,[0-9a-fA-F]{64})*$ ]] || fail "the Stable keyring is malformed"
	echo "rehearsal: signing with a throwaway key"
fi
[[ "$public" =~ ^[0-9a-fA-F]{64}$ ]] || fail "the Preview public key is malformed"
[[ ",${stable,,}," != *",${public,,},"* ]] || fail "Stable binaries would trust the Preview key"

rm -f "$dist/release.json" "$dist/release.json.sig"
RELEASE_KEYRING_HEX="$public" "$tool/manifest" -dist "$dist" -tag "$TAG" -commit "$COMMIT"
printf '%s\n' "$private" | "$tool/manifest" -sign-only -dist "$dist" -private-key-stdin >/dev/null
unset private SIGNING_KEY pair

"$tool/manifest" -verify -dist "$dist" -keyring-hex "$public" || fail "the Preview key does not verify its own signature"
if [ "${PUBLISH:-}" = true ]; then
	"$tool/manifest" -verify -dist "$dist" -keyring-hex "$PREVIEW_KEYRING" || fail "the Preview keyring does not verify its own signature"
	tar -xzf "$dist/pipelock_${TAG#v}_linux_amd64.tar.gz" -C "$tool" pipelock
	reported="$("$tool/pipelock" version)" || fail "the packaged Preview binary does not run"
	grep -Fq "release verification: available (embedded keyring)" <<<"$reported" || fail "the packaged Preview binary has no valid embedded release keyring"
	LC_ALL=C grep -aEq -- "(^|[^0-9a-fA-F,])${PREVIEW_KEYRING}([^0-9a-fA-F,]|$)" "$tool/pipelock" || fail "the packaged Preview binary does not embed the expected Preview keyring"
fi
if "$tool/manifest" -verify -dist "$dist" -keyring-hex "$stable" >/dev/null 2>&1; then
	fail "the Stable key accepted a Preview"
fi
echo "signed $TAG: the Preview key accepts it and the Stable key refuses it"
