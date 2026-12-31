#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
#
# Check a downloaded or installed Pipelock against its signed release.json, with
# nothing but openssl and jq. The public keys come from this checkout, so check
# out a commit you trust.
#
#   verify-release.sh --tag v3.9.0 --dir DIR --file DIR/pipelock_3.9.0_linux_amd64.tar.gz
#   verify-release.sh --tag v3.9.0 --dir DIR --binary "$(command -v pipelock)"
#   verify-release.sh --tag v3.9.0 --dir DIR --oci ghcr.io/pipelab-org/pipelock@sha256:DIGEST
#
# DIR holds release.json, release.json.sig and, when published, release.json.mldsa
# from that release. --file checks a release file; add checksums.txt to DIR for
# files other than the pipelock archives. --binary checks the executable however it
# was installed: Homebrew, an image or the GitHub Action. --oci checks an image or
# the Helm chart by digest. A release whose release.json doesn't list executables
# or registry artifacts can't be checked that way, and the script says so.
#
# Exit 0: verified, and the last line of output names the signatures checked.
# Exit 1: something doesn't match. Don't use the file.
# Exit 3: a check that is needed can't be made, because of this machine or because
#         the release doesn't list that kind of file. If the last line of output
#         says "partly verified", everything but the ML-DSA-87 signature passed.
#         Otherwise nothing is proven.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
keys="$root/scripts/public-keys.json"
mldsa_keys="$root/internal/release/mldsa_keys.txt"
revoked="$root/cmd/pipelock-release-manifest/revoked_keys.txt"
openssl="${OPENSSL:-openssl}"
tag="" dir="" file="" binary="" oci=""
while [ $# -gt 0 ]; do
	case "$1" in
		--tag) tag="${2:-}"; shift 2 ;;
		--dir) dir="${2:-}"; shift 2 ;;
		--file) file="${2:-}"; shift 2 ;;
		--oci) oci="${2:-}"; shift 2 ;;
		--binary) binary="${2:-}"; shift 2 ;;
		*) echo "verify-release: unknown argument $1" >&2; exit 1 ;;
	esac
done
fail() { echo "verify-release: $1" >&2; exit 1; }
cannot() { echo "verify-release: $1" >&2; exit 3; }
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "--tag must be a Stable release tag such as v3.9.0"
[ -d "$dir" ] || fail "--dir must hold release.json and its signatures"
[ -n "$file$binary$oci" ] || fail "nothing to check: pass --file, --binary or --oci"
[ -r "$keys" ] || fail "scripts/public-keys.json is missing or unreadable"
[ -r "$mldsa_keys" ] || fail "internal/release/mldsa_keys.txt is missing or unreadable"
[ -r "$revoked" ] || fail "cmd/pipelock-release-manifest/revoked_keys.txt is missing or unreadable"

manifest="$dir/release.json"
[ -s "$manifest" ] && [ -s "$dir/release.json.sig" ] || fail "release.json or release.json.sig is missing for $tag"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Bash and some awks drop zero bytes, so they would hide a damaged signature file.
plain_text() {
	local bad
	bad="$(LC_ALL=C tr -d '\011-\015\040-\176' < "$1" | wc -c)" || return 1
	[ "$bad" -eq 0 ]
}
# listed_lines FILE prints a key list without comments and blank lines.
listed_lines() {
	sed 's/#.*//' "$1" > "$work/listed" || return 1
	plain_text "$work/listed" || return 1
	awk '{ sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, ""); if (length($0) > 0) print }' "$work/listed"
}
# Damage that can be seen without jq or openssl is an error. Exit 3 means this
# machine cannot check, and the GitHub Action treats that as a warning.
listed="$(listed_lines "$mldsa_keys")" || fail "internal/release/mldsa_keys.txt is damaged"
[ -z "$listed" ] || [ -s "$dir/release.json.mldsa" ] || fail "release.json.mldsa is missing, and this checkout requires it"
stable=""
mldsa_clean=""
if [ -n "$listed" ]; then
	previews=0
	seen_keys=""
	while IFS= read -r entry; do
		read -r chan key extra <<<"$entry"
		[ -n "$key" ] && [ -z "$extra" ] || fail "internal/release/mldsa_keys.txt has a malformed line"
		case "$chan" in
			stable) ;;
			preview) previews=$((previews + 1)) ;;
			*) fail "internal/release/mldsa_keys.txt has an unknown channel $chan" ;;
		esac
		key="$(printf '%s' "$key" | tr 'A-Z' 'a-z')"
		# macOS allows at most 255 repeats in a regular expression.
		[[ "${#key}" -eq 5184 && "$key" =~ ^[0-9a-f]+$ ]] || fail "internal/release/mldsa_keys.txt has a malformed key"
		! grep -Fxq -- "$key" <<<"$seen_keys" || fail "internal/release/mldsa_keys.txt lists a repeated key"
		seen_keys+="$key"$'\n'
		[ "$chan" != "stable" ] || stable+="$key"$'\n'
	done <<<"$listed"
	stable="${stable%$'\n'}"
	[ -n "$stable" ] || fail "internal/release/mldsa_keys.txt lists no usable Stable key"
	[ "$previews" -eq 1 ] || fail "internal/release/mldsa_keys.txt must list exactly one Preview key"
	plain_text "$dir/release.json.mldsa" || fail "release.json.mldsa is malformed"
	mldsa_size="$(wc -c < "$dir/release.json.mldsa" | tr -d '[:space:]')"
	[ "$mldsa_size" -le 32768 ] || fail "release.json.mldsa exceeds 32768 bytes"
	# Shape is checked before any tool lookup. A malformed file must not be
	# reported as a missing checker.
	mldsa_clean="$work/mldsa.lines"
	awk '
		{ sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, ""); lines[NR] = $0 }
		END {
			start = 1; while (start <= NR && lines[start] == "") start++
			end = NR; while (end >= start && lines[end] == "") end--
			for (i = start; i <= end; i++) print lines[i]
		}' "$dir/release.json.mldsa" > "$mldsa_clean"
	[ -s "$mldsa_clean" ] || fail "release.json.mldsa is empty"
	line_count="$(wc -l < "$mldsa_clean" | tr -d '[:space:]')"
	[ "$line_count" -le 4 ] || fail "release.json.mldsa has more than 4 signatures"
	seen_ids=""
	while IFS= read -r sigline; do
		[[ "$sigline" =~ ^([a-z0-9][a-z0-9-]{0,31}:[0-9a-f]{64}):([A-Za-z0-9+/]+=*)$ ]] || fail "release.json.mldsa has a malformed signature line"
		sig_id="${BASH_REMATCH[1]}"
		sig_b64="${BASH_REMATCH[2]}"
		! grep -Fxq -- "$sig_id" <<<"$seen_ids" || fail "release.json.mldsa has two signatures from $sig_id"
		seen_ids+="$sig_id"$'\n'
		# 4627 decoded bytes encode to 6172 characters. A shorter line is damage.
		case "$sig_id" in
			ml-dsa-87:*) [ "${#sig_b64}" -eq 6172 ] || fail "release.json.mldsa has wrong signature length for $sig_id" ;;
		esac
	done < "$mldsa_clean"
fi
revoked_ids=""
revoked_lines="$(listed_lines "$revoked")" || fail "cmd/pipelock-release-manifest/revoked_keys.txt is damaged"
if [ -n "$revoked_lines" ]; then
	# Same ceiling as internal/release maxRevokedKeys. A longer list is damage,
	# not a list this checkout can apply.
	revoked_count=0
	while IFS= read -r rid; do
		[[ "$rid" =~ ^[a-z0-9][a-z0-9-]{0,31}:[0-9a-f]{64}$ ]] || fail "cmd/pipelock-release-manifest/revoked_keys.txt has a malformed key ID"
		! grep -Fxq -- "$rid" <<<"$revoked_ids" || fail "cmd/pipelock-release-manifest/revoked_keys.txt lists a repeated key ID"
		revoked_count=$((revoked_count + 1))
		[ "$revoked_count" -le 256 ] || fail "cmd/pipelock-release-manifest/revoked_keys.txt lists more than 256 key IDs"
		revoked_ids+="$rid"$'\n'
	done <<<"$revoked_lines"
fi
plain_text "$dir/release.json.sig" || fail "release.json.sig is malformed"
# Ignore only surrounding whitespace, as strings.TrimSpace does. Deleting
# whitespace inside the hex would verify a file encoding/hex refuses.
sig="$(awk '
	{ rec = rec $0 "\n" }
	END {
		sub(/^[[:space:]]+/, "", rec)
		sub(/[[:space:]]+$/, "", rec)
		printf "%s", rec
	}' "$dir/release.json.sig")"
[[ "$sig" =~ ^ed25519:[0-9a-fA-F]{128}$ ]] || fail "release.json.sig is malformed"
command -v jq >/dev/null || cannot "jq is not installed"
command -v "$openssl" >/dev/null || cannot "openssl is not installed"

sha256() { "$openssl" dgst -sha256 -r "$1" | cut -d' ' -f1; }
unhex() { # portable hex to bytes, without xxd
	local hex="$1" out=""
	while [ -n "$hex" ]; do
		out+="\\x${hex:0:2}"
		hex="${hex:2}"
	done
	printf '%b' "$out"
}
is_revoked() {
	[ -n "$revoked_ids" ] && grep -Fxq -- "$1" <<<"$revoked_ids" && return 0
	jq -e --arg id "$1" '(.revoked_keys // []) | index($id) != null' "$manifest" >/dev/null 2>&1
}
# pem PREFIX_HEX KEY_HEX OUT
pem() {
	{
		echo "-----BEGIN PUBLIC KEY-----"
		unhex "$1$2" | "$openssl" base64
		echo "-----END PUBLIC KEY-----"
	} > "$3"
}

# --- Ed25519, the signature every release has ---
# jq streams concatenated JSON values and -e reports only the last one, so a
# trailing object could hide a revoked_keys or type error in the first.
jq -se 'length == 1 and (.[0] | type) == "object"' "$manifest" >/dev/null 2>&1 || fail "release.json is not a single JSON object"
signer="$(jq -er '.signer_key_id | ascii_downcase' "$manifest" 2>/dev/null)" || fail "release.json names no signer"
jq -e '(.signer_key_id | ascii_downcase | test("\\A[0-9a-f]{64}\\z"))' "$manifest" >/dev/null 2>&1 || fail "release.json names a malformed signer"
jq -se --arg k "$signer" 'length == 1 and (.[0] | type) == "object" and (.[0].release | type) == "array" and (.[0].release | index($k) != null)' "$keys" >/dev/null 2>&1 ||
	fail "release.json was signed by a key this checkout doesn't trust. Update the checkout if the release key has changed"
# Missing and JSON null mean there is nothing to apply. Do not use // here:
# jq treats false as empty, so a damaged list would verify as "not withdrawn".
# The ID rule is pqsig.ValidKeyID; 256 is internal/release maxRevokedKeys.
# \z, because jq lets $ match before a trailing newline.
jq -e 'if .revoked_keys == null then true else
	(.revoked_keys | type) == "array" and
	(.revoked_keys | length) <= 256 and
	(.revoked_keys | all(.[]; type == "string" and test("\\A[a-z0-9][a-z0-9-]{0,31}:[0-9a-f]{64}\\z"))) and
	(.revoked_keys | length) == (.revoked_keys | unique | length)
end' "$manifest" >/dev/null 2>&1 ||
	fail "release.json has a malformed revoked_keys list"
unhex "$signer" > "$work/raw"
! is_revoked "ed25519:$(sha256 "$work/raw")" || fail "the Ed25519 release key was withdrawn"
unhex "${sig#ed25519:}" > "$work/sig"
{ printf 'Pipelock release manifest signature v1\n'; cat "$manifest"; } > "$work/message"
pem 302a300506032b6570032100 "$signer" "$work/ed25519.pem"
"$openssl" pkey -pubin -in "$work/ed25519.pem" -noout 2>/dev/null || cannot "this openssl can't use Ed25519 keys; install OpenSSL 3"
"$openssl" pkeyutl -verify -pubin -inkey "$work/ed25519.pem" -rawin -in "$work/message" -sigfile "$work/sig" >"$work/out" 2>&1 || {
	grep -qi 'signature verif.*fail' "$work/out" || cannot "this openssl can't check an Ed25519 signature; install OpenSSL 3"
	fail "the Ed25519 release signature is wrong"
}
# jq hides a repeated field or a byte order mark, and the updater refuses both.
# Printing the file again shows whether jq read all of it. The updater also
# refuses a known field in other capitals, so every name must be plain lowercase.
tr -d '[:space:]' < "$manifest" > "$work/read"
jq . "$manifest" | tr -d '[:space:]' > "$work/reprinted"
cmp -s "$work/read" "$work/reprinted" &&
	jq -e '[.. | objects | keys[]] | all(test("\\A[a-z0-9_]+\\z"))' "$manifest" >/dev/null ||
	fail "release.json isn't written the way the release tool writes it"
proof="ed25519"
unchecked=false

# --- ML-DSA-87, required once this checkout lists keys ---
# Line shape was checked above. Base64 still needs openssl, and a malformed
# file must not be reported as an old OpenSSL.
if [ -n "$listed" ]; then
	seen_ids=""
	while IFS= read -r sigline; do
		[[ "$sigline" =~ ^([a-z0-9][a-z0-9-]{0,31}:[0-9a-f]{64}):([A-Za-z0-9+/]+=*)$ ]] || fail "release.json.mldsa has a malformed signature line"
		sig_id="${BASH_REMATCH[1]}"
		sig_b64="${BASH_REMATCH[2]}"
		! grep -Fxq -- "$sig_id" <<<"$seen_ids" || fail "release.json.mldsa has two signatures from $sig_id"
		seen_ids+="$sig_id"$'\n'
		printf '%s' "$sig_b64" | "$openssl" base64 -d -A > "$work/sig" 2>/dev/null || fail "release.json.mldsa has malformed base64 for $sig_id"
		# OpenSSL ignores leftover bits in the last character. The updater doesn't.
		[ "$("$openssl" base64 -A -in "$work/sig")" = "$sig_b64" ] || fail "release.json.mldsa has malformed base64 for $sig_id"
		sig_len="$(wc -c < "$work/sig" | tr -d '[:space:]')"
		[ "$sig_len" -gt 0 ] || fail "release.json.mldsa has an empty signature for $sig_id"
		case "$sig_id" in
			ml-dsa-87:*) [ "$sig_len" -eq 4627 ] || fail "release.json.mldsa has wrong signature length for $sig_id" ;;
		esac
	done < "$mldsa_clean"
	# Remember a missing capability and go on. The file still has to match the
	# manifest, or a replaced file would look like an old openssl.
	algorithms="$("$openssl" list -signature-algorithms 2>/dev/null || true)"
	grep -qi 'ml-dsa-87' <<<"$algorithms" || unchecked=true
	matched=false
	while IFS= read -r key; do
		unhex "$key" > "$work/raw"
		id="ml-dsa-87:$(sha256 "$work/raw")"
		line="$(awk -v p="$id:" 'index($0, p) == 1 { print }' "$mldsa_clean")"
		[ -n "$line" ] || continue
		! is_revoked "$id" || continue
		matched=true
		[ "$unchecked" = false ] || continue
		printf '%s' "${line#"$id:"}" | "$openssl" base64 -d -A > "$work/sig"
		pem 30820a32300b060960864801650304031303820a2100 "$key" "$work/mldsa.pem"
		"$openssl" pkeyutl -verify -pubin -inkey "$work/mldsa.pem" -rawin -in "$manifest" -sigfile "$work/sig" \
			-pkeyopt context-string:"pipelock release manifest v1" >/dev/null 2>&1 || fail "the ML-DSA-87 release signature is wrong"
	done <<<"$stable"
	[ "$matched" = true ] || fail "release.json.mldsa has no signature from a key this checkout trusts"
	[ "$unchecked" = true ] || proof="ed25519 and ml-dsa-87"
fi

# --- What the signatures cover ---
# Missing and JSON null mean there is no oci list. Do not use // here:
# jq treats false as empty, so oci:false would verify as "no registry artifacts".
jq -e '(.assets | type) == "array" and all(.assets[]; type == "object") and ((.oci == null) or ((.oci | type) == "array" and all(.oci[]; type == "object")))' "$manifest" >/dev/null 2>&1 ||
	fail "release.json has a malformed assets or oci list"
jq -e --arg t "$tag" '.tag == $t' "$manifest" >/dev/null 2>&1 || fail "release.json is for $(jq -r .tag "$manifest"), not $tag"
if [ -n "$file" ]; then
	name="$(basename "$file")"
	want="$(jq -r --arg n "$name" '[.assets[] | select(.name == $n)] | if length == 1 then (.[0].sha256 | if type == "string" and test("\\A[0-9a-f]{64}\\z") then . else "invalid" end) else "" end' "$manifest")"
	if [ -z "$want" ]; then
		[ -s "$dir/checksums.txt" ] || fail "$name isn't in release.json; add the release's checksums.txt to $dir"
		jq -e --arg h "$(sha256 "$dir/checksums.txt")" '.checksum_file_sha256 == $h' "$manifest" >/dev/null 2>&1 || fail "checksums.txt isn't the one release.json names"
		want="$(awk -v n="$name" '$2 == n { print $1 }' "$dir/checksums.txt")"
	fi
	[[ "$want" =~ ^[0-9a-f]{64}$ ]] || fail "$name isn't part of $tag"
	[ "$(sha256 "$file")" = "$want" ] || fail "$name isn't the file that was released"
fi
if [ -n "$binary" ]; then
	jq -e '[.assets[] | select(.binary_sha256)] | length > 0' "$manifest" >/dev/null ||
		cannot "$tag doesn't list executables in release.json; check its archive with --file"
	got="$(sha256 "$binary")"
	jq -e --arg h "$got" 'any(.assets[]; .binary_sha256 == $h)' "$manifest" >/dev/null || fail "$binary isn't an executable from $tag"
fi
if [ -n "$oci" ]; then
	jq -e '.oci | length > 0' "$manifest" >/dev/null 2>&1 || cannot "$tag doesn't list registry artifacts in release.json, so an image or chart can't be checked against it"
	jq -e --arg n "${oci%@*}" --arg d "${oci##*@}" 'any(.oci[]; .name == $n and .digest == $d)' "$manifest" >/dev/null ||
		fail "$oci isn't an artifact of $tag"
fi
if [ "$unchecked" = true ]; then
	echo "partly verified: $tag, signatures: $proof"
	cannot "this openssl can't check the ML-DSA-87 signature; install OpenSSL 3.5 or later"
fi
echo "verified: $tag, signatures: $proof"
