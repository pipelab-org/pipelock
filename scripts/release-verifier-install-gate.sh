#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

# Install every customer-facing verifier into an empty directory, then require
# each one to accept a receipt emitted by this candidate and reject a changed
# copy. This is intentionally separate from source-tree conformance: a green
# local build does not prove that the package a customer receives works.

# Exit codes: 0 verified; 2 contradiction or unclassified failure (do not retry);
# 3 proven registry transport outage (retry later); 64 invalid invocation.
set -euo pipefail
# Embedded tools can use their own failure codes. Normalize every unclassified
# failure, including malformed registry JSON, to the non-retryable class.
failure_code=2
scratch_dir=""
finish() {
	local status=$?
	if [[ -n "$scratch_dir" ]]; then
		# Go module caches can contain read-only files.
		chmod -R u+w "$scratch_dir" 2>/dev/null || true
		rm -rf "$scratch_dir" || true
	fi
	if ((status == 0)); then
		exit 0
	fi
	case "$failure_code" in
		3|64) exit "$failure_code" ;;
		*) exit 2 ;;
	esac
}
trap finish EXIT

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INVENTORY="$ROOT_DIR/release/verifier-installers.json"
# shellcheck source=scripts/release-verifier-install-gate-lib.sh
source "$ROOT_DIR/scripts/release-verifier-install-gate-lib.sh"
CI_RETRY="$ROOT_DIR/scripts/ci-retry.sh"

usage() {
	cat <<'EOF'
Usage: scripts/release-verifier-install-gate.sh --tag vX.Y.Z [--inventory-only | --preflight-only]
       scripts/release-verifier-install-gate.sh --source-drift-only --base <git-rev>

Builds a signed receipt with the checked-out candidate, installs each public
verifier into an empty directory, and proves every verifier accepts the
candidate receipt while rejecting its tampered copy.

--preflight-only runs all offline release-readiness checks on the verifier
inventory, local verifier tag provenance, post-tag source drift, and pinned
digest formats without contacting package registries or installing packages.

--source-drift-only does not talk to a package registry and does not need the
verifier tag. It fails when committed verifier package source differs from
--base unless both package versions advanced together and the inventory is
marked pending publication.

Exit codes: 0 verified; 2 contradiction or unclassified failure (non-retryable);
3 proven registry transport outage (retry later); 64 invalid invocation.
Every nonzero code blocks release publication.
EOF
}

tag=""
inventory_only=0
preflight_only=0
source_drift_only=0
base_rev=""
while (($#)); do
	case "$1" in
		--tag)
			(($# >= 2)) || { usage >&2; failure_code=64; exit 64; }
			tag="$2"
			shift 2
			;;
		--inventory-only)
			inventory_only=1
			shift
			;;
		--preflight-only)
			preflight_only=1
			shift
			;;
		--source-drift-only)
			source_drift_only=1
			shift
			;;
		--base)
			(($# >= 2)) || { usage >&2; failure_code=64; exit 64; }
			base_rev="$2"
			shift 2
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			printf 'release verifier install gate: unknown argument: %s\n' "$1" >&2
			usage >&2
			failure_code=64; exit 64
			;;
	esac
done

if ((source_drift_only + inventory_only + preflight_only > 1)); then
	printf 'release verifier install gate: --source-drift-only, --inventory-only, and --preflight-only are mutually exclusive\n' >&2
	failure_code=64; exit 64
fi
if ((source_drift_only)) && [[ -z "$base_rev" ]]; then
	printf 'release verifier install gate: --source-drift-only requires --base\n' >&2
	failure_code=64; exit 64
fi
if ((source_drift_only == 0)) && [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$ ]]; then
	printf 'release verifier install gate: --tag must be a release tag such as v3.4.0\n' >&2
	failure_code=64; exit 64
fi
if [[ ! -f "$INVENTORY" ]]; then
	printf 'release verifier install gate: inventory is missing: %s\n' "$INVENTORY" >&2
	exit 2
fi

require_command() {
	if ! command -v "$1" >/dev/null 2>&1; then
		printf 'release verifier install gate: required command is unavailable: %s\n' "$1" >&2
		exit 127
	fi
}

require_command python3

inventory_rows() {
	python3 - "$INVENTORY" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    inventory = json.load(fh)

if inventory.get("schema_version") != 1:
    raise SystemExit("unsupported verifier installer inventory schema")
if not isinstance(inventory.get("release_blocked"), bool):
    raise SystemExit("verifier installer inventory must declare release_blocked")

required_languages = {"Go", "TypeScript", "Rust", "Python"}
expected = {
    "Go": {
        "package": "pipelock-verifier",
        "install_source": "candidate source build",
        "repository": "pipelab-org/pipelock",
        "workflow": ".github/workflows/release.yaml",
        "environment": "tagged product release",
    },
    "TypeScript": {
        "package": "@pipelock/verifier-ts",
        "install_source": "npm",
        "repository": "pipelab-org/pipelock",
        "workflow": ".github/workflows/publish-verifiers.yaml",
        "environment": "verifier-release",
    },
    "Rust": {
        "package": "pipelock-verifier-rs",
        "install_source": "crates.io",
        "repository": "pipelab-org/pipelock",
        "workflow": ".github/workflows/publish-verifiers.yaml",
        "environment": "verifier-release",
    },
    "Python": {
        "package": "pipelock-verify",
        "install_source": "PyPI",
        "repository": "pipelab-org/pipelock-verify-python",
        "workflow": ".github/workflows/release.yml",
        "environment": "pypi",
    },
}
# Published verifier tags before the repository transfer retain their original
# publisher identity. Each exception binds a version, its tag and peeled commit;
# it does not authorize the old owner to publish another release.
historical_sources = {
    "0.2.0": "aec4376ecef307496fafcdf2a59cd628c089d61f",
    "0.3.0": "a2bc6cb18d728841b0edd7f714aca67d234f2e52",
    "0.3.1": "d794fb901796702dea0e7a4a62b36756f52efbc0",
    "0.4.0": "6f3105b994249853908ec896bfb8513e9ca940c2",
    "0.4.1": "21643163a71c6e43d8b914528dcf45e69b1ffb9e",
    "0.6.5": "05179c855c4be2e9f06c305041a2be6b79626afa"
}

def verifier_repository(entry):
    version = entry["version"]
    publisher = entry["publisher"]
    if publisher["source_ref"] != f"verifier-v{version}":
        raise SystemExit("verifier source ref does not match inventory version")
    if version in historical_sources:
        if publisher["source_commit"] != historical_sources[version]:
            raise SystemExit("historical verifier source commit mismatch")
        return "luckyPipewrench/pipelock"
    parts = version.split(".")
    if len(parts) != 3 or any(not part.isascii() or not part.isdecimal() for part in parts):
        raise SystemExit("unsupported verifier publication version")
    if tuple(map(int, parts)) <= (0, 6, 5):
        raise SystemExit("unrecognized historical verifier publication version")
    return "pipelab-org/pipelock"

# Published Python verifier releases before the repository transfer retain their
# original publisher identity. Each exception binds the version, tag, peeled
# commit, and wheel digest; it does not authorize the old owner to publish
# another release.
historical_python_sources = {
    "0.4.1": (
        "9afc5fb74e46f2a4762f592614f5672bb7f3f204",
        "sha256:e00bc0b74a0eb9f4edcd10846e1d56ebb9c95d7ff6218f3012afc2465dfd0707",
    ),
}

def python_verifier_repository(entry):
    version = entry["version"]
    publisher = entry["publisher"]
    if publisher["source_ref"] != f"v{version}":
        raise SystemExit("Python verifier source ref does not match inventory version")
    if version in historical_python_sources:
        expected_commit, expected_digest = historical_python_sources[version]
        if publisher["source_commit"] != expected_commit:
            raise SystemExit("historical Python verifier source commit mismatch")
        if entry["artifact_digest"] != expected_digest:
            raise SystemExit("historical Python verifier artifact digest mismatch")
        return "luckyPipewrench/pipelock-verify-python"
    parts = version.split(".")
    if len(parts) != 3 or any(
        not part.isascii() or not part.isdecimal() or (len(part) > 1 and part.startswith("0"))
        for part in parts
    ):
        raise SystemExit("unsupported Python verifier publication version")
    if tuple(map(int, parts)) <= (0, 4, 1):
        raise SystemExit("unrecognized historical Python verifier publication version")
    return "pipelab-org/pipelock-verify-python"

seen = set()
for entry in inventory.get("verifiers", []):
    publisher = entry.get("publisher", {})
    language = entry.get("language", "")
    required = ("package", "version", "install_source", "artifact_digest")
    if language not in required_languages or any(not entry.get(key) for key in required):
        raise SystemExit(f"invalid verifier inventory entry: {entry!r}")
    if language in seen or any(
        not publisher.get(key)
        for key in ("repository", "workflow", "environment", "source_ref", "source_commit")
    ):
        raise SystemExit(f"incomplete or duplicate verifier inventory entry: {entry!r}")
    contract = dict(expected[language])
    if language in {"TypeScript", "Rust"}:
        contract["repository"] = verifier_repository(entry)
    elif language == "Python":
        contract["repository"] = python_verifier_repository(entry)
    actual = {
        "package": entry["package"],
        "install_source": entry["install_source"],
        "repository": publisher["repository"],
        "workflow": publisher["workflow"],
        "environment": publisher["environment"],
    }
    if actual != contract:
        raise SystemExit(f"unexpected {language} verifier publication contract: {actual!r}")
    seen.add(language)
    print("\t".join((
        language,
        entry["package"],
        entry["version"],
        entry["install_source"],
        entry["artifact_digest"],
        publisher["repository"],
        publisher["workflow"],
        publisher["environment"],
        publisher["source_ref"],
        publisher["source_commit"],
    )))

if seen != required_languages:
    missing = ", ".join(sorted(required_languages - seen))
    raise SystemExit(f"verifier inventory missing: {missing}")
PY
}

if ! inventory_output="$(inventory_rows)"; then
	printf 'release verifier install gate: verifier inventory validation failed\n' >&2
	exit 2
fi
rows=()
while IFS= read -r row; do
	rows+=("$row")
done <<<"$inventory_output"
if ((${#rows[@]} != 4)); then
	printf 'release verifier install gate: expected four verifier inventory entries\n' >&2
	exit 2
fi

if [[ -n "$tag" ]]; then
	printf 'Customer-installable verifier inventory for %s:\n' "$tag"
else
	printf 'Customer-installable verifier inventory:\n'
fi
printf '%-11s %-28s %-16s %-24s %-46s %s\n' LANGUAGE PACKAGE VERSION ARTIFACT_DIGEST INSTALL_SOURCE TRUSTED_PUBLISHER
for row in "${rows[@]}"; do
	IFS=$'\t' read -r language package version install_source artifact_digest repository workflow environment source_ref source_commit <<<"$row"
	if [[ "$language" == "Go" ]]; then
		version="$tag"
		source_ref="$tag"
		source_commit="$(git -C "$ROOT_DIR" rev-parse HEAD)"
	fi
	printf '%-11s %-28s %-16s %-24s %-46s %s via %s (%s)\n' \
		"$language" "$package" "$version" "$artifact_digest" "$install_source" "$repository" "$workflow" "$environment; $source_ref@$source_commit"
done

inventory_field() {
	local wanted_language="$1"
	local wanted_field="$2"
	local row
	for row in "${rows[@]}"; do
		local row_language package version install_source artifact_digest repository workflow environment source_ref source_commit
		IFS=$'\t' read -r row_language package version install_source artifact_digest repository workflow environment source_ref source_commit <<<"$row"
		if [[ "$row_language" != "$wanted_language" ]]; then
			continue
		fi
		case "$wanted_field" in
			version) printf '%s\n' "$version" ;;
			artifact_digest) printf '%s\n' "$artifact_digest" ;;
			repository) printf '%s\n' "$repository" ;;
			source_ref) printf '%s\n' "$source_ref" ;;
			source_commit) printf '%s\n' "$source_commit" ;;
			*) return 2 ;;
		esac
		return 0
	done
	return 1
}

ts_version="$(inventory_field TypeScript version)"
rust_version="$(inventory_field Rust version)"
ts_repository="$(inventory_field TypeScript repository)"
rust_repository="$(inventory_field Rust repository)"
ts_ref="$(inventory_field TypeScript source_ref)"
rust_ref="$(inventory_field Rust source_ref)"
ts_source_commit="$(inventory_field TypeScript source_commit)"
rust_source_commit="$(inventory_field Rust source_commit)"
ts_artifact_digest="$(inventory_field TypeScript artifact_digest)"
rust_artifact_digest="$(inventory_field Rust artifact_digest)"
python_version="$(inventory_field Python version)"
python_artifact_digest="$(inventory_field Python artifact_digest)"
python_repository="$(inventory_field Python repository)"
python_ref="$(inventory_field Python source_ref)"
python_source_commit="$(inventory_field Python source_commit)"

tree_ts_version="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "$ROOT_DIR/sdk/verifiers/ts/package.json")"
tree_ts_lock_version="$(python3 -c 'import json, sys; lock=json.load(open(sys.argv[1], encoding="utf-8")); print(lock["version"]); lock["packages"][""]["version"] == lock["version"] or sys.exit("package-lock root version mismatch")' "$ROOT_DIR/sdk/verifiers/ts/package-lock.json")"
tree_rust_version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT_DIR/sdk/verifiers/rust/Cargo.toml" | head -n 1)"
tree_rust_lock_version="$(awk '
	$0 == "name = \"pipelock-verifier-rs\"" { found = 1; next }
	found && /^version = / { gsub(/version = |"/, ""); print; exit }
' "$ROOT_DIR/sdk/verifiers/rust/Cargo.lock")"
if [[ "$tree_ts_version" != "$ts_version" || "$tree_ts_lock_version" != "$ts_version" \
	|| "$tree_rust_version" != "$rust_version" || "$tree_rust_lock_version" != "$rust_version" ]]; then
	printf 'release verifier install gate: source manifests declare TS %s/%s and Rust %s/%s, inventory requires %s/%s\n' \
		"$tree_ts_version" "$tree_ts_lock_version" "$tree_rust_version" "$tree_rust_lock_version" "$ts_version" "$rust_version" >&2
	exit 2
fi

# Files whose bytes can change what a published verifier package does. The
# tag-time comparison below uses this same list.
verifier_source_paths=(
	sdk/verifiers/ts/src
	sdk/verifiers/ts/scripts
	sdk/verifiers/ts/package.json
	sdk/verifiers/ts/package-lock.json
	sdk/verifiers/ts/tsconfig.json
	sdk/verifiers/rust/src
	sdk/verifiers/rust/build.rs
	sdk/verifiers/rust/Cargo.toml
	sdk/verifiers/rust/Cargo.lock
)

check_source_drift_against_base() {
	require_command git
	local resolved base_ts base_rust release_blocked
	if ! resolved="$(git -C "$ROOT_DIR" rev-parse --verify "${base_rev}^{commit}" 2>/dev/null)"; then
		printf 'release verifier install gate: --base does not resolve to a commit: %s\n' "$base_rev" >&2
		exit 2
	fi
	if git -C "$ROOT_DIR" diff --quiet "$resolved" HEAD -- "${verifier_source_paths[@]}"; then
		return 0
	fi
	if ! base_ts="$(git -C "$ROOT_DIR" show "$resolved:sdk/verifiers/ts/package.json" | python3 -c 'import json, sys; print(json.load(sys.stdin)["version"])')"; then
		printf 'release verifier install gate: could not read the TypeScript package version at %s\n' "$resolved" >&2
		exit 2
	fi
	if ! base_rust="$(git -C "$ROOT_DIR" show "$resolved:sdk/verifiers/rust/Cargo.toml" | sed -n 's/^version = "\([^"]*\)"/\1/p')"; then
		printf 'release verifier install gate: could not read the Rust package version at %s\n' "$resolved" >&2
		exit 2
	fi
	base_rust="${base_rust%%$'\n'*}"
	if [[ -z "$base_ts" || -z "$base_rust" ]]; then
		printf 'release verifier install gate: %s is missing a TypeScript or Rust package version\n' "$resolved" >&2
		exit 2
	fi
	if [[ "$tree_ts_version" != "$tree_rust_version" ]] || ! python3 - "$base_ts" "$tree_ts_version" "$base_rust" "$tree_rust_version" <<'PY'
import sys

def parse(version):
    parts = version.split(".")
    if len(parts) != 3 or any(not part.isdigit() for part in parts):
        raise SystemExit(2)
    return tuple(int(part) for part in parts)

base_ts, tree_ts, base_rust, tree_rust = sys.argv[1:5]
if not (parse(tree_ts) > parse(base_ts) and parse(tree_rust) > parse(base_rust)):
    raise SystemExit(1)
PY
	then
		printf 'release verifier install gate: verifier source changed relative to %s without one new shared package version (TypeScript %s -> %s, Rust %s -> %s)\n' \
			"${resolved:0:12}" "$base_ts" "$tree_ts_version" "$base_rust" "$tree_rust_version" >&2
		exit 2
	fi
	release_blocked="$(python3 -c 'import json, sys; print(str(json.load(open(sys.argv[1], encoding="utf-8"))["release_blocked"]).lower())' "$INVENTORY")"
	if [[ "$release_blocked" != "true" ]]; then
		printf 'release verifier install gate: verifier source changed relative to %s and the inventory is not marked pending publication\n' \
			"${resolved:0:12}" >&2
		exit 2
	fi
}

if ((source_drift_only)); then
	check_source_drift_against_base
	exit 0
fi

if ((inventory_only)); then
	exit 0
fi

release_blocked="$(python3 -c 'import json, sys; print(str(json.load(open(sys.argv[1], encoding="utf-8"))["release_blocked"]).lower())' "$INVENTORY")"
if [[ "$release_blocked" == "true" ]]; then
	printf 'release verifier install gate: release is explicitly blocked until verifier-v%s is published and its immutable registry digests replace the inventory placeholders\n' "$ts_version" >&2
	exit 2
fi

require_command git

# A product candidate may only certify the verifier package that contains its
# verifier changes. The verifier tag must name the inventory version, resolve
# to one commit, be reachable from this candidate, and carry matching TS and
# Rust manifests. This makes a stale registry package or a stray tag fail
# before any customer-install simulation starts.
if [[ "$ts_version" != "$rust_version" || "$ts_ref" != "$rust_ref" || "$ts_repository" != "$rust_repository" ]]; then
	printf 'release verifier install gate: TypeScript and Rust inventory entries must name one shared verifier release\n' >&2
	exit 2
fi
if [[ "$ts_ref" != "verifier-v$ts_version" ]]; then
	printf 'release verifier install gate: verifier source ref %s does not match inventory version %s\n' "$ts_ref" "$ts_version" >&2
	exit 2
fi
if ! verifier_commit="$(git -C "$ROOT_DIR" rev-parse --verify "$ts_ref^{}" 2>/dev/null)"; then
	printf 'release verifier install gate: required verifier release tag is missing: %s\n' "$ts_ref" >&2
	exit 2
fi
if [[ ! "$ts_source_commit" =~ ^[0-9a-f]{40}$ || ! "$rust_source_commit" =~ ^[0-9a-f]{40}$ ]]; then
	printf 'release verifier install gate: inventory must pin the 40-character peeled commit for %s before the product release can proceed\n' "$ts_ref" >&2
	exit 2
fi
# shellcheck disable=SC2055 # Deliberate: either mismatch must block the release.
if [[ "$ts_source_commit" != "$rust_source_commit" || "$ts_source_commit" != "$verifier_commit" ]]; then
	printf 'release verifier install gate: inventory source commit does not equal the peeled %s commit\n' "$ts_ref" >&2
	exit 2
fi
if ! git -C "$ROOT_DIR" merge-base --is-ancestor "$verifier_commit" HEAD; then
	printf 'release verifier install gate: verifier tag %s (%s) is not part of this product candidate\n' "$ts_ref" "$verifier_commit" >&2
	exit 2
fi
tagged_versions=()
while IFS= read -r tagged_version; do
	tagged_versions+=("$tagged_version")
done < <(
	git -C "$ROOT_DIR" show "$verifier_commit:sdk/verifiers/ts/package.json" | python3 -c 'import json, sys; print(json.load(sys.stdin)["version"])'
	git -C "$ROOT_DIR" show "$verifier_commit:sdk/verifiers/ts/package-lock.json" | python3 -c 'import json, sys; lock=json.load(sys.stdin); print(lock["version"]); lock["packages"][""]["version"] == lock["version"] or sys.exit("package-lock root version mismatch")'
	git -C "$ROOT_DIR" show "$verifier_commit:sdk/verifiers/rust/Cargo.toml" | sed -n 's/^version = "\([^"]*\)"/\1/p' | head -n 1
	git -C "$ROOT_DIR" show "$verifier_commit:sdk/verifiers/rust/Cargo.lock" | awk '
		$0 == "name = \"pipelock-verifier-rs\"" { found = 1; next }
		found && /^version = / { gsub(/version = |"/, ""); print; exit }
	'
)
if ((${#tagged_versions[@]} != 4)); then
	printf 'release verifier install gate: could not read TS/Rust manifest and lockfile versions from %s\n' "$ts_ref" >&2
	exit 2
fi
tagged_ts_version="${tagged_versions[0]}"
tagged_ts_lock_version="${tagged_versions[1]}"
tagged_rust_version="${tagged_versions[2]}"
tagged_rust_lock_version="${tagged_versions[3]}"
if [[ "$tagged_ts_version" != "$ts_version" || "$tagged_ts_lock_version" != "$ts_version" \
	|| "$tagged_rust_version" != "$rust_version" || "$tagged_rust_lock_version" != "$rust_version" ]]; then
	printf 'release verifier install gate: %s manifest/lock versions are TS %s/%s and Rust %s/%s, expected %s/%s\n' \
		"$ts_ref" "$tagged_ts_version" "$tagged_ts_lock_version" "$tagged_rust_version" "$tagged_rust_lock_version" "$ts_version" "$rust_version" >&2
	exit 2
fi

# A verifier version cannot continue to certify new implementation bytes after
# its immutable source tag. Documentation may evolve independently, but every
# file that can change package behavior or contents must still match the tag.
if ! git -C "$ROOT_DIR" diff --quiet "$verifier_commit" HEAD -- "${verifier_source_paths[@]}"; then
	printf 'release verifier install gate: verifier package source differs from immutable tag %s\n' "$ts_ref" >&2
	exit 2
fi

verify_tagged_verifier_repository "$ROOT_DIR" "$verifier_commit" "$ts_repository"

# The release workflow and these checks use the same source of truth. Refuse a
# quiet inventory/workflow drift before talking to a registry.
if ! publisher_workflow="$(git -C "$ROOT_DIR" show "$verifier_commit:.github/workflows/publish-verifiers.yaml")"; then
	printf 'release verifier install gate: %s does not contain the trusted-publisher workflow\n' "$ts_ref" >&2
	exit 2
fi
if ! grep -Fq 'environment: verifier-release' <<<"$publisher_workflow" \
	|| ! grep -Fq 'id-token: write' <<<"$publisher_workflow"; then
	printf 'release verifier install gate: tagged TypeScript/Rust trusted-publisher workflow contract is missing\n' >&2
	exit 2
fi

if [[ "$python_ref" != "v$python_version" || ! "$python_source_commit" =~ ^[0-9a-f]{40}$ ]]; then
	printf 'release verifier install gate: Python source ref or commit does not match version %s\n' "$python_version" >&2
	exit 2
fi
if ! python3 - "$ts_artifact_digest" <<'PY'
import base64
import binascii
import sys

digest = sys.argv[1]
if not digest.startswith("sha512-"):
    raise SystemExit(1)
payload = digest.removeprefix("sha512-")
if len(payload) != 88 or not payload.endswith("=="):
    raise SystemExit(1)
try:
    raw = base64.b64decode(payload, validate=True)
except (binascii.Error, ValueError):
    raise SystemExit(1)
if len(raw) != 64 or base64.b64encode(raw).decode("ascii") != payload:
    raise SystemExit(1)
PY
then
	printf 'release verifier install gate: inventory must pin a 64-byte sha512 npm dist.integrity for @pipelock/verifier-ts@%s\n' "$ts_version" >&2
	exit 2
fi
if [[ ! "$rust_artifact_digest" =~ ^[0-9a-f]{64}$ ]]; then
	printf 'release verifier install gate: inventory must pin the crates.io checksum for pipelock-verifier-rs@%s\n' "$rust_version" >&2
	exit 2
fi
if [[ ! "$python_artifact_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
	printf 'release verifier install gate: inventory must pin the PyPI wheel SHA-256 for pipelock-verify@%s\n' "$python_version" >&2
	exit 2
fi

if ((preflight_only)); then
	exit 0
fi

if ! python_tag_refs="$("$CI_RETRY" git ls-remote --tags "https://github.com/$python_repository.git" \
	"refs/tags/$python_ref" "refs/tags/$python_ref^{}")"; then
	printf 'release verifier install gate: could not resolve Python source tag %s from %s\n' "$python_ref" "$python_repository" >&2
	exit 2
fi
python_tag_commit="$(awk '/\^\{\}$/ { print $1; found=1 } END { if (!found && NR == 1) print first } NR == 1 { first=$1 }' <<<"$python_tag_refs")"
if [[ "$python_tag_commit" != "$python_source_commit" ]]; then
	printf 'release verifier install gate: Python source tag %s resolves to %s, inventory requires %s\n' \
		"$python_ref" "${python_tag_commit:-missing}" "$python_source_commit" >&2
	exit 2
fi

require_command npm
require_npm_attestations
require_command curl

if published_ts_digest="$(registry_read npm view "@pipelock/verifier-ts@$ts_version" dist.integrity --json)"; then
	:
else
	status=$?
	printf 'release verifier install gate: could not reach npm for @pipelock/verifier-ts@%s\n' "$ts_version" >&2
	failure_code=$status
	exit "$status"
fi
if [[ "$published_ts_digest" != "$ts_artifact_digest" ]]; then
	printf 'release verifier install gate: npm integrity for @pipelock/verifier-ts@%s is %s, inventory requires %s\n' \
		"$ts_version" "${published_ts_digest:-missing}" "$ts_artifact_digest" >&2
	exit 2
fi

if rust_index="$(registry_read curl -fsSL --max-time 10 https://index.crates.io/pi/pe/pipelock-verifier-rs)"; then
	:
else
	status=$?
	printf 'release verifier install gate: could not reach crates.io for pipelock-verifier-rs@%s\n' "$rust_version" >&2
	failure_code=$status
	exit "$status"
fi
if ! published_rust_digest="$(python3 -c '
import json, sys
version = sys.argv[1]
matches = [row for line in sys.stdin if (row := json.loads(line)).get("vers") == version]
if len(matches) != 1:
    raise SystemExit(f"expected one crates.io index row for {version}, found {len(matches)}")
print(matches[0]["cksum"])
' "$rust_version" <<<"$rust_index")"; then
	printf 'release verifier install gate: crates.io did not return one checksum for pipelock-verifier-rs@%s\n' "$rust_version" >&2
	exit 2
fi
if [[ "$published_rust_digest" != "$rust_artifact_digest" ]]; then
	printf 'release verifier install gate: crates.io checksum for pipelock-verifier-rs@%s is %s, inventory requires %s\n' \
		"$rust_version" "${published_rust_digest:-missing}" "$rust_artifact_digest" >&2
	exit 2
fi

if python_release_metadata="$(registry_read curl -fsSL --max-time 10 \
	"https://pypi.org/pypi/pipelock-verify/$python_version/json")"; then
	:
else
	status=$?
	printf 'release verifier install gate: could not reach PyPI for pipelock-verify@%s\n' "$python_version" >&2
	failure_code=$status
	exit "$status"
fi
python3 - "$python_version" "${python_artifact_digest#sha256:}" "$python_release_metadata" <<'PY'
import json
import sys

version, expected_digest, metadata = sys.argv[1:]
wheels = [entry for entry in json.loads(metadata).get("urls", []) if entry.get("packagetype") == "bdist_wheel"]
expected_name = f"pipelock_verify-{version}-py3-none-any.whl"
if len(wheels) != 1 or wheels[0].get("filename") != expected_name:
    raise SystemExit(f"expected exactly one universal Python wheel named {expected_name}")
if wheels[0].get("digests", {}).get("sha256") != expected_digest:
    raise SystemExit("PyPI release metadata does not bind the pinned wheel digest")
PY

for command in go node cargo sha256sum find diff cmp; do
	require_command "$command"
done

scratch_dir="$(mktemp -d "${TMPDIR:-/tmp}/pipelock-verifier-install.XXXXXX")"

fixture_dir="$scratch_dir/fixture"
go_cache="$scratch_dir/go-cache"
go_mod_cache="$scratch_dir/go-mod-cache"
go_bin_dir="$scratch_dir/go/bin"
mkdir -p "$fixture_dir" "$go_cache" "$go_mod_cache" "$go_bin_dir" "$scratch_dir/typescript"
candidate_commit="$(git -C "$ROOT_DIR" rev-parse HEAD)"
candidate_short_commit="$(git -C "$ROOT_DIR" rev-parse --short HEAD)"
candidate_date="$(git -C "$ROOT_DIR" log -1 --format=%cI)"
go_version="$(go env GOVERSION)"

# This is the exact candidate source. The Go binary uses the same standalone
# command and release flags as GoReleaser, then is placed in an otherwise empty
# customer-style bin directory.
if ! "$CI_RETRY" env GOCACHE="$go_cache" GOMODCACHE="$go_mod_cache" \
	go run "$ROOT_DIR/scripts/release-verifier-fixture.go" --out-dir "$fixture_dir"; then
	printf 'release verifier install gate: could not build the candidate receipt fixture after retries\n' >&2
	exit 2
fi
if ! "$CI_RETRY" env GOCACHE="$go_cache" GOMODCACHE="$go_mod_cache" \
	go build -trimpath -buildvcs=false \
	-ldflags "-s -w \
	-X github.com/luckyPipewrench/pipelock/internal/cliutil.Version=${tag#v} \
	-X github.com/luckyPipewrench/pipelock/internal/cliutil.BuildDate=$candidate_date \
	-X github.com/luckyPipewrench/pipelock/internal/cliutil.GitCommit=$candidate_short_commit \
	-X github.com/luckyPipewrench/pipelock/internal/cliutil.GoVersion=$go_version" \
	-o "$go_bin_dir/pipelock-verifier" "$ROOT_DIR/cmd/pipelock-verifier"; then
	printf 'release verifier install gate: could not build the Go verifier after retries\n' >&2
	exit 2
fi

receipt="$fixture_dir/candidate-receipt.json"
payload_tampered="$fixture_dir/candidate-receipt-payload-tampered.json"
signature_tampered="$fixture_dir/candidate-receipt-signature-tampered.json"
key="$(tr -d '[:space:]' < "$fixture_dir/candidate-receipt-public-key.txt")"
if [[ ! "$key" =~ ^[0-9a-f]{64}$ ]]; then
	printf 'release verifier install gate: candidate fixture did not produce a valid public key\n' >&2
	exit 2
fi

# No global package manager state is reused. Each installer gets a new prefix,
# cache, and interpreter environment, so this detects bad package contents,
# entrypoints, and runtime dependencies instead of exercising our source tree.
printf '{"private":true}\n' >"$scratch_dir/typescript/package.json"
if registry_read env npm_config_cache="$scratch_dir/npm-cache" \
	npm install --json --ignore-scripts --omit=dev --prefix "$scratch_dir/typescript" "@pipelock/verifier-ts@$ts_version"; then
	:
else
	failure_code=$?
	printf 'release verifier install gate: could not install the TypeScript verifier after retries\n' >&2
	exit "$failure_code"
fi
if [[ ! -f "$scratch_dir/typescript/package-lock.json" ]]; then
	printf 'release verifier install gate: npm install did not produce the lockfile required for signature auditing\n' >&2
	exit 2
fi
node - "$scratch_dir/typescript/package-lock.json" <<'NODE'
const fs = require('node:fs')
const lock = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'))
const withInstallScripts = Object.entries(lock.packages || {})
  .filter(([, metadata]) => metadata && metadata.hasInstallScript)
  .map(([path]) => path || '(root)')
if (withInstallScripts.length) {
  console.error(`release verifier install gate: npm dependency tree contains lifecycle install scripts: ${withInstallScripts.join(', ')}`)
  process.exit(2)
}
NODE
# registry_read captures each attempt independently; only the final successful
# report reaches the file used for provenance verification.
if registry_read env npm_config_cache="$scratch_dir/npm-cache" \
	npm audit signatures --json --include-attestations --prefix "$scratch_dir/typescript" >"$scratch_dir/npm-signatures.json"; then
	:
else
	failure_code=$?
	printf 'release verifier install gate: could not verify npm signatures after retries\n' >&2
	exit "$failure_code"
fi
verify_npm_provenance "$ts_version" "$ts_artifact_digest" "$ts_ref" "$ts_source_commit" \
	"$ts_repository" "$scratch_dir/npm-signatures.json"
if ! "$CI_RETRY" env CARGO_HOME="$scratch_dir/cargo-home" \
	cargo install --locked --root "$scratch_dir/rust" "pipelock-verifier-rs@$rust_version"; then
	printf 'release verifier install gate: could not install the Rust verifier after retries\n' >&2
	exit 2
fi
python3 -m venv "$scratch_dir/python"
mkdir -p "$scratch_dir/python-dist"
if ! "$CI_RETRY" env PIP_DISABLE_PIP_VERSION_CHECK=1 \
	"$scratch_dir/python/bin/python" -m pip download --isolated --no-deps \
	--only-binary=:all: --dest "$scratch_dir/python-dist" "pipelock-verify==$python_version"; then
	printf 'release verifier install gate: could not download the Python verifier after retries\n' >&2
	exit 2
fi
python_wheels=()
while IFS= read -r wheel_path; do
	python_wheels+=("$wheel_path")
done < <(find "$scratch_dir/python-dist" -maxdepth 1 -type f -name '*.whl')
if ((${#python_wheels[@]} != 1)); then
	printf 'release verifier install gate: expected one Python wheel, found %d\n' "${#python_wheels[@]}" >&2
	exit 2
fi
calculated_python_digest="$(sha256sum "${python_wheels[0]}")"
calculated_python_digest="${calculated_python_digest%% *}"
if [[ "$calculated_python_digest" != "${python_artifact_digest#sha256:}" ]]; then
	printf 'release verifier install gate: downloaded pipelock-verify@%s wheel digest is sha256:%s, expected %s\n' \
		"$python_version" "$calculated_python_digest" "$python_artifact_digest" >&2
	exit 2
fi
if ! "$CI_RETRY" git clone --quiet --filter=blob:none --no-checkout \
	"https://github.com/$python_repository.git" "$scratch_dir/python-source"; then
	printf 'release verifier install gate: could not fetch Python verifier source from %s\n' "$python_repository" >&2
	exit 2
fi
git -C "$scratch_dir/python-source" checkout --quiet --detach "$python_source_commit"
if [[ "$(git -C "$scratch_dir/python-source" rev-parse HEAD)" != "$python_source_commit" ]]; then
	printf 'release verifier install gate: Python source checkout did not resolve to %s\n' "$python_source_commit" >&2
	exit 2
fi
mkdir -p "$scratch_dir/python-rebuilt"
if ! "$CI_RETRY" env PIP_DISABLE_PIP_VERSION_CHECK=1 \
	"$scratch_dir/python/bin/python" -m pip wheel --isolated --no-deps \
	--wheel-dir "$scratch_dir/python-rebuilt" "$scratch_dir/python-source"; then
	printf 'release verifier install gate: could not rebuild the Python verifier after retries\n' >&2
	exit 2
fi
rebuilt_python_wheels=()
while IFS= read -r wheel_path; do
	rebuilt_python_wheels+=("$wheel_path")
done < <(find "$scratch_dir/python-rebuilt" -maxdepth 1 -type f -name '*.whl')
if ((${#rebuilt_python_wheels[@]} != 1)); then
	printf 'release verifier install gate: expected one rebuilt Python wheel, found %d\n' "${#rebuilt_python_wheels[@]}" >&2
	exit 2
fi
python3 - "${python_wheels[0]}" "${rebuilt_python_wheels[0]}" <<'PY'
import sys
import zipfile

def content(path):
    with zipfile.ZipFile(path) as wheel:
        return {
            name: wheel.read(name)
            for name in wheel.namelist()
            if not name.endswith(".dist-info/WHEEL") and not name.endswith(".dist-info/RECORD")
        }

if content(sys.argv[1]) != content(sys.argv[2]):
    raise SystemExit("published Python wheel contents differ from the pinned source commit")
PY
if ! "$CI_RETRY" env PIP_DISABLE_PIP_VERSION_CHECK=1 \
	"$scratch_dir/python/bin/python" -m pip install --isolated "${python_wheels[0]}"; then
	printf 'release verifier install gate: could not install the Python verifier after retries\n' >&2
	exit 2
fi

go_reported_version="$("$go_bin_dir/pipelock-verifier" --version)"
if [[ "$go_reported_version" != "pipelock-verifier ${tag#v} "* ]]; then
	printf 'release verifier install gate: Go verifier reports unexpected version: %s\n' "$go_reported_version" >&2
	exit 2
fi
ts_installed_version="$(node -p "require('$scratch_dir/typescript/node_modules/@pipelock/verifier-ts/package.json').version")"
if [[ "$ts_installed_version" != "$ts_version" ]]; then
	printf 'release verifier install gate: installed TypeScript verifier reports %s, expected %s\n' "$ts_installed_version" "$ts_version" >&2
	exit 2
fi
rust_manifests=()
while IFS= read -r manifest_path; do
	rust_manifests+=("$manifest_path")
done < <(find "$scratch_dir/cargo-home/registry/src" -type f -path "*/pipelock-verifier-rs-$rust_version/Cargo.toml")
if ((${#rust_manifests[@]} != 1)); then
	printf 'release verifier install gate: expected one installed Rust manifest, found %d\n' "${#rust_manifests[@]}" >&2
	exit 2
fi
rust_installed_version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "${rust_manifests[0]}" | head -n 1)"
if [[ "$rust_installed_version" != "$rust_version" ]]; then
	printf 'release verifier install gate: installed Rust verifier reports %s, expected %s\n' "$rust_installed_version" "$rust_version" >&2
	exit 2
fi
rust_vcs_info="$(dirname "${rust_manifests[0]}")/.cargo_vcs_info.json"
rust_package_dir="$(dirname "${rust_manifests[0]}")"
if ! diff -qr "$ROOT_DIR/sdk/verifiers/rust/src" "$rust_package_dir/src" >/dev/null \
	|| ! cmp -s "$ROOT_DIR/sdk/verifiers/rust/build.rs" "$rust_package_dir/build.rs"; then
	printf 'release verifier install gate: installed Rust implementation differs from source tag %s\n' "$rust_ref" >&2
	exit 2
fi
rust_source_sha="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["git"]["sha1"])' "$rust_vcs_info")"
if [[ "$rust_source_sha" != "$rust_source_commit" ]]; then
	printf 'release verifier install gate: installed Rust crate records source %s, expected %s\n' \
		"$rust_source_sha" "$rust_source_commit" >&2
	exit 2
fi
python_installed_version="$("$scratch_dir/python/bin/python" -c 'import importlib.metadata; print(importlib.metadata.version("pipelock-verify"))')"
if [[ "$python_installed_version" != "$python_version" ]]; then
	printf 'release verifier install gate: installed Python verifier reports %s, expected %s\n' "$python_installed_version" "$python_version" >&2
	exit 2
fi

verify_accepts_and_rejects Go "$receipt" "$payload_tampered" "$signature_tampered" "$key" "$go_bin_dir/pipelock-verifier" receipt
verify_accepts_and_rejects TypeScript "$receipt" "$payload_tampered" "$signature_tampered" "$key" "$scratch_dir/typescript/node_modules/.bin/pipelock-verifier-ts" receipt
verify_accepts_and_rejects Rust "$receipt" "$payload_tampered" "$signature_tampered" "$key" "$scratch_dir/rust/bin/pipelock-verifier-rs" receipt
verify_accepts_and_rejects Python "$receipt" "$payload_tampered" "$signature_tampered" "$key" "$scratch_dir/python/bin/pipelock-verify"

printf 'release verifier install gate: OK (%s at %s)\n' "$tag" "$candidate_commit"
