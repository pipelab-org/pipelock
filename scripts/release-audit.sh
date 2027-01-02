#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Fail closed if ripgrep is missing. Several of the checks below use
# `rg -q ... || true`, which would otherwise silently pass (exit 127
# gets swallowed and the branch behaves as if "no match"). Runners
# without ripgrep must fail loudly, not scan nothing and report OK.
if ! command -v rg >/dev/null 2>&1; then
	printf '%s\n' "ERROR: ripgrep (rg) is required for the release audit and is not on PATH." >&2
	printf '%s\n' "Install ripgrep (e.g., apt-get install -y ripgrep) before running this script." >&2
	exit 127
fi

errors=0

note() {
	printf '%s\n' "$*" >&2
}

fail() {
	note "ERROR: $*"
	errors=1
}

# rg_search runs ripgrep and distinguishes "no matches" (exit 1, clean)
# from a search error (exit >=2, which `|| true` would otherwise mask
# and let the audit pass with zero scans — exactly what happened on
# runners that lack ripgrep before this fix).
rg_search() {
	local status
	set +e
	rg_output="$(rg "$@")"
	status=$?
	set -e
	if [[ "$status" -gt 1 ]]; then
		note "ERROR: ripgrep exited with $status while running: rg $*"
		note "The release audit is a release-blocking tripwire and must fail closed on scan errors."
		errors=1
		return 2
	fi
	return 0
}

check_no_matches() {
	local pattern="$1"
	local message="$2"

	if ! rg_search -n "$pattern" .github/workflows; then
		return
	fi
	if [[ -n "$rg_output" ]]; then
		fail "$message"
		note "$rg_output"
	fi
}

note "release audit: checking workflow trigger and token hygiene"

check_no_matches '^[[:space:]]*pull_request_target:' "pull_request_target is banned for this repo; use pull_request plus read-only permissions"
check_no_matches 'permissions:[[:space:]]*write-all' "write-all workflow permissions are banned"
check_no_matches 'persist-credentials:[[:space:]]*true' "persist-credentials: true is banned; PR and CI jobs must not retain checkout credentials"

note "release audit: checking action pinning"

while IFS= read -r match; do
	file="${match%%:*}"
	rest="${match#*:}"
	line="${rest%%:*}"
	uses="${rest#*:}"
	# Strip either step-level (leading dash) or job-level (no dash)
	# `uses:` prefix so reusable-workflow calls are audited too.
	ref="$(printf '%s\n' "$uses" | sed -E 's/^[[:space:]]*(-[[:space:]]*)?uses:[[:space:]]*//; s/[[:space:]]+#.*$//')"

	case "$ref" in
		./*|docker://*)
			continue
			;;
	esac

	if [[ "$ref" != *@* ]]; then
		fail "${file}:${line} uses an unpinned action (${ref}); pin every external action to a full commit SHA"
		continue
	fi

	version="${ref##*@}"
	if [[ ! "$version" =~ ^[0-9a-f]{40}$ ]]; then
		fail "${file}:${line} action is not pinned to a full commit SHA (${ref})"
	fi
done < <(rg -n --glob '*.y*ml' '^[[:space:]]*(-[[:space:]]*)?uses:[[:space:]]*[^[:space:]]+' .github/workflows examples || true)

note "release audit: checking pull_request workflows stay secret-light"

while IFS= read -r workflow; do
	if ! rg -q '^[[:space:]]*pull_request:' "$workflow"; then
		continue
	fi

	# Per-step validation: every actions/checkout invocation must have
	# persist-credentials: false within its own step block. Checking the
	# workflow as a whole (the previous behavior) lets a second
	# actions/checkout without the flag piggy-back on the first step's
	# setting and evade the audit.
	#
	# Only a real `uses:` key of a step counts, and only a
	# `persist-credentials: false` directly under that step's `with:`.
	# Text inside run scripts and other block scalars is data: it is
	# neither a checkout nor proof that one is safe. This reads the block
	# style these workflows use. It is not a YAML parser, so a shape it
	# cannot place is reported instead of skipped.
	missing_checkouts="$(LC_ALL=C awk '
		# Read a line as structure: leading "- " entries, then a mapping key.
		# Sets dash (column of the last dash, -1 if none), col (key column),
		# key ("" if it is not a plain identifier) and value.
		function parse(line,    body) {
			match(line, /^ */)
			indent = RLENGTH
			body = substr(line, indent + 1)
			col = indent
			dash = -1
			while (match(body, /^- +/)) {
				dash = col
				col += RLENGTH
				body = substr(body, RLENGTH + 1)
			}
			key = ""
			value = ""
			if (match(body, /^[A-Za-z0-9_-]+:([ \t]|$)/)) {
				key = body
				sub(/:.*/, "", key)
				value = body
				sub(/^[^:]*:[ \t]*/, "", value)
			}
			# A block scalar holds every line indented past its parent: the
			# key it belongs to, or the dash of a bare list entry.
			scalar = -1
			if (body ~ /^[^:#]+:[ \t]+([!&][^ \t]*[ \t]+)*[|>][-+0-9]*([ \t]+#.*)?[ \t]*$/) scalar = col
			else if (dash >= 0 && body ~ /^([!&][^ \t]*[ \t]+)*[|>][-+0-9]*([ \t]+#.*)?[ \t]*$/) scalar = dash
		}
		function flush() {
			if (in_step && is_checkout && !found_persist) {
				printf "%s:%d\n", FILENAME, checkout_line
			}
			in_step = is_checkout = found_persist = checkout_line = 0
			in_with = 0
		}
		function refuse(why) {
			printf "%s:%d: %s\n", FILENAME, NR, why
		}
		BEGIN { scalar = -1 }
		{ sub(/\r$/, "") }
		# YAML also breaks lines at these characters, so text after one
		# could be a key this line-based reader would take for a comment.
		/\r|\302\205|\342\200[\250\251]/ { refuse("unsupported line break character") }
		/^[ \t]*$/ { next }
		{
			match($0, /^ */)
			if (scalar >= 0 && RLENGTH > scalar) next
			scalar = -1
		}
		/^[ \t]*#/ { next }
		{
			parse($0)
			if (in_step && indent <= step_dash) flush()
			if (!in_step && dash >= 0 && key != "") {
				in_step = 1
				step_dash = indent
				step_col = col
			}
			at_step_key = in_step && col == step_col && (dash < 0 || indent == step_dash)

			# An open quote can carry later lines that only look like keys.
			if ((value ~ /^"/ && value !~ /^"([^"\\]|\\.)*"/) ||
			    (value ~ /^\047/ && value !~ /^\047([^\047]|\047\047)*\047/)) {
				refuse("unsupported multi-line quoted value")
			}

			literal = 0
			if (at_step_key) {
				in_with = 0
				if (key == "") {
					refuse("unsupported step key")
				} else if (key == "uses") {
					if (value !~ /^[A-Za-z0-9.]/) {
						refuse("unsupported uses value")
					} else if (tolower(value) ~ /^actions\/checkout([@\/ \t]|$)/) {
						is_checkout = 1
						checkout_line = NR
					}
					literal = 1
				} else if (key == "with") {
					in_with = (value == "" || value ~ /^#/)
					with_col = -1
				}
			} else if (in_with) {
				if (with_col < 0) with_col = col
				if (col == with_col && dash < 0 && key == "persist-credentials" &&
				    value ~ /^false([ \t]+#.*)?[ \t]*$/) {
					found_persist = 1
				}
			}

			# Any other mention must be the plain value of a step key, such as
			# a name or a one-line run. Refuse shapes that could hide a step.
			if (in_step && key != "" && key != "uses" && value !~ /^[[{&*!]/ &&
			    (dash < 0 || at_step_key)) {
				literal = 1
			}
			if (!literal && tolower($0) ~ /(^|[^A-Za-z0-9_.\/-])actions\/checkout([^A-Za-z0-9_.-]|$)/) {
				refuse("unsupported actions/checkout reference")
			}
		}
		END { flush() }
	' "$workflow")"
	if [[ -n "$missing_checkouts" ]]; then
		fail "${workflow} has actions/checkout step(s) without persist-credentials: false, or YAML this check cannot read:"
		note "$missing_checkouts"
	fi

	secrets_matches="$(rg -n 'secrets\.[A-Za-z0-9_]+' "$workflow" || true)"
	if [[ -n "$secrets_matches" ]]; then
		custom_secret_matches="$(printf '%s\n' "$secrets_matches" | rg -v 'secrets\.GITHUB_TOKEN\b' || true)"
		if [[ -n "$custom_secret_matches" ]]; then
			fail "${workflow} is pull_request-triggered and references custom secrets; keep PR workflows secretless"
			note "$custom_secret_matches"
		fi
	fi
done < <(find .github/workflows -maxdepth 1 -type f \( -name '*.yml' -o -name '*.yaml' \) | sort)

note "release audit: checking verifier workflow trigger contract"

verifier_workflow=".github/workflows/verifiers.yaml"
extract_verifier_paths() {
	local event="$1"
	awk -v event="$event" '
		$0 == "  " event ":" { in_event = 1; next }
		in_event && /^  [A-Za-z_]+:/ { exit }
		in_event && /^    paths:/ { in_paths = 1; next }
		in_paths && /^      - / {
			line = $0
			sub(/^      - /, "", line)
			gsub(/^\047|\047$/, "", line)
			print line
			next
		}
		in_paths { exit }
	' "$verifier_workflow"
}

push_paths="$(extract_verifier_paths push)"
pull_request_paths="$(extract_verifier_paths pull_request)"
if [[ -z "$push_paths" || -z "$pull_request_paths" ]]; then
	fail "$verifier_workflow must define non-empty push.paths and pull_request.paths"
elif [[ "$push_paths" != "$pull_request_paths" ]]; then
	fail "$verifier_workflow push.paths and pull_request.paths must remain identical"
fi

required_verifier_paths=(
	'go.mod'
	'go.sum'
	'go.work'
	'go.work.sum'
	'cmd/pipelock/**'
	'cmd/pipelock-verifier/**'
	'cmd/pipelock-verifier-wasm/**'
	'deploy/wasm-verify/**'
	'Makefile'
	'internal/**'
	'docs/specs/**'
	'sdk/verifiers/**'
	'sdk/audit-packet/**'
	'sdk/conformance/**'
	'.github/workflows/verifiers.yaml'
)
for required_path in "${required_verifier_paths[@]}"; do
	if ! grep -Fxq -- "$required_path" <<<"$push_paths"; then
		fail "$verifier_workflow trigger contract is missing $required_path"
	fi
done

note "release audit: checking secret-bearing comment workflows"

while IFS= read -r workflow; do
	if ! rg_search -n '^[[:space:]]*issue_comment:' "$workflow"; then
		continue
	fi
	if [[ -z "$rg_output" ]]; then
		continue
	fi
	if ! rg_search -n 'secrets\.' "$workflow"; then
		continue
	fi
	if [[ -z "$rg_output" ]]; then
		continue
	fi
	if ! rg_search -n 'author_association' "$workflow"; then
		continue
	fi
	if [[ -z "$rg_output" ]]; then
		fail "${workflow} uses secrets on issue_comment without an author_association gate"
	fi
	if ! rg_search -n 'refs/pull/\$\{\{[[:space:]]*github\.event\.issue\.number[[:space:]]*\}\}/head' "$workflow"; then
		continue
	fi
	if [[ -n "$rg_output" ]]; then
		fail "${workflow} checks out the PR head ref in a secret-bearing comment workflow; use the merge ref instead"
	fi
done < <(find .github/workflows -maxdepth 1 -type f \( -name '*.yml' -o -name '*.yaml' \) | sort)

note "release audit: checking build-time trust roots"

if rg_search -n 'rules\.KeyringHex=.*LICENSE_PUBLIC_KEY|rules\.KeyringHex=\{\{\.Env\.LICENSE_PUBLIC_KEY\}\}' Makefile Dockerfile .goreleaser.yaml; then
	if [[ -n "$rg_output" ]]; then
		fail "rules.KeyringHex must not be sourced from LICENSE_PUBLIC_KEY; rule bundles and licenses use separate trust roots"
		note "$rg_output"
	fi
fi

if [[ "$errors" -ne 0 ]]; then
	exit 1
fi

note "release audit: OK"
