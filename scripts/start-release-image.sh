#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
#
# Start one release container the way people use it, with no network.
#
#   start-release-image.sh NAME IMAGE ARCH VERSION
#
# pipelock             starts with its default command, passes its own health check,
#                      reports VERSION, and stops cleanly when asked.
# pipelock-init        copies its pipelock out as its own user, and the copy runs.
# pipelock-license-service  starts and refuses to serve without its settings.
#
# Checking the bytes inside an image says nothing about its entrypoint, user,
# certificates or file modes. This does, before anything is public.

set -euo pipefail

name="${1:?usage: start-release-image.sh NAME IMAGE ARCH VERSION}"
image="${2:?}" arch="${3:?}" version="${4:?}"
docker="${DOCKER:-docker}"
wait_seconds="${START_WAIT_SECONDS:-120}"
fail() {
	echo "::error::${name} (${arch}): $1" >&2
	exit 1
}
options=(--platform "linux/${arch}" --network none)
reports_version() { grep -Fqx "pipelock version ${version}" <<<"$1"; }

case "$name" in
pipelock)
	id="$("$docker" run -d "${options[@]}" "$image")" || fail "did not start"
	trap '"$docker" rm -f "$id" >/dev/null 2>&1 || true' EXIT
	healthy=false
	for ((i = 0; i < wait_seconds; i++)); do
		if "$docker" exec "$id" /pipelock healthcheck >/dev/null 2>&1; then
			healthy=true
			break
		fi
		[ "$("$docker" inspect -f '{{.State.Running}}' "$id")" = true ] || break
		sleep 1
	done
	if [ "$healthy" != true ]; then
		"$docker" logs "$id" 2>&1 | tail -n 20 >&2
		fail "never became healthy"
	fi
	out="$("$docker" exec "$id" /pipelock version)" || fail "version failed"
	reports_version "$out" || fail "does not report version ${version}"
	"$docker" stop -t 30 "$id" >/dev/null || fail "did not stop"
	code="$("$docker" inspect -f '{{.State.ExitCode}}' "$id")"
	[ "$code" = 0 ] || fail "stopped with exit code ${code}"
	;;
pipelock-init)
	out="$("$docker" run --rm "${options[@]}" "$image" sh -c 'cp /pipelock /tmp/pipelock && /tmp/pipelock version')" ||
		fail "could not copy its pipelock out and run it"
	reports_version "$out" || fail "does not report version ${version}"
	;;
pipelock-license-service)
	if out="$("$docker" run --rm "${options[@]}" "$image" 2>&1)"; then
		fail "ran without its settings"
	fi
	grep -Fq "license service failed" <<<"$out" || fail "did not start: $(tail -n 3 <<<"$out")"
	;;
*) fail "unknown image" ;;
esac
echo "${name} (${arch}) starts and works"
