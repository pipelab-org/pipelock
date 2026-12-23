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
# base image or file modes. This does, before a tag that people use points at it.

set -euo pipefail

name="${1:?usage: start-release-image.sh NAME IMAGE ARCH VERSION}"
image="${2:?}" arch="${3:?}" version="${4:?}"
docker="${DOCKER:-docker}"
wait_seconds="${START_WAIT_SECONDS:-120}"
fail() {
	echo "::error::${name} (${arch}): $1" >&2
	exit 1
}
[[ "$wait_seconds" =~ ^[1-9][0-9]*$ ]] || fail "START_WAIT_SECONDS must be a positive integer, got '${wait_seconds}'"

id=""
cleanup() {
	if [ -n "$id" ]; then
		"$docker" rm -f "$id" >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT

run_timed() {
	local secs="$1"
	shift
	if command -v timeout >/dev/null 2>&1; then
		timeout "$secs" "$@"
	else
		"$@"
	fi
}

wait_stopped() {
	local deadline=$((SECONDS + wait_seconds)) state
	while true; do
		state="$("$docker" inspect -f '{{.State.Running}}' "$id")" || fail "could not inspect container"
		if [ "$state" != true ]; then
			return 0
		fi
		(( SECONDS < deadline )) || return 1
		sleep 1
	done
}

options=(--platform "linux/${arch}" --network none)
reports_version() { grep -Fqx "pipelock version ${version}" <<<"$1"; }

case "$name" in
pipelock)
	id="$("$docker" run -d "${options[@]}" "$image")" || fail "did not start"
	[ -n "$id" ] || fail "did not start"
	healthy=false
	deadline=$((SECONDS + wait_seconds))
	while true; do
		remaining=$((deadline - SECONDS))
		(( remaining > 0 )) || remaining=1
		exec_limit=$((remaining < 15 ? remaining : 15))
		if run_timed "$exec_limit" "$docker" exec "$id" /pipelock healthcheck >/dev/null 2>&1; then
			healthy=true
			break
		fi
		[ "$("$docker" inspect -f '{{.State.Running}}' "$id" 2>/dev/null || true)" = true ] || break
		(( SECONDS < deadline )) || break
		sleep 1
	done
	if [ "$healthy" != true ]; then
		("$docker" logs "$id" 2>&1 || true) | tail -n 20 >&2
		fail "never became healthy"
	fi
	out="$(run_timed 15 "$docker" exec "$id" /pipelock version)" || fail "version failed"
	reports_version "$out" || fail "does not report version ${version}"
	"$docker" stop -t 30 "$id" >/dev/null || fail "did not stop"
	code="$("$docker" inspect -f '{{.State.ExitCode}}' "$id")" || fail "could not read exit code"
	[ "$code" = 0 ] || fail "stopped with exit code ${code}"
	;;
pipelock-init)
	id="$("$docker" run -d "${options[@]}" "$image" sh -c 'cp /pipelock /tmp/pipelock && /tmp/pipelock version')" ||
		fail "did not start"
	[ -n "$id" ] || fail "did not start"
	if ! wait_stopped; then
		("$docker" logs "$id" 2>&1 || true) | tail -n 20 >&2
		fail "did not finish within ${wait_seconds}s"
	fi
	code="$("$docker" inspect -f '{{.State.ExitCode}}' "$id")" || fail "could not read exit code"
	out="$("$docker" logs "$id" 2>&1 || true)"
	if [ "$code" != 0 ]; then
		printf '%s\n' "$out" | tail -n 20 >&2
		fail "could not copy its pipelock out and run it (exit code ${code})"
	fi
	reports_version "$out" || fail "does not report version ${version}"
	;;
pipelock-license-service)
	id="$("$docker" run -d "${options[@]}" "$image")" || fail "did not start"
	[ -n "$id" ] || fail "did not start"
	if ! wait_stopped; then
		("$docker" logs "$id" 2>&1 || true) | tail -n 20 >&2
		fail "ran without its settings (did not exit within ${wait_seconds}s)"
	fi
	code="$("$docker" inspect -f '{{.State.ExitCode}}' "$id")" || fail "could not read exit code"
	out="$("$docker" logs "$id" 2>&1 || true)"
	if [ "$code" = 0 ]; then
		fail "ran without its settings"
	fi
	if [ "$code" != 1 ]; then
		fail "did not start cleanly (exit code ${code}): $(tail -n 3 <<<"$out")"
	fi
	if ! grep -Fq "license service failed" <<<"$out" || ! grep -Fq "load config:" <<<"$out"; then
		fail "did not refuse missing settings: $(tail -n 3 <<<"$out")"
	fi
	;;
*) fail "unknown image" ;;
esac
echo "${name} (${arch}) starts and works"
