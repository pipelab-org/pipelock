// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"fmt"
)

// sudo itself can exit 1 without ever running the check. Only an explicit
// negative result from the helper counts as a denial.
const agentPathDenied = 3

// Some standalone test implementations miss named ACL grants. Use Bash's
// built-in checks under the managed identity, as in the filesystem probes.
// Paths are positional arguments. The empty environment keeps startup
// files and inherited functions out of the probe.

const agentPathScript = `case "$1" in
  -e)  [[ -e "$2" ]] ;;
  -r)  [[ -r "$2" ]] ;;
  -x)  [[ -x "$2" ]] ;;
  -rx) [[ -r "$2" && -x "$2" ]] ;;
  -fx) [[ -f "$2" && -x "$2" ]] ;;
  *)   exit 2 ;;
esac || exit 3`

func runAgentPathTest(ctx context.Context, run runCommand, user, mode, path string) (string, int, error) {
	return run(ctx, "sudo", "-n", "-u", user, "--",
		"env", "-i", "/bin/bash", "--noprofile", "--norc", "-c", agentPathScript, "pipelock-access", mode, path)
}

func agentPathFailure(code int, out string) string {
	detail := fmt.Sprintf("access check failed (exit %d)", code)
	if code == 1 && (isSudoRefusal(out) || isSudoRSRefusal(out, code)) {
		return detail + ": " + sudoCheckRefused
	}
	if reason := oneLine(out); reason != "" {
		detail += ": " + reason
	}
	return detail
}
