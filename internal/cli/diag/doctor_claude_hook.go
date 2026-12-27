// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"fmt"
	"os"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/cli/setup"
)

func checkDoctorClaudeHook() []doctorReportCheck {
	var checks []doctorReportCheck
	for _, project := range []bool{false, true} {
		path, repair, installed, err := setup.ClaudeHookFailurePolicy(project)
		if path == "" && os.Getenv("CLAUDE_CONFIG_DIR") == "" || err == nil && !installed {
			// No home or override means there are no user settings to inspect.
			continue
		}
		check := doctorReportCheck{
			Name: "claude_hook_failure_policy", Surface: doctorSurfaceConfig, Configured: installed,
		}
		switch {
		case path == "" && err != nil:
			check.Status = doctorStatusWarn
			check.Detail = err.Error()
		case err != nil:
			check.Status = doctorStatusWarn
			check.Detail = fmt.Sprintf("Claude hook settings %s: %v", path, err)
		case repair == "":
			check.Status = doctorStatusOK
			check.Detail = path + ` runs the Pipelock hook on every tool call with onFailure: "block" (requires Claude Code v2.1.295 or later; run /hooks there to confirm it loaded)`
		default:
			check.Status = doctorStatusWarn
			check.Detail = path + ` has a Pipelock hook that can let a tool call proceed: it lacks onFailure: "block", runs in the background, or doesn't run for every call. Setup replaces the hook entry, including fields added to it`
			if !strings.Contains(repair, " --config ") {
				check.Detail += "; the hook uses built-in defaults, and setup will use a Pipelock config file if it finds one"
			}
			check.Next = repair
			if info, statErr := os.Lstat(path); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
				target, targetErr := setup.ClaudeSetupTarget(project)
				switch {
				case targetErr != nil:
					// Setup refuses here, so it can't be the next step.
					check.Detail += "; setup can't change it: " + targetErr.Error()
					check.Next = ""
				case target != path:
					check.Detail += "; this path links to the other profile's file, and setup updates " + target + " and keeps the link"
				default:
					check.Detail += "; this path is a link, and setup replaces it with a separate file, so change the linked file yourself to keep sharing it"
				}
			}
		}
		checks = append(checks, check)
	}
	return checks
}
