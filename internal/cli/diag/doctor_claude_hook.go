// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"fmt"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/cli/setup"
)

func checkDoctorClaudeHook() []doctorReportCheck {
	var checks []doctorReportCheck
	for _, project := range []bool{false, true} {
		path, repair, installed, err := setup.ClaudeHookFailurePolicy(project)
		if path == "" || err == nil && !installed {
			// No path means the account has no home directory, so it has no
			// user-level settings.
			continue
		}
		check := doctorReportCheck{
			Name: "claude_hook_failure_policy", Surface: doctorSurfaceConfig, Configured: installed,
		}
		switch {
		case err != nil:
			check.Status = doctorStatusWarn
			check.Detail = fmt.Sprintf("cannot inspect Claude hook settings %s: %v", path, err)
		case repair == "":
			check.Status = doctorStatusOK
			check.Detail = path + ` sets onFailure: "block" on the installed Pipelock hook (requires Claude Code v2.1.295 or later)`
		default:
			check.Status = doctorStatusWarn
			check.Detail = path + ` has a Pipelock hook without onFailure: "block"`
			if !strings.Contains(repair, " --config ") {
				check.Detail += "; the hook uses built-in defaults, and setup will use a Pipelock config file if it finds one"
			}
			check.Next = repair
		}
		checks = append(checks, check)
	}
	return checks
}
