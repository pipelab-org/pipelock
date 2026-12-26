// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

const (
	terminateUse   = "terminate <key>"
	terminateShort = "Reset adaptive state and request cancellation of registered streams"
)

func terminateCmd(flags *rootFlags) *cobra.Command {
	var jsonOutput bool
	cmd := &cobra.Command{
		Use:   terminateUse,
		Short: terminateShort,
		Long: `Reset this identity session's adaptive threat score, escalation level,
airlock tiers, and block_all flags, and request cancellation of any
registered long-lived streams. When the key includes a client IP,
terminate may also clear shared per-IP state and enabled cross-request
entropy/fragment tracking for that IP.

Terminate is NOT a full teardown: it keeps the current task, exposure/
taint state, and task-scoped state, and stream cancellation is
requested rather than guaranteed for unregistered connections. Inspect
any remaining hold after terminate; start a new task only at a real
context change (pending delivery can keep exposure active).

Invocation sessions (ephemeral MCP transport keys starting with
mcp-stdio-/mcp-http-/mcp-ws-) cannot be terminated via the admin API
— they are rejected with a 400 error.

Examples:
  pipelock session terminate "agent|10.0.0.1"
  pipelock session terminate "agent|10.0.0.1" --json`,
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.Flags().BoolVar(&jsonOutput, flagJSON, false, usageJSON)

	cmd.RunE = func(c *cobra.Command, args []string) error {
		key := args[0]
		return runClientCmd(flags, c.Context(), c.OutOrStdout(), func(ctx context.Context, client *Client, out io.Writer) error {
			resp, err := client.Terminate(ctx, key)
			if err != nil {
				return err
			}
			if jsonOutput {
				// Keep stdout machine-readable in --json mode.
				return writeJSON(out, resp)
			}
			_, _ = fmt.Fprintf(out, "WARNING: terminated session %s — cancellation requested for registered in-flight streams; task and exposure state were kept.\n", key)
			_, _ = fmt.Fprintf(out, "terminated %s: previous_tier=%s level=%s score=%.2f cee_cleared=%t\n",
				resp.Key, resp.PreviousTier, resp.PreviousLevel, resp.PreviousScore, resp.CEEStateCleared)
			return nil
		})
	}
	return cmd
}
