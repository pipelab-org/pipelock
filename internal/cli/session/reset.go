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
	resetUse   = "reset <key>"
	resetShort = "Clear adaptive score and scoped airlock without tearing down connections"
)

func resetCmd(flags *rootFlags) *cobra.Command {
	var jsonOutput bool
	cmd := &cobra.Command{
		Use:   resetUse,
		Short: resetShort,
		Long: `Clear this identity session's adaptive threat score, escalation
level, destination-scoped airlock, session-wide airlock, and block_all
flags. In-flight connections are left running. When the key includes a
client IP, reset may also clear shared per-IP state and enabled
cross-request entropy/fragment tracking for that IP.

Reset keeps the current task and exposure/taint state. Terminate keeps
task and exposure state too; start a new task only at a real context
change (pending delivery can keep exposure active).

Release changes airlock tiers only and leaves adaptive scores and
block_all in place. If inspect shows an elevated adaptive score or
blocked destination scope on an identity session, reset is the command
that clears adaptive state.

Invocation sessions (mcp-stdio-/mcp-http-/mcp-ws-) cannot be reset
via the admin API — they are rejected with a 400 error. A signed
--adaptive-reset-file control applies only to local subprocess MCP
servers.

Examples:
  pipelock session reset "agent|10.0.0.1"
  pipelock session reset "agent|10.0.0.1" --json`,
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.Flags().BoolVar(&jsonOutput, flagJSON, false, usageJSON)

	cmd.RunE = func(c *cobra.Command, args []string) error {
		key := args[0]
		return runClientCmd(flags, c.Context(), c.OutOrStdout(), func(ctx context.Context, client *Client, out io.Writer) error {
			resp, err := client.Reset(ctx, key)
			if err != nil {
				return err
			}
			if jsonOutput {
				return writeJSON(out, resp)
			}
			if _, err := fmt.Fprintf(out, "reset %s: reset=%t previous_level=%s previous_score=%.2f ip_cleared=%t cee_cleared=%t\n",
				resp.Key, resp.Reset, resp.PreviousLevel, resp.PreviousScore, resp.IPStateCleared, resp.CEEStateCleared); err != nil {
				return err
			}
			if !resp.Reset {
				if _, err := fmt.Fprintln(out, "no session matched that key; nothing was reset. check the key with `pipelock session list`."); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return cmd
}
