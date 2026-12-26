// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package command

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
)

// BindCallerSummary adds an explicitly requested diagnostic on stderr. The
// result and projection documents keep their existing canonical encodings.
func BindCallerSummary(cmd *cobra.Command, enabled *bool) {
	cmd.Flags().BoolVar(enabled, "caller-summary", false, "v3: count recorded caller assertions on stderr for a valid, pinned result")
}

// VerifyForDisplay counts assertions only from the verifier's staged input.
// Never reopen a file, collect personal identifiers or combine action IDs
// across writers. One decision can account for several action records.
func VerifyForDisplay(cmd *cobra.Command, paths []string, opts v3.Options, summary bool) (v3.Result, error) {
	if !summary {
		return v3.VerifyPaths(cmd.Context(), paths, opts)
	}
	var none, door, other uint64
	result, err := v3.VerifyPathsWithActions(cmd.Context(), paths, opts, func(a v3.Action) error {
		switch a.Caller.Authn {
		case "none":
			none++
		case "mcp_door_verified":
			door++
		default:
			other++
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	if result.Verdict != "VALID" || result.TrustState != "pinned" || other != 0 {
		_, err = fmt.Fprintln(cmd.ErrOrStderr(), "Caller summary unavailable. It requires a valid, pinned v3 result with recognized caller assertions.")
	} else {
		_, err = fmt.Fprintf(cmd.ErrOrStderr(), "Caller assertions in v3 action records (several can belong to one decision)  none=%d  mcp_door_verified=%d\n", none, door)
	}
	if err != nil {
		return result, fmt.Errorf("write v3 caller summary: %w", err)
	}
	return result, nil
}
