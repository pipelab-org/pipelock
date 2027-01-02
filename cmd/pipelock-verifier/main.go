// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package main is the entry point for pipelock-verifier, a self-contained
// binary that verifies Pipelock receipts, receipt chains, and Audit Packets.
//
// The binary is deliberately separate from `pipelock` so callers (CI runners,
// auditors, third parties) can drop in just the verifier without provisioning
// the full firewall stack. There is no network surface, no proxy, no scanner,
// and no config reload. It reads files, validates them, and exits.
//
// Subcommands:
//
//	audit-packet PATH   Validate an Audit Packet directory (packet.json plus
//	                    sibling artifacts) against the v0 schema, then
//	                    re-verify the embedded receipt chain and confirm the
//	                    packet's claimed verdict / receipt_count / totals
//	                    match the chain's actual contents.
//	chain PATH          Verify a v1 or v2 receipt chain (single .jsonl file
//	                    or a session directory).
//	evidence PATH       Alias for chain.
//	receipt PATH        Verify a single v1 or v2 receipt JSON file.
//	verify-run RUNDIR   Verify a playground demo run directory against the
//	                    full offline trust chain (launch manifest, audit
//	                    packet, witnesses, red-case calibration, and
//	                    host-containment).
//
// All subcommands accept --key (raw hex, public-key text, or file path) for
// trusted verification, and --json for machine-readable output. Exit codes:
// 0 valid, 1 invalid, 2 error, 64 usage error.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	witnesscmd "github.com/luckyPipewrench/pipelock/internal/receipt/witness/command"
)

const exitUsage = 64

func main() {
	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr))
}

// execute runs the verifier and returns its exit code. Every failure prints a
// one-line reason on stderr, here and only here: cobra's own error printing
// is silenced on every command, because the subcommands silence it so a
// failed report is not followed by a duplicate, and that left every failure
// with no report of its own (a missing path, a malformed key, a refused
// symlink) exiting non-zero with nothing on either stream.
func execute(args []string, stdout, stderr io.Writer) int {
	root := newRootCmd()
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	err := root.Execute()
	var status *cliutil.ExitError
	if err != nil && (!errors.As(err, &status) || status.Err != nil) {
		reason := strings.ReplaceAll(strings.TrimSpace(err.Error()), "\n", "; ")
		_, _ = fmt.Fprintf(stderr, "pipelock-verifier: %s\n", reason)
	}
	return exitCodeFor(err)
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "pipelock-verifier",
		Short: "Verify Pipelock receipts and Audit Packets",
		Long: `pipelock-verifier validates Pipelock action receipts, EvidenceReceipt v2
envelopes, receipt chains, and Audit Packets against their schema and signing rules. It is a
self-contained binary with no network surface; consumers can drop it into a
CI runner, an auditor's laptop, or an isolated environment.`,
		SilenceUsage: true,
		// execute prints every error once; see there.
		SilenceErrors: true,
		Version:       cliutil.Version,
	}
	root.SetFlagErrorFunc(usageFlagError)
	root.SetVersionTemplate(fmt.Sprintf(
		"pipelock-verifier %s (commit %s, built %s, %s)\n",
		cliutil.Version, cliutil.GitCommit, cliutil.BuildDate, cliutil.GoVersion,
	))

	root.AddCommand(newAuditPacketCmd())
	root.AddCommand(newChainCmd())
	root.AddCommand(newCompletenessCmd())
	root.AddCommand(newIndependentCmd())
	root.AddCommand(newProvenanceCmd())
	root.AddCommand(newReceiptCmd())
	root.AddCommand(newReplayCmd())
	root.AddCommand(newAARPCmd())
	root.AddCommand(newVerifyRunCmd())
	root.AddCommand(newV3Cmd())
	witness := &cobra.Command{Use: "witness", Short: "Check detached v3 receipt witnesses"}
	witness.AddCommand(witnesscmd.VerifyCmd())
	root.AddCommand(witness)

	return root
}

func exactOneArg(cmd *cobra.Command, args []string) error {
	if err := cobra.ExactArgs(1)(cmd, args); err != nil {
		return cliutil.ExitCodeError(exitUsage, err)
	}
	return nil
}

func usageFlagError(_ *cobra.Command, err error) error {
	return cliutil.ExitCodeError(exitUsage, err)
}
