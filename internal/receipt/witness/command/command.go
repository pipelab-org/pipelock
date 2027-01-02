// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package command provides the shared witness CLI.
package command

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/receipt/witness"
)

const configExit = cliutil.ExitConfig

// Group creates the witness command family. The standalone verifier exposes
// only the verification command.
func Group() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "witness",
		Short: "Check detached receipt witnesses",
		Long: "A detached witness binds the exact receipt file bytes when the witness key signs. " +
			"It provides no trusted time, does not prove every event was recorded, and cannot repair doubtful history.",
	}
	cmd.AddCommand(VerifyCmd(), signCmd())
	return cmd
}

func signCmd() *cobra.Command {
	var private, output string
	cmd := configure(&cobra.Command{Use: "sign PATH...", Short: "Sign a complete, pinned and closed v3 receipt history"},
		func(cmd *cobra.Command, paths []string, pin ed25519.PublicKey) witness.Report {
			return witness.Sign(cmd.Context(), paths, pin, cliutil.OperatorPath(private), cliutil.OperatorPath(output))
		})
	requiredPath(cmd, &private, "signing-key", "witness private seed file from signing key generate-witness")
	requiredPath(cmd, &output, "out", "new witness file (must not exist)")
	return cmd
}

// VerifyCmd constructs the shared native verification command.
func VerifyCmd() *cobra.Command {
	var packet string
	var directory bool
	var public, prior []string
	cmd := configure(&cobra.Command{Use: "verify PATH...", Short: "Require matching receipt and detached witness signatures"},
		func(cmd *cobra.Command, paths []string, pin ed25519.PublicKey) witness.Report {
			pins := make([]string, 0, len(public))
			for _, path := range public {
				pins = append(pins, cliutil.OperatorPath(path))
			}
			if directory {
				if len(paths) != 1 || packet != "" {
					return witness.Report{Receipt: "not_verified", Witness: "not_checked", ExitCode: configExit, Error: "--directory requires one directory path and no --witness"}
				}
				keys, err := v3.DecodeKeys(prior)
				if err != nil {
					return witness.Report{Receipt: "not_verified", Witness: "not_checked", ExitCode: configExit, Error: err.Error()}
				}
				return witness.VerifyDirectory(cmd.Context(), paths[0], append([]ed25519.PublicKey{pin}, keys...), pins)
			}
			if packet == "" || len(prior) > 0 {
				return witness.Report{Receipt: "not_verified", Witness: "not_checked", ExitCode: configExit, Error: "pass --witness for one statement or --directory for automatic witness coverage"}
			}
			return witness.Verify(cmd.Context(), paths, pin, pins, cliutil.OperatorPath(packet))
		})
	cmd.Flags().StringVar(&packet, "witness", "", "detached witness file")
	cmd.Flags().BoolVar(&directory, "directory", false, "require an automatic witness for each chain in an evidence directory")
	cmd.Flags().StringArrayVar(&prior, "prior-key", nil, "additional pinned Ed25519 receipt key in directory mode (repeatable)")
	cmd.Flags().StringArrayVar(&public, "witness-key", nil, "independently pinned ML-DSA-87 public key file (repeatable)")
	_ = cmd.MarkFlagRequired("witness-key")
	cmd.Long = "Verify a detached statement against pinned receipt and witness keys, or pass --directory to report which ranges have automatic witnesses. For original closed-history witnesses, give receipt files in their signing order."
	return cmd
}

func configure(cmd *cobra.Command, run func(*cobra.Command, []string, ed25519.PublicKey) witness.Report) *cobra.Command {
	var rawKey string
	var asJSON bool
	cmd.Long = cmd.Short + ". Supply explicit receipt file paths in the same order for signing and verification. " +
		"A detached witness binds exact bytes and provides no trusted time or guarantee that every event was recorded."
	cmd.RunE = cliutil.WithOperatorPaths(func(cmd *cobra.Command, paths []string) error {
		if len(paths) == 0 {
			return cliutil.ExitCodeError(configExit, errors.New("expected at least one receipt file"))
		}
		keys, err := v3.DecodeKeys([]string{rawKey})
		if err != nil || hex.EncodeToString(keys[0]) != rawKey {
			return cliutil.ExitCodeError(configExit, errors.New("--key must be a lowercase hexadecimal Ed25519 receipt pin"))
		}
		return render(cmd, run(cmd, paths, keys[0]), asJSON)
	})
	// Classify missing options as v3 input errors before Cobra checks them.
	cmd.PreRunE = func(cmd *cobra.Command, _ []string) error {
		if err := cmd.ValidateRequiredFlags(); err != nil {
			return cliutil.ExitCodeError(configExit, err)
		}
		return nil
	}
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return cliutil.ExitCodeError(configExit, err)
	})
	cmd.Flags().StringVar(&rawKey, "key", "", "independently pinned Ed25519 receipt public key in lowercase hex")
	_ = cmd.MarkFlagRequired("key")
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the receipt and witness result as JSON")
	return cmd
}

func requiredPath(cmd *cobra.Command, dst *string, name, usage string) {
	cmd.Flags().StringVar(dst, name, "", usage)
	_ = cmd.MarkFlagRequired(name)
}

// RenderCoverage prints the signed range and the observed end of each chain.
func RenderCoverage(cmd *cobra.Command, report witness.Report) error {
	for _, chain := range report.Coverage {
		through, end := "none", "unknown"
		if chain.Through != nil {
			through = fmt.Sprintf("0–%d (%s)", *chain.Through, chain.State)
		}
		if chain.PresentedThrough != nil {
			end = fmt.Sprintf("%d", *chain.PresentedThrough)
		}
		if chain.Format == evidencewitness.Group && chain.Through != nil {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %q %q: witnessed %s manifest for %d members\n", chain.Format, chain.Location, chain.Chain, chain.State, chain.Members); err != nil {
				return err
			}
		} else if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %q %q: witnessed %s, presented through %s\n", chain.Format, chain.Location, chain.Chain, through, end); err != nil {
			return err
		}
		if chain.TornTail {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), "Torn legacy tail outside witness coverage"); err != nil {
				return err
			}
		}
		if chain.Error != "" {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), chain.Error); err != nil {
				return err
			}
		}
	}
	return nil
}

func render(cmd *cobra.Command, report witness.Report, asJSON bool) error {
	out := cmd.OutOrStdout()
	var err error
	if asJSON {
		err = json.NewEncoder(out).Encode(report)
	} else {
		_, err = fmt.Fprintf(out, "Receipt: %s\nWitness: %s\n", report.Receipt, report.Witness)
		if err == nil {
			err = RenderCoverage(cmd, report)
		}
		if err == nil && report.Error != "" {
			_, err = fmt.Fprintln(out, report.Error)
		}
	}
	if err != nil {
		return cliutil.ExitCodeError(configExit, fmt.Errorf("write witness result: %w", err))
	}
	if report.ExitCode != 0 {
		return &cliutil.ExitError{Code: report.ExitCode}
	}
	return nil
}
