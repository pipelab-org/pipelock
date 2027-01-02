// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/receipt/witness"
)

func keyGenerateWitnessCmd() *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "generate-witness",
		Short: "Generate an ML-DSA-87 receipt witness key",
		Long:  "Create a new owner-only receipt witness seed file and print the public pin as lowercase hexadecimal.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if output == "" {
				return errors.New("expected a private seed output path")
			}
			pin, err := witness.GenerateKey(cliutil.OperatorPath(output))
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), pin); err != nil {
				return fmt.Errorf("write public witness pin: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&output, "out", "", "new private seed file (must not exist)")
	_ = cmd.MarkFlagRequired("out")
	return cmd
}
