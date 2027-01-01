// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/escrow"
)

func generateEscrowKeyCmd() *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use:   "generate-escrow",
		Short: "Generate a hybrid escrow keypair and print its public key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			public, private, err := escrow.Generate()
			if err != nil {
				return err
			}
			if err := atomicfile.WriteNew(out, []byte(private+"\n"), 0o600); err != nil {
				return fmt.Errorf("write escrow private key: %w", err)
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), public); err != nil {
				return fmt.Errorf("print escrow public key: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "new private key file (required, mode 0600)")
	if err := cmd.MarkFlagRequired("out"); err != nil {
		panic(err)
	}
	return cmd
}
