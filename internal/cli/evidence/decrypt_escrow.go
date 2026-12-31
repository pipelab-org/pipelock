// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/escrow"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func decryptEscrowCmd() *cobra.Command {
	var out, keyFile string
	cmd := &cobra.Command{
		Use:   "decrypt-escrow <file.raw.enc>",
		Short: "Recover raw flight-recorder escrow into a new private file",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			path := args[0]
			name := filepath.Base(path)
			if !strings.HasSuffix(name, ".raw.enc") {
				return fmt.Errorf("input must have its original .raw.enc basename")
			}
			keys, err := cliutil.ReadEscrowKeys("", []string{keyFile})
			if err != nil {
				return err
			}
			// Raw detail is a standalone artifact and can be larger than a
			// receipt shard. Keep a separate ceiling for one offline read.
			const maxRawEscrowBytes = 256 << 20
			frame, err := recorder.ReadEvidenceFileBounded(path, maxRawEscrowBytes)
			if err != nil {
				return fmt.Errorf("read raw escrow sidecar: %w", err)
			}
			plaintext, err := keys.Open(escrow.Binding{Kind: escrow.RecorderRaw, Ref: name}, frame)
			if err != nil {
				return fmt.Errorf("decrypt raw escrow sidecar: %w", err)
			}
			if err := atomicfile.WriteNew(out, plaintext, 0o600); err != nil {
				return fmt.Errorf("write recovered raw escrow: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&keyFile, "key-file", "", "escrow private key file (required)")
	cmd.Flags().StringVar(&out, "out", "", "new plaintext output file (required, mode 0600)")
	for _, flag := range []string{"key-file", "out"} {
		if err := cmd.MarkFlagRequired(flag); err != nil {
			panic(err)
		}
	}
	return cmd
}
