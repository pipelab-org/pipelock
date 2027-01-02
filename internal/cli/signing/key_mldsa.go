// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signedexport"
	domsigning "github.com/luckyPipewrench/pipelock/internal/signing"
)

func keyGenerateMLDSACmd() *cobra.Command {
	var purpose, output string
	cmd := &cobra.Command{
		Use:   "generate-mldsa",
		Short: "Generate the ML-DSA-87 partner of a signing key",
		Long: `Create a new owner-only ML-DSA-87 seed file for one key purpose and print the
public key in hex. Use the purpose of the Ed25519 key it goes with. A verifier
that pins both public keys requires both signatures.

Some keys have a purpose of their own:
  license-root, license-issuer       licenses
  coverage-cert-signing              coverage certificates
  posture-capsule-signing            posture capsules
  workspace-statement-signing        workspace change statements
  installation-report-signing        installation reports`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if purpose != license.PurposeRootMLDSA && purpose != license.PurposeIssuerMLDSA && !signedexport.ValidPurpose(purpose) {
				if err := domsigning.KeyPurpose(purpose).Validate(); err != nil {
					return err
				}
			}
			public, err := pqsig.GenerateKeyFile(cliutil.OperatorPath(output), purpose)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), public); err != nil {
				return fmt.Errorf("write public key: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&purpose, "purpose", "", "key purpose, as listed by signing key generate --help")
	cmd.Flags().StringVar(&output, "out", "", "new private seed file (must not exist)")
	_ = cmd.MarkFlagRequired("purpose")
	_ = cmd.MarkFlagRequired("out")
	return cmd
}
