// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	domsigning "github.com/luckyPipewrench/pipelock/internal/signing"
)

// TrustCmd returns the "trust" cobra command.
func TrustCmd() *cobra.Command {
	var keystoreDir, partnerPath string

	cmd := &cobra.Command{
		Use:   "trust <agent-name> <pubkey-file>",
		Short: "Add an agent's public key to the trusted keystore",
		Long: `Copies an agent's Ed25519 public key into the trusted keystore
(~/.pipelock/trusted_keys/<name>.pub). The key is validated before storing.

With --mldsa-key, both keys are stored in that file, and both signatures are
required from that agent from then on.

After trusting, you can verify that agent's signatures with 'pipelock verify'.

Examples:
  pipelock trust research-agent /path/to/research-agent.pub
  pipelock trust claude-code ~/.pipelock/agents/claude-code/id_ed25519.pub
  pipelock trust claude-code id_ed25519.pub --mldsa-key id_mldsa87.pub`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			pubKeyPath := args[1]
			out := cmd.OutOrStdout()

			dir, err := cliutil.ResolveKeystoreDir(keystoreDir)
			if err != nil {
				return err
			}
			ks := domsigning.NewKeystore(dir)

			partnerFlag := cmd.Flags().Changed("mldsa-key")
			if partnerFlag {
				err = ks.TrustKeys(name, pubKeyPath, partnerPath)
			} else {
				err = ks.TrustKey(name, pubKeyPath)
			}
			if err != nil {
				return err
			}

			key, err := ks.LoadTrustedVerifyKey(name)
			if err != nil {
				return err
			}

			_, _ = fmt.Fprintf(out, "Trusted agent %q\n", name)
			if key.Partner != nil && !partnerFlag {
				_, _ = fmt.Fprintln(out, "Its ML-DSA key is unchanged. If the agent has a new one, pass it with --mldsa-key")
			}
			_, _ = fmt.Fprintf(out, "Verify with: pipelock verify <file> --agent %s\n", name)
			return nil
		},
	}

	cmd.Flags().StringVar(&keystoreDir, "keystore", "", "keystore directory (default ~/.pipelock)")
	cmd.Flags().StringVar(&partnerPath, "mldsa-key", "", "the agent's ML-DSA-87 public key file")
	return cmd
}
