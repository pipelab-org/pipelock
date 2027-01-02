// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	domsigning "github.com/luckyPipewrench/pipelock/internal/signing"
)

// KeygenCmd returns the "keygen" cobra command.
func KeygenCmd() *cobra.Command {
	var keystoreDir string
	var force, partner bool

	cmd := &cobra.Command{
		Use:   "keygen <agent-name>",
		Short: "Generate an Ed25519 key pair for an agent",
		Long: `Generates an Ed25519 signing key pair and stores it in the pipelock
keystore (~/.pipelock/agents/<name>/). The public key can be shared with other
agents via 'pipelock trust'.

--mldsa also gives the agent an ML-DSA-87 key, which protects its signatures if
Ed25519 is broken by a quantum computer. It adds one to an existing agent without
changing its Ed25519 key. From then on this keystore requires both signatures
from the agent, so sign its files again.

--mldsa applies to detached file, integrity, assess, and audit bundle signatures.
pipelock learn commands still sign contract and shadow envelopes with Ed25519 only.

Examples:
  pipelock keygen claude-code
  pipelock keygen research-agent --force
  pipelock keygen claude-code --mldsa`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			out := cmd.OutOrStdout()

			dir, err := cliutil.ResolveKeystoreDir(keystoreDir)
			if err != nil {
				return err
			}
			ks := domsigning.NewKeystore(dir)

			if partner && !force {
				added, err := ks.AddPartner(name)
				if err != nil && !errors.Is(err, domsigning.ErrNoAgentKeyPair) {
					return err
				}
				if err == nil {
					if !added {
						_, _ = fmt.Fprintf(out, "Agent %q already has an ML-DSA key\n", name)
						return nil
					}
					_, _ = fmt.Fprintf(out, "ML-DSA key added for agent %q. Sign its files again\n", name)
					_, _ = fmt.Fprintf(out, "Share with: pipelock trust %s %s --mldsa-key %s\n", name, ks.PublicKeyPath(name), ks.PartnerPublicKeyPath(name))
					return nil
				}
			}
			switch {
			case force && partner:
				_, err = ks.ForceGenerateAgentWithPartner(name)
			case force:
				_, err = ks.ForceGenerateAgent(name)
			case partner:
				_, err = ks.GenerateAgentWithPartner(name)
			default:
				_, err = ks.GenerateAgent(name)
			}
			if err != nil {
				return err
			}
			pubPath := ks.PublicKeyPath(name)
			_, _ = fmt.Fprintf(out, "Key pair generated for agent %q\n", name)
			_, _ = fmt.Fprintf(out, "Public key: %s\n", pubPath)
			share := fmt.Sprintf("pipelock trust %s %s", name, pubPath)
			if key, err := ks.ResolveVerifyKey(name); err != nil {
				return err
			} else if key.Partner != nil {
				share += " --mldsa-key " + ks.PartnerPublicKeyPath(name)
			}
			_, _ = fmt.Fprintf(out, "Share with: %s\n", share)
			return nil
		},
	}

	cmd.Flags().StringVar(&keystoreDir, "keystore", "", "keystore directory (default ~/.pipelock)")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing keys")
	cmd.Flags().BoolVar(&partner, "mldsa", false, "also generate an ML-DSA-87 key, or add one to an existing agent")
	return cmd
}
