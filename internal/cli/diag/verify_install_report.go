// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
	"github.com/luckyPipewrench/pipelock/internal/signedexport"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func verifyInstallReportCmd() *cobra.Command {
	var key, mldsaPin string
	var jsonOutput bool
	cmd := &cobra.Command{
		Use:   "report <file>",
		Short: "Verify the signatures on a saved installation report",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed(signedexport.PinFlag) && mldsaPin == "" {
				return fmt.Errorf("--%s requires a nonempty pin", signedexport.PinFlag)
			}
			path := cliutil.OperatorPath(args[0])
			data, err := securefile.Read(path, securefile.Options{MaxBytes: 1 << 20})
			if err != nil {
				return fmt.Errorf("read installation report: %w", err)
			}
			pub, err := signing.LoadPublicKey(key)
			if err != nil {
				return fmt.Errorf("load Ed25519 public key: %w", err)
			}
			if err := verifySavedInstallReport(data, pub); err != nil {
				return err
			}
			mldsaID, err := signedexport.Install.Verify(path, data, mldsaPin)
			if err != nil {
				return err
			}
			var checked string
			if mldsaID != "" {
				checked = signedexport.Checked(mldsaID)
			}
			if jsonOutput {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
					Verified          bool   `json:"verified"`
					SignaturesChecked string `json:"signatures_checked,omitempty"`
				}{Verified: true, SignaturesChecked: checked})
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), "Installation report signature verified"); err != nil {
				return err
			}
			if checked != "" {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Signatures checked: %s\n", checked)
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&key, "key", "", "trusted Ed25519 public key in hex or a public key file")
	cmd.Flags().StringVar(&mldsaPin, signedexport.PinFlag, "", signedexport.PinHelp)
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "print signature verification as JSON")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}

func verifySavedInstallReport(data []byte, pub ed25519.PublicKey) error {
	var report VerifyReport
	if err := jsonscan.DecodeStrict(data, &report); err != nil {
		return fmt.Errorf("decode installation report: %w", err)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(report.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("installation report has no valid Ed25519 signature encoding")
	}
	canonical, err := verifyReportSignable(report)
	if err != nil {
		return fmt.Errorf("encode installation report for verification: %w", err)
	}
	if !ed25519.Verify(pub, canonical, sig) {
		return errors.New("installation report Ed25519 signature verification failed")
	}
	return nil
}
