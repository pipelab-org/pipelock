//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package entcli

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/spf13/cobra"
)

// licenseCRLCmd returns the "license crl" subcommand group for inspecting and
// verifying signed license revocation lists (CRLs).
//
// CRL *issuance* (signing) is deliberately NOT a CLI capability: the cluster
// license-service owns the canonical revocation list, so revocation issuance
// stays there. A CRL generation number does not make it safe for an offline
// signer to issue an arbitrary subset of that list. The CLI provides only the
// read-side operations operators need in the field: decode a CRL and verify its
// signature/expiry.
func licenseCRLCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "crl",
		Short: "Inspect and verify signed license revocation lists (CRLs)",
		Long: `Inspect and verify signed license revocation lists (CRLs).

CRLs are ISSUED (signed) by the cluster license-service, which owns the
canonical revocation list. These commands are the read side: decode a CRL to
see what it revokes, and verify its signature and expiry against a public key.`,
	}
	cmd.AddCommand(
		licenseCRLInspectCmd(),
		licenseCRLVerifyCmd(),
		licenseCRLResetHighWaterCmd(),
	)
	return cmd
}

// crlInspectReport is the JSON shape for `crl inspect --json`. It carries the
// decoded payload plus the computed digest; it never asserts the signature is
// valid (inspect does not verify).
type crlInspectReport struct {
	SignatureVerified    bool                          `json:"signature_verified"`
	Version              int                           `json:"version"`
	IssuedAt             string                        `json:"issued_at"`
	ExpiresAt            string                        `json:"expires_at"`
	Expired              bool                          `json:"expired"`
	SHA256               string                        `json:"sha256"`
	Revoked              []license.RevokedLicense      `json:"revoked,omitempty"`
	RevokedIntermediates []license.RevokedIntermediate `json:"revoked_intermediates,omitempty"`
}

func licenseCRLInspectCmd() *cobra.Command {
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "inspect FILE",
		Short: "Decode and display a CRL without verifying the signature",
		Long: `Decode a signed CRL file and display the revoked license IDs and
intermediate serials it carries. The signature is NOT verified -- use
'license crl verify' for that. Inspect is for seeing what a CRL claims.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			data, err := license.LoadCRLFile(args[0])
			if err != nil {
				return cliutil.ExitCodeError(1, err)
			}
			var crl license.CRL
			if err := json.Unmarshal(data, &crl); err != nil {
				return cliutil.ExitCodeError(1, fmt.Errorf("decode CRL: %w", err))
			}

			now := time.Now()
			expired := crl.Payload.ExpiresAt > 0 && now.Unix() > crl.Payload.ExpiresAt

			if jsonOutput {
				report := crlInspectReport{
					SignatureVerified:    false,
					Version:              crl.Payload.Version,
					IssuedAt:             time.Unix(crl.Payload.IssuedAt, 0).UTC().Format(time.RFC3339),
					ExpiresAt:            time.Unix(crl.Payload.ExpiresAt, 0).UTC().Format(time.RFC3339),
					Expired:              expired,
					SHA256:               crl.SHA256,
					Revoked:              crl.Payload.Revoked,
					RevokedIntermediates: crl.Payload.RevokedIntermediates,
				}
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(report); err != nil {
					return cliutil.ExitCodeError(1, fmt.Errorf("encode CRL JSON: %w", err))
				}
				return nil
			}

			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "CRL contents (signature NOT verified):\n")
			_, _ = fmt.Fprintf(out, "  Version:  %d\n", crl.Payload.Version)
			_, _ = fmt.Fprintf(out, "  Issued:   %s\n", time.Unix(crl.Payload.IssuedAt, 0).UTC().Format(time.RFC3339))
			_, _ = fmt.Fprintf(out, "  Expires:  %s\n", time.Unix(crl.Payload.ExpiresAt, 0).UTC().Format(time.RFC3339))
			if expired {
				_, _ = fmt.Fprintf(out, "  Status:   EXPIRED (signature not checked)\n")
			} else {
				_, _ = fmt.Fprintf(out, "  Status:   not expired (signature not checked)\n")
			}
			_, _ = fmt.Fprintf(out, "  SHA256:   %s\n", crl.SHA256)
			_, _ = fmt.Fprintf(out, "  Revoked licenses (%d):\n", len(crl.Payload.Revoked))
			for _, r := range crl.Payload.Revoked {
				_, _ = fmt.Fprintf(out, "    - %s", r.ID)
				if r.Reason != "" {
					_, _ = fmt.Fprintf(out, " (%s)", r.Reason)
				}
				_, _ = fmt.Fprintf(out, "\n")
			}
			if len(crl.Payload.RevokedIntermediates) > 0 {
				_, _ = fmt.Fprintf(out, "  Revoked intermediates (%d):\n", len(crl.Payload.RevokedIntermediates))
				for _, r := range crl.Payload.RevokedIntermediates {
					_, _ = fmt.Fprintf(out, "    - %s", r.Serial)
					if r.Reason != "" {
						_, _ = fmt.Fprintf(out, " (%s)", r.Reason)
					}
					_, _ = fmt.Fprintf(out, "\n")
				}
			}
			_, _ = fmt.Fprintf(out, "\n  WARNING: inspect does not verify the signature.\n"+
				"  Run 'pipelock license crl verify %s' to check it cryptographically.\n", args[0])
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOutput, "json", false, "output as JSON")
	return cmd
}

func licenseCRLVerifyCmd() *cobra.Command {
	var (
		publicKey       string
		publicMLDSAFile string
		configFile      string
	)

	cmd := &cobra.Command{
		Use:   "verify FILE",
		Short: "Verify the signature and expiry of a CRL file",
		Long: `Load a CRL file, verify its signatures, and check that it has
not expired. The public key is resolved in this order:

  1. --public-key (a key file path or a raw hex value)
  2. the embedded build key, if the binary was built with one
  3. the configured license public key (config file or PIPELOCK_LICENSE_PUBLIC_KEY)

Exit code 0: valid signature and not expired.
Exit code 1: invalid signature, expired, malformed, or no public key available.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pubKey, keys, err := resolveCRLVerifyKeys(publicKey, publicMLDSAFile, configFile)
			if err != nil {
				return cliutil.ExitCodeError(1, err)
			}

			crl, err := license.LoadAndVerifyCRL(args[0], pubKey, time.Now(), keys...)
			if err != nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "CRL verification FAILED: %v\n", err)
				return cliutil.ExitCodeError(1, err)
			}

			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "CRL verification OK\n")
			_, _ = fmt.Fprintf(out, "  Expires:  %s\n", time.Unix(crl.Payload.ExpiresAt, 0).UTC().Format(time.RFC3339))
			_, _ = fmt.Fprintf(out, "  SHA256:   %s\n", crl.SHA256)
			_, _ = fmt.Fprintf(out, "  Revoked licenses: %d\n", len(crl.Payload.Revoked))
			_, _ = fmt.Fprintf(out, "  Revoked intermediates: %d\n", len(crl.Payload.RevokedIntermediates))
			return nil
		},
	}

	cmd.Flags().StringVar(&publicKey, "public-key", "", "public key file path or hex value (default: embedded key, then configured key)")
	cmd.Flags().StringVar(&publicMLDSAFile, "mldsa-public-key-file", "", "explicit ML-DSA public key file for v2 verification with --public-key")
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file used to resolve the license public key")
	return cmd
}

func licenseCRLResetHighWaterCmd() *cobra.Command {
	var generation uint64

	cmd := &cobra.Command{
		Use:   "reset-highwater FILE --generation N",
		Short: "Explicitly reset the local CRL rollback high-water",
		Long: `Explicitly reset the local CRL rollback high-water.

Use this only for an operator-approved migration or recovery after restoring
trusted CRL state. The reset writes both durable local high-water records; normal
verification never resets them implicitly.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("generation") {
				return cliutil.ExitCodeError(1, errors.New("--generation is required"))
			}
			if err := license.ResetCRLHighWater(args[0], generation); err != nil {
				return cliutil.ExitCodeError(1, err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "CRL high-water reset\n")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  File:       %s\n", filepath.Clean(args[0]))
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Generation: %s\n", strconv.FormatUint(generation, 10))
			return nil
		},
	}
	cmd.Flags().Uint64Var(&generation, "generation", 0, "trusted CRL generation to seed as the rollback floor")
	return cmd
}

// resolveCRLVerifyKeys selects either the explicit pair or the configured
// trust source. An explicit Ed25519 key never borrows a different root's partner.
func resolveCRLVerifyKeys(publicKey, publicMLDSAFile, configFile string) (ed25519.PublicKey, []*pqsig.PublicKey, error) {
	if publicKey != "" {
		key, err := signing.LoadPublicKey(publicKey)
		if err != nil {
			return nil, nil, fmt.Errorf("load --public-key: %w", err)
		}
		if publicMLDSAFile == "" {
			return key, nil, nil
		}
		keys, err := license.LoadMLDSAPublicKeys(publicMLDSAFile)
		return key, keys, err
	}
	if publicMLDSAFile != "" {
		return nil, nil, errors.New("--mldsa-public-key-file requires --public-key")
	}
	cfg, err := loadLicenseStatusConfig(configFile)
	if err != nil {
		return nil, nil, err
	}
	key, err := licenseStatusPublicKey(cfg)
	if err != nil {
		return nil, nil, errors.New("no license public key available: pass --public-key, build with an embedded key, or set PIPELOCK_LICENSE_PUBLIC_KEY")
	}
	keys := cfg.LicenseMLDSARoots
	if keys == nil {
		keys = license.ResolveMLDSARoots(cfg.LicenseMLDSAPublicKeyFile)
	}
	return key, keys, nil
}
