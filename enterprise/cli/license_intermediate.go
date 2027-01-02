//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package entcli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/spf13/cobra"
)

const (
	intermediateKeyFile  = "intermediate.key"
	intermediateCertFile = "intermediate.json"
	// defaultIntermediateValidity is the default validity window for a minted
	// intermediate. 90 days is the spec's short-lived target; the operator can
	// raise it up to the library's maxIntermediateValidity with --validity.
	defaultIntermediateValidity = 90 * 24 * time.Hour
)

// licenseIntermediateCmd returns the "license intermediate" subcommand group.
func licenseIntermediateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "intermediate",
		Short: "Mint and manage root-signed intermediate signing certificates",
		Long: `Manage the intermediate signing tier of the license PKI.

The offline ROOT key signs a short-lived INTERMEDIATE certificate; the online
license service then signs license tokens with the intermediate private key. A
service compromise loses the intermediate, never the root — revoke the
intermediate and mint a new one, the root never leaves the safe.`,
	}
	cmd.AddCommand(licenseIntermediateIssueCmd())
	return cmd
}

func licenseIntermediateIssueCmd() *cobra.Command {
	var (
		rootKeyPath           string
		rootMLDSAPath         string
		issuerKeyPath         string
		issuerMLDSAPublicPath string
		serial                string
		outDir                string
		validity              time.Duration
	)

	cmd := &cobra.Command{
		Use:   "issue",
		Short: "Mint a root-signed intermediate signing certificate",
		Long: `Mint a new intermediate signing certificate from the OFFLINE ROOT key.

This generates a fresh Ed25519 intermediate keypair, signs an intermediate
certificate over the public half with the root private key, and writes:

  - intermediate.key  (0600) — the intermediate PRIVATE key; deploy ONLY to the
                       license service (PIPELOCK_LICENSE_KEY signing key).
  - intermediate.json (0600) — the root-signed certificate; distribute to every
                       consumer (license_intermediate_file / the env).

The root private key is read, used to sign, and never copied or logged. Run this
on the offline (air-gapped) host that holds the root key, then move the two
outputs out by hand.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if serial == "" {
				return cliutil.ExitCodeError(1, fmt.Errorf("--serial is required (a unique id; it is the CRL revocation key)"))
			}
			if validity <= 0 {
				return cliutil.ExitCodeError(1, fmt.Errorf("--validity must be positive"))
			}
			if rootKeyPath == "" {
				home, err := os.UserHomeDir()
				if err != nil {
					return cliutil.ExitCodeError(1, fmt.Errorf("find home dir: %w", err))
				}
				rootKeyPath = filepath.Join(home, licenseDefaultDir, licensePrivKeyFile)
			}
			if outDir == "" {
				outDir = "."
			}

			rootPriv, err := signing.LoadPrivateKeyFile(rootKeyPath)
			if err != nil {
				return cliutil.ExitCodeError(1, fmt.Errorf("load root private key: %w", err))
			}

			if (rootMLDSAPath == "") != (issuerMLDSAPublicPath == "") {
				return fmt.Errorf("--root-mldsa-key and --issuer-mldsa-public-key-file must be supplied together")
			}
			if issuerKeyPath != "" && rootMLDSAPath == "" {
				return fmt.Errorf("--issuer-public-key requires dual intermediate issuance")
			}
			intPub, intPriv, err := loadOrGenerateLicenseIssuer(issuerKeyPath)
			if err != nil {
				return cliutil.ExitCodeError(1, err)
			}

			now := time.Now().UTC()
			payload := license.IntermediatePayload{
				Serial:    serial,
				Purpose:   license.PurposeLicenseSigning,
				Algorithm: license.AlgorithmEd25519,
				PublicKey: hex.EncodeToString(intPub),
				NotBefore: now.Add(-5 * time.Minute).Unix(),
				NotAfter:  now.Add(validity).Unix(),
				IssuedAt:  now.Unix(),
			}
			var cert license.Intermediate
			if rootMLDSAPath == "" {
				cert, err = license.SignIntermediate(payload, rootPriv)
			} else {
				cert, err = signDualIntermediate(payload, rootPriv, rootMLDSAPath, issuerMLDSAPublicPath)
			}
			if err != nil {
				return cliutil.ExitCodeError(1, fmt.Errorf("sign intermediate certificate: %w", err))
			}
			certBytes, err := cert.MarshalJSON()
			if err != nil {
				return cliutil.ExitCodeError(1, fmt.Errorf("marshal certificate: %w", err))
			}

			if err := os.MkdirAll(outDir, 0o750); err != nil {
				return cliutil.ExitCodeError(1, fmt.Errorf("create output dir: %w", err))
			}
			keyPath := filepath.Join(outDir, intermediateKeyFile)
			certPath := filepath.Join(outDir, intermediateCertFile)

			protected := map[string]string{"the root signing key": rootKeyPath}
			if rootMLDSAPath != "" {
				protected["the ML-DSA root signing key"] = rootMLDSAPath
				protected["the ML-DSA issuer public key"] = issuerMLDSAPublicPath
			}
			if issuerKeyPath != "" {
				protected["the issuer public key"] = issuerKeyPath
			}
			if err := cliutil.RefuseOutputAliases(protected, map[string]string{"certificate": certPath, "issuer key": keyPath}); err != nil {
				return cliutil.ExitCodeError(1, err)
			}
			if intPriv != nil {
				if err := atomicfile.WriteNew(keyPath, []byte(signing.EncodePrivateKey(intPriv)), 0o600); err != nil {
					return cliutil.ExitCodeError(1, fmt.Errorf("save intermediate private key: %w", err))
				}
			}
			if err := atomicfile.Write(certPath, certBytes, 0o600); err != nil {
				return cliutil.ExitCodeError(1, fmt.Errorf("write certificate: %w", err))
			}

			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Intermediate certificate issued:\n")
			_, _ = fmt.Fprintf(out, "  Serial:    %s\n", serial)
			_, _ = fmt.Fprintf(out, "  Not before:%s\n", time.Unix(cert.Payload.NotBefore, 0).UTC().Format(time.RFC3339))
			_, _ = fmt.Fprintf(out, "  Not after: %s\n", time.Unix(cert.Payload.NotAfter, 0).UTC().Format(time.RFC3339))
			_, _ = fmt.Fprintf(out, "  Cert:      %s (0600, distribute to consumers)\n", certPath)
			if intPriv != nil {
				_, _ = fmt.Fprintf(out, "  Key:       %s (0600, deploy ONLY to the license service)\n", keyPath)
			}
			_, _ = fmt.Fprintln(out, "Keep the root signing keys offline.")
			return nil
		},
	}

	cmd.Flags().StringVar(&rootKeyPath, "root-key", "", "path to the OFFLINE root private key (default: ~/.config/pipelock/license.key)")
	cmd.Flags().StringVar(&rootMLDSAPath, "root-mldsa-key", "", "offline ML-DSA root seed file")
	cmd.Flags().StringVar(&issuerMLDSAPublicPath, "issuer-mldsa-public-key-file", "", "public key file for the ML-DSA issuer")
	cmd.Flags().StringVar(&issuerKeyPath, "issuer-public-key", "", "existing Ed25519 issuer public key file or hex")
	cmd.Flags().StringVar(&serial, "serial", "", "unique serial / key id for this intermediate (required; the CRL revocation key)")
	cmd.Flags().StringVar(&outDir, "out", "", "output directory for intermediate.key + intermediate.json (default: current directory)")
	cmd.Flags().DurationVar(&validity, "validity", defaultIntermediateValidity, "validity window (e.g. 2160h for 90 days; capped by the library maximum)")
	return cmd
}

func loadOrGenerateLicenseIssuer(path string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if path != "" {
		key, err := signing.LoadPublicKey(path)
		if err != nil {
			return nil, nil, fmt.Errorf("load issuer public key: %w", err)
		}
		return key, nil, nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate intermediate keypair: %w", err)
	}
	return pub, priv, nil
}

func signDualIntermediate(payload license.IntermediatePayload, root ed25519.PrivateKey, rootPath, issuerPath string) (license.Intermediate, error) {
	rootPQ, err := pqsig.LoadKeyFile(rootPath, license.PurposeRootMLDSA)
	if err != nil {
		return license.Intermediate{}, fmt.Errorf("load ML-DSA root key: %w", err)
	}
	keys, err := license.LoadMLDSAPublicKeys(issuerPath)
	if err != nil {
		return license.Intermediate{}, fmt.Errorf("load ML-DSA issuer public key: %w", err)
	}
	if len(keys) != 1 {
		return license.Intermediate{}, fmt.Errorf("expected exactly one ML-DSA issuer public key")
	}
	return license.SignIntermediateDual(payload, root, rootPQ, keys[0])
}
