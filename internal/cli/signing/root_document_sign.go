// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
	domsigning "github.com/luckyPipewrench/pipelock/internal/signing"
)

const rootDocumentBodyMaxBytes = 64 << 10

func recoverySignCmd() *cobra.Command {
	var bodyPath, out, key, partnerKey string
	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Sign a recovery authorization with the recovery root",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var body domsigning.RecoveryAuthorizationBody
			if err := readRootDocumentBody(bodyPath, &body); err != nil {
				return err
			}
			if err := body.Validate(); err != nil {
				return err
			}
			issuedAt, err := time.Parse(time.RFC3339, body.IssuedAt)
			if err != nil {
				return err
			}
			expiresAt, err := time.Parse(time.RFC3339, body.ExpiresAt)
			if err != nil {
				return err
			}
			if !expiresAt.After(issuedAt) {
				return fmt.Errorf("recovery authorization expires_at must be after issued_at")
			}
			if expiresAt.Sub(issuedAt) > time.Hour {
				return fmt.Errorf("recovery authorization lifetime exceeds 1h")
			}
			_, _, priv, err := loadKeyFile(key, domsigning.PurposeRecoveryRoot)
			if err != nil {
				return err
			}
			defer clear(priv)
			partner, err := pqsig.LoadOptionalKeyFile(partnerKey, string(domsigning.PurposeRecoveryRoot))
			if err != nil {
				return fmt.Errorf("--mldsa-signing-key: %w", err)
			}
			preimage, err := body.SignablePreimage()
			if err != nil {
				return err
			}
			signature, partnerSignature, err := signRootDocument(domsigning.DomainRecoveryAuthorization, preimage, priv, partner)
			if err != nil {
				return err
			}
			return writeRootDocument(cmd, out, domsigning.RecoveryAuthorizationEnvelope{
				Body: body, Signature: signature, MLDSASignature: partnerSignature,
			})
		},
	}
	bindRootDocumentFlags(cmd, &bodyPath, &out)
	cmd.Flags().StringVar(&key, "signing-key", "", "recovery-root Ed25519 key file")
	cmd.Flags().StringVar(&partnerKey, "mldsa-signing-key", "", "recovery-root ML-DSA partner key file")
	_ = cmd.MarkFlagRequired("signing-key")
	return cmd
}

func transitionSignCmd() *cobra.Command {
	var bodyPath, out, oldKey, newKey, oldPartnerKey, newPartnerKey string
	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Sign a transition with the old and replacement roots",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var body domsigning.RootTransitionBody
			if err := readRootDocumentBody(bodyPath, &body); err != nil {
				return err
			}
			if err := body.Validate(); err != nil {
				return err
			}
			purpose := domsigning.KeyPurpose(body.RootKind)
			_, oldPub, oldPriv, err := loadKeyFile(oldKey, purpose)
			if err != nil {
				return fmt.Errorf("--old-signing-key: %w", err)
			}
			defer clear(oldPriv)
			_, newPub, newPriv, err := loadKeyFile(newKey, purpose)
			if err != nil {
				return fmt.Errorf("--new-signing-key: %w", err)
			}
			defer clear(newPriv)
			if err := domsigning.VerifyFingerprint(oldPub, body.OldFingerprint); err != nil {
				return fmt.Errorf("old_fingerprint: %w", err)
			}
			if err := domsigning.VerifyFingerprint(newPub, body.NewFingerprint); err != nil {
				return fmt.Errorf("new_fingerprint: %w", err)
			}
			oldPartner, err := pqsig.LoadOptionalKeyFile(oldPartnerKey, string(purpose))
			if err != nil {
				return fmt.Errorf("--old-mldsa-signing-key: %w", err)
			}
			newPartner, err := pqsig.LoadOptionalKeyFile(newPartnerKey, string(purpose))
			if err != nil {
				return fmt.Errorf("--new-mldsa-signing-key: %w", err)
			}
			if newPartner != nil {
				pin := pqsig.EncodePublicKey(newPartner.PublicKey())
				if body.NewMLDSAPublicKeyHex != "" {
					declared, err := pqsig.ParsePublicKey(body.NewMLDSAPublicKeyHex)
					if err != nil {
						return fmt.Errorf("new_mldsa_public_key_hex: %w", err)
					}
					if !declared.Equal(newPartner.PublicKey()) {
						return fmt.Errorf("new_mldsa_public_key_hex differs from --new-mldsa-signing-key")
					}
				}
				body.NewMLDSAPublicKeyHex = pin
			} else if oldPartner != nil || body.NewMLDSAPublicKeyHex != "" {
				return fmt.Errorf("--new-mldsa-signing-key is required for a transition to a specified partner or from a dual root")
			}
			if oldPartner != nil && pqsig.KeyID(oldPartner.PublicKey()) == pqsig.KeyID(newPartner.PublicKey()) {
				return fmt.Errorf("old and new ML-DSA root keys must differ")
			}
			preimage, err := body.SignablePreimage()
			if err != nil {
				return err
			}
			oldSignature, oldPartnerSignature, err := signRootDocument(domsigning.DomainRootTransition, preimage, oldPriv, oldPartner)
			if err != nil {
				return err
			}
			newSignature, newPartnerSignature, err := signRootDocument(domsigning.DomainRootTransition, preimage, newPriv, newPartner)
			if err != nil {
				return err
			}
			return writeRootDocument(cmd, out, domsigning.RootTransitionEnvelope{
				Body: body, OldSignature: oldSignature, NewSignature: newSignature,
				OldMLDSASignature: oldPartnerSignature, NewMLDSASignature: newPartnerSignature,
			})
		},
	}
	bindRootDocumentFlags(cmd, &bodyPath, &out)
	cmd.Flags().StringVar(&oldKey, "old-signing-key", "", "old Ed25519 root key file")
	cmd.Flags().StringVar(&newKey, "new-signing-key", "", "new Ed25519 root key file")
	cmd.Flags().StringVar(&oldPartnerKey, "old-mldsa-signing-key", "", "old ML-DSA root partner key file")
	cmd.Flags().StringVar(&newPartnerKey, "new-mldsa-signing-key", "", "new ML-DSA root partner key file")
	_ = cmd.MarkFlagRequired("old-signing-key")
	_ = cmd.MarkFlagRequired("new-signing-key")
	return cmd
}

func bindRootDocumentFlags(cmd *cobra.Command, bodyPath, out *string) {
	cmd.Flags().StringVar(bodyPath, "body", "", "JSON file containing the unsigned document body")
	cmd.Flags().StringVar(out, "out", "", "new JSON file for the signed document")
	_ = cmd.MarkFlagRequired("body")
	_ = cmd.MarkFlagRequired("out")
}

func readRootDocumentBody(path string, body any) error {
	data, err := securefile.Read(cliutil.OperatorPath(path), securefile.Options{
		MaxBytes: rootDocumentBodyMaxBytes, DisallowedPerms: securefile.DisallowGroupOrWorldWrite,
	})
	if err != nil {
		return fmt.Errorf("read unsigned root document: %w", err)
	}
	if err := contract.DecodeStrictJSON(data, body); err != nil {
		return fmt.Errorf("decode unsigned root document: %w", err)
	}
	return nil
}

func signRootDocument(domain pqsig.Domain, data []byte, key ed25519.PrivateKey, partner *pqsig.PrivateKey) (string, string, error) {
	var partnerSignature string
	if partner != nil {
		var err error
		partnerSignature, err = domain.Sign(partner, data)
		if err != nil {
			return "", "", err
		}
	}
	return "ed25519:" + hex.EncodeToString(ed25519.Sign(key, data)), partnerSignature, nil
}

func writeRootDocument(cmd *cobra.Command, out string, document any) error {
	path := cliutil.OperatorPath(out)
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return fmt.Errorf("encode root document: %w", err)
	}
	if err := atomicfile.WriteNew(path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write root document: %w", err)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Wrote signed document to %s\n", path)
	return nil
}
