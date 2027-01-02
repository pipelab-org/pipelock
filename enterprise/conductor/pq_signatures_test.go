//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package conductor

import (
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func newTestPartner(t *testing.T, purpose signing.KeyPurpose) *pqsig.PrivateKey {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mldsa.json")
	if _, err := pqsig.GenerateKeyFile(path, string(purpose)); err != nil {
		t.Fatal(err)
	}
	key, err := pqsig.LoadKeyFile(path, string(purpose))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestDualMessageSignatures(t *testing.T) {
	policy := new(PolicyBundle)
	kill := new(RemoteKillMessage)
	rollback := new(RollbackAuthorization)
	switchStream := new(StreamSwitchAuthorization)
	heartbeat := new(AppliedStateHeartbeat)
	batch := new(AuditBatchEnvelope)
	for _, tt := range []struct {
		name       string
		domain     pqsig.Domain
		purpose    signing.KeyPurpose
		minSigners int
		signatures *[]SignatureProof
		message    interface {
			SignablePreimage() ([]byte, error)
			VerifySignaturesAt(time.Time, SignatureKeyResolver) error
		}
	}{
		{"policy", DomainPolicyBundle, signing.PurposePolicyBundleSigning, 1, &policy.Signatures, policy},
		{"kill", DomainRemoteKill, signing.PurposeRemoteKillSigning, 2, &kill.Signatures, kill},
		{"rollback", DomainRollback, signing.PurposePolicyBundleRollback, 2, &rollback.Signatures, rollback},
		{"stream-switch", DomainStreamSwitch, signing.PurposePolicyBundleRollback, 2, &switchStream.Signatures, switchStream},
		{"heartbeat", DomainAppliedState, signing.PurposeAuditBatchSigning, 1, &heartbeat.Signatures, heartbeat},
		{"batch", DomainAuditBatch, signing.PurposeAuditBatchSigning, 1, &batch.Signatures, batch},
	} {
		t.Run(tt.name, func(t *testing.T) {
			preimage, err := tt.message.SignablePreimage()
			if err != nil {
				t.Fatal(err)
			}
			keys := make(map[string]SignatureKey)
			var classical, dual []SignatureProof
			var privates []ed25519.PrivateKey
			var partners []*pqsig.PrivateKey
			for _, id := range []string{"one", "two"}[:tt.minSigners] {
				pub, priv, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				partner := newTestPartner(t, tt.purpose)
				keys[id] = SignatureKey{PublicKey: pub, MLDSAPublicKey: partner.PublicKey(), KeyPurpose: tt.purpose}
				proofs, err := SignProofs(tt.domain, tt.purpose, id, preimage, priv, partner)
				if err != nil {
					t.Fatal(err)
				}
				classical = append(classical, proofs[0])
				dual = append(dual, proofs...)
				privates = append(privates, priv)
				partners = append(partners, partner)
			}

			replacement := func(t *testing.T, domain pqsig.Domain, data []byte, key *pqsig.PrivateKey) SignatureProof {
				t.Helper()
				proofs, err := SignProofs(domain, tt.purpose, "one", data, privates[0], key)
				if err != nil {
					t.Fatal(err)
				}
				return proofs[1]
			}
			replacePartner := func(proof SignatureProof) []SignatureProof {
				signatures := append([]SignatureProof(nil), dual...)
				signatures[1] = proof
				return signatures
			}
			wrongID := dual[1]
			wrongID.SignerKeyID = "unrelated"
			wrongPurpose := dual[1]
			wrongPurpose.KeyPurpose = signing.PurposeRosterRoot
			malformed := dual[1]
			malformed.Signature += "!"
			now := time.Now().UTC()
			for _, tc := range []struct {
				name   string
				proofs []SignatureProof
				unpin  bool
				want   error
			}{
				{"legacy", classical, true, nil},
				{"dual while unpinned", dual, true, nil},
				{"dual", dual, false, nil},
				{"ed25519 alone", classical, false, ErrSignatureVerification},
				{"partner alone", dual[1:2], false, ErrThresholdRequired},
				{"one partner missing", append(append([]SignatureProof{}, dual[:1]...), dual[2:]...), false, ErrSignatureVerification},
				{"wrong domain", replacePartner(replacement(t, "another-purpose", preimage, partners[0])), false, ErrSignatureVerification},
				{"wrong message", replacePartner(replacement(t, tt.domain, []byte("another message"), partners[0])), false, ErrSignatureVerification},
				{"wrong partner", replacePartner(replacement(t, tt.domain, preimage, newTestPartner(t, tt.purpose))), false, ErrSignatureVerification},
				{"wrong signer id", replacePartner(wrongID), false, ErrSignatureVerification},
				{"wrong proof purpose", replacePartner(wrongPurpose), false, ErrWrongKeyPurpose},
				{"malformed proof", replacePartner(malformed), false, ErrInvalidSignature},
				{"unknown algorithm", replacePartner(SignatureProof{SignerKeyID: "one", Algorithm: "unknown", KeyPurpose: tt.purpose}), false, ErrInvalidSignature},
			} {
				t.Run(tc.name, func(t *testing.T) {
					*tt.signatures = tc.proofs
					err := tt.message.VerifySignaturesAt(now, func(id string) (SignatureKey, error) {
						key := keys[id]
						if tc.unpin {
							key.MLDSAPublicKey = nil
						}
						return key, nil
					})
					if !errors.Is(err, tc.want) {
						t.Fatalf("verify = %v, want %v", err, tc.want)
					}
				})
			}
			*tt.signatures = dual
			for _, lifecycle := range []struct {
				name string
				set  func(*SignatureKey)
				want error
			}{
				{"revoked", func(k *SignatureKey) { k.RevokedAt = &now }, ErrSignatureVerification},
				{"expired", func(k *SignatureKey) { k.NotAfter = now.Add(-time.Second) }, ErrExpired},
				{"not yet valid", func(k *SignatureKey) { k.NotBefore = now.Add(time.Second) }, ErrNotYetValid},
			} {
				t.Run(lifecycle.name, func(t *testing.T) {
					err := tt.message.VerifySignaturesAt(now, func(id string) (SignatureKey, error) {
						key := keys[id]
						lifecycle.set(&key)
						return key, nil
					})
					if !errors.Is(err, lifecycle.want) {
						t.Fatalf("verify = %v, want %v", err, lifecycle.want)
					}
				})
			}

			if tt.minSigners == 2 {
				key := keys["two"]
				key.MLDSAPublicKey = partners[0].PublicKey()
				keys["two"] = key
				proofs, err := SignProofs(tt.domain, tt.purpose, "two", preimage, privates[1], partners[0])
				if err != nil {
					t.Fatal(err)
				}
				*tt.signatures = append(dual[:2:2], proofs...)
				if err := tt.message.VerifySignaturesAt(now, func(id string) (SignatureKey, error) { return keys[id], nil }); !errors.Is(err, ErrThresholdRequired) {
					t.Fatalf("shared partner verify = %v, want %v", err, ErrThresholdRequired)
				}
			}
		})
	}
}

func TestSignProofsRejectsInvalidInputs(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	purpose := signing.PurposePolicyBundleSigning
	for _, tt := range []struct {
		name    string
		id      string
		domain  pqsig.Domain
		key     ed25519.PrivateKey
		partner *pqsig.PrivateKey
		want    error
	}{
		{"invalid classical key", "valid", DomainPolicyBundle, nil, nil, ErrInvalidSignature},
		{"empty signer id", "", DomainPolicyBundle, key, nil, ErrMissingField},
		{"invalid domain", "valid", "", key, newTestPartner(t, purpose), pqsig.ErrKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := SignProofs(tt.domain, purpose, tt.id, []byte("test preimage"), tt.key, tt.partner); !errors.Is(err, tt.want) {
				t.Fatalf("SignProofs = %v, want %v", err, tt.want)
			}
		})
	}
}
