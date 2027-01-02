//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package conductor

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// Domains bind each partner proof to one Conductor message type. Messages
// sharing a signing purpose still use different domains.
const (
	DomainPolicyBundle pqsig.Domain = "pipelock-conductor-policy-bundle-v1"
	DomainRemoteKill   pqsig.Domain = "pipelock-conductor-remote-kill-v1"
	DomainRollback     pqsig.Domain = "pipelock-conductor-rollback-v1"
	DomainStreamSwitch pqsig.Domain = "pipelock-conductor-stream-switch-v1"
	DomainAppliedState pqsig.Domain = "pipelock-conductor-applied-state-v1"
	DomainAuditBatch   pqsig.Domain = "pipelock-conductor-audit-batch-v1"
)

// SignProofs signs the same canonical bytes with the classical key and its
// optional partner. The proof ID names the classical signer in the roster.
func SignProofs(domain pqsig.Domain, purpose signing.KeyPurpose, id string, preimage []byte, key ed25519.PrivateKey, partner *pqsig.PrivateKey) ([]SignatureProof, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: Ed25519 private key length %d", ErrInvalidSignature, len(key))
	}
	proof := SignatureProof{
		SignerKeyID: id,
		KeyPurpose:  purpose,
		Algorithm:   SignatureAlgorithmEd25519,
		Signature:   SignaturePrefixEd25519 + hex.EncodeToString(ed25519.Sign(key, preimage)),
	}
	if err := proof.Validate(purpose); err != nil {
		return nil, err
	}
	proofs := []SignatureProof{proof}
	if partner != nil {
		signature, err := domain.Sign(partner, preimage)
		if err != nil {
			return nil, fmt.Errorf("sign ML-DSA partner proof for %q: %w", id, err)
		}
		proof.Algorithm = pqsig.Algorithm
		proof.Signature = signature
		proofs = append(proofs, proof)
	}
	return proofs, nil
}
