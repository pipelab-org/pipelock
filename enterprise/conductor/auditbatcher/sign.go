//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package auditbatcher

import (
	"crypto/ed25519"
	"fmt"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// SignEnvelope signs an audit batch envelope with the follower audit key.
// Existing signatures are replaced because follower audit batches require one
// standard audit-batch signer in the current schema.
func SignEnvelope(envelope conductor.AuditBatchEnvelope, signerKeyID string, priv ed25519.PrivateKey) (conductor.AuditBatchEnvelope, error) {
	return SignEnvelopeWithPartner(envelope, signerKeyID, priv, nil)
}

// SignEnvelopeWithPartner signs with the follower audit key and its optional partner.
func SignEnvelopeWithPartner(envelope conductor.AuditBatchEnvelope, signerKeyID string, priv ed25519.PrivateKey, partner *pqsig.PrivateKey) (conductor.AuditBatchEnvelope, error) {
	envelope.Signatures = nil
	preimage, err := envelope.SignablePreimage()
	if err != nil {
		return conductor.AuditBatchEnvelope{}, fmt.Errorf("auditbatcher: signable preimage: %w", err)
	}
	envelope.Signatures, err = conductor.SignProofs(conductor.DomainAuditBatch, signing.PurposeAuditBatchSigning, signerKeyID, preimage, priv, partner)
	if err != nil {
		return conductor.AuditBatchEnvelope{}, fmt.Errorf("auditbatcher: signature proofs: %w", err)
	}
	if err := envelope.Validate(); err != nil {
		return conductor.AuditBatchEnvelope{}, fmt.Errorf("auditbatcher: signed envelope: %w", err)
	}
	return envelope, nil
}

// SignAppliedStateHeartbeat signs a recorder-independent applied-state
// heartbeat with the enrolled follower audit key.
func SignAppliedStateHeartbeat(heartbeat conductor.AppliedStateHeartbeat, signerKeyID string, priv ed25519.PrivateKey) (conductor.AppliedStateHeartbeat, error) {
	return SignAppliedStateHeartbeatWithPartner(heartbeat, signerKeyID, priv, nil)
}

// SignAppliedStateHeartbeatWithPartner signs with the follower audit key and its optional partner.
func SignAppliedStateHeartbeatWithPartner(heartbeat conductor.AppliedStateHeartbeat, signerKeyID string, priv ed25519.PrivateKey, partner *pqsig.PrivateKey) (conductor.AppliedStateHeartbeat, error) {
	heartbeat.Signatures = nil
	preimage, err := heartbeat.SignablePreimage()
	if err != nil {
		return conductor.AppliedStateHeartbeat{}, fmt.Errorf("auditbatcher: heartbeat signable preimage: %w", err)
	}
	heartbeat.Signatures, err = conductor.SignProofs(conductor.DomainAppliedState, signing.PurposeAuditBatchSigning, signerKeyID, preimage, priv, partner)
	if err != nil {
		return conductor.AppliedStateHeartbeat{}, fmt.Errorf("auditbatcher: signature proofs: %w", err)
	}
	if err := heartbeat.Validate(); err != nil {
		return conductor.AppliedStateHeartbeat{}, fmt.Errorf("auditbatcher: signed heartbeat: %w", err)
	}
	return heartbeat, nil
}
