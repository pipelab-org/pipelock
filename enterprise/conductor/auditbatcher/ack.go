//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package auditbatcher

import (
	"errors"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
)

// Both receivers return a fixed set of fields. The batch ID is bounded
// by conductor.MaxIDBytes (128), and the digest is 64 hex characters.
const maxAuditAckBytes = 1024

var errUnconfirmedDelivery = errors.New("auditbatcher: receiver did not confirm this audit batch")

// ConfirmConductorIngest verifies the Conductor response to this upload
// and returns its envelope hash for the bootstrap query. The original
// acceptance time on a duplicate can predate the current delivery attempt.
func (b Batch) ConfirmConductorIngest(raw []byte) (string, error) {
	var ack struct {
		Status       string    `json:"status"`
		BatchID      string    `json:"batch_id"`
		EnvelopeHash string    `json:"envelope_hash"`
		SeqStart     *uint64   `json:"seq_start"`
		SeqEnd       *uint64   `json:"seq_end"`
		AcceptedAt   time.Time `json:"accepted_at"`
	}
	if len(raw) > maxAuditAckBytes || jsonscan.DecodeStrict(raw, &ack) != nil ||
		!b.matchesRange(ack.SeqStart, ack.SeqEnd) || ack.AcceptedAt.IsZero() ||
		!b.matchesAck(ack.Status, ack.BatchID, ack.EnvelopeHash) {
		return "", errUnconfirmedDelivery
	}
	return ack.EnvelopeHash, nil
}

func (b Batch) confirmedDelivery(raw []byte) bool {
	if _, err := b.ConfirmConductorIngest(raw); err == nil {
		return true
	}
	// The standalone fleet sink uses canonical_hash for the same digest.
	// Decode each shape separately so a partial or mixed response cannot
	// supply defaults for missing fields in the other.
	var ack struct {
		Status        string `json:"status"`
		BatchID       string `json:"batch_id"`
		CanonicalHash string `json:"canonical_hash"`
	}
	if len(raw) <= maxAuditAckBytes && jsonscan.DecodeStrict(raw, &ack) == nil &&
		b.matchesAck(ack.Status, ack.BatchID, ack.CanonicalHash) {
		return true
	}
	return b.confirmedByConductor26(raw)
}

// confirmedByConductor26 recognizes the Conductor 2.6 response, which has
// no status field. That release returned HTTP 202 only for a batch it had
// stored, on first receipt or repeat, and bound the same identity fields.
// A response that carries any status value must match a current shape.
func (b Batch) confirmedByConductor26(raw []byte) bool {
	var ack struct {
		BatchID      string    `json:"batch_id"`
		EnvelopeHash string    `json:"envelope_hash"`
		SeqStart     *uint64   `json:"seq_start"`
		SeqEnd       *uint64   `json:"seq_end"`
		AcceptedAt   time.Time `json:"accepted_at"`
	}
	return len(raw) <= maxAuditAckBytes && jsonscan.DecodeStrict(raw, &ack) == nil &&
		b.matchesRange(ack.SeqStart, ack.SeqEnd) && !ack.AcceptedAt.IsZero() &&
		b.matchesAck("accepted", ack.BatchID, ack.EnvelopeHash)
}

func (b Batch) matchesRange(start, end *uint64) bool {
	return start != nil && *start == b.Envelope.SeqStart && end != nil && *end == b.Envelope.SeqEnd
}

func (b Batch) matchesAck(status, id, digest string) bool {
	if id != b.Envelope.BatchID || (status != "accepted" && status != "duplicate") {
		return false
	}
	hash, err := b.Envelope.CanonicalHash()
	return err == nil && hash == digest
}
