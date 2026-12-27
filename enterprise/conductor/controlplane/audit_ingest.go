//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package controlplane

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
)

// AuditKeyResolver resolves follower audit signing keys from the authenticated
// follower identity. Production implementations MUST only return keys enrolled
// for that exact org/fleet/instance tuple. A resolver that returns a fleet-wide
// or org-wide audit key would let any enrolled instance impersonate any other
// instance in the same scope: the identity binding check in
// validateAuditBatchForIdentity rejects envelopes whose claimed identity does
// not match the authenticated transport identity, but it cannot detect a
// resolver that hands out shared signing material. The resolver is the only
// place this guarantee can be enforced.
//
// Resolver error text MUST be considered a roster-internal detail; the handler
// strips it from client responses by mapping all signature failures to a
// canonical [conductor.ErrSignatureVerification], but the resolver itself
// should still avoid putting secret material into its error messages in case
// future code paths log them.
type AuditKeyResolver func(FollowerIdentity, string) (conductor.SignatureKey, error)

// AuditBatchSink receives audit batches after transport identity, payload hash,
// clock skew, and follower audit-batch signature checks have all passed.
// Durable sinks MUST keep ingest idempotent for byte-identical retries while
// rejecting same-identity divergent content as a fork or conflict.
// Each accepted batch arrives with a fresh Payload copy detached from the
// request body, so sinks may retain the slice without further copying.
type AuditBatchSink interface {
	IngestAuditBatch(context.Context, AcceptedAuditBatch) (AuditIngestResult, error)
}

type AuditIngestStatus string

const (
	AuditIngestStatusAccepted  AuditIngestStatus = "accepted"
	AuditIngestStatusDuplicate AuditIngestStatus = "duplicate"
)

type AuditIngestResult struct {
	Status  AuditIngestStatus
	Summary AuditBatchSummary
	// SessionFirstObserved is true only for a committed, newly inserted batch
	// establishing a new follower/session observation. It is not wire data.
	SessionFirstObserved bool `json:"-"`
}

type AcceptedAuditBatch struct {
	Identity     FollowerIdentity
	Envelope     conductor.AuditBatchEnvelope
	EnvelopeHash string
	Payload      []byte
	ReceivedAt   time.Time
}

type ingestAuditBatchRequest struct {
	Envelope conductor.AuditBatchEnvelope `json:"envelope"`
	Payload  []byte                       `json:"payload"`
}

// Wire contract: followers strictly decode this reply in auditbatcher.ConfirmConductorIngest
// (rejecting unknown fields and responses larger than maxAuditAckBytes). Treat the JSON
// fields below as fixed for compatibility with already-shipped followers.
type ingestAuditBatchResponse struct {
	Status       string    `json:"status"`
	BatchID      string    `json:"batch_id"`
	EnvelopeHash string    `json:"envelope_hash"`
	SeqStart     uint64    `json:"seq_start"`
	SeqEnd       uint64    `json:"seq_end"`
	AcceptedAt   time.Time `json:"accepted_at"`
}

func (h *Handler) handleAuditBatch(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.handleListAuditBatches(w, r)
		return
	case http.MethodPost:
	default:
		writeMethodNotAllowed(w, http.MethodGet, http.MethodPost)
		return
	}
	identity, err := h.followerIdentity(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, ErrFollowerRequired)
		return
	}
	if err := identity.Validate(); err != nil {
		writeError(w, http.StatusUnauthorized, ErrFollowerRequired)
		return
	}
	var req ingestAuditBatchRequest
	if err := decodeStrictJSON(w, r, h.maxAuditBody, &req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeError(w, http.StatusRequestEntityTooLarge, conductor.ErrPayloadTooLarge)
			return
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	acceptedAt := h.now()
	if err := validateAuditBatchForIdentity(req.Envelope, req.Payload, identity, acceptedAt, h.auditKeys); err != nil {
		writeAuditIngestError(w, err)
		return
	}
	envelopeHash, err := req.Envelope.CanonicalHash()
	if err != nil {
		writeAuditIngestError(w, err)
		return
	}
	result, err := h.auditSink.IngestAuditBatch(r.Context(), AcceptedAuditBatch{
		Identity:     identity,
		Envelope:     req.Envelope,
		EnvelopeHash: envelopeHash,
		Payload:      append([]byte(nil), req.Payload...),
		ReceivedAt:   acceptedAt,
	})
	if err != nil {
		writeAuditSinkError(w, err)
		return
	}
	status := result.Status
	if status == "" {
		status = AuditIngestStatusAccepted
	}
	if status == AuditIngestStatusAccepted && result.SessionFirstObserved {
		h.metrics.RecordConductorServerAuditSessionFirstObserved()
		if h.logger != nil {
			h.logger.WarnContext(r.Context(), "conductor_audit_session_first_observed",
				slog.String("event", "conductor_audit_session_first_observed"),
				slog.String("receiver", "conductor"),
				slog.String("org_id", req.Envelope.OrgID),
				slog.String("fleet_id", req.Envelope.FleetID),
				slog.String("instance_id", req.Envelope.InstanceID),
				slog.String("batch_id", req.Envelope.BatchID),
				slog.Uint64("seq_start", req.Envelope.SeqStart),
				slog.Uint64("seq_end", req.Envelope.SeqEnd))
		}
	}
	responseAcceptedAt := acceptedAt
	if !result.Summary.ReceivedAt.IsZero() {
		responseAcceptedAt = result.Summary.ReceivedAt
	}
	writeJSON(w, http.StatusAccepted, ingestAuditBatchResponse{
		Status:       string(status),
		BatchID:      req.Envelope.BatchID,
		EnvelopeHash: envelopeHash,
		SeqStart:     req.Envelope.SeqStart,
		SeqEnd:       req.Envelope.SeqEnd,
		AcceptedAt:   responseAcceptedAt,
	})
}

func validateAuditBatchForIdentity(
	envelope conductor.AuditBatchEnvelope,
	payload []byte,
	identity FollowerIdentity,
	now time.Time,
	resolve AuditKeyResolver,
) error {
	if envelope.OrgID != identity.OrgID || envelope.FleetID != identity.FleetID || envelope.InstanceID != identity.InstanceID {
		return conductor.ErrAudienceMismatch
	}
	if err := envelope.ValidateForConductorWithPayload(now, conductor.DefaultAuditMaxSkew, payload); err != nil {
		return err
	}
	return envelope.VerifySignaturesAt(now, func(signerKeyID string) (conductor.SignatureKey, error) {
		return resolve(identity, signerKeyID)
	})
}

// writeAuditSinkError maps errors returned by an AuditBatchSink implementation
// (e.g. SQLiteAuditStore) to the right HTTP status. Sinks may re-run
// defensive validation that the handler already performed (envelope/identity
// audience binding, envelope hash, payload hash), so the same error types
// surface here. Without this classification a conflicting batch_id or a
// detected sequence fork would arrive as HTTP 500, prompting follower clients
// to treat a permanent rejection as transient and retry forever.
func writeAuditSinkError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrAuditBatchConflict):
		writeError(w, http.StatusConflict, ErrAuditBatchConflict)
	case errors.Is(err, ErrAuditForkDetected):
		writeError(w, http.StatusConflict, ErrAuditForkDetected)
	case errors.Is(err, receiptinput.ErrUnsupported):
		writeError(w, http.StatusUnprocessableEntity, err)
	case errors.Is(err, ErrInvalidStoreRecord):
		writeError(w, http.StatusBadRequest, ErrInvalidStoreRecord)
	case errors.Is(err, ErrFollowerRequired):
		writeError(w, http.StatusUnauthorized, ErrFollowerRequired)
	default:
		writeAuditIngestError(w, err)
	}
}

func writeAuditIngestError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, conductor.ErrAudienceMismatch):
		writeError(w, http.StatusForbidden, conductor.ErrAudienceMismatch)
	case errors.Is(err, conductor.ErrPayloadTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, conductor.ErrPayloadTooLarge)
	case errors.Is(err, conductor.ErrHashMismatch),
		errors.Is(err, conductor.ErrExpired),
		errors.Is(err, conductor.ErrNotYetValid),
		errors.Is(err, conductor.ErrSkewExceeded):
		writeError(w, http.StatusUnprocessableEntity, err)
	case errors.Is(err, conductor.ErrInvalidSignature),
		errors.Is(err, conductor.ErrWrongKeyPurpose),
		errors.Is(err, conductor.ErrThresholdRequired),
		errors.Is(err, conductor.ErrSignatureVerification):
		writeError(w, http.StatusUnauthorized, conductor.ErrSignatureVerification)
	case errors.Is(err, conductor.ErrUnsupportedSchemaVersion),
		errors.Is(err, conductor.ErrMissingField),
		errors.Is(err, conductor.ErrInvalidHash),
		errors.Is(err, conductor.ErrInvalidSequenceRange),
		errors.Is(err, conductor.ErrInvalidDroppedAccounting),
		errors.Is(err, conductor.ErrInvalidAppliedState),
		errors.Is(err, conductor.ErrInvalidIdentifier):
		writeError(w, http.StatusBadRequest, err)
	default:
		writeError(w, http.StatusInternalServerError, errors.New("internal server error"))
	}
}
