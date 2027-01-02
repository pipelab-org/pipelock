//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package conductor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"path/filepath"
	"slices"
	"strings"
	"time"

	core "github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/auditbatcher"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/fleetreceipt"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

var (
	errHistoryOverlap  = errors.New("history overlaps a different reported batch")
	errHistoryOmission = errors.New("history omits a non-opening entry")
	errHistoryMismatch = errors.New("history does not match the local checkpoint")
)

// The operator supplies the scope, current disposition, historical interval
// and a time when these exact copies were independently observed. Neither
// the queue nor the signer's own clock can establish those facts.
type historyApproval struct {
	OrgID          string    `json:"org_id"`
	FleetID        string    `json:"fleet_id"`
	InstanceID     string    `json:"instance_id"`
	Session        string    `json:"session"`
	SignerID       string    `json:"signer_id"`
	PublicKey      string    `json:"public_key"`
	MLDSAPublicKey string    `json:"mldsa_public_key,omitempty"`
	Status         string    `json:"status"`
	ValidFrom      time.Time `json:"valid_from"`
	ValidUntil     time.Time `json:"valid_until"`
	ObservedAt     time.Time `json:"observed_at"`
	Records        []string  `json:"records"`
}

type historySpan struct {
	SeqStart        uint64    `json:"seq_start"`
	SeqEnd          uint64    `json:"seq_end"`
	EmittedAt       time.Time `json:"emitted_at"`
	DeclaredDrops   uint64    `json:"declared_drops"`
	AlreadyInReport bool      `json:"already_in_report"`
}

type verifiedHistory struct {
	ObservedAt      time.Time        `json:"observed_at"`
	CheckedAt       time.Time        `json:"checked_at"`
	Additional      comparisonCounts `json:"additional_local_only"`
	DuplicateCopies int              `json:"duplicate_copies"`
	Spans           []historySpan    `json:"spans"`

	pending map[uint64]*historyBatch
	digest  hash.Hash
	size    uint64
	counts  comparisonCounts
}

type historyBatch struct {
	source fleetreceipt.SourceBatch
	span   historySpan
}

func (a *historyApproval) decode(data []byte, o fleetCompareOptions, key ed25519.PublicKey, now time.Time) error {
	if contract.DecodeStrictJSON(data, a) != nil {
		return errors.New("invalid history approval")
	}
	pin, err := signing.ParsePublicKey(a.PublicKey)
	if err != nil || !pin.Equal(key) {
		return errors.New("history approval does not match the recorder key")
	}
	if a.OrgID != o.orgID || a.FleetID != o.fleetID || a.InstanceID != o.instanceID || a.Session != o.session ||
		a.SignerID == "" || len(a.Records) == 0 {
		return errors.New("history approval does not pin the requested run, signer and copies")
	}
	expected := "retired"
	if now.Before(a.ValidUntil) {
		expected = "active"
	}
	if a.Status != expected || a.ValidFrom.IsZero() || a.ValidUntil.IsZero() || a.ObservedAt.IsZero() ||
		a.ObservedAt.After(now) || a.ObservedAt.Before(a.ValidFrom) || !a.ObservedAt.Before(a.ValidUntil) {
		return errors.New("history signer status or custody interval is not trusted")
	}
	return nil
}

func readApprovedHistory(ctx context.Context, p fleetreceipt.Predicate, o fleetCompareOptions, key ed25519.PublicKey, now time.Time) (*verifiedHistory, error) {
	data, err := comparisonFileBytes(o.historyApproval, maxReceiptInventoryBytes)
	if err != nil {
		return nil, comparisonReadError("history approval", err)
	}
	var a historyApproval
	if err := a.decode(data, o, key, now); err != nil {
		return nil, err
	}
	path, err := recorder.ResolveEvidenceRoot(o.historyKeyring)
	if err != nil {
		return nil, errors.New("invalid history keyring path")
	}
	// Anchor the copies and keyring check to the same physical working
	// directory as the approval, even when the shell's PWD names a link.
	archive, err := recorder.ResolveEvidenceRoot(filepath.Dir(o.historyApproval))
	if err != nil {
		return nil, errors.New("invalid history directory")
	}
	rel, err := filepath.Rel(archive, path)
	if err == nil && filepath.IsLocal(rel) {
		return nil, errors.New("keep the history keyring outside the archive")
	}
	ring, err := auditbatcher.LoadKeyring(path)
	if err != nil {
		return nil, errors.New("cannot load private history keyring")
	}
	h := &verifiedHistory{ObservedAt: a.ObservedAt, CheckedAt: now, pending: make(map[uint64]*historyBatch), digest: sha256.New()}
	byID := make(map[string]*historyBatch)
	remaining := cliutil.MaxVerifierInputBytes
	for i, id := range a.Records {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(id) != sha256.Size*2 || strings.ToLower(id) != id {
			return nil, errors.New("expected lowercase history SHA-256")
		}
		if _, err := hex.DecodeString(id); err != nil {
			return nil, errors.New("invalid history file digest")
		}
		raw, err := comparisonFileBytes(filepath.Join(archive, id+".json"), remaining)
		if err != nil {
			return nil, comparisonReadError(fmt.Sprintf("history record %d", i+1), err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(raw)) != id {
			return nil, fmt.Errorf("history copy %d does not match the approved digest", i+1)
		}
		remaining -= int64(len(raw))
		b, err := auditbatcher.DecodeHistoryCopy(raw, ring)
		if err != nil {
			return nil, fmt.Errorf("cannot authenticate encrypted history copy %d", i+1)
		}
		item, err := a.verify(ctx, b, key)
		if err != nil {
			return nil, fmt.Errorf("history copy %d: %w", i+1, err)
		}
		src := item.source
		if prev := byID[src.BatchID]; prev != nil {
			if prev.source.EnvelopeHash != src.EnvelopeHash {
				return nil, errors.New("conflicting historical batch identity")
			}
			h.DuplicateCopies++
			continue
		}
		if h.pending[src.SeqEnd] != nil {
			return nil, errors.New("multiple history batches for one checkpoint")
		}
		byID[src.BatchID] = item
		h.pending[src.SeqEnd] = item
	}
	// Every accepted range must equal one exact checkpoint span. Two
	// distinct ranges cannot overlap and survive the local comparison.
	for _, b := range p.SourceBatches {
		if b.InstanceID != o.instanceID {
			continue
		}
		if item := byID[b.BatchID]; item != nil {
			if item.span.AlreadyInReport || !item.sameReportBatch(b) {
				return nil, errors.New("history conflicts with reported batch identity")
			}
			item.span.AlreadyInReport = true
		}
	}
	return h, nil
}

func (a historyApproval) verify(ctx context.Context, b auditbatcher.Batch, key ed25519.PublicKey) (*historyBatch, error) {
	e := b.Envelope
	if e.OrgID != a.OrgID || e.FleetID != a.FleetID || e.InstanceID != a.InstanceID || e.Chain.FollowerRecorderPubHex != hex.EncodeToString(key) ||
		e.EmittedAt.Before(a.ValidFrom) || e.EmittedAt.After(a.ObservedAt) {
		return nil, errors.New("batch outside approved identity or interval")
	}
	classical := 0
	for _, proof := range e.Signatures {
		if proof.SignerKeyID != a.SignerID {
			return nil, errors.New("batch signature outside approved signer")
		}
		if proof.Algorithm == core.SignatureAlgorithmEd25519 {
			classical++
		}
	}
	if classical != 1 {
		return nil, errors.New("batch requires one classical signature from the approved signer")
	}
	partner, err := pqsig.ParseOptionalPublicKey(a.MLDSAPublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA pin in history approval: %w", err)
	}
	err = e.VerifySignaturesAt(a.ObservedAt, func(string) (core.SignatureKey, error) {
		return core.SignatureKey{PublicKey: key, MLDSAPublicKey: partner, KeyPurpose: signing.PurposeAuditBatchSigning, NotBefore: a.ValidFrom, NotAfter: a.ValidUntil}, nil
	})
	if err != nil {
		return nil, errors.New("batch signer verification failed")
	}
	ns, err := e.PayloadNamespace(ctx, b.Payload)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil || ns != (core.AuditNamespace{EntryVersion: 2, SessionID: a.Session}) {
		return nil, errors.New("batch does not identify the approved recorder run")
	}
	digest, err := e.CanonicalHash()
	if err != nil {
		return nil, errors.New("cannot identify historical envelope")
	}
	return &historyBatch{
		source: fleetreceipt.SourceBatch{
			OrgID: e.OrgID, FleetID: e.FleetID, InstanceID: e.InstanceID, BatchID: e.BatchID,
			Chain:    &fleetreceipt.ChainIdentity{EntryVersion: 2, SessionID: a.Session},
			SeqStart: e.SeqStart, SeqEnd: e.SeqEnd, EventCount: e.EventCount, PayloadSHA256: e.PayloadSHA256, PayloadBytes: e.PayloadBytes,
			EnvelopeHash: digest, SegmentTailHash: e.Chain.SegmentTailHash, DroppedCount: e.Dropped.Count,
			EmittedAt: e.EmittedAt.UTC().Format(time.RFC3339), SignatureKeyIDs: []string{a.SignerID},
		},
		span: historySpan{SeqStart: e.SeqStart, SeqEnd: e.SeqEnd, EmittedAt: e.EmittedAt, DeclaredDrops: e.Dropped.Count},
	}, nil
}

func (item *historyBatch) sameReportBatch(b fleetreceipt.SourceBatch) bool {
	s := item.source
	return b.Chain != nil && *s.Chain == *b.Chain && s.EnvelopeHash == b.EnvelopeHash && s.SeqStart == b.SeqStart && s.SeqEnd == b.SeqEnd &&
		s.PayloadSHA256 == b.PayloadSHA256 && s.PayloadBytes == b.PayloadBytes && s.EventCount == b.EventCount && s.SegmentTailHash == b.SegmentTailHash &&
		s.DroppedCount == b.DroppedCount && s.EmittedAt == b.EmittedAt && slices.Equal(s.SignatureKeyIDs, b.SignatureKeyIDs)
}

// Compare exact local bytes in the same verified snapshot as the report.
// Uncheckpointed entries never enter this calculation.
func (h *verifiedHistory) observe(span comparisonSpan, e recorder.Entry, line []byte, record comparisonCounts, reported bool) error {
	end := span.checkpoint.Sequence
	item := h.pending[end]
	if item == nil {
		return nil
	}
	if item.span.AlreadyInReport != reported {
		return errHistoryOverlap
	}
	skip := item.source.SeqStart == span.first+1
	if skip && e.Sequence == span.first {
		if !isSessionOpening(e) {
			return errHistoryOmission
		}
		return nil
	}
	h.counts.add(record)
	_, _ = h.digest.Write(line)
	h.size += uint64(len(line))
	if e.Sequence != end {
		return nil
	}
	if !span.matches(item.source, skip, h.size, h.digest.Sum(nil)) {
		return errHistoryMismatch
	}
	if !reported {
		h.Additional.add(h.counts)
	}
	h.Spans = append(h.Spans, item.span)
	delete(h.pending, end)
	h.digest.Reset()
	h.size, h.counts = 0, comparisonCounts{}
	return nil
}
