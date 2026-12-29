//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package conductor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	contractreceipt "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/fleetreceipt"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

const (
	comparisonMatched     = "matched_selection"
	comparisonPartial     = "partial"
	comparisonDifferences = "differences"
)

// Counts refer to independent streams. An action and a proxy decision
// need not pair up, and a signed session control is itself an action.
type comparisonCounts struct {
	Entries        int `json:"entries"`
	Checkpoints    int `json:"checkpoints"`
	GroupOpenings  int `json:"group_openings"`
	Actions        int `json:"actions"`
	SessionActions int `json:"session_actions"`
	FetchActions   int `json:"fetch_actions"`
	ProxyDecisions int `json:"proxy_decisions"`
	FetchDecisions int `json:"fetch_decisions"`
}

// Positions are relative to the selected report ranges within one run.
// A report with no such ranges gives no reference point.
type comparisonPositions struct {
	Before  comparisonCounts `json:"before"`
	Between comparisonCounts `json:"between"`
	After   comparisonCounts `json:"after"`
}

// The tail is a subset of Uncheckpointed. A later checkpoint can leave
// earlier entries uncovered after a restart. Neither case proves delivery.
type comparisonTail struct {
	FirstSeq uint64 `json:"first_seq"`
	LastSeq  uint64 `json:"last_seq"`
	comparisonCounts
}

type comparisonResult struct {
	History                      *verifiedHistory               `json:"verified_history,omitempty"`
	Status                       string                         `json:"status"`
	LocalEndProven               bool                           `json:"local_end_proven"`
	ReportEndProven              bool                           `json:"report_end_proven"`
	CrossSessionContinuityProven bool                           `json:"cross_session_continuity_proven"`
	Recorded                     comparisonCounts               `json:"recorded"`
	Matched                      comparisonCounts               `json:"matched"`
	LocalOnly                    comparisonCounts               `json:"local_only"`
	LocalOnlyPosition            *comparisonPositions           `json:"local_only_position,omitempty"`
	Conflicting                  comparisonCounts               `json:"conflicting"`
	Uncheckpointed               comparisonCounts               `json:"uncheckpointed"`
	UncheckpointedTail           *comparisonTail                `json:"uncheckpointed_tail,omitempty"`
	OpeningOutsideBatch          comparisonCounts               `json:"opening_outside_batch"`
	ReportBatches                int                            `json:"report_batches"`
	MatchedBatches               int                            `json:"matched_batches"`
	ReportOnlyBatches            int                            `json:"report_only_batches"`
	ConflictingBatches           int                            `json:"conflicting_batches"`
	DeclaredDrops                uint64                         `json:"declared_drops"`
	SignedReceiptWindow          fleetreceipt.TimeWindow        `json:"signed_receipt_window"`
	OutsideWindowBatches         int                            `json:"outside_window_batches"`
	Retention                    fleetreceipt.RetentionCoverage `json:"retention"`
	RetainedBackfill             bool                           `json:"retained_backfill"`
}

func compareRun(ctx context.Context, p fleetreceipt.Predicate, opts fleetCompareOptions, key ed25519.PublicKey) (comparisonResult, error) {
	result := comparisonResult{SignedReceiptWindow: p.ReportWindow}
	batches, err := result.selectBatches(p, opts)
	if err != nil {
		return comparisonResult{}, err
	}
	if opts.historyApproval != "" {
		result.History, err = readApprovedHistory(ctx, p, opts, key, time.Now().UTC())
		if err != nil {
			return comparisonResult{}, err
		}
	}
	if err := result.readHistory(ctx, opts, key, batches); err != nil {
		return comparisonResult{}, err
	}
	if result.History != nil && len(result.History.pending) != 0 {
		return comparisonResult{}, errors.New("approved history lacks a matching local checkpoint")
	}
	if result.Recorded.Entries == 0 && len(batches) == 0 {
		return comparisonResult{}, errors.New("requested run absent from both inputs")
	}
	result.finish()
	return result, nil
}

func (result *comparisonResult) finish() {
	result.ReportOnlyBatches = result.ReportBatches - result.MatchedBatches - result.ConflictingBatches
	switch {
	case result.ConflictingBatches != 0 || result.ReportOnlyBatches != 0 || result.LocalOnly.Entries != 0:
		result.Status = comparisonDifferences
	case !result.LocalEndProven || result.Uncheckpointed.Entries != 0 || result.MatchedBatches == 0 ||
		result.DeclaredDrops != 0 || result.OutsideWindowBatches != 0 || result.Retention.HistoryUnknown || result.Retention.PrunedBefore != "":
		result.Status = comparisonPartial
	default:
		result.Status = comparisonMatched
	}
}

func (result *comparisonResult) selectBatches(p fleetreceipt.Predicate, opts fleetCompareOptions) ([]fleetreceipt.SourceBatch, error) {
	// The verifier checked the report ordering, non-overlap, org, fleet,
	// timestamps and drop-total arithmetic before this selection.
	id := fleetreceipt.ChainIdentity{EntryVersion: 2, SessionID: opts.session}
	start, _ := time.Parse(time.RFC3339Nano, p.ReportWindow.Start)
	end, _ := time.Parse(time.RFC3339Nano, p.ReportWindow.End)
	var batches []fleetreceipt.SourceBatch
	for _, b := range p.SourceBatches {
		if b.InstanceID != opts.instanceID || b.Chain.SessionID != opts.session {
			continue
		}
		if *b.Chain != id {
			return nil, errors.New("unsupported recorder namespace in selected report batches")
		}
		batches = append(batches, b)
		received, _ := time.Parse(time.RFC3339Nano, b.ReceivedAt)
		if received.Before(start) || !received.Before(end) {
			result.OutsideWindowBatches++
		}
		result.DeclaredDrops += b.DroppedCount
	}
	result.ReportBatches = len(batches)
	result.Retention.HistoryUnknown = true
	if p.History != nil {
		result.Retention = p.History.Retention
		for _, s := range p.History.Sessions {
			if s.InstanceID == opts.instanceID && s.Chain == id && s.RetainedBackfill {
				result.RetainedBackfill = true
			}
		}
	}
	return batches, nil
}

// A span starts at the first sequence named by its closing checkpoint.
// After a restart, the previous checkpoint may be several entries earlier.
type comparisonSpan struct {
	checkpoint recorder.Entry
	first      uint64
}

func nextSpan(next func() (recorder.Entry, error, bool), from uint64) (comparisonSpan, error) {
	e, err, ok := next()
	if err != nil || !ok {
		return comparisonSpan{}, err
	}
	var cp recorder.CheckpointDetail
	if json.Unmarshal(e.RawDetail, &cp) != nil || e.Sequence <= from ||
		cp.FirstSeq < from || cp.FirstSeq > cp.LastSeq ||
		cp.LastSeq != e.Sequence-1 || cp.EntryCount != e.Sequence-cp.FirstSeq {
		return comparisonSpan{}, fmt.Errorf("%w: invalid checkpoint span", errComparisonRecorder)
	}
	return comparisonSpan{checkpoint: e, first: cp.FirstSeq}, nil
}

// Only the current span's counts and digest are needed. Do not retain the
// JSONL or assume a maximum number of entries between checkpoints.
func (result *comparisonResult) account(walk comparisonWalk, batches []fleetreceipt.SourceBatch, next func() (recorder.Entry, error, bool), verify func(recorder.Entry) error) error {
	span, err := nextSpan(next, 0)
	if err != nil {
		return err
	}
	var counts, opening comparisonCounts
	var size uint64
	h := sha256.New()
	batch, lastConflict := 0, -1
	err = walk(func(e recorder.Entry, line []byte) error {
		if err := verify(e); err != nil {
			return err
		}
		var record comparisonCounts
		if err := record.count(e); err != nil {
			return fmt.Errorf("%w: %w", errComparisonRecorder, err)
		}
		result.Recorded.add(record)
		end := span.checkpoint.Sequence
		atEnd := end != 0 && e.Sequence == end
		if atEnd != (e.Type == "checkpoint") || (atEnd &&
			(e.Hash != span.checkpoint.Hash || !bytes.Equal(e.RawDetail, span.checkpoint.RawDetail))) {
			return recorder.ErrEvidenceChanged
		}
		if end == 0 || e.Sequence < span.first {
			result.Uncheckpointed.add(record)
			if end == 0 {
				if result.UncheckpointedTail == nil {
					result.UncheckpointedTail = &comparisonTail{FirstSeq: e.Sequence}
				}
				result.UncheckpointedTail.LastSeq = e.Sequence
				result.UncheckpointedTail.add(record)
			}
			return nil
		}
		if e.Sequence == span.first {
			for batch < len(batches) && batches[batch].SeqEnd < span.first {
				batch++
			}
		}
		if result.History != nil {
			overlap := batch < len(batches) && batches[batch].SeqStart <= end
			if err := result.History.observe(span, e, line, record, overlap); err != nil {
				return err
			}
		}
		if e.Sequence == span.first {
			// A signed opening can precede observer attachment. Exclude
			// it only if the entire remaining range matches the report.
			if batch < len(batches) && batches[batch].SeqStart == span.first+1 && isSessionOpening(e) {
				opening = record
				return nil
			}
		}
		counts.add(record)
		_, _ = h.Write(line)
		size += uint64(len(line))
		if !atEnd {
			return nil
		}

		switch {
		case batch == len(batches) || batches[batch].SeqStart > end:
			result.LocalOnly.add(counts)
			if len(batches) > 0 {
				result.position(batch, len(batches)).add(counts)
			}
		case span.matches(batches[batch], opening.Entries != 0, size, h.Sum(nil)):
			result.MatchedBatches++
			result.Matched.add(counts)
			result.OpeningOutsideBatch.add(opening)
		default:
			result.Conflicting.add(counts)
			result.Conflicting.add(opening)
			// An overlapping report range can span several checkpoints.
			// Count that batch once, but classify every local entry.
			for i := max(batch, lastConflict+1); i < len(batches) && batches[i].SeqStart <= end; i++ {
				result.ConflictingBatches++
				lastConflict = i
			}
		}
		h.Reset()
		counts, opening, size = comparisonCounts{}, comparisonCounts{}, 0
		var nextErr error
		span, nextErr = nextSpan(next, end+1)
		return nextErr
	})
	if err != nil {
		return err
	}
	if span.checkpoint.Sequence != 0 {
		return recorder.ErrEvidenceChanged
	}
	return nil
}

func (s comparisonSpan) matches(b fleetreceipt.SourceBatch, skipOpening bool, size uint64, digest []byte) bool {
	start := s.first
	if skipOpening {
		start++
	}
	end := s.checkpoint.Sequence
	return b.SeqStart == start && b.SeqEnd == end && b.EventCount == end-start+1 &&
		b.SegmentTailHash == s.checkpoint.Hash && size == b.PayloadBytes && hex.EncodeToString(digest) == b.PayloadSHA256
}

func isSessionOpening(e recorder.Entry) bool {
	if e.Type != "action_receipt" {
		return false
	}
	r, err := receipt.Unmarshal(e.RawDetail)
	c := r.ActionRecord.SessionControl
	return err == nil && c != nil && c.Kind == receipt.SessionControlOpen && c.Open != nil && c.Open.RecorderSession == e.SessionID
}

func (result *comparisonResult) position(next, total int) *comparisonCounts {
	if result.LocalOnlyPosition == nil {
		result.LocalOnlyPosition = &comparisonPositions{}
	}
	switch next {
	case 0:
		return &result.LocalOnlyPosition.Before
	case total:
		return &result.LocalOnlyPosition.After
	default:
		return &result.LocalOnlyPosition.Between
	}
}

func (n *comparisonCounts) add(counts comparisonCounts) {
	n.Entries += counts.Entries
	n.Checkpoints += counts.Checkpoints
	n.GroupOpenings += counts.GroupOpenings
	n.Actions += counts.Actions
	n.SessionActions += counts.SessionActions
	n.FetchActions += counts.FetchActions
	n.ProxyDecisions += counts.ProxyDecisions
	n.FetchDecisions += counts.FetchDecisions
}

func (n *comparisonCounts) count(e recorder.Entry) error {
	n.Entries++
	switch e.Type {
	case "checkpoint":
		n.Checkpoints++
	case recorder.GroupGateEntryType:
		n.GroupOpenings++
	case "action_receipt":
		r, err := receipt.Unmarshal(e.RawDetail)
		if err != nil {
			return err
		}
		n.Actions++
		if r.ActionRecord.SessionControl != nil {
			n.SessionActions++
		}
		if r.ActionRecord.Transport == "fetch" {
			n.FetchActions++
		}
	case contractreceipt.EvidenceEntryType:
		r, err := contractreceipt.ParseEvidenceReceipt(e.RawDetail)
		if err != nil {
			return err
		}
		if r.PayloadKind == contractreceipt.PayloadProxyDecision || r.PayloadKind == contractreceipt.PayloadProxyDecisionWithSpans {
			var decision struct {
				Transport string `json:"transport"`
			}
			if err := json.Unmarshal(r.Payload, &decision); err != nil {
				return err
			}
			n.ProxyDecisions++
			if decision.Transport == "fetch" {
				n.FetchDecisions++
			}
		}
	}
	return nil
}
