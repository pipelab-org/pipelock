//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package conductor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

type comparisonResult struct {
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

func compareRun(run comparisonRun, p fleetreceipt.Predicate, opts fleetCompareOptions) (comparisonResult, error) {
	result := comparisonResult{LocalEndProven: run.sealed, SignedReceiptWindow: p.ReportWindow}
	batches, err := result.selectBatches(p, opts)
	if err != nil {
		return comparisonResult{}, err
	}
	if len(run.entries) == 0 && len(batches) == 0 {
		return comparisonResult{}, errors.New("requested run absent from both inputs")
	}
	if err := result.account(run, batches); err != nil {
		return comparisonResult{}, err
	}
	switch {
	case result.ConflictingBatches != 0 || result.ReportOnlyBatches != 0 || result.LocalOnly.Entries != 0:
		result.Status = comparisonDifferences
	case !run.sealed || result.Uncheckpointed.Entries != 0 || result.MatchedBatches == 0 ||
		result.DeclaredDrops != 0 || result.OutsideWindowBatches != 0 || result.Retention.HistoryUnknown || result.Retention.PrunedBefore != "":
		result.Status = comparisonPartial
	default:
		result.Status = comparisonMatched
	}
	return result, nil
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

func (result *comparisonResult) account(run comparisonRun, batches []fleetreceipt.SourceBatch) error {
	// Each local segment and each report batch gets one disposition, even
	// when a range on one side intersects several ranges on the other.
	conflicts := make([]bool, len(batches))
	first, next := 0, 0
	for i, e := range run.entries {
		if e.Type != "checkpoint" {
			continue
		}
		var cp recorder.CheckpointDetail
		if err := json.Unmarshal(e.RawDetail, &cp); err != nil || first == i ||
			cp.FirstSeq < uint64(first) || cp.FirstSeq > cp.LastSeq ||
			cp.LastSeq != uint64(i-1) || cp.EntryCount != uint64(i)-cp.FirstSeq {
			return errors.New("invalid recorder checkpoint span")
		}
		// A start after a crash begins its span at the first resumed entry.
		// No span covers the entries the crash left before it.
		if gap := run.entries[first:cp.FirstSeq]; len(gap) != 0 {
			if err := result.record(gap, &result.Uncheckpointed); err != nil {
				return err
			}
			first += len(gap)
		}
		for next < len(batches) && batches[next].SeqEnd < uint64(first) {
			next++
		}
		bucket := &result.LocalOnly
		for j := next; j < len(batches) && batches[j].SeqStart <= uint64(i); j++ {
			if start, ok := run.match(first, i, batches[j]); ok && j == next {
				if start != first {
					if err := result.record(run.entries[first:start], &result.OpeningOutsideBatch); err != nil {
						return err
					}
				}
				first = start
				bucket = &result.Matched
				result.MatchedBatches++
				break
			}
			conflicts[j] = true
			bucket = &result.Conflicting
		}
		buckets := []*comparisonCounts{bucket}
		if bucket == &result.LocalOnly && len(batches) > 0 {
			buckets = append(buckets, result.position(next, len(batches)))
		}
		if err := result.record(run.entries[first:i+1], buckets...); err != nil {
			return err
		}
		first = i + 1
	}
	for _, conflict := range conflicts {
		if conflict {
			result.ConflictingBatches++
		}
	}
	result.ReportOnlyBatches = len(batches) - result.MatchedBatches - result.ConflictingBatches
	return result.record(run.entries[first:], &result.Uncheckpointed)
}

func (run comparisonRun) match(start, end int, b fleetreceipt.SourceBatch) (int, bool) {
	if b.SeqEnd != run.entries[end].Sequence || b.SegmentTailHash != run.entries[end].Hash {
		return 0, false
	}
	// A follower may open its signed session before attaching the audit
	// observer, on every start of a resumed session. Account for that control
	// separately only on an exact match of the entire remaining payload.
	// Never trim arbitrary leading records.
	if b.SeqStart == run.entries[start].Sequence+1 && isSessionOpening(run.entries[start]) {
		start++
	}
	lines := run.lines[start : end+1]
	if b.SeqStart != run.entries[start].Sequence || b.EventCount != uint64(len(lines)) {
		return 0, false
	}
	h := sha256.New()
	var size uint64
	for _, line := range lines {
		size += uint64(len(line))
		_, _ = h.Write(line)
	}
	return start, size == b.PayloadBytes && hex.EncodeToString(h.Sum(nil)) == b.PayloadSHA256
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

func (result *comparisonResult) record(entries []recorder.Entry, buckets ...*comparisonCounts) error {
	var counts comparisonCounts
	for _, e := range entries {
		if err := counts.count(e); err != nil {
			return errors.New("cannot classify verified recorder entry")
		}
	}
	for _, n := range append(buckets, &result.Recorded) {
		n.Entries += counts.Entries
		n.Checkpoints += counts.Checkpoints
		n.GroupOpenings += counts.GroupOpenings
		n.Actions += counts.Actions
		n.SessionActions += counts.SessionActions
		n.FetchActions += counts.FetchActions
		n.ProxyDecisions += counts.ProxyDecisions
		n.FetchDecisions += counts.FetchDecisions
	}
	return nil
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
