// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package metrics

import "sync/atomic"

// Keep label-free totals beside the Prometheus counters. Scraping every
// label combination on the stats path would make its cost traffic-dependent.
type egressObservations struct {
	bodyHits, headerHits, redactions atomic.Uint64
	warnings, dropped, allows        atomic.Uint64
}

type egressStats struct {
	BodyHits              uint64 `json:"body_hits"`
	HeaderHits            uint64 `json:"header_hits"`
	Redactions            uint64 `json:"body_redactions"`
	Warnings              uint64 `json:"warn_matches"`
	Dropped               uint64 `json:"dropped_matches"`
	Allows                uint64 `json:"credential_audience_allows"`
	RecorderOperational   *bool  `json:"local_recorder_operational"`
	RecorderFaultObserved bool   `json:"recorder_fault_observed"`
	Coverage              string `json:"coverage"`
}

// egressStatsLocked reads process counters under m.mu. Matching activity does
// not prove coverage for a particular run, destination or interval.
// RecorderFaultObserved is filled later by recorderFaultObservedLocked so it
// sees damage the evidence snapshot reads after this lock is released.
func (m *Metrics) egressStatsLocked() egressStats {
	return egressStats{
		BodyHits:   m.egress.bodyHits.Load(),
		HeaderHits: m.egress.headerHits.Load(),
		Redactions: m.egress.redactions.Load(),
		Warnings:   m.egress.warnings.Load(),
		Dropped:    m.egress.dropped.Load(),
		Allows:     m.egress.allows.Load(),
		Coverage:   "unavailable",
	}
}

// recorderFaultObservedLocked reports process-local receipt or evidence damage.
// A fault may concern any receipt and stays set until restart. It does not
// prove coverage for a particular run, destination or interval.
func (m *Metrics) recorderFaultObservedLocked() bool {
	return m.evidenceSelfAuditFailed || len(m.receiptEmitFailureCounts) > 0 ||
		len(m.evidenceSequenceGapCounts) > 0 || len(m.evidenceFsyncErrorCounts) > 0 ||
		m.evidenceTornTailStats.Total > 0
}
