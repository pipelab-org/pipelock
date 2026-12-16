// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package metrics

import "time"

// EgressEvidenceDecisionSummary mirrors egress.DecisionSummary for /stats JSON
// without introducing a metrics -> contract import edge.
type EgressEvidenceDecisionSummary struct {
	Decisions      int  `json:"decisions"`
	Paired         int  `json:"paired"`
	Incomplete     int  `json:"incomplete"`
	Contradictions int  `json:"contradictions"`
	PairedAll      bool `json:"paired_all"`
}

// EgressEvidenceRunReport mirrors egresswriter.Report for /stats JSON.
type EgressEvidenceRunReport struct {
	Generation uint64                        `json:"generation,omitempty"`
	RunSession string                        `json:"run_session,omitempty"`
	Start      time.Time                     `json:"start"`
	End        time.Time                     `json:"end"`
	Status     string                        `json:"status"`
	Observed   EgressEvidenceDecisionSummary `json:"observed"`
}

// EgressEvidenceStats reports the scoped signed egress-evidence run state on /stats.
// Scope names only the wired surface; it never claims whole-proxy coverage.
type EgressEvidenceStats struct {
	Scope         string                   `json:"scope"`
	ProcessID     string                   `json:"process_id,omitempty"`
	CurrentRun    *EgressEvidenceRunReport `json:"current_run,omitempty"`
	LastClosedRun *EgressEvidenceRunReport `json:"last_closed_run,omitempty"`
}

// SetEgressEvidenceStatsFunc registers the runtime callback for /stats.
func (m *Metrics) SetEgressEvidenceStatsFunc(fn func() (EgressEvidenceStats, bool)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.egressEvidenceFunc = fn
	m.mu.Unlock()
}

// EgressEvidenceStatsSnapshot returns the latest scoped signed run report, if wired.
func (m *Metrics) EgressEvidenceStatsSnapshot() (EgressEvidenceStats, bool) {
	if m == nil {
		return EgressEvidenceStats{}, false
	}
	m.mu.Lock()
	fn := m.egressEvidenceFunc
	m.mu.Unlock()
	if fn == nil {
		return EgressEvidenceStats{}, false
	}
	return fn()
}

// RecorderFaultObserved reports whether any sticky recorder fault has been latched.
func (m *Metrics) RecorderFaultObserved() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.recorderFaultObservedLocked()
}
