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
	// Reasons says why Status is unverified, as fixed codes without labels.
	Reasons []string `json:"reasons,omitempty"`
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

// SetEgressEvidenceScopeStatsFunc registers one named transport scope's /stats callback.
func (m *Metrics) SetEgressEvidenceScopeStatsFunc(scope string, fn func() (EgressEvidenceStats, bool)) {
	if m == nil || scope == "" {
		return
	}
	m.mu.Lock()
	if fn == nil {
		delete(m.egressEvidenceScopeFuncs, scope)
	} else {
		if m.egressEvidenceScopeFuncs == nil {
			m.egressEvidenceScopeFuncs = make(map[string]func() (EgressEvidenceStats, bool))
		}
		m.egressEvidenceScopeFuncs[scope] = fn
	}
	m.mu.Unlock()
}

// EgressEvidenceScopeStatsSnapshot returns the latest signed run reports keyed by scope.
func (m *Metrics) EgressEvidenceScopeStatsSnapshot() (map[string]EgressEvidenceStats, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	if len(m.egressEvidenceScopeFuncs) == 0 {
		m.mu.Unlock()
		return nil, false
	}
	fns := make(map[string]func() (EgressEvidenceStats, bool), len(m.egressEvidenceScopeFuncs))
	for k, fn := range m.egressEvidenceScopeFuncs {
		fns[k] = fn
	}
	m.mu.Unlock()

	out := make(map[string]EgressEvidenceStats, len(fns))
	for scope, fn := range fns {
		if fn == nil {
			continue
		}
		if snap, ok := fn(); ok {
			out[scope] = snap
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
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
