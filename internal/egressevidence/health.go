// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egressevidence

import (
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
)

// HealthScope identifies one run of an immutable registry and policy. Use
// opaque, locally authenticated references, never raw traffic or a shared
// placeholder for an unknown destination. Missing identities cannot match.
type HealthScope struct {
	RunID, AgentID, SessionID, DestinationID string
	Generation                               uint64
}

// HealthTracker keeps closed intervals from an independent local health
// monitor. It deliberately has no event-count or receipt-count input. Create
// a fresh tracker after a restart, generation change or integrity failure.
type HealthTracker struct {
	registry *Registry
	scope    HealthScope
	mu       sync.Mutex
	segments []CoverageSegment
	last     map[SiteID]int
	failed   bool
}

func NewHealthTracker(registry *Registry, scope HealthScope) (*HealthTracker, error) {
	if registry == nil || len(registry.order) == 0 || len(registry.order) > MaxCoverageSites {
		return nil, errors.New("invalid health registry size")
	}
	if scope.Generation == 0 || (!validIdentifier(scope.RunID) && !evidencename.IsRunSession(scope.RunID)) || !validIdentifier(scope.AgentID) || !validIdentifier(scope.SessionID) || !validIdentifier(scope.DestinationID) {
		return nil, errors.New("invalid health scope")
	}
	return &HealthTracker{registry: registry, scope: scope, last: make(map[SiteID]int)}, nil
}

// Record accepts an independently established segment from trusted runtime
// code. It does not authenticate external declarations. Each site's timeline
// advances in order. Once observed, neither a gap nor a failure can be filled
// retroactively. Invalid or excess input invalidates the tracker even if the
// producer loses the returned error.
func (h *HealthTracker) Record(scope HealthScope, segment CoverageSegment) error {
	if h == nil || h.registry == nil {
		return errors.New("missing health tracker")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failed {
		return errors.New("health history invalid")
	}
	if err := h.appendSegment(scope, segment); err != nil {
		h.failed = true
		return err
	}
	return nil
}

func (h *HealthTracker) appendSegment(scope HealthScope, segment CoverageSegment) error {
	if scope != h.scope {
		return errors.New("health segment scope mismatch")
	}
	segment.Start, segment.End = segment.Start.UTC(), segment.End.UTC()
	if segment.End.After(time.Now()) {
		return errors.New("health interval has not closed")
	}
	// Apply the registry's plane, exclusion and reason rules before merging
	// even adjacent segments. A malformed interval must never disappear.
	query := CoverageQuery{Start: segment.Start, End: segment.End, Sites: []SiteID{segment.SiteID}}
	if _, err := h.registry.Assess(query, []CoverageSegment{segment}); err != nil {
		return err
	}
	if i, ok := h.last[segment.SiteID]; ok {
		previous := &h.segments[i]
		if segment.Start.Before(previous.End) {
			return errors.New("out-of-order health segment")
		}
		if segment.Start.Equal(previous.End) && previous.State == segment.State && previous.Reason == segment.Reason {
			previous.End = segment.End
			return nil
		}
	}
	if len(h.segments) >= MaxCoverageSegments {
		return errors.New("health history capacity exceeded")
	}
	h.last[segment.SiteID] = len(h.segments)
	h.segments = append(h.segments, segment)
	return nil
}

// Assess takes a consistent snapshot for the explicitly requested sites.
// Unobserved time remains unavailable, including time since the last closed
// interval. Errors always return unavailable, even for an invalid query.
func (h *HealthTracker) Assess(scope HealthScope, query CoverageQuery) (CoverageAssessment, error) {
	unavailable := CoverageAssessment{State: CoverageUnavailable}
	if h == nil || h.registry == nil || h.scope != scope {
		return unavailable, errors.New("missing or mismatched health scope")
	}
	h.mu.Lock()
	if h.failed {
		h.mu.Unlock()
		return unavailable, errors.New("health history invalid")
	}
	segments := slices.Clone(h.segments)
	h.mu.Unlock()
	query.Start, query.End = query.Start.UTC(), query.End.UTC()
	result, err := h.registry.Assess(query, segments)
	if err != nil {
		return unavailable, err
	}
	return result, nil
}
