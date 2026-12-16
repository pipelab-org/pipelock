// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egressevidence

import (
	"sync"
	"testing"
	"time"
)

func sampleHealthScope() HealthScope {
	return HealthScope{RunID: "run.a", Generation: 1, AgentID: "agent.a", SessionID: "session.a", DestinationID: "destination.a"}
}

func sampleHealthTime(second int) time.Time {
	return time.Unix(int64(1+second), 0).UTC()
}

func healthySegment(site SiteID, start, end int) CoverageSegment {
	return CoverageSegment{SiteID: site, Start: sampleHealthTime(start), End: sampleHealthTime(end), State: CoverageComplete}
}

func healthQuery(start, end int, ids ...SiteID) CoverageQuery {
	return CoverageQuery{Start: sampleHealthTime(start), End: sampleHealthTime(end), Sites: ids}
}

func sampleHealthTracker(t *testing.T) *HealthTracker {
	t.Helper()
	h, err := NewHealthTracker(coverageTestRegistry(t, coverageSiteA, coverageSiteB), sampleHealthScope())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHealthIntervals(t *testing.T) {
	h := sampleHealthTracker(t)
	scope := sampleHealthScope()
	query := healthQuery(0, 10, coverageSiteA, coverageSiteB)
	require := func(q CoverageQuery, want CoverageState) CoverageAssessment {
		t.Helper()
		got, err := h.Assess(scope, q)
		if err != nil || got.State != want {
			t.Fatalf("assessment = %+v, %v, want %s", got, err, want)
		}
		return got
	}
	require(query, CoverageUnavailable)
	record := func(seg CoverageSegment) {
		t.Helper()
		if err := h.Record(scope, seg); err != nil {
			t.Fatal(err)
		}
	}
	record(healthySegment(coverageSiteA, 0, 4))
	record(healthySegment(coverageSiteB, 0, 10))
	record(healthySegment(coverageSiteA, 4, 5))
	require(healthQuery(0, 5, coverageSiteA, coverageSiteB), CoverageComplete)
	require(query, CoverageUnavailable)
	failed := healthySegment(coverageSiteA, 6, 7)
	failed.State, failed.Reason = CoverageUnavailable, CoverageReasonWriterUnavailable
	record(failed)
	record(healthySegment(coverageSiteA, 7, 10))
	require(healthQuery(7, 10, coverageSiteA, coverageSiteB), CoverageComplete)
	got := require(query, CoverageUnavailable)
	if len(got.Gaps) != 2 || got.Gaps[0].Reason != CoverageReasonMissingInterval || got.Gaps[1].Reason != CoverageReasonWriterUnavailable {
		t.Fatalf("lost history: %+v", got)
	}
	if err := h.Record(scope, healthySegment(coverageSiteA, 5, 6)); err == nil {
		t.Fatal("backfill accepted")
	}
	if result, err := h.Assess(scope, query); err == nil || result.State != CoverageUnavailable {
		t.Fatal("backfill did not invalidate the tracker")
	}
}

func TestHealthRejectsEmptyAdjacentInterval(t *testing.T) {
	h := sampleHealthTracker(t)
	scope := sampleHealthScope()
	q := healthQuery(0, 2, coverageSiteA)
	for i := range 2 {
		if err := h.Record(scope, healthySegment(coverageSiteA, i, i+1)); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := h.Assess(scope, q); err != nil || got.State != CoverageComplete {
		t.Fatalf("valid adjacent intervals: %+v, %v", got, err)
	}
	if err := h.Record(scope, healthySegment(coverageSiteA, 2, 2)); err == nil {
		t.Fatal("empty adjacent interval accepted")
	}
	if got, err := h.Assess(scope, q); err == nil || got.State != CoverageUnavailable {
		t.Fatalf("invalid history still usable: %+v, %v", got, err)
	}
}

func TestHealthScopeBinding(t *testing.T) {
	scope := sampleHealthScope()
	query := healthQuery(0, 1, coverageSiteA)
	segment := healthySegment(coverageSiteA, 0, 1)
	for _, tc := range []struct {
		name   string
		change func(*HealthScope)
	}{
		{"run", func(s *HealthScope) { s.RunID = "run.b" }},
		{"generation", func(s *HealthScope) { s.Generation++ }},
		{"session", func(s *HealthScope) { s.SessionID = "session.b" }},
		{"agent", func(s *HealthScope) { s.AgentID = "agent.b" }},
		{"destination", func(s *HealthScope) { s.DestinationID = "destination.b" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := sampleHealthTracker(t)
			if err := h.Record(scope, segment); err != nil {
				t.Fatal(err)
			}
			other := scope
			tc.change(&other)
			if got, err := h.Assess(other, query); err == nil || got.State != CoverageUnavailable {
				t.Fatal("query crossed scopes")
			}
			if got, err := h.Assess(scope, query); err != nil || got.State != CoverageComplete {
				t.Fatal("unrelated query corrupted history")
			}
			if err := h.Record(other, healthySegment(coverageSiteA, 1, 2)); err == nil {
				t.Fatal("record crossed scopes")
			}
			if got, err := h.Assess(scope, query); err == nil || got.State != CoverageUnavailable {
				t.Fatal("mixed history still accepted")
			}
		})
	}
}

func TestHealthInvalidInputs(t *testing.T) {
	scope := sampleHealthScope()
	r := coverageTestRegistry(t, coverageSiteA)
	for _, bad := range []*Registry{nil, {}, {order: make([]SiteID, MaxCoverageSites+1)}} {
		if _, err := NewHealthTracker(bad, scope); err == nil {
			t.Fatal("bad registry accepted")
		}
	}
	for _, field := range []string{"run", "generation", "agent", "session", "destination"} {
		bad := scope
		switch field {
		case "run":
			bad.RunID = ""
		case "generation":
			bad.Generation = 0
		case "agent":
			bad.AgentID = "bad id"
		case "session":
			bad.SessionID = ""
		case "destination":
			bad.DestinationID = "https://example.test/"
		}
		if _, err := NewHealthTracker(r, bad); err == nil {
			t.Errorf("invalid %s accepted", field)
		}
	}
	for _, h := range []*HealthTracker{nil, {}} {
		if err := h.Record(scope, healthySegment(coverageSiteA, 0, 1)); err == nil {
			t.Fatal("uninitialized record")
		}
		if got, err := h.Assess(scope, healthQuery(0, 1, coverageSiteA)); err == nil || got.State != CoverageUnavailable {
			t.Fatal("uninitialized query")
		}
	}
	if got, err := sampleHealthTracker(t).Assess(scope, CoverageQuery{}); err == nil || got.State != CoverageUnavailable {
		t.Fatal("invalid query accepted")
	}
	future := healthySegment(coverageSiteA, 0, 1)
	future.End = time.Now().Add(time.Hour)
	excluded := healthySegment(coverageSiteA, 0, 1)
	excluded.State, excluded.Reason = CoverageOutOfScope, CoverageReasonHookPlane
	for _, seg := range []CoverageSegment{future, excluded, healthySegment("other", 0, 1), healthySegment(coverageSiteA, 0, 0)} {
		h := sampleHealthTracker(t)
		if err := h.Record(scope, seg); err == nil {
			t.Fatal("bad segment accepted")
		}
		if err := h.Record(scope, healthySegment(coverageSiteA, 0, 1)); err == nil {
			t.Fatal("invalid history silently repaired")
		}
	}
}

func TestHealthCapacity(t *testing.T) {
	h := sampleHealthTracker(t)
	scope := sampleHealthScope()
	for i := range MaxCoverageSegments {
		if err := h.Record(scope, healthySegment(coverageSiteA, 2*i, 2*i+1)); err != nil {
			t.Fatal(err)
		}
	}
	const end = 2 * MaxCoverageSegments
	if err := h.Record(scope, healthySegment(coverageSiteA, end-1, end)); err != nil {
		t.Fatal("adjacent healthy segment must coalesce", err)
	}
	if err := h.Record(scope, healthySegment(coverageSiteB, 0, 1)); err == nil {
		t.Fatal("accepted excess segment")
	}
	if got, err := h.Assess(scope, healthQuery(0, 1, coverageSiteA)); err == nil || got.State != CoverageUnavailable {
		t.Fatal("overflow lost")
	}
}

func TestHealthConcurrent(t *testing.T) {
	h := sampleHealthTracker(t)
	scope := sampleHealthScope()
	var wg sync.WaitGroup
	for _, id := range []SiteID{coverageSiteA, coverageSiteB} {
		wg.Go(func() {
			for i := range 64 {
				if err := h.Record(scope, healthySegment(id, i, i+1)); err != nil {
					t.Error(err)
					return
				}
				if got, err := h.Assess(scope, healthQuery(0, i+1, id)); err != nil || got.State != CoverageComplete {
					t.Errorf("snapshot=%+v err=%v", got, err)
					return
				}
			}
		})
	}
	wg.Wait()
	if got, err := h.Assess(scope, healthQuery(0, 64, coverageSiteA, coverageSiteB)); err != nil || got.State != CoverageComplete {
		t.Fatalf("inconsistent snapshot %+v, %v", got, err)
	}
}
