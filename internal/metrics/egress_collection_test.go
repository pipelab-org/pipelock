// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func readCollection(t *testing.T, m *Metrics) collectionReport {
	t.Helper()
	w := httptest.NewRecorder()
	m.StatsHandler()(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
	var s struct {
		Collection collectionReport `json:"egress_collection"`
		Egress     egressStats      `json:"secret_egress"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if s.Egress.Coverage != "unavailable" || s.Collection.Scope != "local_checks" || s.Collection.Start.IsZero() {
		t.Fatalf("invalid scope: %+v", s)
	}
	return s.Collection
}

func TestEgressCollection(t *testing.T) {
	m := New()
	assert := func(status string, started, finished, findings, incomplete uint64) {
		t.Helper()
		r := readCollection(t, m)
		if r.Status != status || r.Started != started || r.Finished != finished || r.Findings != findings || r.Incomplete != incomplete {
			t.Fatalf("unexpected collection %+v", r)
		}
	}
	assert("unverified", 0, 0, 0, 0)
	pending := m.BeginEgressCheck()
	done := m.BeginEgressCheck()
	done.Finish(EgressClean)
	done.Finish(EgressClean)
	assert("unverified", 2, 1, 0, 0)
	pending.Finish(EgressClean)
	assert("checked_no_findings", 2, 2, 0, 0)
	m.BeginEgressCheck().Finish(EgressFinding)
	assert("findings", 3, 3, 1, 0)
	m.BeginEgressCheck().Finish(EgressFindingIncomplete)
	m.BeginEgressCheck().Finish(EgressResult(99))
	m.BeginEgressCheck().Finish(EgressClean)
	assert("unverified", 6, 6, 2, 2)
	var disabled *Metrics
	disabled.BeginEgressCheck().Finish(EgressClean)
	if r := readCollection(t, New()); r.Status != "unverified" || r.Started != 0 {
		t.Fatal(r)
	}
}

func TestEgressCollectionWindows(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m := New()
	m.collection.now = func() time.Time { return now }
	m.collection.start = now
	m.BeginEgressCheck().Finish(EgressClean)
	now = now.Add(time.Minute)
	outstanding := m.BeginEgressCheck()
	r := readCollection(t, m)
	if r.Previous == nil || r.Previous.Status != "checked_no_findings" || !r.Previous.End.Equal(now) {
		t.Fatal(r)
	}
	now = now.Add(time.Minute)
	outstanding.Finish(EgressFinding)
	r = readCollection(t, m)
	if r.Previous.Status != "unverified" || r.Previous.Finished != 0 || r.Findings != 1 || r.Interrupted || r.Status != "findings" {
		t.Fatal(r)
	}
	now = now.Add(5 * time.Minute)
	if r = readCollection(t, m); r.Previous.Started != 0 || r.Previous.Status != "unverified" {
		t.Fatal(r)
	}
}

func TestEgressCollectionConcurrent(t *testing.T) {
	m := New()
	var wg sync.WaitGroup
	for range 40 {
		c := m.BeginEgressCheck()
		for range 2 {
			wg.Go(func() { c.Finish(EgressClean) })
		}
		_ = readCollection(t, m)
	}
	wg.Wait()
	r := readCollection(t, m)
	if r.Finished != 40 || r.Started != 40 || r.Status != "checked_no_findings" {
		t.Fatal(r)
	}
}

func TestEgressCollectionReload(t *testing.T) {
	m := New()
	now := m.collection.start
	m.collection.now = func() time.Time { return now }
	m.BeginEgressCheck().Finish(EgressClean)
	now = now.Add(time.Second)
	if r := readCollection(t, m); r.Status != "checked_no_findings" {
		t.Fatal(r)
	}
	pending := m.BeginEgressCheck()
	end := m.BeginEgressTransition()
	now = now.Add(time.Minute)
	m.BeginEgressCheck().Finish(EgressClean)
	end()
	pending.Finish(EgressClean)
	now = now.Add(time.Minute)
	m.BeginEgressCheck().Finish(EgressClean)
	if r := readCollection(t, m); r.Status != "unverified" || r.Previous.Status != "unverified" || !r.Interrupted || !r.Previous.Interrupted {
		t.Fatal(r)
	}
	now = now.Add(time.Minute)
	if r := readCollection(t, m); r.Previous.Status != "checked_no_findings" || r.Previous.Interrupted || r.Status != "unverified" || !r.Interrupted {
		t.Fatal(r)
	}
	var disabled *Metrics
	disabled.BeginEgressTransition()()
}

func TestEgressCollectionPendingAtRollover(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		result               EgressResult
		status               string
		incomplete, findings uint64
	}{
		{"clean", EgressClean, "checked_no_findings", 0, 0},
		{"finding", EgressFinding, "findings", 0, 1},
		{"incomplete", EgressFindingIncomplete, "unverified", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := New()
			now := m.collection.start
			m.collection.now = func() time.Time { return now }
			pending := m.BeginEgressCheck()
			now = now.Add(time.Minute)
			m.BeginEgressCheck().Finish(EgressClean)
			before := readCollection(t, m)
			if before.Status != "unverified" || before.Interrupted || before.Previous == nil || before.Previous.Status != "unverified" || before.Previous.Started != 1 || before.Previous.Finished != 0 {
				t.Fatal(before)
			}
			pending.Finish(tc.result)
			after := readCollection(t, m)
			if after.Status != tc.status || after.Interrupted || after.Started != 2 || after.Finished != 2 || after.Incomplete != tc.incomplete || after.Findings != tc.findings || after.Previous == nil || *after.Previous != *before.Previous {
				t.Fatal(after)
			}
			now = now.Add(time.Minute)
			next := readCollection(t, m)
			if next.Previous == nil || next.Previous.Status != "checked_no_findings" || next.Previous.Started != 1 || next.Previous.Finished != 1 || next.Previous.Findings != 0 || next.Status != tc.status {
				t.Fatal(next)
			}
		})
	}
}

// One shared collector serves concurrent requests. Include both a single
// check and a burst of checks interleaved with periodic stats snapshots.
func BenchmarkEgressCollectionParallel(b *testing.B) {
	for _, tc := range []struct {
		name   string
		checks uint64
		scrape bool
	}{
		{"one", 1, false},
		{"burst", 8, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			m := New()
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				n := 0
				for pb.Next() {
					for range tc.checks {
						ticket := m.BeginEgressCheck()
						ticket.Finish(EgressClean)
					}
					n++
					if tc.scrape && n%128 == 0 {
						_ = m.collection.snapshot()
					}
				}
			})
			b.StopTimer()
			want := uint64(max(b.N, 0)) * tc.checks
			if r := m.collection.snapshot(); r.Started != want || r.Finished != want {
				b.Fatalf("lost updates: %+v", r)
			}
		})
	}
}

func TestEgressCollectionConcurrentRollover(t *testing.T) {
	m := New()
	now := m.collection.start
	m.collection.now = func() time.Time { return now }
	const workers = 32
	const iterations = 128
	var pending [workers]EgressCheck
	for i := range pending {
		pending[i] = m.BeginEgressCheck()
	}
	now = now.Add(time.Minute)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, ticket := range pending {
		wg.Go(func() {
			<-start
			ticket.Finish(EgressFinding)
			for i := range iterations {
				m.BeginEgressCheck().Finish(EgressFinding)
				if i%16 == 0 {
					r := m.collection.snapshot()
					if r.Finished != r.Findings || r.Finished > r.Started || r.Previous == nil || r.Previous.Started != workers || r.Previous.Finished != 0 || r.Previous.Status != "unverified" {
						t.Errorf("incoherent concurrent snapshot: %+v previous=%+v", r, r.Previous)
						return
					}
				}
			}
		})
	}
	close(start)
	wg.Wait()
	now = now.Add(time.Minute)
	r := readCollection(t, m)
	const checks = workers * iterations
	if r.Started != checks+workers || r.Finished != r.Started || r.Findings != r.Finished || r.Status != "findings" || r.Previous == nil || r.Previous.Started != checks || r.Previous.Finished != checks || r.Previous.Findings != checks || r.Previous.Status != "findings" {
		t.Fatalf("lost or duplicated updates: %+v previous=%+v", r, r.Previous)
	}
}
