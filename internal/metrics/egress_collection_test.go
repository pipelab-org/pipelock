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
	if r.Previous.Status != "unverified" || r.Previous.Finished != 0 || r.Findings != 1 || !r.Interrupted || r.Status != "unverified" {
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
	end := m.BeginEgressTransition()
	now = now.Add(time.Minute)
	m.BeginEgressCheck().Finish(EgressClean)
	end()
	now = now.Add(time.Minute)
	m.BeginEgressCheck().Finish(EgressClean)
	if r := readCollection(t, m); r.Status != "unverified" || r.Previous.Status != "unverified" || !r.Interrupted || !r.Previous.Interrupted {
		t.Fatal(r)
	}
	now = now.Add(time.Minute)
	if r := readCollection(t, m); r.Previous.Status != "checked_no_findings" || r.Status != "unverified" {
		t.Fatal(r)
	}
	var disabled *Metrics
	disabled.BeginEgressTransition()()
}
