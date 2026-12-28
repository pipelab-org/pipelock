//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package auditbatcher

import (
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// The queue and the metric must agree while an upload is waiting, even
// when nothing else is enqueued until it finishes.
func TestTransportQueueSampleDuringUpload(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	q := openTestQueue(t, Config{})
	if _, err := q.Enqueue(signedTestBatch(t, "batch-sample", priv)); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	m := &transportMetricsRecorder{}
	initial, err := q.Stats()
	if err != nil {
		t.Fatal(err)
	}
	m.RecordConductorAuditQueue(initial)
	client := srv.Client()
	wire := client.Transport
	client.Transport = auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		actual, sampleErr := q.Stats()
		if sampleErr != nil || actual != (Stats{Inflight: 1}) {
			t.Errorf("queue during upload: %+v, %v", actual, sampleErr)
		}
		if m.lastStats != actual {
			t.Errorf("during upload: metrics %+v, queue %+v", m.lastStats, actual)
		}
		return wire.RoundTrip(r)
	})
	tr, err := NewTransport(TransportConfig{Queue: q, BaseURL: srv.URL, Client: client, Metrics: m})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.DeliverOnce(t.Context()); err == nil || errors.Is(err, ErrQueueEmpty) {
		t.Fatalf("expected retry, got %v", err)
	}
	assertStats(t, q, Stats{Pending: 1})
	if m.lastStats != (Stats{Pending: 1}) || m.delivery["retry:http_server_error"] != 1 {
		t.Errorf("after retry: metrics %+v", m)
	}
}

func TestQueueSamplesFollowDeadRecords(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	q := openTestQueue(t, Config{})
	expect := func(want Stats) {
		t.Helper()
		metrics := &transportMetricsRecorder{lastStats: Stats{Dead: -1}}
		q.recordQueue(metrics)
		if got := metrics.lastStats; got != want {
			t.Fatalf("sample %+v, want %+v", got, want)
		}
	}
	expect(Stats{})
	for n := 1; n <= 2; n++ {
		id, err := q.Enqueue(signedTestBatch(t, "batch-observation", priv))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := q.Claim(); err != nil {
			t.Fatal(err)
		}
		expect(Stats{Inflight: 1, Dead: n - 1})
		if err := q.Drop(id, "rejected"); err != nil {
			t.Fatal(err)
		}
		expect(Stats{Dead: n})
	}
	if err := os.WriteFile(filepath.Join(q.pendingDir, "corrupt.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Claim(); !errors.Is(err, ErrQueueEmpty) {
		t.Fatalf("claim after corrupt record: %v", err)
	}
	expect(Stats{Dead: 3})
	assertStats(t, q, Stats{Dead: 3})
	dir := q.dir
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	q, err = testOpen(t, Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = q.Close() })
	expect(Stats{Dead: 3})
}

func TestQueueSampleUnavailableAndRestored(t *testing.T) {
	q := openTestQueue(t, Config{})
	metrics := &transportMetricsRecorder{}
	q.recordQueue(metrics)
	saved := filepath.Join(q.dir, "saved")
	if err := os.Rename(q.deadDir, saved); err != nil {
		t.Fatal(err)
	}
	// No reading is better than publishing an apparently fresh zero.
	unchanged := Stats{Dead: -1}
	metrics.lastStats = unchanged
	q.recordQueue(metrics)
	if metrics.lastStats != unchanged {
		t.Errorf("published %+v while the directory was unavailable", metrics.lastStats)
	}
	if _, err := q.Stats(); err == nil {
		t.Fatal("explicit inspection did not read the directory")
	}
	if err := os.WriteFile(filepath.Join(saved, "restored.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(saved, q.deadDir); err != nil {
		t.Fatal(err)
	}
	q.recordQueue(metrics)
	if metrics.lastStats != (Stats{Dead: 1}) {
		t.Fatalf("restored sample %+v", metrics.lastStats)
	}
}

func TestQueueSampleReplacedDirectory(t *testing.T) {
	q := openTestQueue(t, Config{})
	metrics := &transportMetricsRecorder{}
	q.recordQueue(metrics)
	previous := filepath.Join(q.dir, "previous")
	if err := os.Rename(q.deadDir, previous); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(q.deadDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(q.deadDir, "kept.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	q.recordQueue(metrics)
	if metrics.lastStats != (Stats{Dead: 1}) {
		t.Errorf("replacement sample %+v", metrics.lastStats)
	}
}

// Operators may clear dead letters while the follower runs. Preserve the
// directory time and entry length to model a coarse filesystem clock.
func TestQueueSampleReusesOnlySettledCount(t *testing.T) {
	for _, tc := range []struct {
		name string
		age  time.Duration
		want int
	}{
		{name: "recent change", want: 0},
		{name: "future time", age: -time.Hour, want: 0},
		{name: "settled directory", age: time.Hour, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := openTestQueue(t, Config{})
			record := filepath.Join(q.deadDir, "record.json")
			if err := os.WriteFile(record, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			modified := time.Now().Add(-tc.age)
			sample := func() int {
				t.Helper()
				if err := os.Chtimes(q.deadDir, modified, modified); err != nil {
					t.Fatal(err)
				}
				metrics := &transportMetricsRecorder{}
				q.recordQueue(metrics)
				return metrics.lastStats.Dead
			}
			if got := sample(); got != 1 {
				t.Fatalf("first sample %d, want 1", got)
			}
			if err := os.Rename(record, filepath.Join(q.deadDir, "record.gone")); err != nil {
				t.Fatal(err)
			}
			if got := sample(); got != tc.want {
				t.Errorf("sample %d, want %d", got, tc.want)
			}
			// A stale timestamp can't preserve a wrong count indefinitely.
			// Use the real directory with the last scan set a heartbeat ago.
			if tc.want == 1 {
				q.deadCountedAt = time.Now().Add(-defaultAppliedStateHeartbeatInterval)
				if got := sample(); got != 0 {
					t.Fatalf("after heartbeat got %d, want 0", got)
				}
			}
			assertStats(t, q, Stats{})
		})
	}
}

// A cleanup overlapping Drop must not leave a permanent miscount.
func TestQueueSampleAfterCleanupDuringDrop(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	q := openTestQueue(t, Config{})
	old := filepath.Join(q.deadDir, "old.json")
	if err := os.WriteFile(old, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(q.deadDir, past, past); err != nil {
		t.Fatal(err)
	}
	metrics := &transportMetricsRecorder{}
	q.recordQueue(metrics)
	if metrics.lastStats != (Stats{Dead: 1}) || q.deadDirInfo == nil {
		t.Fatalf("settled sample %+v was not retained", metrics.lastStats)
	}
	id, err := q.Enqueue(signedTestBatch(t, "batch-cleanup", priv))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.Claim(); err != nil {
		t.Fatal(err)
	}
	// Clear the old record as soon as the new one lands, while Drop is
	// still syncing the move.
	cleaned := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(testwait.Deadline(5 * time.Second))
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(q.deadDir, id)); err == nil {
				cleaned <- os.Remove(old)
				return
			}
			runtime.Gosched()
		}
		cleaned <- errors.New("dropped record did not arrive")
	}()
	if err := q.Drop(id, "rejected"); err != nil {
		t.Fatal(err)
	}
	if err := <-cleaned; err != nil {
		t.Fatal(err)
	}
	if q.deadDirInfo != nil {
		t.Error("Drop kept a count from before its own move")
	}
	q.recordQueue(metrics)
	if metrics.lastStats != (Stats{Dead: 1}) {
		t.Errorf("sample %+v, want one dead letter", metrics.lastStats)
	}
}

type queueActivityRecorder struct {
	transportMetricsRecorder
	partial int
}

func (s *queueActivityRecorder) RecordConductorAuditQueueActivity(pending, inflight int) {
	s.lastStats.Pending = pending
	s.lastStats.Inflight = inflight
	s.partial++
}

func TestQueueObservationBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := openTestQueue(t, Config{})
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"first", "second"} {
			if _, err := q.Enqueue(signedTestBatch(t, id, priv)); err != nil {
				t.Fatal(err)
			}
		}
		m := &queueActivityRecorder{}
		observe := func(want Stats, partial int) {
			t.Helper()
			q.recordQueue(m)
			if m.lastStats != want || m.partial != partial {
				t.Fatalf("observed %+v (%d partial), want %+v (%d partial)", m.lastStats, m.partial, want, partial)
			}
		}
		observe(Stats{Pending: 2}, 0)
		first, err := q.Claim()
		if err != nil {
			t.Fatal(err)
		}
		observe(Stats{Pending: 1, Inflight: 1}, 1)
		if err := q.Drop(first.ID, "rejected"); err != nil {
			t.Fatal(err)
		}
		observe(Stats{Pending: 1}, 2)
		// Direct inspection has no delay. The observer refreshes the retained
		// count at the next poll even while other uploads are pending.
		assertStats(t, q, Stats{Pending: 1, Dead: 1})
		<-time.After(defaultTransportDelay)
		observe(Stats{Pending: 1, Dead: 1}, 2)
		last, err := q.Claim()
		if err != nil {
			t.Fatal(err)
		}
		observe(Stats{Inflight: 1, Dead: 1}, 3)
		if err := q.Drop(last.ID, "rejected"); err != nil {
			t.Fatal(err)
		}
		observe(Stats{Dead: 2}, 3)
	})
}
