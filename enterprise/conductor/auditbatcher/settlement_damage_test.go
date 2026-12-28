//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package auditbatcher

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

type recoveryMetrics struct {
	transportMetricsRecorder
	unresolved  bool
	queueErrors int
}

func (m *recoveryMetrics) RecordConductorAuditQueueError() { m.queueErrors++ }

func (m *recoveryMetrics) SetConductorAuditQueueUnresolved(unresolved bool) {
	m.unresolved = unresolved
}

// One record that cannot be finished must not hold back the records behind
// it. The worker still has to report it instead of an empty queue.
func TestTransportDamagedRecordDoesNotBlockQueue(t *testing.T) {
	remove := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	malformed := func(t *testing.T, path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("{bad"), fileMode); err != nil {
			t.Fatal(err)
		}
	}
	unauthenticated := func(t *testing.T, path string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		var record encryptedDiskRecord
		if err := json.Unmarshal(data, &record); err != nil {
			t.Fatal(err)
		}
		record.Ciphertext[0] ^= 1
		if data, err = json.Marshal(record); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, fileMode); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name     string
		inflight bool // damage during the upload, not before the claim
		status   int
		damage   func(*testing.T, string)
		want     Stats
	}{
		{"unauthenticated before claim", false, 0, unauthenticated, Stats{Inflight: 1}},
		{"malformed during retry", true, http.StatusServiceUnavailable, malformed, Stats{Inflight: 1}},
		{"malformed during drop", true, http.StatusUnprocessableEntity, malformed, Stats{Inflight: 1}},
		{"unauthenticated during retry", true, http.StatusServiceUnavailable, unauthenticated, Stats{Inflight: 1}},
		{"missing during retry", true, http.StatusServiceUnavailable, remove, Stats{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := openTestQueue(t, Config{})
			_, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			id, err := q.Enqueue(signedTestBatch(t, "damaged", priv))
			if err != nil {
				t.Fatal(err)
			}
			q.now = func() time.Time { return time.Now().Add(time.Minute) }
			healthy := signedTestBatch(t, "healthy", priv)
			if _, err := q.Enqueue(healthy); err != nil {
				t.Fatal(err)
			}
			if !tc.inflight {
				tc.damage(t, filepath.Join(q.pendingDir, id))
			}
			delivered := 0
			client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
				var upload batchUpload
				if err := json.NewDecoder(r.Body).Decode(&upload); err != nil {
					t.Fatal(err)
				}
				_ = r.Body.Close()
				if upload.Envelope.BatchID != healthy.Envelope.BatchID {
					tc.damage(t, filepath.Join(q.inflightDir, id))
					return &http.Response{StatusCode: tc.status, Body: http.NoBody}, nil
				}
				delivered++
				ack := auditAckBody(t, upload.Envelope, "accepted", false)
				return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(bytes.NewReader(ack))}, nil
			})}
			m := &recoveryMetrics{}
			tr, err := NewTransport(TransportConfig{Queue: q, Client: client, BaseURL: "https://collector.example", Metrics: m})
			if err != nil {
				t.Fatal(err)
			}
			if err := tr.DeliverOnce(t.Context()); err == nil {
				t.Fatal("damaged record reported success")
			}
			if !m.unresolved {
				t.Fatal("missing warning when the worker set aside the first record")
			}
			for range 3 {
				err = tr.DeliverOnce(t.Context())
			}
			if delivered != 1 {
				t.Errorf("healthy batch deliveries = %d, last error = %v", delivered, err)
			}
			if !m.unresolved || m.lastStats != tc.want {
				t.Errorf("after later success: unresolved=%v, files=%+v", m.unresolved, m.lastStats)
			}
			if err := tr.Drain(t.Context()); err == nil || errors.Is(err, ErrQueueEmpty) {
				t.Errorf("drain hid the unfinished record: %v", err)
			}
			if m.queueErrors != 1 {
				t.Errorf("want one failed operation, not repeated counts for the same warning: %d", m.queueErrors)
			}
			assertStats(t, q, tc.want)
		})
	}
}

// Losing access to a record is an outage, not damage. The same worker must
// finish it later. Damage found on that later attempt still sets it aside.
func TestTransportUnfinishedRecordAccess(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		t.Run(map[bool]string{false: "restored", true: "damaged"}[damaged], func(t *testing.T) {
			q := openTestQueue(t, Config{})
			id := enqueueForRecovery(t, q, "access")
			path := filepath.Join(q.inflightDir, id)
			calls := 0
			client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
				_ = r.Body.Close()
				calls++
				chmodTestFixture(t, path, 0)
				if f, err := os.Open(filepath.Clean(path)); err == nil {
					_ = f.Close()
					t.Skip("process can read a file without permission")
				}
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
			})}
			m := &recoveryMetrics{}
			tr, err := NewTransport(TransportConfig{Queue: q, Client: client, BaseURL: "https://collector.example", Metrics: m})
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := tr.DeliverOnce(t.Context()); !errors.Is(err, os.ErrPermission) {
					t.Fatalf("access error = %v", err)
				}
				if m.unresolved {
					t.Fatal("temporary outage reported a record set aside")
				}
			}
			chmodTestFixture(t, path, fileMode)
			want := Stats{Pending: 1}
			if damaged {
				want = Stats{Inflight: 1}
				if err := os.WriteFile(path, []byte("{bad"), fileMode); err != nil {
					t.Fatal(err)
				}
			}
			if err := tr.DeliverOnce(t.Context()); err == nil || errors.Is(err, errRecordSetAside) != damaged {
				t.Fatalf("resumed outcome = %v", err)
			}
			if calls != 1 || len(tr.unfinished) != 0 {
				t.Fatalf("requests = %d, unfinished = %d", calls, len(tr.unfinished))
			}
			if m.unresolved != damaged {
				t.Fatalf("unresolved=%v, damaged=%v", m.unresolved, damaged)
			}
			wantErrors := 2
			if damaged {
				wantErrors++
			}
			if m.queueErrors != wantErrors {
				t.Errorf("failed local operations = %d, want %d", m.queueErrors, wantErrors)
			}
			assertStats(t, q, want)
			if !damaged {
				return
			}
			if err := q.Close(); err != nil {
				t.Fatal(err)
			}
			restarted, err := Open(Config{Dir: q.dir, Keyring: q.keyring})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = restarted.Close() }()
			assertStats(t, restarted, Stats{Dead: 1})
		})
	}
}

// The shutdown drain is the last chance to send a fresh batch, so a record
// it sets aside on the way must not end it. The drain still fails.
func TestTransportDrainPassesSetAsideRecord(t *testing.T) {
	for _, during := range []bool{false, true} {
		t.Run(map[bool]string{false: "before claim", true: "during upload"}[during], func(t *testing.T) {
			q := openTestQueue(t, Config{})
			_, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			var ids []string
			for i, name := range []string{"damaged-one", "damaged-two", "healthy"} {
				at := time.Now().Add(time.Duration(i) * time.Second)
				q.now = func() time.Time { return at }
				id, err := q.Enqueue(signedTestBatch(t, name, priv))
				if err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
			}
			damage := func(path string) {
				if err := os.WriteFile(path, []byte("{bad"), fileMode); err != nil {
					t.Fatal(err)
				}
			}
			if !during {
				// Claim quarantines a malformed file, but sets aside one
				// that fails authentication.
				for _, id := range ids[:2] {
					path := filepath.Join(q.pendingDir, id)
					data, err := os.ReadFile(filepath.Clean(path))
					if err != nil {
						t.Fatal(err)
					}
					var record encryptedDiskRecord
					if err := json.Unmarshal(data, &record); err != nil {
						t.Fatal(err)
					}
					record.Ciphertext[0] ^= 1
					if data, err = json.Marshal(record); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, data, fileMode); err != nil {
						t.Fatal(err)
					}
				}
			}
			var sent []string
			client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
				var upload batchUpload
				if err := json.NewDecoder(r.Body).Decode(&upload); err != nil {
					t.Fatal(err)
				}
				_ = r.Body.Close()
				sent = append(sent, upload.Envelope.BatchID)
				if upload.Envelope.BatchID != "healthy" {
					damage(filepath.Join(q.inflightDir, ids[len(sent)-1]))
					return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
				}
				ack := auditAckBody(t, upload.Envelope, "accepted", false)
				return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(bytes.NewReader(ack))}, nil
			})}
			tr, err := NewTransport(TransportConfig{Queue: q, Client: client, BaseURL: "https://collector.example"})
			if err != nil {
				t.Fatal(err)
			}
			err = tr.Drain(t.Context())
			if !errors.Is(err, errRecordSetAside) || errors.Is(err, ErrQueueEmpty) {
				t.Errorf("drain result = %v", err)
			}
			if len(sent) == 0 || sent[len(sent)-1] != "healthy" {
				t.Errorf("uploads = %v, want the healthy batch last", sent)
			}
			assertStats(t, q, Stats{Inflight: 2})
		})
	}
}

// A dead letter that cannot be read right now must not block startup. The
// same failure elsewhere, or during key maintenance, is still reported.
func TestQueueKeepsUnreadableDeadLetter(t *testing.T) {
	q := openTestQueue(t, Config{})
	ioFailure := recordReadError(&os.PathError{Op: "read", Path: "batch.json", Err: syscall.EIO})
	for _, tc := range []struct {
		name    string
		dir     string
		startup bool
		err     error
		want    bool
	}{
		{"dead at startup", q.deadDir, true, ioFailure, true},
		{"failed stat", q.deadDir, true, &os.PathError{Op: "lstat", Path: "batch.json", Err: syscall.EIO}, false},
		{"dead during maintenance", q.deadDir, false, ioFailure, false},
		{"pending at startup", q.pendingDir, true, ioFailure, false},
		{"inflight at startup", q.inflightDir, true, ioFailure, false},
		{"missing key", q.deadDir, true, errQueueKeyUnavailable, false},
		{"failed authentication", q.deadDir, true, ErrRecordAuthFailed, false},
		{"readable", q.deadDir, true, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := q.keepDeadLetter(tc.dir, tc.startup, tc.err); got != tc.want {
				t.Fatalf("keep = %v, want %v", got, tc.want)
			}
		})
	}
}
