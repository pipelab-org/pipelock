//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

// Package auditbatcher provides follower-side durable queuing primitives for
// Conductor-bound audit batches. It intentionally sits outside emit.Emitter
// because Conductor audit delivery must track retry and drop state instead of
// being fire-and-forget.
//
// Concurrency model: a Queue is SINGLE-PROCESS per directory. The mutex
// serializes access within one process; an exclusive advisory flock on a
// .lock file under the queue root (taken at Open, released at Close or on
// process death) enforces single-writer across processes on one host / local
// filesystem. This is not a distributed lock: cross-host single-writer on a
// shared RWX/network/overlay PVC is a deployment responsibility. Use a RWO
// volume, leader election, or one durable_audit_queue_dir per pod for that
// shape.
package auditbatcher

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func enqueueForRecovery(t *testing.T, q *Queue, name string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := q.Enqueue(signedTestBatch(t, name, priv))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func moveFixture(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.Rename(src, dst); err != nil {
		t.Fatal(err)
	}
}

// Interrupt local settlement after a real TLS request. Neither failure
// nor a second failed attempt should count as a completed disposition.
func TestTransportInterruptedSettlement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		want   Stats
		metric string
	}{
		{"confirmed", http.StatusAccepted, Stats{}, "success:success"},
		{"retry", http.StatusServiceUnavailable, Stats{Pending: 1}, "retry:http_server_error"},
		{"terminal", http.StatusUnprocessableEntity, Stats{Dead: 1}, "drop:http_client_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := openTestQueue(t, Config{})
			id := enqueueForRecovery(t, q, "after-request")
			target := q.inflightDir
			switch tc.status {
			case http.StatusServiceUnavailable:
				target = q.pendingDir
			case http.StatusUnprocessableEntity:
				target = q.deadDir
			}
			saved := filepath.Join(q.dir, "offline")
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					if err := os.Rename(target, saved); err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
				}
				if tc.status == http.StatusAccepted {
					acceptTestUpload(t, w, r)
					return
				}
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()
			m := &transportMetricsRecorder{}
			tr, err := NewTransport(TransportConfig{Queue: q, Client: srv.Client(), BaseURL: srv.URL, Metrics: m, MaxDeliveryAttempts: 2})
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := tr.DeliverOnce(t.Context()); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("storage error = %v", err)
				}
			}
			moveFixture(t, saved, target)
			assertStats(t, q, Stats{Inflight: 1})
			if len(m.delivery) != 0 || calls.Load() != 1 {
				t.Fatalf("premature completion: %v, requests=%d", m.delivery, calls.Load())
			}
			finish := tr.Drain
			if tc.status == http.StatusServiceUnavailable {
				finish = tr.DeliverOnce // a drain would send the batch again
			}
			err = finish(t.Context())
			if (err == nil) != (tc.status == http.StatusAccepted) {
				t.Fatalf("resumed error = %v for status %d", err, tc.status)
			}
			assertStats(t, q, tc.want)
			if calls.Load() != 1 || m.lastStats != tc.want || len(m.delivery) != 1 || m.delivery[tc.metric] != 1 {
				t.Fatalf("after recovery: %+v, requests=%d", m, calls.Load())
			}
			if tc.want.Pending == 0 {
				return
			}
			record, err := q.readRecord(filepath.Join(q.pendingDir, id))
			if err != nil || record.RetryCount != 1 || record.LastAttemptAt == nil {
				t.Fatalf("retry count = %d, error = %v", record.RetryCount, err)
			}
			if err := tr.DeliverOnce(t.Context()); err == nil || calls.Load() != 2 || m.delivery["drop:max_retries"] != 1 {
				t.Fatalf("retry ceiling: %v, %v, requests=%d", err, m.delivery, calls.Load())
			}
			assertStats(t, q, Stats{Dead: 1})
		})
	}
}

func TestTransportInterruptedCancellation(t *testing.T) {
	q := openTestQueue(t, Config{})
	id := enqueueForRecovery(t, q, "interrupted-stop")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	saved := filepath.Join(q.dir, "offline")
	calls := 0
	client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		defer func() { _ = r.Body.Close() }()
		calls++
		if calls == 1 {
			moveFixture(t, q.pendingDir, saved)
			cancel()
			return nil, ctx.Err()
		}
		record, err := q.readRecord(filepath.Join(q.inflightDir, id))
		if err != nil || record.RetryCount != 0 || record.LastAttemptAt != nil {
			t.Fatalf("cancellation charged an attempt: count=%d, error=%v", record.RetryCount, err)
		}
		ack := auditAckBody(t, record.Envelope, "accepted", false)
		return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(bytes.NewReader(ack))}, nil
	})}
	tr, err := NewTransport(TransportConfig{Queue: q, Client: client, BaseURL: "https://collector.example", MaxDeliveryAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.DeliverOnce(ctx); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted release = %v", err)
	}
	moveFixture(t, saved, q.pendingDir)
	if err := tr.DeliverOnce(t.Context()); err != nil || calls != 2 {
		t.Fatalf("after release: %v, requests=%d", err, calls)
	}
	assertStats(t, q, Stats{})
}

func TestQueueAckChecksReturningDirectory(t *testing.T) {
	q := openTestQueue(t, Config{})
	id := enqueueForRecovery(t, q, "returning")
	if _, err := q.Claim(); err != nil {
		t.Fatal(err)
	}
	// Remove missed an unavailable directory. By the time we sync it,
	// the directory is back with the original record still present.
	q.mu.Lock()
	err := q.finishAckLocked(id, os.ErrNotExist)
	q.mu.Unlock()
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("acknowledged a record still on disk: %v", err)
	}
	assertStats(t, q, Stats{Inflight: 1})
	if err := q.Ack(id); err != nil {
		t.Fatal(err)
	}
	if err := q.Ack(id); err != nil {
		t.Fatalf("confirmed absence: %v", err)
	}
}

func TestQueueWriteLostRenameReply(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "new"), filepath.Join(dir, "record")
	if err := os.WriteFile(src, []byte("batch"), fileMode); err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(src)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(original, original) {
		t.Fatal("cannot identify test file")
	}
	check := func(installed bool) {
		t.Helper()
		err := renameWriteError(dst, original, syscall.EIO)
		if !errors.Is(err, syscall.EIO) || errors.Is(err, errWriteInstalled) != installed {
			t.Fatalf("want installed=%t and I/O error, got %v", installed, err)
		}
	}
	check(false)
	if err := os.WriteFile(dst, []byte("batch"), fileMode); err != nil {
		t.Fatal(err)
	}
	check(false) // same contents, unrelated file
	moveFixture(t, src, dst)
	check(true)
}

// Recover only after a successful open with the original keys. A
// completed drop can be in pending/ after recovery by an older version.
func TestQueueRestartAfterAnnotation(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		retry, plaintext, pending bool
	}{
		{name: "retry", retry: true},
		{name: "drop and rotate"},
		{name: "older recovery", pending: true},
		{name: "plaintext", plaintext: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{Dir: t.TempDir(), AllowPlaintext: tc.plaintext}
			if !tc.plaintext {
				k, err := NewKeyring()
				if err != nil {
					t.Fatal(err)
				}
				cfg.Keyring = k
			}
			q, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = q.Close() }()
			id := enqueueForRecovery(t, q, "interrupted-annotation")
			if _, err := q.Claim(); err != nil {
				t.Fatal(err)
			}
			dir := q.deadDir
			if tc.retry {
				dir = q.pendingDir
			}
			saved := filepath.Join(q.dir, "offline")
			moveFixture(t, dir, saved)
			if tc.retry {
				err = q.ReleaseWithRetry(id, deliveryReasonServerError)
			} else {
				err = q.Drop(id, deliveryReasonClientError)
			}
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("interrupted move = %v", err)
			}
			moveFixture(t, saved, dir)
			if err := q.Close(); err != nil {
				t.Fatal(err)
			}
			if tc.pending {
				moveFixture(t, filepath.Join(q.inflightDir, id), filepath.Join(q.pendingDir, id))
			}
			if !tc.plaintext {
				if _, err := cfg.Keyring.Rotate(); err != nil {
					t.Fatal(err)
				}
			}
			if tc.pending {
				// Offline key maintenance must not make a delivery decision.
				keyPath := filepath.Join(t.TempDir(), "keys.json")
				if err := cfg.Keyring.Save(keyPath); err != nil {
					t.Fatal(err)
				}
				if _, err := MigrateQueueKeyring(q.dir, keyPath); err != nil {
					t.Fatal(err)
				}
				usage, err := InspectQueueKeys(q.dir, 0, cfg.Keyring)
				if err != nil || usage[cfg.Keyring.ActiveKeyID()] != 1 {
					t.Fatalf("key migration: %v", err)
				}
				if _, err := os.Stat(filepath.Join(q.pendingDir, id)); err != nil {
					t.Fatalf("maintenance moved the record before startup: %v", err)
				}
			}
			restarted, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = restarted.Close() }()
			rec, keyID, legacy, err := readRecordWithKeyring(filepath.Join(dir, id), restarted.maxPayloadBytes, cfg.Keyring)
			if err != nil || legacy != tc.plaintext || keyID != cfg.Keyring.ActiveKeyID() {
				t.Fatalf("recovered record: legacy=%t, current key=%t, error=%v", legacy, keyID == cfg.Keyring.ActiveKeyID(), err)
			}
			lease, err := restarted.Claim()
			if tc.retry {
				if err != nil || lease == nil || lease.ID != id || lease.RetryCount != 1 || rec.LastAttemptAt == nil {
					t.Fatalf("retry lease missing or wrong accounting: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrQueueEmpty) || lease != nil || rec.DroppedAt == nil || rec.DroppedReason != deliveryReasonClientError {
				t.Fatalf("terminal batch available or missing disposition: %v", err)
			}
			assertStats(t, restarted, Stats{Dead: 1})
		})
	}
}

// A pending file with no inflight directory used to spin under the
// queue lock. Restore the directory even on failure to release the caller.
func TestQueueMissingInflightDirectory(t *testing.T) {
	q := openTestQueue(t, Config{})
	id := enqueueForRecovery(t, q, "missing-inflight")
	saved := filepath.Join(q.dir, "offline")
	moveFixture(t, q.inflightDir, saved)
	done := make(chan error, 1)
	go func() { _, err := q.Claim(); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("missing inflight directory: %v", err)
		}
		if q.uncertain == nil || !q.uncertain.claim || filepath.Base(q.uncertain.move.src) != id {
			t.Fatal("failed rename must be resolved before issuing the next lease")
		}
	case <-time.After(testwait.Deadline(3 * time.Second)):
		moveFixture(t, saved, q.inflightDir)
		t.Fatal("claim did not return a storage error")
	}
	moveFixture(t, saved, q.inflightDir)
	lease, err := q.Claim()
	if err != nil || lease == nil || lease.ID != id {
		t.Fatalf("original lease unavailable: %v", err)
	}
	if q.uncertain != nil {
		t.Fatal("rename remained unresolved after storage returned")
	}
}

func TestRecordReadFailureClassification(t *testing.T) {
	for _, e := range []error{
		os.ErrNotExist, syscall.EIO, syscall.ESTALE, syscall.ETIMEDOUT, syscall.EMFILE,
		syscall.ENFILE, syscall.ENOMEM, syscall.EINTR, syscall.EAGAIN, syscall.ENOTCONN,
		syscall.ECONNRESET,
	} {
		err := recordReadError(&os.PathError{Op: "read", Path: "batch.json", Err: e})
		if !errors.Is(err, e) || errors.Is(err, ErrCorruptRecord) {
			t.Errorf("storage failure %v classified as %v", e, err)
		}
	}
	for _, e := range []error{os.ErrPermission, syscall.EACCES, syscall.ELOOP, syscall.ENOTDIR, syscall.EISDIR, errors.New("unsafe record")} {
		if err := recordReadError(e); !errors.Is(err, ErrCorruptRecord) || !errors.Is(err, e) {
			t.Errorf("file refusal %v must retain its quarantine policy: %v", e, err)
		}
	}
}

// Write and search still permit a rename, but opening the directory for
// sync fails. This hits the window after the filesystem changed.
func interruptDirSync(t *testing.T, dir string) {
	t.Helper()
	chmodTestFixture(t, dir, 0o300)
	t.Cleanup(func() { _ = os.Chmod(dir, dirMode) })
	if f, err := os.Open(filepath.Clean(dir)); err == nil {
		_ = f.Close()
		t.Skip("process can read a write-only directory")
	}
}

// Model the interval after the filesystem acted but the caller lost
// the reply. No polling or timing assumption about the actual storage.
func uncertainMove(t *testing.T, q *Queue, m *recordMove, claim bool) {
	t.Helper()
	before, err := os.Lstat(m.src)
	if err != nil || !os.SameFile(before, before) {
		t.Fatalf("source file identity: %v", err)
	}
	moveFixture(t, m.src, m.dst)
	q.uncertain = &pendingRename{move: m, original: before, claim: claim}
}

func TestQueueResolveClaimBeforeIssuingLease(t *testing.T) {
	q := openTestQueue(t, Config{})
	id := enqueueForRecovery(t, q, "lost-claim-response")
	m := &recordMove{src: filepath.Join(q.pendingDir, id), dst: filepath.Join(q.inflightDir, id)}
	uncertainMove(t, q, m, true)
	saved := filepath.Join(q.dir, "offline")
	moveFixture(t, q.inflightDir, saved)
	if l, err := q.Claim(); l != nil || !errors.Is(err, os.ErrNotExist) || q.setAside != nil {
		t.Fatalf("claim with storage offline: %v", err)
	}
	moveFixture(t, saved, q.inflightDir)
	if l, err := q.Claim(); err != nil || l == nil || l.ID != id {
		t.Fatalf("unissued claim after storage returned: %v", err)
	}
	if _, err := q.Claim(); !errors.Is(err, ErrQueueEmpty) {
		t.Fatalf("duplicate lease: %v", err)
	}
}

func TestQueueResolveReleaseBeforeNewClaim(t *testing.T) {
	q := openTestQueue(t, Config{})
	id := enqueueForRecovery(t, q, "lost-release-response")
	if _, err := q.Claim(); err != nil {
		t.Fatal(err)
	}
	c := leaseChange{id: id, reason: deliveryReasonServerError}
	if err := q.annotateLocked(&c); err != nil {
		t.Fatal(err)
	}
	c.move = recordMove{src: filepath.Join(q.inflightDir, id), dst: filepath.Join(q.pendingDir, id)}
	uncertainMove(t, q, &c.move, false)
	// The new owner can move the same file right back to inflight.
	l, err := q.Claim()
	if err != nil || l == nil || l.ID != id || l.RetryCount != 1 {
		t.Fatalf("claim after interrupted release: %v", err)
	}
	if err := q.finishLease(&c); err != nil {
		t.Fatal(err)
	}
	assertStats(t, q, Stats{Inflight: 1})
	if err := q.Ack(l.ID); err != nil {
		t.Fatal(err)
	}
}

func TestQueueUnconfirmedMoveCannotSettleAnotherFile(t *testing.T) {
	for _, where := range []string{"missing", "replacement"} {
		t.Run(where, func(t *testing.T) {
			q := openTestQueue(t, Config{})
			id := enqueueForRecovery(t, q, "unresolved")
			if _, err := q.Claim(); err != nil {
				t.Fatal(err)
			}
			c := leaseChange{id: id, drop: true, reason: deliveryReasonClientError}
			c.move = recordMove{src: filepath.Join(q.inflightDir, id), dst: filepath.Join(q.deadDir, id)}
			uncertainMove(t, q, &c.move, false)
			moveFixture(t, c.move.dst, filepath.Join(q.dir, "moved-away"))
			if where == "replacement" {
				if err := os.WriteFile(c.move.dst, []byte("different file"), fileMode); err != nil {
					t.Fatal(err)
				}
			}
			// The next operation can belong to a different lease.
			next := enqueueForRecovery(t, q, "next")
			l, err := q.Claim()
			if err != nil || l == nil || l.ID != next {
				t.Fatalf("unrelated claim: %v", err)
			}
			if err := q.finishLease(&c); !errors.Is(err, errRecordSetAside) {
				t.Fatalf("old lease: %v", err)
			}
			if err := q.Ack(next); err != nil {
				t.Fatal(err)
			}
			if _, err := q.Claim(); !errors.Is(err, errOnlySetAside) {
				t.Fatalf("unresolved move reported as empty: %v", err)
			}
		})
	}
}

func TestQueueInterruptedSync(t *testing.T) {
	for _, stage := range []string{"claim", "annotation", "release", "quarantine"} {
		t.Run(stage, func(t *testing.T) {
			q := openTestQueue(t, Config{})
			id := enqueueForRecovery(t, q, "sync")
			if stage == "quarantine" {
				if err := os.WriteFile(filepath.Join(q.pendingDir, id), []byte("{bad"), fileMode); err != nil {
					t.Fatal(err)
				}
				past := time.Now().Add(-time.Hour)
				if err := os.Chtimes(q.deadDir, past, past); err != nil {
					t.Fatal(err)
				}
				q.recordQueue(&transportMetricsRecorder{})
				if q.deadDirInfo == nil {
					t.Fatal("expected a settled baseline before quarantine")
				}
			}
			if stage == "claim" || stage == "quarantine" {
				dir := q.inflightDir
				if stage == "quarantine" {
					dir = q.deadDir
				}
				interruptDirSync(t, dir)
				if _, err := q.Claim(); !errors.Is(err, os.ErrPermission) {
					t.Fatalf("claim while sync blocked: %v", err)
				}
				chmodTestFixture(t, dir, dirMode)
				if stage == "quarantine" {
					// The rename took effect even though the sync failed.
					if q.deadDirInfo != nil {
						t.Error("claim kept a cached count across quarantine")
					}
					metrics := &transportMetricsRecorder{}
					q.recordQueue(metrics)
					if metrics.lastStats != (Stats{Dead: 1}) {
						t.Fatalf("sample before resuming sync: %+v", metrics.lastStats)
					}
				}
				lease, err := q.Claim()
				if stage == "quarantine" {
					if !errors.Is(err, ErrQueueEmpty) || lease != nil {
						t.Fatalf("quarantined record reissued: %v", err)
					}
					assertStats(t, q, Stats{Dead: 1})
				} else if err != nil || lease == nil || lease.ID != id {
					t.Fatalf("lost claim after sync: %v", err)
				}
				return
			}
			if _, err := q.Claim(); err != nil {
				t.Fatal(err)
			}
			change := leaseChange{id: id, reason: deliveryReasonServerError}
			dir := q.inflightDir
			if stage == "release" {
				dir = q.pendingDir
			}
			interruptDirSync(t, dir)
			if err := q.finishLease(&change); !errors.Is(err, os.ErrPermission) {
				t.Fatalf("interrupted disposition: %v", err)
			}
			chmodTestFixture(t, dir, dirMode)
			record, err := q.readRecord(filepath.Join(dir, id))
			if err != nil || record.RetryCount != 1 || record.LastAttemptAt == nil {
				t.Fatalf("missing first update: %v", err)
			}
			if stage == "annotation" {
				q.now = func() time.Time { return record.LastAttemptAt.Add(time.Hour) }
				if err := q.finishLease(&change); err != nil {
					t.Fatal(err)
				}
				after, err := q.readRecord(filepath.Join(q.pendingDir, id))
				if err != nil || after.RetryCount != 1 || after.LastAttemptAt == nil || !after.LastAttemptAt.Equal(*record.LastAttemptAt) {
					t.Fatalf("attempt changed after retry: count=%d, error=%v", after.RetryCount, err)
				}
				return
			}
			// After the move, another consumer can hold the very same file.
			// Repeating the rename would steal its lease.
			lease, err := q.Claim()
			if err != nil || lease == nil || lease.ID != id || lease.RetryCount != 1 {
				t.Fatalf("second claim: %v", err)
			}
			if err := q.finishLease(&change); err != nil {
				t.Fatal(err)
			}
			assertStats(t, q, Stats{Inflight: 1})
		})
	}
}

// Finishing an earlier attempt during shutdown is not a new delivery
// failure. The drain still has to send that batch and the ones behind it.
func TestTransportDrainSendsAfterResumedRetry(t *testing.T) {
	q := openTestQueue(t, Config{})
	at := time.Now()
	q.now = func() time.Time { return at }
	id := enqueueForRecovery(t, q, "resumed")
	saved := filepath.Join(q.dir, "offline")
	calls := 0
	client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		defer func() { _ = r.Body.Close() }()
		calls++
		if calls == 1 {
			moveFixture(t, q.pendingDir, saved)
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
		}
		files, err := listRecordFiles(q.inflightDir)
		if err != nil || len(files) != 1 {
			t.Fatalf("active leases = %v, error = %v", files, err)
		}
		record, err := q.readRecord(filepath.Join(q.inflightDir, files[0]))
		if err != nil {
			t.Fatal(err)
		}
		if files[0] == id && record.RetryCount != 1 {
			t.Errorf("earlier attempt charged %d times", record.RetryCount)
		}
		ack := auditAckBody(t, record.Envelope, "accepted", false)
		return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(bytes.NewReader(ack))}, nil
	})}
	m := &transportMetricsRecorder{}
	tr, err := NewTransport(TransportConfig{Queue: q, Client: client, BaseURL: "https://collector.example", Metrics: m})
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.DeliverOnce(t.Context()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted release = %v", err)
	}
	moveFixture(t, saved, q.pendingDir)
	at = at.Add(time.Second)
	enqueueForRecovery(t, q, "final")
	if err := tr.Drain(t.Context()); err != nil {
		t.Errorf("drain = %v", err)
	}
	if calls != 3 || m.delivery["retry:http_server_error"] != 1 || m.delivery["success:success"] != 2 {
		t.Errorf("requests = %d, deliveries = %v", calls, m.delivery)
	}
	assertStats(t, q, Stats{})
}

// A terminally refused record placed back into pending/ while the queue is
// open must be quarantined to dead/ instead of leased for delivery again.
func TestQueueClaimQuarantinesDroppedRecordInPending(t *testing.T) {
	q := openTestQueue(t, Config{})
	at := time.Now()
	q.now = func() time.Time { return at }

	droppedID := enqueueForRecovery(t, q, "dropped")
	lease, err := q.Claim()
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Drop(lease.ID, "terminal refusal"); err != nil {
		t.Fatal(err)
	}

	deadFiles, err := listRecordFiles(q.deadDir)
	if err != nil || len(deadFiles) != 1 {
		t.Fatalf("dead files = %v, err = %v", deadFiles, err)
	}
	raw, err := os.ReadFile(filepath.Clean(filepath.Join(q.deadDir, deadFiles[0])))
	if err != nil {
		t.Fatal(err)
	}
	// Copy the dropped record back into pending/ using an earlier filename
	// so Claim inspects it ahead of the fresh batch.
	if err := os.WriteFile(filepath.Join(q.pendingDir, droppedID), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Second)
	liveID := enqueueForRecovery(t, q, "live")

	next, err := q.Claim()
	if err != nil {
		t.Fatalf("Claim after dropped record in pending/: %v", err)
	}
	if next.ID != liveID {
		t.Fatalf("Claim returned %s, want live batch %s (dropped record should be quarantined)", next.ID, liveID)
	}
	assertStats(t, q, Stats{Inflight: 1, Dead: 2})
	if err := q.Ack(next.ID); err != nil {
		t.Fatal(err)
	}
	assertStats(t, q, Stats{Dead: 2})
}
