//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package auditbatcher

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestTransportDrain(t *testing.T) {
	for _, tc := range []struct {
		name     string
		statuses []int // one per request, in order
		wantErr  bool
		want     Stats
	}{
		{name: "accepted", statuses: []int{http.StatusAccepted, http.StatusAccepted}},
		{name: "retry", statuses: []int{http.StatusServiceUnavailable}, wantErr: true, want: Stats{Pending: 2}},
		{name: "all refused", statuses: []int{http.StatusUnprocessableEntity, http.StatusUnprocessableEntity}, wantErr: true, want: Stats{Dead: 2}},
		{name: "refused head then accepted", statuses: []int{http.StatusUnprocessableEntity, http.StatusAccepted}, wantErr: true, want: Stats{Dead: 1}},
		{name: "refused head then retry", statuses: []int{http.StatusUnprocessableEntity, http.StatusServiceUnavailable}, wantErr: true, want: Stats{Pending: 1, Dead: 1}},
		{name: "accepted then retry", statuses: []int{http.StatusAccepted, http.StatusServiceUnavailable}, wantErr: true, want: Stats{Pending: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			q := openTestQueue(t, Config{})
			for _, id := range []string{"drain-first", "drain-second"} {
				if _, err := q.Enqueue(signedTestBatch(t, id, priv)); err != nil {
					t.Fatal(err)
				}
			}
			var requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				status := tc.statuses[requests.Add(1)-1]
				if status == http.StatusAccepted {
					acceptTestUpload(t, w, r)
					return
				}
				w.WriteHeader(status)
			}))
			defer srv.Close()
			tr, err := NewTransport(TransportConfig{Queue: q, BaseURL: srv.URL, Client: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			if err := tr.Drain(t.Context()); (err != nil) != tc.wantErr {
				t.Errorf("Drain error=%v, want error=%v", err, tc.wantErr)
			}
			assertStats(t, q, tc.want)
			if got := int(requests.Load()); got != len(tc.statuses) {
				t.Errorf("drain attempts=%d, want %d", got, len(tc.statuses))
			}
		})
	}
}

func TestTransportDrainInvalidOrCancelled(t *testing.T) {
	var nilTransport *Transport
	if nilTransport.Drain(t.Context()) == nil {
		t.Fatal("nil transport accepted")
	}
	tr := &Transport{}
	var absentContext context.Context
	if tr.Drain(absentContext) == nil {
		t.Fatal("nil context accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(tr.Drain(ctx), context.Canceled) {
		t.Fatal("cancelled drain must refuse before touching the queue")
	}
	q := openTestQueue(t, Config{})
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	tr.queue = q
	if tr.Drain(t.Context()) == nil {
		t.Fatal("closed queue must not report a successful drain")
	}
}

func TestTransportDeliverOnceSuccessAcksRecord(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	q := openTestQueue(t, Config{})
	if _, err := q.Enqueue(signedTestBatch(t, "batch-transport-success", priv)); err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}

	var sawPath, sawMethod bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawPath = r.URL.Path == AuditBatchesPath
		sawMethod = r.Method == http.MethodPost
		acceptTestUpload(t, w, r)
	}))
	defer srv.Close()

	metrics := &transportMetricsRecorder{}
	tr, err := NewTransport(TransportConfig{
		BaseURL: srv.URL,
		Client:  srv.Client(),
		Queue:   q,
		Metrics: metrics,
	})
	if err != nil {
		t.Fatalf("NewTransport() error = %v", err)
	}
	if err := tr.DeliverOnce(t.Context()); err != nil {
		t.Fatalf("DeliverOnce() error = %v", err)
	}
	if !sawPath || !sawMethod {
		t.Fatalf("request path/method mismatch: sawPath=%v sawMethod=%v", sawPath, sawMethod)
	}
	assertStats(t, q, Stats{})
	if got := metrics.delivery["success:success"]; got != 1 {
		t.Fatalf("success metric = %d, want 1", got)
	}
	if metrics.lastStats != (Stats{}) {
		t.Fatalf("last queue stats = %+v, want empty", metrics.lastStats)
	}
}

func TestTransportDeliverOnceRetryReleasesRecord(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	q := openTestQueue(t, Config{})
	id, err := q.Enqueue(signedTestBatch(t, "batch-transport-retry", priv))
	if err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	metrics := &transportMetricsRecorder{}
	tr, err := NewTransport(TransportConfig{BaseURL: srv.URL, Client: srv.Client(), Queue: q, Metrics: metrics})
	if err != nil {
		t.Fatalf("NewTransport() error = %v", err)
	}
	if err := tr.DeliverOnce(t.Context()); err == nil {
		t.Fatal("DeliverOnce() error = nil, want retry error")
	}
	assertStats(t, q, Stats{Pending: 1})

	record, err := q.readRecord(filepath.Join(q.pendingDir, id))
	if err != nil {
		t.Fatalf("readRecord(pending) error = %v", err)
	}
	if record.RetryCount != 1 {
		t.Fatalf("RetryCount = %d, want 1", record.RetryCount)
	}
	if got := metrics.delivery["retry:http_server_error"]; got != 1 {
		t.Fatalf("retry metric = %d, want 1", got)
	}
}

func TestTransportDeliverOnceClientErrorDropsRecord(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	q := openTestQueue(t, Config{})
	id, err := q.Enqueue(signedTestBatch(t, "batch-transport-drop", priv))
	if err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	metrics := &transportMetricsRecorder{}
	tr, err := NewTransport(TransportConfig{BaseURL: srv.URL, Client: srv.Client(), Queue: q, Metrics: metrics})
	if err != nil {
		t.Fatalf("NewTransport() error = %v", err)
	}
	if err := tr.DeliverOnce(t.Context()); err == nil {
		t.Fatal("DeliverOnce() error = nil, want terminal delivery error")
	}
	assertStats(t, q, Stats{Dead: 1})

	record, err := q.readRecord(filepath.Join(q.deadDir, id))
	if err != nil {
		t.Fatalf("readRecord(dead) error = %v", err)
	}
	if record.DroppedReason != deliveryReasonClientError {
		t.Fatalf("DroppedReason = %q, want %q", record.DroppedReason, deliveryReasonClientError)
	}
	if got := metrics.delivery["drop:http_client_error"]; got != 1 {
		t.Fatalf("drop metric = %d, want 1", got)
	}
}

func TestTransportDeliverOnceQueueEmpty(t *testing.T) {
	q := openTestQueue(t, Config{})
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()

	tr, err := NewTransport(TransportConfig{BaseURL: srv.URL, Client: srv.Client(), Queue: q})
	if err != nil {
		t.Fatalf("NewTransport() error = %v", err)
	}
	if err := tr.DeliverOnce(t.Context()); !errors.Is(err, ErrQueueEmpty) {
		t.Fatalf("DeliverOnce() = %v, want ErrQueueEmpty", err)
	}
}

func TestNewTransportRequiresHTTPSBaseURL(t *testing.T) {
	q := openTestQueue(t, Config{})
	_, err := NewTransport(TransportConfig{BaseURL: "http://conductor.example", Client: http.DefaultClient, Queue: q})
	if err == nil {
		t.Fatal("NewTransport() error = nil, want HTTPS requirement")
	}
}

// TestTransportWireFormat_StableContract pins the JSON contract Boss-side
// ingest will need to honor. Drift in field names or shape breaks every
// deployed follower the moment Boss is built. Decode-side checks are
// intentionally strict: top-level keys are exactly {envelope, payload};
// payload is a base64-encoded string of the raw bytes; envelope round-trips
// to the same AuditBatchEnvelope the queue stored.
func TestTransportWireFormat_StableContract(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	q := openTestQueue(t, Config{})
	batch := signedTestBatch(t, "batch-wire-format", priv)
	if _, err := q.Enqueue(batch); err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}

	type wireShape struct {
		Envelope json.RawMessage `json:"envelope"`
		Payload  string          `json:"payload"`
	}
	var capturedRaw json.RawMessage
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("ReadAll(body) error = %v", err)
		}
		capturedRaw = body
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write(auditAckBody(t, batch.Envelope, "accepted", true))
	}))
	defer srv.Close()

	tr, err := NewTransport(TransportConfig{BaseURL: srv.URL, Client: srv.Client(), Queue: q})
	if err != nil {
		t.Fatalf("NewTransport() error = %v", err)
	}
	if err := tr.DeliverOnce(t.Context()); err != nil {
		t.Fatalf("DeliverOnce() error = %v", err)
	}

	// Top-level shape: exactly {envelope, payload}.
	var topLevel map[string]json.RawMessage
	if err := json.Unmarshal(capturedRaw, &topLevel); err != nil {
		t.Fatalf("Unmarshal(topLevel) error = %v", err)
	}
	if len(topLevel) != 2 {
		t.Fatalf("top-level keys = %d, want exactly 2 (envelope, payload). got=%v", len(topLevel), topLevel)
	}
	if _, ok := topLevel["envelope"]; !ok {
		t.Fatal(`top-level missing "envelope" key`)
	}
	if _, ok := topLevel["payload"]; !ok {
		t.Fatal(`top-level missing "payload" key`)
	}

	// Strict decode against the contract.
	var wire wireShape
	dec := json.NewDecoder(bytes.NewReader(capturedRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		t.Fatalf("strict decode error = %v; wire format must be {envelope, payload} with no extra keys", err)
	}
	decodedPayload, err := base64.StdEncoding.DecodeString(wire.Payload)
	if err != nil {
		t.Fatalf("payload not standard base64: %v", err)
	}
	if string(decodedPayload) != string(batch.Payload) {
		t.Fatalf("payload round-trip mismatch: got=%q want=%q", decodedPayload, batch.Payload)
	}
	// Envelope must include the signed BatchID - proves the producer envelope
	// was forwarded, not a sanitized copy.
	var envCheck struct {
		BatchID string `json:"batch_id"`
	}
	if err := json.Unmarshal(wire.Envelope, &envCheck); err != nil {
		t.Fatalf("envelope decode error = %v", err)
	}
	if envCheck.BatchID != "batch-wire-format" {
		t.Fatalf("envelope.batch_id = %q, want batch-wire-format", envCheck.BatchID)
	}
}

type auditRoundTrip func(*http.Request) (*http.Response, error)

func (f auditRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func enqueueBatchAt(t *testing.T, q *Queue, priv ed25519.PrivateKey, id string, issued time.Time) {
	t.Helper()
	b := signedTestBatch(t, id, priv)
	b.Envelope.EmittedAt = issued.UTC()
	signed, err := SignEnvelope(b.Envelope, "audit-key-1", priv)
	if err != nil {
		t.Fatal(err)
	}
	b.Envelope = signed
	if _, err := q.Enqueue(b); err != nil {
		t.Fatal(err)
	}
}

// Neither receiver should see a new batch age out while the sender waits
// between distinct records that have already been rejected for clock skew.
func TestTransportRun_ExpiredBacklog(t *testing.T) {
	for _, status := range []int{http.StatusUnprocessableEntity, http.StatusBadRequest} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, priv, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				q := openTestQueue(t, Config{})
				// One more refusal than the number of retry delays that fit
				// inside the receiver's freshness window.
				const older = int(conductor.DefaultAuditMaxSkew/defaultTransportDelay) + 1
				for i := range older {
					enqueueBatchAt(t, q, priv, fmt.Sprintf("batch-%03d", i), time.Now().Add(-2*conductor.DefaultAuditMaxSkew))
				}
				enqueueBatchAt(t, q, priv, fmt.Sprintf("batch-%03d", older), time.Now())
				var attempts, accepted int
				client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
					defer func() { _ = r.Body.Close() }()
					var u batchUpload
					if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
						t.Fatal(err)
					}
					if u.Envelope.BatchID != fmt.Sprintf("batch-%03d", attempts) {
						t.Fatal("unexpected attempt order")
					}
					attempts++
					if err := u.Envelope.ValidateForConductorWithPayload(time.Now(), conductor.DefaultAuditMaxSkew, u.Payload); err != nil {
						if !errors.Is(err, conductor.ErrSkewExceeded) {
							t.Fatal(err)
						}
						body, err := json.Marshal(map[string]string{"error": err.Error()})
						if err != nil {
							t.Fatal(err)
						}
						return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body))}, nil
					}
					accepted++
					body := auditAckBody(t, u.Envelope, "accepted", status == http.StatusBadRequest)
					return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(bytes.NewReader(body))}, nil
				})}
				tr, err := NewTransport(TransportConfig{BaseURL: "https://conductor.example", Queue: q, Client: client})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 2*conductor.DefaultAuditMaxSkew)
				defer cancel()
				if err := tr.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
				if attempts != older+1 || accepted != 1 {
					t.Fatalf("attempts=%d accepted=%d, want %d distinct uploads and one fresh acceptance", attempts, accepted, older+1)
				}
				assertStats(t, q, Stats{Dead: older})
			})
		})
	}
}

func TestTransportRun_RefusalPacing(t *testing.T) {
	const skew = conductor.DefaultAuditMaxSkew
	for _, tc := range []struct {
		status int
		age    time.Duration
		delay  time.Duration
		want   int
	}{
		{http.StatusBadRequest, 0, 0, 2},
		{http.StatusBadRequest, -2 * skew, 0, 2},
		{http.StatusUnprocessableEntity, skew, 0, 2},
		{http.StatusBadRequest, skew, defaultTransportDelay, 1},
		{http.StatusBadRequest, skew + time.Nanosecond, defaultTransportDelay, 2},
		{http.StatusUnprocessableEntity, 0, 0, 2},
		{http.StatusForbidden, 2 * skew, 0, 1},
		{http.StatusUnauthorized, 2 * skew, 0, 1},
		{http.StatusTooManyRequests, 2 * skew, 0, 1},
		{http.StatusServiceUnavailable, 2 * skew, 0, 1},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, priv, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				q := openTestQueue(t, Config{})
				for _, id := range []string{"first", "second"} {
					enqueueBatchAt(t, q, priv, id, time.Now().Add(-tc.age))
				}
				var attempts int
				client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
					defer func() { _ = r.Body.Close() }()
					attempts++
					return &http.Response{StatusCode: tc.status, Body: http.NoBody}, nil
				})}
				tr, err := NewTransport(TransportConfig{BaseURL: "https://conductor.example", Queue: q, Client: client, RetryDelay: tc.delay})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), defaultTransportDelay/2)
				defer cancel()
				if err := tr.Run(ctx); !errors.Is(err, context.DeadlineExceeded) || attempts != tc.want {
					t.Fatalf("attempts=%d err=%v, want %d attempts before cancellation", attempts, err, tc.want)
				}
			})
		})
	}
}

// A request can expire while the worker still has time to deliver both the
// retry and later batches. Exercise http.Client's actual timeout and wrapping
// with a virtual clock, including the last attempt at the head of the queue.
func TestTransportRun_RequestFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cancel  bool
		exhaust bool
	}{
		{name: "client timeout"},
		{name: "request canceled", cancel: true},
		{name: "repeated timeouts", exhaust: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, priv, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				q := openTestQueue(t, Config{})
				for _, id := range []string{"first", "second"} {
					if _, err := q.Enqueue(signedTestBatch(t, id, priv)); err != nil {
						t.Fatal(err)
					}
				}
				var ids []string
				var retryAfter time.Time
				client := &http.Client{
					Timeout: time.Second,
					Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
						defer func() { _ = r.Body.Close() }()
						var upload batchUpload
						if err := json.NewDecoder(r.Body).Decode(&upload); err != nil {
							t.Fatal(err)
						}
						if time.Now().Before(retryAfter) {
							t.Fatal("delivery retried before the retry delay elapsed")
						}
						ids = append(ids, upload.Envelope.BatchID)
						if len(ids) == 1 || (tc.exhaust && len(ids) == 2) {
							if tc.cancel {
								retryAfter = time.Now().Add(time.Second)
								return nil, context.Canceled
							}
							<-r.Context().Done()
							retryAfter = time.Now().Add(time.Second)
							return nil, r.Context().Err()
						}
						body := auditAckBody(t, upload.Envelope, "accepted", false)
						return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(bytes.NewReader(body))}, nil
					}),
				}
				tr, err := NewTransport(TransportConfig{
					BaseURL: "https://conductor.example", Queue: q, Client: client,
					RetryDelay: time.Second, MaxDeliveryAttempts: 2,
				})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				if err := tr.Run(ctx); ctx.Err() == nil || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("Run returned %v with worker context %v", err, ctx.Err())
				}
				if !slices.Equal(ids, []string{"first", "first", "second"}) {
					t.Fatalf("delivery order = %v, want first, first, second", ids)
				}
				var want Stats
				if tc.exhaust {
					want.Dead = 1
				}
				assertStats(t, q, want)

				// A stopped worker must not claim a new record, even if a
				// client would otherwise accept an already canceled request.
				if _, err := q.Enqueue(signedTestBatch(t, "after-stop", priv)); err != nil {
					t.Fatal(err)
				}
				if err := tr.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("restarting with expired context: %v", err)
				}
				want.Pending = 1
				assertStats(t, q, want)
			})
		})
	}
}

// TestTransportRun_GracefulShutdown spins Run on a server that holds the
// delivery request open until ctx cancellation, then asserts Run returns
// ctx.Err() within a bounded window without burning a retry attempt. Without
// this, a stuck transport could hang pipelock shutdown indefinitely or make
// restarts consume retry budget.
func TestTransportRun_GracefulShutdown(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(*Transport, context.Context) error
	}{{"run", (*Transport).Run}, {"drain", (*Transport).Drain}} {
		t.Run(tc.name, func(t *testing.T) {
			_, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatalf("GenerateKey() error = %v", err)
			}
			q := openTestQueue(t, Config{})
			id, err := q.Enqueue(signedTestBatch(t, "batch-shutdown", priv))
			if err != nil {
				t.Fatalf("Enqueue() error = %v", err)
			}
			attempted := make(chan struct{})
			releaseHandler := make(chan struct{})
			var attemptedOnce sync.Once
			var releaseOnce sync.Once
			releaseServer := func() {
				releaseOnce.Do(func() { close(releaseHandler) })
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				attemptedOnce.Do(func() { close(attempted) })
				select {
				case <-r.Context().Done():
				case <-releaseHandler:
				}
			}))
			defer func() {
				releaseServer()
				srv.Close()
			}()

			tr, err := NewTransport(TransportConfig{
				BaseURL:    srv.URL,
				Client:     srv.Client(),
				Queue:      q,
				RetryDelay: 10 * time.Millisecond,
				EmptyDelay: 10 * time.Millisecond,
				// High ceiling so any accidental retry-loop-until-cancel path is
				// exercised without the dead-letter escalation firing - this test
				// asserts Dead == 0 and RetryCount == 0.
				MaxDeliveryAttempts: 1_000_000,
			})
			if err != nil {
				t.Fatalf("NewTransport() error = %v", err)
			}

			ctx, cancel := context.WithCancel(t.Context())
			var wg sync.WaitGroup
			runErrCh := make(chan error, 1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				runErrCh <- tc.run(tr, ctx)
			}()

			select {
			case <-attempted:
			case <-time.After(testwait.Deadline(time.Second)):
				t.Fatal("transport did not attempt send within 1s")
			}
			cancel()

			select {
			case err := <-runErrCh:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("Run() = %v, want context.Canceled", err)
				}
			case <-time.After(testwait.Deadline(time.Second)):
				t.Fatal("Run() did not return within 1s after context cancellation")
			}
			wg.Wait()
			releaseServer()

			// Record must still be present (retry kept it pending) or back in pending.
			// Either way, no data loss on shutdown.
			stats, err := q.Stats()
			if err != nil {
				t.Fatalf("Stats() error = %v", err)
			}
			if stats.Pending+stats.Inflight+stats.Dead != 1 {
				t.Fatalf("total records = %d, want 1 (no loss on shutdown). stats=%+v", stats.Pending+stats.Inflight+stats.Dead, stats)
			}
			if stats.Dead != 0 {
				t.Fatalf("dead=%d, want 0 (5xx is retry, not dead-letter)", stats.Dead)
			}
			var recordPath string
			switch {
			case stats.Pending == 1:
				recordPath = filepath.Join(q.pendingDir, id)
			case stats.Inflight == 1:
				recordPath = filepath.Join(q.inflightDir, id)
			default:
				t.Fatalf("stats=%+v, want one pending or inflight record", stats)
			}
			record, err := q.readRecord(recordPath)
			if err != nil {
				t.Fatalf("readRecord(%s) error = %v", recordPath, err)
			}
			if record.RetryCount != 0 {
				t.Fatalf("retry_count after cancellation = %d, want 0", record.RetryCount)
			}
		})
	}
}

// TestTransportDeliverOnceDropsAfterMaxAttempts proves the dead-letter ceiling:
// a permanently-5xx (poison) batch must not be re-released for retry forever.
// Once the configured max-delivery-attempts ceiling is reached, the record is
// escalated to the dead-letter directory (reason max_retries) so the FIFO head
// unblocks and a good batch behind it can be delivered.
func TestTransportDeliverOnceDropsAfterMaxAttempts(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	q := openTestQueue(t, Config{})
	poisonID, err := q.Enqueue(signedTestBatch(t, "batch-poison", priv))
	if err != nil {
		t.Fatalf("Enqueue(poison) error = %v", err)
	}
	if _, err := q.Enqueue(signedTestBatch(t, "batch-good", priv)); err != nil {
		t.Fatalf("Enqueue(good) error = %v", err)
	}

	const maxAttempts = 3
	var poisonStatus int32 = http.StatusInternalServerError
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var upload batchUpload
		if err := json.NewDecoder(r.Body).Decode(&upload); err != nil {
			t.Fatalf("Decode(upload) error = %v", err)
		}
		if upload.Envelope.BatchID == "batch-poison" {
			w.WriteHeader(int(atomic.LoadInt32(&poisonStatus)))
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write(auditAckBody(t, upload.Envelope, "accepted", false))
	}))
	defer srv.Close()

	metrics := &transportMetricsRecorder{}
	tr, err := NewTransport(TransportConfig{
		BaseURL:             srv.URL,
		Client:              srv.Client(),
		Queue:               q,
		Metrics:             metrics,
		MaxDeliveryAttempts: maxAttempts,
	})
	if err != nil {
		t.Fatalf("NewTransport() error = %v", err)
	}

	// First maxAttempts-1 deliveries release the poison for retry (it stays the
	// FIFO head); the maxAttempts-th delivery exhausts the ceiling and drops it.
	for i := 0; i < maxAttempts; i++ {
		if err := tr.DeliverOnce(t.Context()); err == nil {
			t.Fatalf("DeliverOnce() attempt %d error = nil, want retry/drop error", i+1)
		}
	}

	// Poison must now be dead-lettered with reason max_retries.
	assertStats(t, q, Stats{Pending: 1, Dead: 1})
	deadRecord, err := q.readRecord(filepath.Join(q.deadDir, poisonID))
	if err != nil {
		t.Fatalf("readRecord(dead) error = %v", err)
	}
	if deadRecord.DroppedReason != dropReasonMaxRetries {
		t.Fatalf("DroppedReason = %q, want %q", deadRecord.DroppedReason, dropReasonMaxRetries)
	}
	if got := metrics.delivery["drop:"+dropReasonMaxRetries]; got != 1 {
		t.Fatalf("drop:max_retries metric = %d, want 1", got)
	}

	// The good batch behind the poison must now deliver (head unblocked).
	if err := tr.DeliverOnce(t.Context()); err != nil {
		t.Fatalf("DeliverOnce(good) error = %v", err)
	}
	assertStats(t, q, Stats{Dead: 1})
	if got := metrics.delivery["success:success"]; got != 1 {
		t.Fatalf("success metric = %d, want 1", got)
	}
}

// TestTransportDeliverOnceTransientRecoversBeforeCeiling proves no premature
// drop: a batch that fails transiently and then recovers BEFORE the ceiling is
// delivered successfully and never reaches the dead-letter directory.
func TestTransportDeliverOnceTransientRecoversBeforeCeiling(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	q := openTestQueue(t, Config{})
	if _, err := q.Enqueue(signedTestBatch(t, "batch-transient", priv)); err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}

	const maxAttempts = 5
	var attempts int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Fail the first maxAttempts-1 attempts, then succeed exactly at the
		// last permitted attempt - the boundary that must NOT drop.
		if atomic.AddInt32(&attempts, 1) < maxAttempts {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		acceptTestUpload(t, w, r)
	}))
	defer srv.Close()

	metrics := &transportMetricsRecorder{}
	tr, err := NewTransport(TransportConfig{
		BaseURL:             srv.URL,
		Client:              srv.Client(),
		Queue:               q,
		Metrics:             metrics,
		MaxDeliveryAttempts: maxAttempts,
	})
	if err != nil {
		t.Fatalf("NewTransport() error = %v", err)
	}

	for i := 0; i < maxAttempts-1; i++ {
		if err := tr.DeliverOnce(t.Context()); err == nil {
			t.Fatalf("DeliverOnce() attempt %d error = nil, want retry error", i+1)
		}
		// Must stay pending for retry, never dead-lettered before the ceiling.
		assertStats(t, q, Stats{Pending: 1})
	}
	if err := tr.DeliverOnce(t.Context()); err != nil {
		t.Fatalf("DeliverOnce(recover) error = %v", err)
	}
	assertStats(t, q, Stats{})
	if got := metrics.delivery["drop:"+dropReasonMaxRetries]; got != 0 {
		t.Fatalf("drop:max_retries metric = %d, want 0 (no premature drop)", got)
	}
	if got := metrics.delivery["success:success"]; got != 1 {
		t.Fatalf("success metric = %d, want 1", got)
	}
}

func TestTransportDeliverOnceDropsCorruptMaxRetryCountWithoutOverflow(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	q := openTestQueue(t, Config{})
	id, err := q.Enqueue(signedTestBatch(t, "batch-max-retry-corrupt", priv))
	if err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}
	path := filepath.Join(q.pendingDir, id)
	record, err := q.readRecord(path)
	if err != nil {
		t.Fatalf("readRecord() error = %v", err)
	}
	record.RetryCount = ^uint64(0)
	data, err := encryptDiskRecord(record, q.keyring)
	if err != nil {
		t.Fatalf("encryptDiskRecord(record) error = %v", err)
	}
	if err := durableWrite(path, data); err != nil {
		t.Fatalf("durableWrite(record) error = %v", err)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	tr, err := NewTransport(TransportConfig{
		BaseURL:             srv.URL,
		Client:              srv.Client(),
		Queue:               q,
		MaxDeliveryAttempts: 10,
	})
	if err != nil {
		t.Fatalf("NewTransport() error = %v", err)
	}
	if err := tr.DeliverOnce(t.Context()); err == nil {
		t.Fatal("DeliverOnce() error = nil, want drop error")
	}
	assertStats(t, q, Stats{Dead: 1})
	deadRecord, err := q.readRecord(filepath.Join(q.deadDir, id))
	if err != nil {
		t.Fatalf("readRecord(dead) error = %v", err)
	}
	if deadRecord.DroppedReason != dropReasonMaxRetries {
		t.Fatalf("DroppedReason = %q, want %q", deadRecord.DroppedReason, dropReasonMaxRetries)
	}
}

func TestTransportRunRejectsNilContext(t *testing.T) {
	q := openTestQueue(t, Config{})
	tr, err := NewTransport(TransportConfig{BaseURL: "https://conductor.example", Client: http.DefaultClient, Queue: q})
	if err != nil {
		t.Fatalf("NewTransport() error = %v", err)
	}
	if err := tr.Run(nilTestContext()); err == nil || err.Error() != "auditbatcher: nil context" {
		t.Fatalf("Run(nil) = %v, want nil context error", err)
	}
}

func nilTestContext() context.Context {
	return nil
}

type transportMetricsRecorder struct {
	delivery  map[string]int
	lastStats Stats
}

func (r *transportMetricsRecorder) RecordConductorAuditQueue(stats Stats) {
	r.lastStats = stats
}

func (r *transportMetricsRecorder) RecordConductorAuditDelivery(outcome, reason string) {
	if r.delivery == nil {
		r.delivery = make(map[string]int)
	}
	r.delivery[outcome+":"+reason]++
}

// A down listener can refuse connections much faster than an HTTP timeout.
// Exercise the real worker, signed envelopes, retry count and attempt ceiling.
func TestTransportNetworkOutage(t *testing.T) {
	for _, tc := range []struct {
		name     string
		outage   time.Duration
		status   int
		wantDead int
	}{
		{"brief", 2 * time.Second, 0, 0},
		{"half window", conductor.DefaultAuditMaxSkew / 2, 0, 0},
		{"bad gateway", conductor.DefaultAuditMaxSkew / 2, http.StatusBadGateway, 0},
		{"service unavailable", conductor.DefaultAuditMaxSkew / 2, http.StatusServiceUnavailable, 0},
		{"gateway timeout", conductor.DefaultAuditMaxSkew / 2, http.StatusGatewayTimeout, 0},
		{"near end", conductor.DefaultAuditMaxSkew - 3*time.Second, 0, 0},
		{"unreachable", 2 * conductor.DefaultAuditMaxSkew, 0, 1},
		{"persistent gateway failure", 2 * conductor.DefaultAuditMaxSkew, http.StatusBadGateway, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, priv, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				q := openTestQueue(t, Config{})
				start := time.Now()
				enqueueBatchAt(t, q, priv, "outage", start)
				var attempts, accepted int
				var last time.Time
				client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
					defer func() { _ = r.Body.Close() }()
					var u batchUpload
					if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
						t.Fatal(err)
					}
					attempts++
					if attempts == 2 && time.Since(start) != defaultTransportDelay {
						t.Fatalf("first reconnect after %s", time.Since(start))
					}
					if !last.IsZero() && (time.Since(last) < defaultTransportDelay || time.Since(last) > conductor.DefaultAuditMaxSkew/(defaultMaxDeliveryAttempts-2)) {
						t.Fatalf("retry wait %s", time.Since(last))
					}
					last = time.Now()
					if time.Since(start) < tc.outage {
						if tc.status != 0 {
							return &http.Response{StatusCode: tc.status, Body: http.NoBody}, nil
						}
						return nil, errors.New("receiver unavailable")
					}
					if err := u.Envelope.ValidateForConductorWithPayload(time.Now(), conductor.DefaultAuditMaxSkew, u.Payload); err != nil {
						t.Fatal(err)
					}
					accepted++
					body := auditAckBody(t, u.Envelope, "accepted", false)
					return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(bytes.NewReader(body))}, nil
				})}
				tr, err := NewTransport(TransportConfig{BaseURL: "https://conductor.example", Queue: q, Client: client})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), conductor.DefaultAuditMaxSkew+time.Second)
				defer cancel()
				if err := tr.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
				if attempts > defaultMaxDeliveryAttempts || (tc.wantDead > 0 && attempts != defaultMaxDeliveryAttempts) {
					t.Fatalf("attempts=%d", attempts)
				}
				if accepted+tc.wantDead != 1 {
					t.Fatalf("accepted=%d, want %d", accepted, 1-tc.wantDead)
				}
				assertStats(t, q, Stats{Dead: tc.wantDead})
			})
		})
	}
}

// Only transport and gateway outages on default settings are spread out.
// Explicit settings retain their schedule, and no clock can stretch a wait.
func TestTransportRetrySchedule(t *testing.T) {
	const maxWait = conductor.DefaultAuditMaxSkew / (defaultMaxDeliveryAttempts - 2)
	for _, tc := range []struct {
		name         string
		status       int
		age          time.Duration
		retryDelay   time.Duration
		maxAttempts  int
		wantAttempts int
		wantWait     time.Duration // every wait after the first
	}{
		{name: "server error", status: http.StatusInternalServerError, wantAttempts: defaultMaxDeliveryAttempts, wantWait: defaultTransportDelay},
		{name: "explicit gateway delay", status: http.StatusBadGateway, retryDelay: 2 * defaultTransportDelay, wantAttempts: defaultMaxDeliveryAttempts, wantWait: 2 * defaultTransportDelay},
		{name: "unconfirmed", status: http.StatusAccepted, wantAttempts: defaultMaxDeliveryAttempts, wantWait: defaultTransportDelay},
		{name: "rate limited", status: http.StatusTooManyRequests, wantAttempts: defaultMaxDeliveryAttempts, wantWait: defaultTransportDelay},
		{name: "refused", status: http.StatusUnauthorized, wantAttempts: 1},
		{name: "explicit delay", retryDelay: 2 * defaultTransportDelay, wantAttempts: defaultMaxDeliveryAttempts, wantWait: 2 * defaultTransportDelay},
		{name: "explicit attempts", maxAttempts: 4, wantAttempts: 4, wantWait: defaultTransportDelay},
		{name: "expired batch", age: 2 * conductor.DefaultAuditMaxSkew, wantAttempts: defaultMaxDeliveryAttempts, wantWait: defaultTransportDelay},
		{name: "batch from the future", age: -conductor.DefaultAuditMaxSkew, wantAttempts: defaultMaxDeliveryAttempts, wantWait: maxWait},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, priv, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				q := openTestQueue(t, Config{})
				enqueueBatchAt(t, q, priv, "schedule", time.Now().Add(-tc.age))
				var sent []time.Time
				client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
					_ = r.Body.Close()
					sent = append(sent, time.Now())
					if tc.status == 0 {
						return nil, errors.New("receiver unavailable")
					}
					return &http.Response{StatusCode: tc.status, Body: http.NoBody}, nil
				})}
				tr, err := NewTransport(TransportConfig{
					BaseURL: "https://conductor.example", Queue: q, Client: client,
					RetryDelay: tc.retryDelay, MaxDeliveryAttempts: tc.maxAttempts,
				})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 2*conductor.DefaultAuditMaxSkew)
				defer cancel()
				if err := tr.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
				if len(sent) != tc.wantAttempts {
					t.Fatalf("attempts=%d, want %d", len(sent), tc.wantAttempts)
				}
				for i := 2; i < len(sent); i++ {
					if wait := sent[i].Sub(sent[i-1]); wait != tc.wantWait {
						t.Fatalf("wait before attempt %d = %s, want %s", i+1, wait, tc.wantWait)
					}
				}
				assertStats(t, q, Stats{Dead: 1})
			})
		})
	}
}

// A canceled caller must not claim a fresh batch or contact the receiver.
func TestTransportCanceledBeforeClaim(t *testing.T) {
	q := openTestQueue(t, Config{})
	enqueueForRecovery(t, q, "canceled")
	client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
		_ = r.Body.Close()
		t.Error("canceled caller contacted the receiver")
		return nil, errors.New("receiver unavailable")
	})}
	metrics := &recoveryMetrics{}
	tr, err := NewTransport(TransportConfig{BaseURL: "https://conductor.example", Queue: q, Client: client, Metrics: metrics})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := tr.DeliverOnce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled delivery: %v", err)
	}
	if len(metrics.delivery) != 0 {
		t.Fatalf("canceled delivery recorded an outcome: %v", metrics.delivery)
	}
	assertStats(t, q, Stats{Pending: 1})
}

// Skipping a delay after a saved refusal must not bypass a failed
// disposition. The existing exception for expired records is separate.
func TestTransportFreshRefusalOnFullVolume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		q := openTestQueue(t, Config{})
		for _, id := range []string{"first", "second"} {
			enqueueBatchAt(t, q, priv, id, time.Now())
		}
		q.writeFile = func(string, []byte) error { return syscall.ENOSPC }
		attempts := 0
		client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
			_ = r.Body.Close()
			attempts++
			return &http.Response{StatusCode: http.StatusUnprocessableEntity, Body: http.NoBody}, nil
		})}
		tr, err := NewTransport(TransportConfig{BaseURL: "https://conductor.example", Queue: q, Client: client})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), defaultTransportDelay/2)
		defer cancel()
		if err := tr.Run(ctx); !errors.Is(err, context.DeadlineExceeded) || attempts != 1 {
			t.Fatalf("attempts=%d err=%v, want one attempt before cancellation", attempts, err)
		}
		assertStats(t, q, Stats{Pending: 1, Inflight: 1})
	})
}

// Finishing a delayed local write must keep the outage schedule and must
// not upload the batch again or charge another attempt.
func TestTransportOutagePacingAfterStorageRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		q := openTestQueue(t, Config{})
		start := time.Now()
		enqueueBatchAt(t, q, priv, "storage", start)
		var sent []time.Duration
		client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
			_ = r.Body.Close()
			sent = append(sent, time.Since(start))
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
		})}
		failed := false
		q.writeFile = func(path string, data []byte) error {
			if len(sent) == 2 && !failed {
				failed = true
				return errors.New("storage unavailable")
			}
			return durableWrite(path, data)
		}
		tr, err := NewTransport(TransportConfig{BaseURL: "https://conductor.example", Queue: q, Client: client})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), conductor.DefaultAuditMaxSkew+time.Second)
		defer cancel()
		if err := tr.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		if !failed || len(sent) != defaultMaxDeliveryAttempts {
			t.Fatalf("storage failed=%t, attempts=%d", failed, len(sent))
		}
		// The second failure leaves 58 seconds for eight more attempts.
		if want := defaultTransportDelay + 58*time.Second/8; sent[2] != want {
			t.Fatalf("third attempt after %s, want %s", sent[2], want)
		}
		assertStats(t, q, Stats{Dead: 1})
	})
}

// One failing batch or a long outage can leave steady traffic near the end
// of the freshness window. A receiver clock running ahead must not keep
// the worker behind after the cause has gone.
func TestTransportCatchesUpWithClockDifference(t *testing.T) {
	const batches = 120
	for _, tc := range []struct {
		name   string
		outage time.Duration // zero: only the first batch fails
		ahead  time.Duration
	}{
		{name: "one failing batch", ahead: time.Second},
		{name: "long outage", outage: 90 * time.Second, ahead: time.Second},
		{name: "one failing batch far ahead", ahead: 45 * time.Second},
		{name: "long outage far ahead", outage: 90 * time.Second, ahead: 55 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, priv, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				q := openTestQueue(t, Config{})
				start := time.Now()
				accepted := 0
				lastAccepted := false
				client := &http.Client{Transport: auditRoundTrip(func(r *http.Request) (*http.Response, error) {
					defer func() { _ = r.Body.Close() }()
					var u batchUpload
					if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
						return nil, err
					}
					<-time.After(defaultTransportDelay / 5)
					if (tc.outage == 0 && u.Envelope.BatchID == "batch-000") || time.Since(start) < tc.outage {
						return &http.Response{StatusCode: http.StatusBadGateway, Body: http.NoBody}, nil
					}
					receiverNow := time.Now().Add(tc.ahead)
					if err := u.Envelope.ValidateForConductorWithPayload(receiverNow, conductor.DefaultAuditMaxSkew, u.Payload); err != nil {
						return &http.Response{StatusCode: http.StatusUnprocessableEntity, Body: http.NoBody}, nil
					}
					accepted++
					lastAccepted = u.Envelope.BatchID == fmt.Sprintf("batch-%03d", batches-1)
					body := auditAckBody(t, u.Envelope, "accepted", false)
					return &http.Response{StatusCode: http.StatusAccepted, Body: io.NopCloser(bytes.NewReader(body))}, nil
				})}
				tr, err := NewTransport(TransportConfig{BaseURL: "https://conductor.example", Queue: q, Client: client})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*conductor.DefaultAuditMaxSkew)
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- tr.Run(ctx) }()
				for i := range batches {
					enqueueBatchAt(t, q, priv, fmt.Sprintf("batch-%03d", i), time.Now())
					<-time.After(defaultTransportDelay)
				}
				if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
				assertStats(t, q, Stats{Dead: batches - accepted})
				t.Logf("accepted=%d retained=%d", accepted, batches-accepted)
				if tc.outage == 0 && tc.ahead == time.Second && accepted != batches-1 {
					t.Fatalf("one unavailable batch cost %d batches", batches-accepted)
				}
				if !lastAccepted || accepted == batches {
					t.Fatal("expected the last batch to arrive and earlier refusals to remain visible")
				}
			})
		})
	}
}
