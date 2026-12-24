// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// A plain-HTTP response that keeps sending data must not be cut off at
// fetch_proxy.timeout_seconds, which used to cover the whole body.
func TestForwardResponseOutlivesTimeoutWhileProgressing(t *testing.T) {
	const pieces = 8
	for _, contentType := range []string{"text/event-stream", "text/plain"} {
		t.Run(contentType, func(t *testing.T) {
			t.Parallel()
			backend := httptest.NewServer(tickHandler(contentType, pieces))
			t.Cleanup(backend.Close)
			addr, cleanup := setupForwardProxy(t, func(cfg *config.Config) { cfg.FetchProxy.TimeoutSeconds = 1 })
			t.Cleanup(cleanup)

			resp := getVia(t, forwardProxyClient(t, addr, &http.Transport{}).Transport, backend.URL)
			defer func() { _ = resp.Body.Close() }()
			body, err := readWithin(t, resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d, read error %v, body %q", resp.StatusCode, err, body)
			}
			if got := strings.Count(string(body), "data: tick"); got != pieces {
				t.Fatalf("received %d of %d pieces", got, pieces)
			}
		})
	}
}

// An upstream that never answers, or stops in the middle of a body, is still
// cut off.
func TestForwardResponseStalledUpstreamIsRefused(t *testing.T) {
	for name, stall := range map[string]http.HandlerFunc{
		"no headers": func(http.ResponseWriter, *http.Request) {},
		"partial body": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("partial"))
			_ = http.NewResponseController(w).Flush()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				stall(w, r)
				<-r.Context().Done()
			}))
			t.Cleanup(backend.Close)
			addr, cleanup := setupForwardProxy(t, func(cfg *config.Config) { cfg.FetchProxy.TimeoutSeconds = 1 })
			t.Cleanup(cleanup)

			client := forwardProxyClient(t, addr, &http.Transport{})
			client.Timeout = testBodyReadLimit
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, backend.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("proxy did not answer a stalled upstream: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := readWithin(t, resp.Body)
			if resp.StatusCode == http.StatusOK || strings.Contains(string(body), "partial") {
				t.Fatalf("status %d, body %q; want a refusal without the partial body", resp.StatusCode, body)
			}
		})
	}
}

// A stream that outlives the timeout ends when the kill switch or an airlock
// activates. Before, the timeout itself ended it.
func TestForwardLongResponseEndsOnLockdown(t *testing.T) {
	for name, lock := range map[string]func(*testing.T, *Proxy){
		killSwitchActiveReason: func(_ *testing.T, p *Proxy) { p.ks.SetAPI(true) },
		"airlock": func(t *testing.T, p *Proxy) {
			sm := p.sessionMgrPtr.Load()
			sessions := sm.Snapshot()
			if len(sessions) == 0 {
				t.Fatal("the stream has no session to lock")
			}
			for _, s := range sessions {
				sm.GetOrCreate(s.Key).ForceSetAirlockTierAllScopes(config.AirlockTierDrain, "test", airlockSourceAdminAPI)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			backend := httptest.NewServer(tickHandler("text/event-stream", 1<<20))
			t.Cleanup(backend.Close)
			addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
				cfg.FetchProxy.TimeoutSeconds = 1
				cfg.SessionProfiling.Enabled = true
				cfg.Airlock.Enabled = true
				cfg.FlightRecorder.RequireReceipts = true
			})
			t.Cleanup(cleanup)
			p.ks = killswitch.New(p.CurrentConfig())
			receipts := newReceiptProxyHelperWithMetrics(t, p.metrics)
			p.receiptEmitterPtr.Store(receipts.emitter)

			resp := getVia(t, forwardProxyClient(t, addr, &http.Transport{}).Transport, backend.URL)
			defer func() { _ = resp.Body.Close() }()
			past := make([]byte, 10*len("data: tick 0\n\n")) // two seconds of stream
			if _, err := io.ReadFull(resp.Body, past); err != nil {
				t.Fatalf("stream ended before the lockdown: %v", err)
			}
			lock(t, p)
			if _, err := readWithin(t, resp.Body); err == nil {
				t.Fatal("stream ended as if complete")
			}
			testwait.For(t, 5*time.Second, func() bool {
				return slices.ContainsFunc(extractReceiptsFromDir(t, receipts.dir), func(r receipt.Receipt) bool {
					return r.ActionRecord.DecisionPhase == receipt.DecisionPhaseOutcome && strings.Contains(r.ActionRecord.Pattern, "reason="+name)
				})
			}, "outcome receipt naming %s", name)
		})
	}
}

// An operator who ends a session while its request is still uploading also ends
// the long response that request goes on to get.
func TestForwardLongResponseEndsAfterCutDuringUpload(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		tickHandler("text/event-stream", 1<<20)(w, r)
	}))
	t.Cleanup(backend.Close)
	addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.FetchProxy.TimeoutSeconds = 1
		cfg.SessionProfiling.Enabled = true
		cfg.Airlock.Enabled = true
	})
	t.Cleanup(cleanup)

	upload, feed := io.Pipe()
	go func() {
		defer func() { _ = feed.Close() }()
		_, _ = io.WriteString(feed, "first half, ")
		sm := p.sessionMgrPtr.Load()
		watched := func() bool {
			for _, s := range sm.Snapshot() {
				sess := sm.GetOrCreate(s.Key)
				sess.mu.Lock()
				open := len(sess.airlockConnections)
				sess.mu.Unlock()
				if open > 0 {
					return true
				}
			}
			return false
		}
		for end := time.Now().Add(testwait.Deadline(5 * time.Second)); !watched() && time.Now().Before(end); {
			runtime.Gosched()
		}
		for _, s := range sm.Snapshot() {
			_, _, _ = sm.SnapshotAndResetIfResettable(s.Key)
		}
		_, _ = io.WriteString(feed, "second half")
	}()
	client := forwardProxyClient(t, addr, &http.Transport{})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, backend.URL, upload)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/plain")
	resp, err := client.Transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, err := readWithin(t, resp.Body); err == nil {
		t.Fatal("stream ended as if complete")
	}
}

// A session must survive idle expiry before the guard arms, or a later
// airlock lands on a new session and misses the response.
func TestLongResponseGuardKeepsSessionBeforeLimit(t *testing.T) {
	cfg := testSessionConfig()
	cfg.SessionTTLMinutes = 1
	sm := NewSessionManager(cfg, nil, nil)
	defer sm.Close()
	sess := sm.GetOrCreate(testClientIP)
	cuts := newSessionCuts("")
	cuts.watch(sess)
	idle := func() {
		sess.mu.Lock()
		defer sess.mu.Unlock()
		sess.lastActivity = time.Now().Add(-2 * time.Minute)
	}
	idle()
	sm.cleanup()
	if sm.Len() != 1 {
		t.Fatal("idle expiry dropped the session while its response was open")
	}
	cuts.stop()
	sm.cleanup()
	if sm.Len() != 0 {
		t.Fatal("a finished response kept its idle session")
	}
}

// An airlock released before the limit, or an operator ending the session, still
// cuts the response once it outlives the limit.
func TestLongResponseGuardRemembersEarlyCut(t *testing.T) {
	for name, cut := range map[string]func(*SessionManager, *SessionState){
		"airlock released": func(_ *SessionManager, s *SessionState) {
			s.ForceSetAirlockTierAllScopes(config.AirlockTierDrain, "test", airlockSourceAdminAPI)
			s.ForceSetAirlockTierAllScopes(config.AirlockTierNone, "test", airlockSourceAdminAPI)
		},
		"session terminated": func(sm *SessionManager, _ *SessionState) {
			if _, found, err := sm.SnapshotAndResetIfResettable(testClientIP); !found || err != nil {
				t.Errorf("terminate: found=%v err=%v", found, err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testSessionConfig()
			sm := NewSessionManager(cfg, nil, nil)
			defer sm.Close()
			sm.UpdateConfig(cfg, nil, &config.Airlock{Enabled: true})
			sess := sm.GetOrCreate(testClientIP)
			cuts := newSessionCuts("")
			cuts.watch(sess)
			t.Cleanup(cuts.stop)
			guard := func(limit time.Duration) context.Context {
				ctx, stop := context.WithCancelCause(t.Context())
				t.Cleanup(func() { stop(nil) })
				t.Cleanup((&Proxy{}).guardLongResponse(ctx, limit, testClientIP, cuts, stop))
				return ctx
			}
			within, past := guard(time.Hour), guard(500*time.Millisecond)
			cut(sm, sess)
			select {
			case <-past.Done():
			case <-time.After(testwait.Deadline(10 * time.Second)):
				t.Fatal("the response outlived the limit and its cut")
			}
			if cause := context.Cause(past); !errors.Is(cause, errAirlockTerminated) {
				t.Fatalf("ended by %v", cause)
			}
			if within.Err() != nil {
				t.Fatal("a response inside the limit was cut")
			}
		})
	}
}

// A header limit that fires as the headers arrive must not cut the body later.
func TestHeaderLimitNeverCutsAnsweredResponse(t *testing.T) {
	for range 3000 {
		ctx, stop := context.WithCancelCause(t.Context())
		answered := limitUntilHeaders(20*time.Microsecond, stop)
		for start := time.Now(); time.Since(start) < 20*time.Microsecond; {
			runtime.Gosched()
		}
		answered()
		if ctx.Err() == nil {
			for range 50 {
				runtime.Gosched()
			}
			if ctx.Err() != nil {
				t.Fatal("the header limit cut a response that had already answered")
			}
		}
		stop(nil)
	}
}

func TestLockdownOutcomeReason(t *testing.T) {
	ctx, stop := context.WithCancelCause(t.Context())
	stop(errAirlockTerminated)
	for reason, want := range map[string]string{
		"response_read_error":                  "airlock",
		string(sizeExemptReadFailureReadError): "airlock",
		receiptReasonSSEStreamCancelled:        "airlock",
		"complete":                             "complete",
		"response_scan_error":                  "response_scan_error",
	} {
		if got := lockdownOutcomeReason(ctx, reason); got != want {
			t.Errorf("%s: got %q, want %q", reason, got, want)
		}
		if got := lockdownOutcomeReason(t.Context(), reason); got != reason {
			t.Errorf("%s without a lockdown: got %q", reason, got)
		}
	}
}

// An upstream that never finishes reading the request is cut off too. The
// transport's header timeout doesn't cover that, so the stand-in ignores it.
func TestForwardUnreadRequestIsRefused(t *testing.T) {
	p := newForwardBoundaryProxy(t, func(cfg *config.Config) { cfg.FetchProxy.TimeoutSeconds = 1 },
		forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
			select {
			case <-r.Context().Done():
				return nil, context.Cause(r.Context())
			case <-time.After(testwait.Deadline(testBodyReadLimit)):
				return nil, errors.New("request was never cut off")
			}
		}))
	rec := httptest.NewRecorder()
	start := time.Now()
	p.handleForwardHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example/upload", strings.NewReader("{}")))
	if rec.Code != http.StatusBadGateway || time.Since(start) >= testBodyReadLimit {
		t.Fatalf("status %d after %s, want 502 at the limit", rec.Code, time.Since(start))
	}
}

// tickHandler sends a piece every 200 ms.
func tickHandler(contentType string, pieces int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for i := range pieces {
			_, _ = fmt.Fprintf(w, "data: tick %d\n\n", i)
			_ = http.NewResponseController(w).Flush()
			select {
			case <-ticker.C:
			case <-r.Context().Done():
				return
			}
		}
	}
}
