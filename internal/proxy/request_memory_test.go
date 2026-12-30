// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/addressprotect"
	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// Large enough that its estimate exceeds the ordinary share below.
const largeBody = 4 << 20

func testRequestScans(live func() (uint64, uint64)) *requestScans {
	q := newRequestScans(256<<20, 256<<20)
	q.live = live
	return q
}

func quietMemory() (uint64, uint64) { return 0, 1 }

// admitAsync reports the admission's outcome once it has one.
func admitAsync(ctx context.Context, q *requestScans, size int64) <-chan func() {
	granted := make(chan func(), 1)
	go func() {
		_, done, err := q.admit(ctx, size)
		if err != nil {
			close(granted)
			return
		}
		granted <- done
	}()
	return granted
}

func waitQueued(t *testing.T, q *requestScans, lane *scanLane, want int) {
	t.Helper()
	for deadline := time.Now().Add(testwait.Deadline(30 * time.Second)); ; {
		q.mu.Lock()
		got := len(lane.waiting)
		q.mu.Unlock()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d scans waiting, want %d", got, want)
		}
		<-time.After(time.Millisecond)
	}
}

func receiveDone(t *testing.T, granted <-chan func()) func() {
	t.Helper()
	select {
	case done, ok := <-granted:
		if !ok {
			t.Fatal("admission failed")
		}
		return done
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("scan was never admitted")
		return nil
	}
}

func TestRequestScansTakeTurns(t *testing.T) {
	q := testRequestScans(quietMemory)
	_, first, err := q.admit(t.Context(), largeBody)
	if err != nil {
		t.Fatal(err)
	}
	second := admitAsync(t.Context(), q, largeBody)
	waitQueued(t, q, &q.large, 1)

	// Ordinary bodies don't wait for either upload, or for each other.
	for range 2 {
		ordinary := receiveDone(t, admitAsync(t.Context(), q, 200<<10))
		defer ordinary()
	}

	first()
	receiveDone(t, second)()
	if q.large.used != 0 || len(q.running) != 0 {
		t.Fatalf("charges left behind: large %d, running %d", q.large.used, len(q.running))
	}
}

func TestRequestScansWaitEndsWithCaller(t *testing.T) {
	q := testRequestScans(quietMemory)
	_, first, err := q.admit(t.Context(), largeBody)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	gone := admitAsync(ctx, q, largeBody)
	waitQueued(t, q, &q.large, 1)
	next := admitAsync(t.Context(), q, largeBody)
	waitQueued(t, q, &q.large, 2)
	cancel()
	if _, ok := <-gone; ok {
		t.Fatal("a cancelled caller was admitted")
	}
	first()
	receiveDone(t, next)()
	if q.large.used != 0 {
		t.Fatalf("%d bytes still charged", q.large.used)
	}
}

func TestRequestScansTinyLimit(t *testing.T) {
	q := newRequestScans(requestIdle/2, 0)
	q.live = quietMemory
	_, first, err := q.admit(t.Context(), largeBody)
	if err != nil {
		t.Fatal(err)
	}
	second := admitAsync(t.Context(), q, largeBody)
	waitQueued(t, q, &q.large, 1)
	first()
	receiveDone(t, second)()
}

func TestRequestScansWithoutLimit(t *testing.T) {
	var q *requestScans
	ctx, done, err := q.admit(t.Context(), largeBody)
	if err != nil || done != nil || ctx != t.Context() {
		t.Fatalf("a proxy without a memory limit must scan as before: %v", err)
	}
}

func TestRequestScansReserveExpandedDecodeWork(t *testing.T) {
	q := newRequestScans(1<<30, 0)
	q.live = quietMemory
	ctx := scanner.WithRequestBodyDecodeBudget(t.Context())
	_, done, err := q.admit(ctx, 128<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if q.ordinary.used != 0 || q.large.used == 0 || len(q.running) != 1 {
		t.Fatal("expanded request decode work escaped large-scan admission")
	}
}

func TestRequestScansStopLargest(t *testing.T) {
	live, cycle := uint64(0), uint64(5)
	q := newRequestScans(1<<30, 2<<30) // room for both
	q.live = func() (uint64, uint64) { return live, cycle }
	start := func(size int64) *requestScan {
		_, stop := context.WithCancelCause(t.Context())
		s := &requestScan{size: size, stop: stop}
		q.running = append(q.running, s)
		return s
	}
	stopped := map[int64]int{}
	for _, size := range []int64{largeBody, 2 * largeBody, largeBody / 2} {
		s := start(size)
		s.stop = func(cause error) {
			if errors.Is(cause, errRequestMemory) {
				stopped[size]++
			}
		}
	}
	live = q.safe
	q.check()
	if len(stopped) != 0 {
		t.Fatalf("stopped %v while memory was within the safe amount", stopped)
	}
	live = q.safe + 1
	q.check()
	cycle++
	q.check() // the stopped scan's memory hasn't been collected yet
	if len(stopped) != 1 || stopped[2*largeBody] != 1 {
		t.Fatalf("stopped %v, want only the largest, once", stopped)
	}
	cycle += 5
	q.check() // the stopped scan is still ending
	if len(stopped) != 1 {
		t.Fatalf("stopped %v for memory the first one still holds", stopped)
	}
	q.running = slices.DeleteFunc(q.running, func(s *requestScan) bool { return s.size == 2*largeBody })
	cycle++
	q.check() // it ended, but its memory hasn't been collected yet
	if len(stopped) != 1 {
		t.Fatalf("stopped %v before the memory was collected", stopped)
	}
	cycle++
	q.check()
	if len(stopped) != 2 || stopped[largeBody] != 1 {
		t.Fatalf("stopped %v, want the next largest", stopped)
	}
}

// Live memory counts an ended scan until a full collection has run, and the next
// scan must not be refused for it.
func TestRequestScansStopWaitsForEndedScan(t *testing.T) {
	var live, cycle atomic.Uint64
	cycle.Store(5)
	q := testRequestScans(func() (uint64, uint64) { return live.Load(), cycle.Load() })
	_, first, err := q.admit(t.Context(), largeBody)
	if err != nil {
		t.Fatal(err)
	}
	second := make(chan context.Context, 1)
	go func() {
		ctx, done, err := q.admit(t.Context(), largeBody)
		if err == nil {
			defer done()
		}
		second <- ctx
		<-t.Context().Done()
	}()
	waitQueued(t, q, &q.large, 1)
	live.Store(q.safe + 1)
	first()
	ctx := <-second
	q.check()
	if ctx.Err() != nil {
		t.Fatal("stopped for memory the first scan held")
	}
	cycle.Add(2)
	q.check()
	if !errors.Is(context.Cause(ctx), errRequestMemory) {
		t.Fatal("a scan over the limit by itself must still be stopped")
	}
}

// GOMEMLIMIT is a target Go may exceed, so alone it never refuses an upload.
func TestRequestScansSoftLimitNeverStops(t *testing.T) {
	q := newRequestScans(1<<20, 0)
	q.live = func() (uint64, uint64) { return 1 << 40, 5 }
	ctx, done, err := q.admit(t.Context(), largeBody)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	q.check()
	if ctx.Err() != nil {
		t.Fatalf("stopped: %v", context.Cause(ctx))
	}
}

func TestLiveMemoryReadsRuntime(t *testing.T) {
	if live, cycle := liveMemory(); live == 0 && cycle != 0 {
		t.Fatalf("live %d after %d collections", live, cycle)
	}
}

// Not parallel: these install the process-wide queue.
func useRequestScans(t *testing.T, q *requestScans) {
	t.Helper()
	processRequests.Store(q)
	t.Cleanup(func() { processRequests.Store(nil) })
}

func TestScanRequestBodyStoppedByMemory(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	// Random bytes take seconds to scan, so the stop always comes first.
	random := make([]byte, largeBody)
	_, _ = rand.NewChaCha8([32]byte{3}).Read(random)
	body := string(random)
	for _, tc := range []struct {
		name  string
		audit bool
	}{{"enforce", false}, {"audit", true}} {
		t.Run(tc.name, func(t *testing.T) {
			q := testRequestScans(func() (uint64, uint64) { return 1 << 40, 3 })
			useRequestScans(t, q)
			replay, result := scanRequestBody(t.Context(), BodyScanRequest{
				Body: strings.NewReader(body), ContentType: "application/octet-stream", MaxBytes: 2 * largeBody,
				Scanner: sc, Action: config.ActionWarn, AuditMode: tc.audit,
			})
			if replay != nil || result.Clean || !isFailClosedBodyResult(result, replay) {
				t.Fatalf("an unfinished scan must not be forwarded: clean=%v body=%d bytes", result.Clean, len(replay))
			}
			if result.Reason != scanner.RequestMemoryReason || result.Action != config.ActionBlock {
				t.Fatalf("reason %q, action %q", result.Reason, result.Action)
			}
			if !result.observed.incomplete {
				t.Error("the scan must be recorded as incomplete")
			}
			if layer := bodyFailureLayer(result, replay); layer != scanner.ScannerParser {
				t.Errorf("layer %q", layer)
			}
			if q.large.used != 0 || len(q.running) != 0 {
				t.Error("the stopped scan kept its turn")
			}
		})
	}
}

// Redaction refuses this body by itself, so the refusal must keep saying so.
func TestScanRequestBodyRedactionRefusalOutlivesMemoryStop(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	useRequestScans(t, testRequestScans(func() (uint64, uint64) { return 1 << 40, 3 }))
	random := make([]byte, largeBody)
	_, _ = rand.NewChaCha8([32]byte{3}).Read(random)
	body := `{"file":"` + base64.StdEncoding.EncodeToString(random) + `","a":1,"a":2}`
	_, result := scanRequestBody(t.Context(), BodyScanRequest{
		Body: strings.NewReader(body), ContentType: "application/json", MaxBytes: 2 * largeBody,
		Scanner: sc, Action: config.ActionBlock, RedactMatcher: redact.NewDefaultMatcher(), RedactionRequired: true,
	})
	if result.Clean || result.RedactionBlockReason != redact.ReasonDuplicateKey || strings.Contains(result.Reason, scanner.RequestMemoryReason) {
		t.Fatalf("clean=%v redaction=%q reason=%q", result.Clean, result.RedactionBlockReason, result.Reason)
	}
}

func TestScanRequestBodyWithinMemory(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	q := testRequestScans(quietMemory)
	useRequestScans(t, q)
	secret := "AKIA" + "IOSFODNN7" + "EXAMPLQ"
	words := strings.Repeat("ordinary words about the report. ", 8000)
	for name, tc := range map[string]struct {
		body  string
		clean bool
	}{"clean": {words, true}, "secret": {words + secret, false}} {
		t.Run(name, func(t *testing.T) {
			replay, result := scanRequestBody(t.Context(), BodyScanRequest{
				Body: strings.NewReader(tc.body), ContentType: "text/plain", MaxBytes: largeBody,
				Scanner: sc, Action: config.ActionBlock,
			})
			if result.Clean != tc.clean || string(replay) != tc.body {
				t.Fatalf("clean=%v, %d bytes back, reason %q", result.Clean, len(replay), result.Reason)
			}
			if result.observed.incomplete {
				t.Error("a finished scan was recorded as incomplete")
			}
			if q.ordinary.used != 0 {
				t.Error("the finished scan kept its turn")
			}
		})
	}
}

func TestScanRequestBodyCallerLeavesQueue(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	q := testRequestScans(quietMemory)
	useRequestScans(t, q)
	_, done, err := q.admit(t.Context(), largeBody)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	ctx, cancel := context.WithCancel(t.Context())
	results := make(chan BodyScanResult, 1)
	go func() {
		replay, result := scanRequestBody(ctx, BodyScanRequest{
			Body: strings.NewReader(strings.Repeat("words ", largeBody/6)), ContentType: "text/plain", MaxBytes: largeBody,
			Scanner: sc, Action: config.ActionBlock,
		})
		result.Clean = result.Clean || replay != nil
		results <- result
	}()
	waitQueued(t, q, &q.large, 1)
	cancel()
	if result := <-results; result.Clean || result.ScanError != context.Canceled.Error() {
		t.Fatalf("clean=%v scan error %q", result.Clean, result.ScanError)
	}
}

func TestRequestMemoryResultKeepsFindings(t *testing.T) {
	got := requestMemoryResult(BodyScanResult{Clean: true, DLPMatches: []scanner.TextDLPMatch{{PatternName: "Example Key"}}})
	if got.Clean || len(got.DLPMatches) != 1 || got.Reason != "request body contains secret: Example Key; "+scanner.RequestMemoryReason {
		t.Errorf("DLP: %+v", got)
	}
	informational := []scanner.TextDLPMatch{{PatternName: "Example Note", Warn: true}}
	got = requestMemoryResult(BodyScanResult{DLPMatches: informational})
	if len(got.DLPMatches) != 1 || got.Reason != scanner.RequestMemoryReason {
		t.Errorf("informational: %+v", got)
	}
	if layer := bodyFailureLayer(got, nil); layer != scanner.ScannerParser {
		t.Errorf("informational: layer %q", layer)
	}
	got = requestMemoryResult(BodyScanResult{DLPMatches: informational, AddressFindings: []addressprotect.Finding{{Explanation: "lookalike"}}})
	if got.IsMemoryStopOnly() || !strings.HasPrefix(got.Reason, "address poisoning detected: lookalike; ") {
		t.Errorf("informational and address: %+v", got)
	}
	got = requestMemoryResult(BodyScanResult{InjectionMatches: []scanner.ResponseMatch{{PatternName: "Example Phrase"}}})
	if len(got.InjectionMatches) != 1 || got.Reason != "request body contains prompt injection: Example Phrase; "+scanner.RequestMemoryReason {
		t.Errorf("injection: %+v", got)
	}
	got = requestMemoryResult(BodyScanResult{AddressFindings: []addressprotect.Finding{{Explanation: "lookalike"}}})
	guidance, _ := scanner.GuidanceForResult(scannerLabelAddressProtection, got.Reason)
	if len(got.AddressFindings) != 1 || !strings.Contains(guidance.OperatorKnob, "address-poisoning") || !strings.Contains(guidance.OperatorKnob, "raise the memory limit") {
		t.Errorf("address: %+v, guidance %+v", got, guidance)
	}
}

func TestSetMemoryLimitsCoversRequests(t *testing.T) {
	responses, requests := processResponses.Load(), processRequests.Load()
	t.Cleanup(func() { processResponses.Store(responses); processRequests.Store(requests) })
	SetMemoryLimits(192<<20, 200<<20)
	q := processRequests.Load()
	if q == nil || q.safe != 200<<20 || q.large.size+q.ordinary.size > (192<<20)-requestIdle {
		t.Fatalf("request scans: %+v", q)
	}
}

// manualDeadline is a context whose deadline passes when the test closes done,
// so the request is certainly queued first.
type manualDeadline struct {
	context.Context
	done chan struct{}
}

func (c *manualDeadline) Done() <-chan struct{} { return c.done }

func (c *manualDeadline) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// A request whose deadline passes, or that the proxy itself cancels, while
// waiting for its turn is refused without having been scanned.
func TestScanRequestBodyNeverAdmittedIsNotAFinding(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	for name, end := range map[string]func(context.Context) (context.Context, func()){
		"deadline": func(parent context.Context) (context.Context, func()) {
			ctx := &manualDeadline{Context: parent, done: make(chan struct{})}
			return ctx, func() { close(ctx.done) }
		},
		"proxy cancellation": func(parent context.Context) (context.Context, func()) {
			ctx, cancel := context.WithCancelCause(parent)
			t.Cleanup(func() { cancel(nil) })
			return ctx, func() { cancel(errAirlockTerminated) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := testRequestScans(quietMemory)
			useRequestScans(t, q)
			_, done, err := q.admit(t.Context(), largeBody)
			if err != nil {
				t.Fatal(err)
			}
			defer done()
			ctx, stop := end(t.Context())
			results := make(chan BodyScanResult, 1)
			go func() {
				_, result := scanRequestBody(ctx, BodyScanRequest{
					Body: strings.NewReader(strings.Repeat("words ", largeBody/6)), ContentType: "text/plain", MaxBytes: largeBody,
					Scanner: sc, Action: config.ActionBlock,
				})
				results <- result
			}()
			waitQueued(t, q, &q.large, 1)
			stop()
			result := <-results
			if result.Clean || result.Action != config.ActionBlock || result.ScanError != "" {
				t.Fatalf("the refusal changed: clean=%v action=%q scan error %q", result.Clean, result.Action, result.ScanError)
			}
			if layer := bodyFailureLayer(result, nil); layer != scanner.ScannerParser {
				t.Errorf("layer %q", layer)
			}
			if got := bodyBlockDetail(result).Class; got != audit.BlockClassInfrastructureError {
				t.Errorf("never-scanned class = %q", got)
			}
		})
	}
}
