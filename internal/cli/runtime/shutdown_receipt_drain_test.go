// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const (
	// shutdownDrainInflight is the number of forward requests whose response is
	// already flushed when shutdown starts, so each still owes an outcome receipt.
	shutdownDrainInflight = 6
	// shutdownDrainScanCapacity bounds the scans the test can park. A request
	// signs about four receipts, so this leaves a wide margin.
	shutdownDrainScanCapacity = 16 * shutdownDrainInflight
)

var (
	// shutdownDrainGrace is the listener drain grace the test runs under. It
	// scales with testwait's CI deadline scale: after the first release, a
	// handler must sign its receipts, each scan waiting for a tick, before the
	// stall period that starts at the end of the grace runs out. On a loaded
	// race runner that took longer than the unscaled 300 ms margin, so the
	// drain correctly reported a stall the test had not intended.
	shutdownDrainGrace = testwait.Deadline(400 * time.Millisecond)
	// shutdownDrainFirstRelease is when the first parked scan runs after
	// shutdown starts: after the grace period, before a stall could be declared.
	shutdownDrainFirstRelease = shutdownDrainGrace + shutdownDrainGrace/4
	// shutdownDrainTick spaces the releases that follow, short enough that even
	// a single inspection slot (GOMAXPROCS=1) finishes its first handler well
	// inside one stall period.
	shutdownDrainTick = shutdownDrainGrace / 80
)

// parkedOutcomeScans holds every armed receipt content scan while it owns its
// inspection slot, the way a saturated production scanner leaves scans
// unfinished. A released token lets exactly one parked scan proceed. When
// GOMAXPROCS is smaller than shutdownDrainInflight, excess scans queue on the
// slot pool via waitHook before acquiring a slot.
type parkedOutcomeScans struct {
	armed   atomic.Bool
	waiting atomic.Int32
	parked  chan struct{}
	release chan struct{}
	done    chan struct{}
	once    sync.Once
}

func newParkedOutcomeScans() *parkedOutcomeScans {
	return &parkedOutcomeScans{
		parked:  make(chan struct{}, shutdownDrainScanCapacity),
		release: make(chan struct{}, shutdownDrainScanCapacity),
		done:    make(chan struct{}),
	}
}

func (p *parkedOutcomeScans) waitHook() {
	if !p.armed.Load() {
		return
	}
	p.waiting.Add(1)
}

func (p *parkedOutcomeScans) entered() int {
	return len(p.parked) + int(p.waiting.Load())
}

func (p *parkedOutcomeScans) hook() {
	if !p.armed.Load() {
		return
	}
	p.parked <- struct{}{}
	select {
	case <-p.release:
	case <-p.done:
	}
}

// drip lets every currently parked scan run after initial and again every
// interval until stop closes. A request signs several receipts in turn, so one
// release moves each handler one scan closer to finishing. Starting later than
// the listener grace period guarantees the grace expires with every scan still
// parked, and the steady releases after it keep the tail making progress.
func (p *parkedOutcomeScans) drip(initial, interval time.Duration, stop <-chan struct{}) {
	wait := initial
	released := 0
	for {
		select {
		case <-stop:
			return
		case <-time.After(wait):
			for ; released < len(p.parked); released++ {
				select {
				case p.release <- struct{}{}:
				default:
				}
			}
			wait = interval
		}
	}
}

func (p *parkedOutcomeScans) releaseAll() { p.once.Do(func() { close(p.done) }) }

// shutdownDrainHarness runs a required-receipt forward proxy whose outcome
// scans are parked behind one inspection slot, with every request's response
// already delivered, and returns once shutdown can start.
type shutdownDrainHarness struct {
	dir        string
	configPath string
	upstream   string
	server     *Server
	scans      *parkedOutcomeScans
	run        <-chan error
	stop       context.CancelFunc
	started    time.Time
}

func startShutdownDrainHarness(t *testing.T, chains int, grace time.Duration) *shutdownDrainHarness {
	t.Helper()
	dir, configPath := drainReceiptConfig(t, chains)
	data, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, []byte("  require_receipts: true\ninternal: []\nssrf:\n  ip_allowlist: [127.0.0.0/8]\nforward_proxy:\n  enabled: true\n  sni_verification: false\nresponse_scanning:\n  enabled: true\n  exempt_domains: [\"127.0.0.1\"]\n")...)
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, logs := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = configPath
		o.Listen, o.ListenChanged = serverTestEphemeralListen, true
		o.listenerShutdownTimeout = grace
	})
	scans := newParkedOutcomeScans()
	s.recorder.SetContentScanWaitForTest(scans.waitHook)
	s.recorder.SetContentScanHoldForTest(scans.hook)

	// Every upstream handler waits for the others, so every intent receipt is
	// already signed before the scans are parked and only outcomes queue.
	var arrived atomic.Int32
	reachedAll := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if arrived.Add(1) == shutdownDrainInflight {
			scans.armed.Store(true)
			close(reachedAll)
		}
		select {
		case <-reachedAll:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(upstream.Close)

	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(60*time.Second))
	t.Cleanup(cancel)
	run := runJoined(t, ctx, s.Start, nil)
	// Release parked scans before runJoined's LIFO cleanup cancels and waits
	// for s.Start to return, so a failing test never hangs waiting on scans.
	t.Cleanup(scans.releaseAll)
	address := drainListenerAddress(t, logs, "  Listen: ")
	proxyURL, err := url.Parse("http://" + address)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableCompression: true}, Timeout: testwait.Deadline(30 * time.Second)}
	t.Cleanup(client.CloseIdleConnections)

	var delivered sync.WaitGroup
	for i := range shutdownDrainInflight {
		delivered.Go(func() {
			resp, getErr := getThroughProxy(ctx, client, fmt.Sprintf("%s/drain-%d", upstream.URL, i))
			if getErr != nil {
				t.Errorf("forward request %d: %v", i, getErr)
				return
			}
			defer func() { _ = resp.Body.Close() }()
			// The response is flushed before the outcome scan, but its chunked
			// terminator only goes out when the handler returns. Read the body
			// itself, not to EOF, so the client holds the response like a
			// real caller that already has its answer.
			body := make([]byte, len("ok"))
			if _, readErr := io.ReadFull(resp.Body, body); readErr != nil || string(body) != "ok" {
				t.Errorf("forward response %d: %q %v", i, body, readErr)
			}
		})
	}
	delivered.Wait()
	testwait.For(t, 10*time.Second, func() bool { return scans.entered() >= shutdownDrainInflight },
		"every outcome scan to enter the slot pool (parked %s, waiting %s)",
		stringerFunc(func() string { return fmt.Sprint(len(scans.parked)) }),
		stringerFunc(func() string { return fmt.Sprint(scans.waiting.Load()) }))
	return &shutdownDrainHarness{dir: dir, configPath: configPath, upstream: upstream.URL, server: s, scans: scans, run: run, stop: cancel, started: time.Now()}
}

func getThroughProxy(ctx context.Context, client *http.Client, rawURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	return client.Do(req)
}

// countOutcomeReceipts returns the signed outcome receipts across every shard.
func countOutcomeReceipts(t *testing.T, dir string, open receipt.ReceiptGroupOpen) int {
	t.Helper()
	count := 0
	for _, shard := range open.Shards {
		result, err := recorder.QuerySession(dir, shard.SessionID, &recorder.QueryFilter{Type: "action_receipt"})
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range result.Entries {
			if strings.Contains(string(entry.RawDetail), `"decision_phase":"outcome"`) {
				count++
			}
		}
	}
	return count
}

// A required-receipt request flushes its response and then scans its outcome
// receipt. When shutdown starts with those scans still queued and the queue
// outlasts the listener grace period, the run must wait for the receipts and
// then close the group, because every scan finishes within a bounded time.
func TestServer_ShutdownJoinsInFlightOutcomeReceipts(t *testing.T) {
	h := startShutdownDrainHarness(t, 2, shutdownDrainGrace)
	open, _ := h.server.receiptShardSet.Opening()
	h.stop()
	dripStop := make(chan struct{})
	go h.scans.drip(shutdownDrainFirstRelease, shutdownDrainTick, dripStop)
	defer close(dripStop)

	select {
	case err := <-h.run:
		if err != nil {
			t.Fatalf("shutdown with in-flight outcome receipts: %v", err)
		}
	case <-time.After(testwait.Deadline(30 * time.Second)):
		t.Fatal("shutdown did not finish")
	}
	if elapsed := time.Since(h.started); elapsed <= shutdownDrainGrace {
		t.Fatalf("shutdown took %s, so the outcome queue never outlasted the %s grace; the test proves nothing", elapsed, shutdownDrainGrace)
	}
	if got := len(h.scans.parked); got < shutdownDrainInflight {
		t.Fatalf("only %d outcome scans parked, want at least %d", got, shutdownDrainInflight)
	}
	assertDrainEvidence(t, h.dir, false, true)
	if got := countOutcomeReceipts(t, h.dir, open); got != shutdownDrainInflight {
		t.Errorf("signed outcome receipts = %d, want %d", got, shutdownDrainInflight)
	}
	if got := receipt.VerifyReceiptGroup(h.dir, open.GroupID, []string{open.SignerKey}); got.Verdict != receipt.GroupValid {
		t.Fatalf("group verdict = %s, want %s: %+v", got.Verdict, receipt.GroupValid, got)
	}
}

// Outcome scans that stop making progress are not waited on forever: shutdown
// fails closed, names the incomplete drain, and leaves the group unsealed.
func TestServer_ShutdownFailsClosedWhenOutcomeReceiptsStall(t *testing.T) {
	// The stalled handlers keep the request scanner in use; closing it would
	// otherwise wait out its own 30 s drain before shutdown can finish.
	t.Cleanup(scanner.SetCloseDrainTimeoutForTest(shutdownDrainGrace))
	h := startShutdownDrainHarness(t, 2, shutdownDrainGrace)
	open, _ := h.server.receiptShardSet.Opening()
	h.stop()
	var err error
	select {
	case err = <-h.run:
	case <-time.After(testwait.Deadline(30 * time.Second)):
		t.Fatal("shutdown did not finish")
	}
	if !errors.Is(err, proxy.ErrShutdownIncomplete) {
		t.Fatalf("stalled outcome receipts: %v, want %v", err, proxy.ErrShutdownIncomplete)
	}
	assertDrainEvidence(t, h.dir, true, true)
	if got := receipt.VerifyReceiptGroup(h.dir, open.GroupID, []string{open.SignerKey}); got.Verdict != receipt.GroupIncomplete {
		t.Fatalf("group verdict = %s, want %s", got.Verdict, receipt.GroupIncomplete)
	}
}

// A restart after the shutdown binds a new group to the one just closed and
// keeps recording. The group a stalled shutdown left open is never reported
// valid, by the restart or afterwards.
func TestServer_RestartAfterOutcomeReceiptShutdown(t *testing.T) {
	for _, stalled := range []bool{false, true} {
		t.Run(fmt.Sprintf("stalled=%t", stalled), func(t *testing.T) {
			if stalled {
				t.Cleanup(scanner.SetCloseDrainTimeoutForTest(shutdownDrainGrace))
			}
			h := startShutdownDrainHarness(t, 2, shutdownDrainGrace)
			first, _ := h.server.receiptShardSet.Opening()
			trusted := []string{first.SignerKey}
			h.stop()
			dripStop := make(chan struct{})
			defer close(dripStop)
			if !stalled {
				go h.scans.drip(shutdownDrainFirstRelease, shutdownDrainTick, dripStop)
			}
			err := <-h.run
			if stalled != errors.Is(err, proxy.ErrShutdownIncomplete) {
				t.Fatalf("first shutdown: %v, want incomplete = %t", err, stalled)
			}
			h.scans.releaseAll()
			wantFirst := receipt.GroupValid
			if stalled {
				wantFirst = receipt.GroupIncomplete
			}
			if got := receipt.VerifyReceiptGroup(h.dir, first.GroupID, trusted); got.Verdict != wantFirst {
				t.Fatalf("first group verdict = %s, want %s", got.Verdict, wantFirst)
			}

			successor, logs := newTestServerForStart(t, func(o *ServerOpts) {
				o.ConfigFile = h.configPath
				o.Listen, o.ListenChanged = serverTestEphemeralListen, true
			})
			second, _ := successor.receiptShardSet.Opening()
			if second.PreviousGroupID != first.GroupID || second.GroupID == first.GroupID {
				t.Fatalf("restart did not bind a new group to the previous one: previous %q, new %q, first %q", second.PreviousGroupID, second.GroupID, first.GroupID)
			}
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(30*time.Second))
			defer cancel()
			run := runJoined(t, ctx, successor.Start, nil)
			address := drainListenerAddress(t, logs, "  Listen: ")
			proxyURL, err := url.Parse("http://" + address)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableCompression: true}, Timeout: testwait.Deadline(30 * time.Second)}
			defer client.CloseIdleConnections()
			resp, err := getThroughProxy(ctx, client, h.upstream+"/after-restart")
			if err != nil {
				t.Fatalf("request after restart: %v", err)
			}
			body := make([]byte, len("ok"))
			if _, err := io.ReadFull(resp.Body, body); err != nil || string(body) != "ok" {
				t.Fatalf("response after restart: %q %v", body, err)
			}
			_ = resp.Body.Close()
			cancel()
			if err := <-run; err != nil {
				t.Fatalf("restarted run shutdown: %v", err)
			}
			if got := receipt.VerifyReceiptGroup(h.dir, second.GroupID, trusted); got.Verdict != receipt.GroupValid {
				t.Fatalf("restarted group verdict = %s, want %s: %+v", got.Verdict, receipt.GroupValid, got)
			}
			if got := countOutcomeReceipts(t, h.dir, second); got != 1 {
				t.Errorf("restarted run signed %d outcome receipts, want 1", got)
			}
			if got := receipt.VerifyReceiptGroup(h.dir, first.GroupID, trusted); got.Verdict != wantFirst {
				t.Errorf("first group verdict after restart = %s, want %s", got.Verdict, wantFirst)
			}
		})
	}
}
