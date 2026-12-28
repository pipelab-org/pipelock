// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
	"weak"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func newTestResponseQueue(reads, scans int64) (*responseQueue, func() *responseLease) {
	q := &responseQueue{readLimit: reads, scanLimit: scans}
	return q, func() *responseLease { return &responseLease{queue: q} }
}

func requireNoResponseCharges(t *testing.T, q *responseQueue) {
	t.Helper()
	if q.readUsed != 0 || q.largeUsed != 0 || q.scanUsed != 0 || q.busy != 0 || q.largeBusy != 0 || q.overflow != nil || len(q.reads) != 0 || len(q.scans) != 0 {
		t.Fatalf("leaked: reads %d scans %d busy %d waiting %d/%d", q.readUsed, q.scanUsed, q.busy, len(q.reads), len(q.scans))
	}
}

func TestResponseMemoryScansRunInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const unit = responsePrefix + 1
		q, lease := newTestResponseQueue(0, 2*unit*responseScanCost)
		huge, big, small := lease(), lease(), lease()
		if err := huge.scan(t.Context(), 5*unit); err != nil {
			t.Fatal("a scan larger than the allowance must run when it is alone", err)
		}
		bigDone, smallDone := make(chan error, 1), make(chan error, 1)
		go func() { bigDone <- big.scan(t.Context(), 2*unit) }()
		synctest.Wait()
		go func() { smallDone <- small.scan(t.Context(), unit) }()
		synctest.Wait()
		if len(q.scans) != 2 {
			t.Fatalf("%d scans waiting, want 2", len(q.scans))
		}
		if err := lease().scan(t.Context(), responsePrefix); err != nil {
			t.Fatal("a small body waited", err)
		}
		huge.finishScan()
		synctest.Wait()
		if len(bigDone) != 1 || len(smallDone) != 0 {
			t.Fatal("a later scan passed the head of the line")
		}
		big.release()
		synctest.Wait()
		if len(smallDone) != 1 {
			t.Fatal("scan not granted once room was free")
		}
		small.release()
		huge.release()
		requireNoResponseCharges(t, q)
	})
}

func TestResponseMemoryReadersNeverDeadlock(t *testing.T) {
	const mib = 1 << 20
	synctest.Test(t, func(t *testing.T) {
		q, lease := newTestResponseQueue(16*mib, 0) // large buffers share 12 MiB
		first, second, third := lease(), lease(), lease()
		hold := func(l *responseLease, size int64) error { return l.wait(t.Context(), &q.reads, size) }
		for _, l := range []*responseLease{first, second} {
			if err := hold(l, 6*mib); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan string, 4)
		grow := func(name string, l *responseLease, size int64) {
			if err := hold(l, size); err != nil {
				t.Error(name, err)
			}
			done <- name
		}
		go grow("first", first, 8*mib)
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("read beyond the allowance while another response could finish")
		}
		// Every large holder now waits for room only another could free. The
		// oldest goes past the allowance, and the other has it to itself.
		go grow("second", second, 11*mib)
		synctest.Wait()
		if len(done) != 2 || q.overflow != first || q.largeUsed != 11*mib {
			t.Fatal("the oldest reader must continue when all of them wait", len(done), q.largeUsed)
		}
		// It keeps going past any amount without taking the others' room, and
		// steady pages don't hold it back.
		page := lease()
		if err := hold(page, mib); err != nil {
			t.Fatal(err)
		}
		if err := hold(first, 60*mib); err != nil {
			t.Fatal(err)
		}
		// The overflow slot isn't handed on while its holder reads.
		third.patience = time.Second
		if err := hold(third, 2*mib); !errors.Is(err, errResponseMemory) {
			t.Fatal("a second response read past the allowance", err)
		}
		// Giving up on more room keeps what is already held.
		second.patience = time.Second
		if err := hold(second, 13*mib); !errors.Is(err, errResponseMemory) || second.held != 11*mib || q.largeBusy != 1 {
			t.Fatal("refusal", err, second.held, q.largeBusy)
		}
		blocked, stop := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, stop)
		third.patience = 0
		if err := third.wait(blocked, &q.reads, 2*mib); !errors.Is(err, context.Canceled) {
			t.Fatalf("client disconnect reported as %v", err)
		}
		first.release()
		if q.overflow != nil {
			t.Fatal("overflow slot kept after release")
		}
		for _, l := range []*responseLease{second, third, page} {
			l.release()
		}
		requireNoResponseCharges(t, q)

		// Small buffers can't deadlock among themselves either.
		tiny, lease := newTestResponseQueue(2, 0)
		one, two := lease(), lease()
		for _, l := range []*responseLease{one, two} {
			if err := l.wait(t.Context(), &tiny.reads, 1); err != nil {
				t.Fatal(err)
			}
		}
		grown := make(chan error, 2)
		for _, l := range []*responseLease{one, two} {
			go func() {
				err := l.wait(t.Context(), &tiny.reads, 2)
				l.release()
				grown <- err
			}()
		}
		for range 2 {
			if err := <-grown; err != nil {
				t.Fatal(err)
			}
		}
		requireNoResponseCharges(t, tiny)
	})
}

// A response still arriving must not hold the scan allowance other bodies need.
func TestResponseMemorySlowDownloadLeavesRoomToScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, _ := newTestResponseQueue(1<<20, responsePrefix)
		b := &sizeExemptScanBudget{responses: q}
		cfg := config.Defaults()
		pr, pw := io.Pipe()
		slow := &responseLease{}
		done := make(chan error, 1)
		go func() {
			_, err := b.readResponse(t.Context(), &http.Response{Body: pr, ContentLength: 10 << 20}, 10<<20, cfg, slow)
			done <- err
		}()
		if _, err := pw.Write(make([]byte, 3*responsePrefix)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		start := time.Now()
		page := &responseLease{}
		data := bytes.Repeat([]byte("a"), 2*responsePrefix)
		body, err := b.readResponse(t.Context(), &http.Response{Body: io.NopCloser(bytes.NewReader(data)), ContentLength: -1}, 10<<20, cfg, page)
		if err != nil || !bytes.Equal(body, data) || time.Since(start) != 0 {
			t.Fatalf("page waited %v behind a slow download: %v", time.Since(start), err)
		}
		page.release()
		_ = pw.CloseWithError(io.ErrUnexpectedEOF)
		if err := <-done; !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal(err)
		}
		slow.release()
		requireNoResponseCharges(t, q)
	})
}

func TestResponseMemoryRead(t *testing.T) {
	const large = 5*responsePrefix + 100
	for _, tc := range []struct {
		name                  string
		size, declared, limit int64
	}{
		{"small", responsePrefix, -1, 2 * large},
		{"just above the free prefix", responsePrefix + 1, responsePrefix + 1, 2 * large},
		{"declared", large, large, 2 * large},
		{"chunked", large, -1, 2 * large},
		{"declared is stale and long", large, large + 1, 2 * large},
		{"declared is maximum", large, math.MaxInt64, 2 * large},
		{"declared is stale and short", large, 2*responsePrefix + 1, 2 * large},
		{"at the cap", large, -1, large},
		{"over the cap", 2 * large, -1, large},
		{"over the cap declared", 2 * large, 2 * large, large},
		{"cap below the free prefix", large, large, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, _ := newTestResponseQueue(1, 1)
			b := sizeExemptScanBudget{responses: q}
			var l responseLease
			data := make([]byte, tc.size)
			for i := range data {
				data[i] = byte(i * 31 >> 3)
			}
			resp := &http.Response{Body: io.NopCloser(bytes.NewReader(data)), ContentLength: tc.declared}
			body, err := b.readResponse(t.Context(), resp, tc.limit, config.Defaults(), &l)
			if want := data[:min(tc.size, tc.limit+1)]; err != nil || !bytes.Equal(body, want) {
				t.Fatalf("read %d bytes, want %d: %v", len(body), len(want), err)
			}
			charged := int64(len(body)) > responsePrefix
			scans := int64(0)
			if charged && tc.size <= tc.limit {
				scans = int64(len(body)) * responseScanCost
			}
			if q.scanUsed != scans || charged && l.held < int64(len(body)) {
				t.Fatalf("scan charge %d body charge %d for %d bytes", q.scanUsed, l.held, len(body))
			}
			l.release()
			requireNoResponseCharges(t, q)
		})
	}
}

func TestResponseMemoryContinuations(t *testing.T) {
	const size = 2 * responsePrefix
	doc := `{"data":"` + strings.Repeat("garden ", size/7) + `"}`
	for _, refuse := range []string{"", "timeout", "disconnect"} {
		t.Run("refuse="+refuse, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				q, lease := newTestResponseQueue(1<<20, 1)
				b := &sizeExemptScanBudget{responses: q}
				cfg := config.Defaults()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var other responseLease
				if refuse != "" {
					other.queue = q
					if err := other.scan(t.Context(), size); err != nil {
						t.Fatal(err)
					}
				}
				reach := func() *responseLease {
					l := lease()
					l.patience = time.Second
					if refuse == "disconnect" {
						l.patience = 0
						time.AfterFunc(time.Second, cancel)
					}
					return l
				}
				l := &responseLease{}
				cfg.FetchProxy.TimeoutSeconds = 1
				origin := strings.NewReader(doc)
				prefix, err := b.readResponse(ctx, &http.Response{Body: io.NopCloser(origin)}, 1024, cfg, l)
				if err != nil || l.held != 0 || l.scanning != 0 {
					t.Fatalf("small ordinary read held a charge: %v", err)
				}
				if refuse == "disconnect" {
					time.AfterFunc(time.Second/2, cancel)
				}
				full, view, release, admissionErr := b.readStructuredAdmitted(ctx, prefix, origin, cfg, 1024, l)
				if refuse == "" && (view == nil || string(full) != doc || l.scanning != int64(len(doc))*responseScanCost) || refuse != "" && view != nil {
					t.Fatalf("structured view %v scan charge %d", view != nil, l.scanning)
				}
				var wantErr error
				switch refuse {
				case "timeout":
					wantErr = errResponseMemory
				case "disconnect":
					wantErr = context.Canceled
				}
				if !errors.Is(admissionErr, wantErr) {
					t.Fatalf("structured admission error = %v, want %v", admissionErr, wantErr)
				}
				release()
				l.release()
				l = reach()
				full, release, failure := b.readSizeExemptAdmitted(ctx, "downloads.vendor.example", nil, strings.NewReader(doc), 0, 0, sizeRemedies{}, l)
				switch refuse {
				case "":
					if failure != nil || string(full) != doc || l.scanning != int64(len(doc))*responseScanCost {
						t.Fatal("size-exempt body", failure, l.scanning)
					}
				case "timeout":
					if failure == nil || failure.Kind != sizeExemptReadFailureInflight || failure.Reason != responseMemoryReason {
						t.Fatal("size-exempt refusal", failure)
					}
				default:
					if failure == nil || !errors.Is(failure.Err, context.Canceled) {
						t.Fatal("size-exempt disconnect", failure)
					}
				}
				release()
				l.release()
				other.release()
				requireNoResponseCharges(t, q)
				if b.inflightBytes.Load() != 0 {
					t.Fatal("leaked size-exempt reservation")
				}
			})
		})
	}
}

type interruptedDelivery struct {
	*httptest.ResponseRecorder
	interrupt func()
	flushErr  error
}

func (w *interruptedDelivery) Write(body []byte) (int, error) {
	if w.interrupt == nil {
		return w.ResponseRecorder.Write(body)
	}
	w.interrupt()
	return 0, io.ErrClosedPipe
}

func (w *interruptedDelivery) FlushError() error {
	if w.flushErr != nil {
		return w.flushErr
	}
	w.Flush()
	return nil
}

func TestResponseMemoryDelivery(t *testing.T) {
	for _, mode := range []string{"disconnect", "panic"} {
		t.Run(mode, func(t *testing.T) {
			q := &responseQueue{}
			old := processResponses.Swap(q)
			defer processResponses.Store(old)
			const length = 4 * responsePrefix
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write(bytes.Repeat([]byte("x"), length))
			}))
			defer origin.Close()
			h := setupFetchProxyWithReceipts(t, newReceiptProxyHelper(t), nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/fetch?url="+origin.URL, nil)
			var held, scanning int64
			w := &interruptedDelivery{ResponseRecorder: httptest.NewRecorder(), interrupt: func() {
				held, scanning = q.readUsed, q.scanUsed
				if mode == "panic" {
					panic(http.ErrAbortHandler)
				}
				cancel()
			}}
			func() {
				defer func() {
					v := recover()
					if mode == "panic" {
						err, ok := v.(error)
						if !ok || !errors.Is(err, http.ErrAbortHandler) {
							t.Fatalf("unexpected panic value %v", v)
						}
					} else if v != nil {
						panic(v)
					}
				}()
				h.ServeHTTP(w, req)
			}()
			if held < length || scanning != 0 {
				t.Fatalf("delivery held body charge %d, scan charge %d", held, scanning)
			}
			requireNoResponseCharges(t, q)
		})
	}
}

func TestResponseMemoryForwardDeliveryFailureOutcome(t *testing.T) {
	q := &responseQueue{}
	old := processResponses.Swap(q)
	defer processResponses.Store(old)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, strings.Repeat("ordinary response ", 8192))
	}))
	defer origin.Close()
	for _, failure := range []string{"write", "flush"} {
		t.Run(failure, func(t *testing.T) {
			rph := newReceiptProxyHelper(t)
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
			cfg.ForwardProxy.Enabled = true
			cfg.FlightRecorder.RequireReceipts = true
			rph.cfg = cfg
			logPath := filepath.Join(t.TempDir(), "audit.jsonl")
			logger, err := audit.New("json", "file", logPath, true, true)
			if err != nil {
				t.Fatal(err)
			}
			m := metrics.New()
			p, err := New(cfg, logger, scanner.MustNew(cfg), m, WithRecorder(rph.rec), WithReceiptEmitter(rph.emitter))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			w := &interruptedDelivery{ResponseRecorder: httptest.NewRecorder()}
			if failure == "write" {
				w.interrupt = func() {}
			} else {
				w.flushErr = io.ErrClosedPipe
			}
			p.buildHandler(p.buildMux()).ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL, nil))
			outcome := rph.requireReceipt(t, receiptOutcomeLayer)
			if !strings.Contains(outcome.ActionRecord.Pattern, "reason=stream_cancelled") {
				t.Fatalf("failed %s outcome = %q", failure, outcome.ActionRecord.Pattern)
			}
			if !strings.Contains(outcome.ActionRecord.Pattern, "bytes=unknown") {
				t.Errorf("failed %s attested a byte count: %q", failure, outcome.ActionRecord.Pattern)
			}
			requireNoResponseCharges(t, q)
			// The request went out, so it's counted and logged like any other.
			if want := `pipelock_requests_total{agent="_default",result="allowed"} 1`; !scrapeMetric(t, m, want) {
				t.Errorf("missing metric %s", want)
			}
			logger.Close()
			data, err := os.ReadFile(filepath.Clean(logPath))
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(string(data), `"event":"forward_http"`); n != 1 {
				t.Errorf("forward_http audit lines = %d, want 1", n)
			}
		})
	}
}

func TestResponseMemoryRefusal(t *testing.T) {
	for _, surface := range []string{"fetch", "forward", "intercept", "reverse", "forward while reading", "forward structured", "forward size exempt", "intercept structured", "intercept size exempt", "reverse structured", "reverse size exempt", "fetch oversized", "forward oversized", "intercept oversized", "reverse oversized"} {
		t.Run(surface, func(t *testing.T) {
			q := &responseQueue{busy: 1, readLimit: 1 << 20, scanUsed: 1, scanLimit: 1}
			if surface == "forward while reading" {
				q = &responseQueue{busy: 1, readUsed: 1, readLimit: 1}
			}
			const ordinaryCap = 1 << 20
			// A body past the cap is refused for its size, without a scan.
			oversized := strings.HasSuffix(surface, "oversized")
			if oversized {
				q.readLimit = 4 << 20
			}
			continuation := strings.HasSuffix(surface, "structured") || strings.HasSuffix(surface, "size exempt")
			if continuation {
				q = &responseQueue{busy: 1, readLimit: 4 << 20, scanUsed: 1, scanLimit: 1 + (ordinaryCap+1)*responseScanCost}
			}
			old := processResponses.Swap(q)
			defer processResponses.Store(old)
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				if continuation {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"data":"`+strings.Repeat("garden ", ordinaryCap/6)+`"}`)
					return
				}
				size := 4 * responsePrefix
				if oversized {
					size = ordinaryCap + 1
				}
				_, _ = w.Write(bytes.Repeat([]byte("a"), size))
			})
			configure := func(cfg *config.Config) {
				if continuation || oversized {
					cfg.FetchProxy.MaxResponseMB = 1
					cfg.TLSInterception.MaxResponseBytes = ordinaryCap
					if strings.HasSuffix(surface, "size exempt") {
						cfg.ResponseScanning.SizeExemptDomains = []string{"127.0.0.1"}
					}
				}
				cfg.FetchProxy.TimeoutSeconds = 1
				cfg.FlightRecorder.RequireReceipts = true
				cfg.ForwardProxy.Enabled = true
			}
			var resp *http.Response
			var check func()
			transport, _, _ := strings.Cut(surface, " ")
			switch transport {
			case "reverse":
				cfg := reverseTestConfig()
				configure(cfg)
				srv, dir, closeRec := reverseReceiptParitySetup(t, cfg, handler)
				if rp, ok := srv.Config.Handler.(*ReverseProxyHandler); ok {
					rp.responseBodyLimit = ordinaryCap
				} else {
					t.Fatalf("unexpected handler %T", srv.Config.Handler)
				}
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
				req.RequestURI = ""
				var err error
				resp, err = srv.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				check = func() {
					waitForReverseOutcomeReceipt(t, dir)
					closeRec()
					if !oversized {
						findReceiptByLayer(t, extractReceiptsFromDir(t, dir), responseMemoryLayer)
					}
				}
			case "intercept":
				origin := httptest.NewTLSServer(handler)
				defer origin.Close()
				cache, pool, cfg, _, logger, m := testInterceptSetup(t)
				configure(cfg)
				sc := scanner.MustNew(cfg)
				rph := newReceiptProxyHelperWithMetrics(t, m)
				p, err := New(cfg, logger, sc, m, WithRecorder(rph.rec), WithReceiptEmitter(rph.emitter))
				if err != nil {
					t.Fatal(err)
				}
				defer p.Close()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL, nil)
				if err != nil {
					t.Fatal(err)
				}
				resp = interceptAndRequestWithProxy(t, origin, cache, pool, cfg, sc, logger, m, req, p)
				check = func() { rph.requireReceipt(t, responseMemoryLayer) }
			default:
				origin := httptest.NewServer(handler)
				defer origin.Close()
				rph := newReceiptProxyHelper(t)
				h := setupFetchProxyWithReceipts(t, rph, configure)
				target := origin.URL + "/sample"
				if transport == "fetch" {
					target = "/fetch?url=" + target
				}
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				resp = w.Result()
				check = func() {
					record := rph.requireReceipt(t, responseMemoryLayer).ActionRecord
					if transport == TransportForward && (record.SessionTaintLevel == "" || record.AuthorityKind == "" || record.TaintDecision == "") {
						t.Fatalf("refusal receipt lacks the session context of other forward blocks: %+v", record)
					}
				}
			}
			defer func() { _ = resp.Body.Close() }()
			data, err := io.ReadAll(resp.Body)
			if oversized {
				if err != nil || resp.StatusCode == http.StatusServiceUnavailable || resp.Header.Get(blockreason.HeaderReason) != string(blockreason.ResponseSize) {
					t.Fatalf("status %d headers %v body %.120s error %v", resp.StatusCode, resp.Header, data, err)
				}
			} else if err != nil || resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get(blockreason.HeaderRetry) != string(blockreason.RetryTransient) {
				t.Fatalf("status %d headers %v body %.120s error %v", resp.StatusCode, resp.Header, data, err)
			}
			if !oversized || transport == "reverse" {
				check()
			}
			q.busy--
			if q.readUsed+q.scanUsed != 1 {
				t.Fatal("refusal leaked a charge")
			}
			q.readUsed, q.scanUsed = 0, 0
			requireNoResponseCharges(t, q)
		})
	}
}

// A grant and the end of the wait can arrive together. Either may win, and
// neither may leave a charge behind.
func TestResponseMemoryGrantAtDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, lease := newTestResponseQueue(0, 1)
		holder, late := lease(), lease()
		if err := holder.scan(t.Context(), responsePrefix+1); err != nil {
			t.Fatal(err)
		}
		late.patience = time.Second
		time.AfterFunc(time.Second, holder.release)
		if err := late.scan(t.Context(), responsePrefix+1); err != nil && !errors.Is(err, errResponseMemory) {
			t.Fatalf("grant at the deadline returned %v", err)
		}
		synctest.Wait()
		holder.release()
		late.release()
		requireNoResponseCharges(t, q)
	})
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
	stop      func()
}

func (w *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	if w.stop != nil {
		w.stop()
	}
	return nil
}

// FlushError fails once the deadline has passed, as a real connection does.
func (w *deadlineRecorder) FlushError() error {
	if n := len(w.deadlines); n > 0 && !w.deadlines[n-1].IsZero() && time.Until(w.deadlines[n-1]) <= 0 {
		return os.ErrDeadlineExceeded
	}
	w.Flush()
	return nil
}

// Every transport renews the write deadline as a charged body goes out and
// leaves the connection without one afterwards.
func TestResponseMemoryDeliveryDeadline(t *testing.T) {
	for _, transport := range []string{"fetch", "forward", "reverse", "forward passthrough"} {
		t.Run(transport, func(t *testing.T) {
			passthrough := transport == "forward passthrough"
			length := 5 * responsePrefix
			if passthrough {
				length += 1 << 20 // past the ordinary cap
			}
			q, _ := newTestResponseQueue(4<<20, 1<<30)
			old := processResponses.Swap(q)
			defer processResponses.Store(old)
			body := bytes.Repeat([]byte("a"), length)
			origin := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				if passthrough {
					w.Header().Set("Content-Type", "application/octet-stream")
					w.Header().Set("Content-Disposition", "attachment")
					w.Header().Set("Content-Length", strconv.Itoa(length))
				}
				_, _ = w.Write(body)
			})
			w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			if transport == "reverse" {
				srv, _, _ := reverseReceiptParitySetup(t, reverseTestConfig(), origin)
				srv.Config.Handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
			} else {
				srv := httptest.NewServer(origin)
				defer srv.Close()
				target := srv.URL + "/sample"
				if transport == "fetch" {
					target = "/fetch?url=" + target
				}
				h := setupFetchProxyWithReceipts(t, newReceiptProxyHelper(t), func(cfg *config.Config) {
					cfg.ForwardProxy.Enabled = true
					if passthrough {
						cfg.FetchProxy.MaxResponseMB = 1
						cfg.ResponseScanning.SizeExemptDomains = []string{"127.0.0.1"}
						cfg.ResponseScanning.UnscannablePassthrough = []config.UnscannablePassthroughEntry{{
							Host: "127.0.0.1", Paths: []string{"/sample"}, ContentTypes: []string{"application/octet-stream"},
							Reason: "opaque archive", Expires: temporaryExpiryDate(config.MaxUnscannablePassthroughHorizon),
						}}
					}
				})
				h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
			}
			if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), body) {
				t.Fatalf("status %d, %d bytes", w.Code, w.Body.Len())
			}
			renewed, cleared := 0, 0
			for _, deadline := range w.deadlines {
				if deadline.IsZero() {
					cleared++
				} else {
					renewed++
				}
			}
			if start := (1<<20)/responseWriteStep + 1; passthrough && renewed > start+1 {
				t.Fatalf("%d renewals for a start of %d writes: the uncharged rest was cut off for a slow client", renewed, start)
			}
			if cleared < length/responsePrefix {
				t.Fatalf("deadline cleared %d times, so it stayed armed between writes", cleared)
			}
			if renewed < length/responsePrefix || !w.deadlines[len(w.deadlines)-1].IsZero() {
				t.Fatalf("%d renewals, last %v", renewed, w.deadlines[len(w.deadlines)-1])
			}
			requireNoResponseCharges(t, q)
		})
	}
}

func TestResponseMemoryDeliveryKeepsOtherLimits(t *testing.T) {
	cfg := config.Defaults()
	q, lease := newTestResponseQueue(1<<20, 0)
	l := lease()
	if err := l.wait(t.Context(), &q.reads, responsePrefix); err != nil {
		t.Fatal(err)
	}
	defer l.release()
	w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	request := func(ctx context.Context) *http.Request {
		return httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	}
	limited := context.WithValue(t.Context(), http.ServerContextKey, &http.Server{WriteTimeout: time.Second, ReadHeaderTimeout: time.Second})
	if got := l.deliver(w, request(limited), cfg); got != http.ResponseWriter(w) {
		t.Fatal("a server write timeout was replaced")
	}
	if got := lease().deliver(w, request(t.Context()), cfg); got != http.ResponseWriter(w) {
		t.Fatal("an uncharged response was paced")
	}
	// A capacity stop that lands while a deadline is renewed still cuts it off.
	ctx, cancel := context.WithCancelCause(t.Context())
	w.stop = func() { cancel(ael.ErrCapacity) }
	if _, err := l.deliver(w, request(ctx), cfg).Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	w.stop = nil
	if last := w.deadlines[len(w.deadlines)-1]; last.IsZero() || time.Until(last) > 0 {
		t.Fatalf("capacity cutoff extended to %v", last)
	}
	// The same holds for the final flush, whether the stop came before it or
	// lands while its deadline is set.
	for _, before := range []bool{true, false} {
		ctx, cancel := context.WithCancelCause(t.Context())
		stop := func() { cancel(ael.ErrCapacity) }
		w.deadlines, w.stop, w.Flushed = nil, nil, false
		l.deliver(w, request(ctx), cfg)
		if before {
			stop()
		} else {
			w.stop = stop // while the flush sets its deadline
		}
		if err := l.flush(w, request(ctx), cfg); !errors.Is(err, ael.ErrCapacity) {
			t.Fatalf("stopped before the flush = %t: %v", before, err)
		}
		if w.Flushed {
			t.Fatal("the body was flushed after the cutoff")
		}
		if last := w.deadlines[len(w.deadlines)-1]; last.IsZero() || time.Until(last) > 0 {
			t.Fatalf("flush extended the cutoff to %v", last)
		}
	}
	w.stop = nil
	l.deliver(w, request(t.Context()), cfg)
	if err := l.flush(w, request(t.Context()), cfg); err != nil || !w.deadlines[len(w.deadlines)-1].IsZero() {
		t.Fatalf("ordinary flush = %v, last deadline %v", err, w.deadlines[len(w.deadlines)-1])
	}
}

// A client that stops reading gives its charge back. One that reads slowly for
// longer than the idle limit still gets the whole body.
func TestResponseMemoryStalledClient(t *testing.T) {
	const length = 2 << 20
	for _, stalled := range []bool{true, false} {
		t.Run(fmt.Sprintf("stalled=%t", stalled), func(t *testing.T) {
			q, _ := newTestResponseQueue(8<<20, 1<<30)
			buffer := 4 << 10
			if !stalled {
				buffer = 256 << 10
			}
			old := processResponses.Swap(q)
			defer processResponses.Store(old)
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write(bytes.Repeat([]byte("a"), length))
			}))
			defer origin.Close()
			h := setupFetchProxyWithReceipts(t, newReceiptProxyHelper(t), func(cfg *config.Config) {
				cfg.ForwardProxy.Enabled = true
				cfg.ForwardProxy.IdleTimeoutSeconds = 1
			})
			done := make(chan struct{})
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				h.ServeHTTP(w, r)
			}))
			srv.Config.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
				if tcp, ok := conn.(*net.TCPConn); ok {
					_ = tcp.SetWriteBuffer(buffer)
				}
				return ctx
			}
			srv.Start()
			defer srv.Close()
			conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if tcp, ok := conn.(*net.TCPConn); ok {
				_ = tcp.SetReadBuffer(buffer)
			}
			if _, err := fmt.Fprintf(conn, "GET %s/sample HTTP/1.1\r\nHost: origin\r\n\r\n", origin.URL); err != nil {
				t.Fatal(err)
			}
			if !stalled {
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				tick := time.NewTicker(50 * time.Millisecond)
				defer tick.Stop()
				read := int64(0)
				for start := time.Now(); read < length; {
					n, err := io.CopyN(io.Discard, resp.Body, responsePrefix)
					read += n
					if err != nil {
						t.Fatalf("cut off after %d bytes and %v: %v", read, time.Since(start), err)
					}
					<-tick.C
				}
			}
			select {
			case <-done:
			case <-time.After(testwait.Deadline(30 * time.Second)):
				t.Fatal("a client that stopped reading kept its charge")
			}
			requireNoResponseCharges(t, q)
		})
	}
}

func TestResponseMemoryLimitAndDeadline(t *testing.T) {
	old, oldRequests := processResponses.Load(), processRequests.Load()
	defer func() { processResponses.Store(old); processRequests.Store(oldRequests) }()
	for _, tc := range []struct{ limit, reads, scans int64 }{
		{responseBaseline + 400<<20, 100 << 20, 300 << 20},
		{responseBaseline + 30<<20, responseReadFloor, 8 << 20},
		{1 << 20, responseReadFloor, 0},
	} {
		SetMemoryLimits(tc.limit, tc.limit)
		if q := processResponses.Load(); q.readLimit != tc.reads || q.scanLimit != tc.scans {
			t.Fatalf("limit %d gave %d for reads and %d for scans", tc.limit, q.readLimit, q.scanLimit)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		q, lease := newTestResponseQueue(1, 1)
		holder, waiter := lease(), lease()
		if err := holder.scan(t.Context(), responsePrefix+1); err != nil {
			t.Fatal(err)
		}
		// The upstream request's own deadline ends a wait.
		waiter.deadline = time.Now().Add(time.Second)
		if err := waiter.scan(t.Context(), responsePrefix+1); !errors.Is(err, errResponseMemory) {
			t.Fatal("request deadline ignored", err)
		}
		holder.release()
		waiter.release()
		requireNoResponseCharges(t, q)
	})
}

// Bytes read past the ordinary cap are charged before they are buffered.
func TestResponseMemoryContinuationReads(t *testing.T) {
	doc := `{"data":"` + strings.Repeat("garden ", 3*responseReadStep/7) + `"}`
	cfg := config.Defaults()
	for _, room := range []bool{true, false} {
		t.Run(fmt.Sprintf("room=%t", room), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				q, lease := newTestResponseQueue(16<<20, 1<<40)
				if !room {
					q.readLimit, q.busy, q.largeBusy = responseReadStep/2, 1, 1
				}
				b := &sizeExemptScanBudget{responses: q}
				check := func(l *responseLease, full []byte, spare int64, err error) {
					t.Helper()
					want := int64(len(doc)) * spare / 100
					if room && (err != nil || string(full) != doc || l.held < want || l.held > want+2*responseReadStep) {
						t.Fatalf("read %d of %d bytes, charged %d: %v", len(full), len(doc), l.held, err)
					}
					if !room && !errors.Is(err, errResponseMemory) {
						t.Fatalf("uncharged read returned %v", err)
					}
					l.release()
				}
				l := lease()
				l.patience = time.Second
				source := strings.NewReader(doc)
				full, _, release, err := b.readStructuredAdmitted(t.Context(), nil, source, cfg, 1, l)
				release()
				if !room && source.Len() != len(doc) {
					t.Fatal("structured body read before it was charged")
				}
				check(l, full, 225, err) // the body, its spare room and its one long string

				l = lease()
				l.patience = time.Second
				source = strings.NewReader(doc)
				full, release, failure := b.readSizeExemptAdmitted(t.Context(), "downloads.vendor.example", nil, source, 0, 0, sizeRemedies{}, l)
				release()
				if !room && source.Len() != len(doc) {
					t.Fatal("size-exempt body read before it was charged")
				}
				err = nil
				if failure != nil {
					err = failure.Err
				}
				check(l, full, 200, err)
				if !room {
					q.busy, q.largeBusy = 0, 0
				}
				requireNoResponseCharges(t, q)
				if b.inflightBytes.Load() != 0 {
					t.Fatal("leaked size-exempt reservation")
				}
			})
		})
	}
}

// The upstream has already acted on the request when a response is refused.
func TestResponseMemoryRetryHint(t *testing.T) {
	for method, want := range map[string]blockreason.Retry{
		http.MethodGet: blockreason.RetryTransient, http.MethodHead: blockreason.RetryTransient,
		http.MethodOptions: blockreason.RetryTransient, http.MethodTrace: blockreason.RetryTransient,
		http.MethodPost: blockreason.RetryNone, http.MethodDelete: blockreason.RetryNone, "CUSTOM": blockreason.RetryNone,
	} {
		if got := responseMemoryInfo(method); got.Retry != want || got.Reason != blockreason.Timeout || got.Layer != responseMemoryLayer {
			t.Errorf("%s: %+v, want retry %s", method, got, want)
		}
	}
}

// A body already known to be too large keeps that verdict, and its byte-budget
// accounting, when no scan memory is free.
func TestResponseMemoryKeepsSizeVerdict(t *testing.T) {
	q := &responseQueue{busy: 1, readLimit: 4 << 20, scanUsed: 1, scanLimit: 1}
	old := processResponses.Swap(q)
	defer processResponses.Store(old)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(make([]byte, 1<<20+1))
	}))
	defer origin.Close()
	rph := newReceiptProxyHelper(t)
	h := setupFetchProxyWithReceipts(t, rph, func(cfg *config.Config) {
		cfg.FetchProxy.MaxResponseMB = 1
		cfg.FetchProxy.TimeoutSeconds = 1
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+origin.URL, nil))
	if w.Code != http.StatusBadGateway || w.Header().Get(blockreason.HeaderReason) != string(blockreason.ResponseSize) {
		t.Fatalf("status %d reason %q", w.Code, w.Header().Get(blockreason.HeaderReason))
	}
	rph.requireReceipt(t, "response_size")
}

// Whatever large downloads are doing, an ordinary page can still be read.
func TestResponseMemoryPagesBesideLargeDownloads(t *testing.T) {
	const limit = 16 << 20
	for name, sizes := range map[string][]int64{
		"allowance full":   {8 << 20, 4 << 20, 4 << 20},
		"past the limit":   {17 << 20},
		"far past limit":   {60 << 20},
		"past and others":  {17 << 20, 4 << 20, 4 << 20},
		"others then past": {9 << 20, 32 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				q, lease := newTestResponseQueue(limit, 1<<40)
				ctx, cancel := context.WithCancel(t.Context())
				var downloads sync.WaitGroup
				for _, size := range sizes {
					l := lease()
					downloads.Go(func() {
						defer l.release()
						for held := int64(responseReadStep); held <= size; held += responseReadStep {
							if l.wait(ctx, &q.reads, held) != nil {
								return
							}
						}
						<-ctx.Done() // the rest of the body is slow to arrive
					})
					synctest.Wait()
				}
				start := time.Now()
				for range 8 {
					page := lease()
					page.patience = time.Second
					if err := page.wait(t.Context(), &q.reads, responseReadStep); err != nil || time.Since(start) != 0 {
						t.Fatalf("page waited %v: %v", time.Since(start), err)
					}
					page.release()
				}
				cancel()
				downloads.Wait()
				requireNoResponseCharges(t, q)
			})
		})
	}
}

// The reservation covers buffering, not only the bytes of the next read.
func TestResponseMemoryContinuationCoversBuffering(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, spare := range []int64{25, 100} {
			q, lease := newTestResponseQueue(responsePrefix, 0)
			l := lease()
			l.patience = time.Second
			if err := l.wait(t.Context(), &q.reads, responsePrefix); err != nil {
				t.Fatal(err)
			}
			q.busy++ // another response is using the allowance
			q.largeBusy++
			source := strings.NewReader("x")
			// One byte more fits the reservation, but not with its buffering.
			body := l.charged(t.Context(), make([]byte, responsePrefix-1), source, spare)
			if _, err := body.Read(make([]byte, 1)); !errors.Is(err, errResponseMemory) || source.Len() != 1 {
				t.Fatalf("spare %d%%: read past the reservation: %v", spare, err)
			}
			l.release()
			q.busy--
			q.largeBusy--
			requireNoResponseCharges(t, q)
		}
	})
}

// A page that was waiting when a large download moved past the allowance gets
// the room it left, without needing another event.
func TestResponseMemoryOverflowFreesItsOldCharge(t *testing.T) {
	const mib = 1 << 20
	synctest.Test(t, func(t *testing.T) {
		q, lease := newTestResponseQueue(16*mib, 0)
		large, held := lease(), []*responseLease{}
		if err := large.wait(t.Context(), &q.reads, 12*mib); err != nil {
			t.Fatal(err)
		}
		for range 4 {
			page := lease()
			if err := page.wait(t.Context(), &q.reads, mib); err != nil {
				t.Fatal(err)
			}
			held = append(held, page)
		}
		last := lease()
		done := make(chan error, 1)
		go func() { done <- last.wait(t.Context(), &q.reads, mib) }()
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("the allowance was not full")
		}
		if err := large.wait(t.Context(), &q.reads, 14*mib); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(done) != 1 {
			t.Fatal("the waiting page was passed over")
		}
		for _, l := range append(held, large, last) {
			l.release()
		}
		requireNoResponseCharges(t, q)
	})
}

// Without a memory limit, a capacity stop leaves the final flush as it was.
func TestResponseMemoryUnchargedFlush(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(ael.ErrCapacity)
	w := httptest.NewRecorder()
	if err := flushResponseBeforeOutcome(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil), config.Defaults()); err != nil || !w.Flushed {
		t.Fatalf("flushed = %t, err = %v", w.Flushed, err)
	}
}

func TestResponseMemoryLargeShareRoundsDown(t *testing.T) {
	q, lease := newTestResponseQueue(32<<20+1, 0)
	if share := int64(24 << 20); !q.fits(lease(), share) || q.fits(lease(), share+1) {
		t.Fatal("large buffers may use three quarters of the allowance and no more")
	}
}

// A structured read starts by copying the prefix it was given.
func TestResponseMemoryContinuationChargesPrefixCopy(t *testing.T) {
	q, lease := newTestResponseQueue(16<<20, 1<<40)
	l := lease()
	defer l.release()
	prefix := []byte(`{"data":"` + strings.Repeat("a", 4<<20))
	if err := l.wait(t.Context(), &q.reads, int64(len(prefix))); err != nil {
		t.Fatal(err)
	}
	during := int64(0)
	rest := io.MultiReader(readerFunc(func([]byte) (int, error) { during = l.held; return 0, io.EOF }), strings.NewReader(`"}`))
	b := &sizeExemptScanBudget{responses: q}
	full, _, release, err := b.readStructuredAdmitted(t.Context(), prefix, rest, config.Defaults(), 1, l)
	defer release()
	if err != nil || len(full) != len(prefix)+2 || during < 2*int64(len(prefix)) {
		t.Fatalf("read %d bytes with %d charged for a %d byte prefix: %v", len(full), during, len(prefix), err)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestPacedWriterReportsShortWrites(t *testing.T) {
	for _, accept := range []int{0, 3} {
		armed := false
		w := &pacedWriter{
			ResponseWriter: &shortResponseWriter{ResponseWriter: httptest.NewRecorder(), accept: accept},
			before:         func() { armed = true },
			after:          func() { armed = false },
		}
		n, err := w.Write([]byte("example"))
		if n != accept || !errors.Is(err, io.ErrShortWrite) || armed {
			t.Fatalf("accept %d: wrote %d, deadline armed = %t, err = %v", accept, n, armed, err)
		}
	}
}

type shortResponseWriter struct {
	http.ResponseWriter
	accept int
}

func (w *shortResponseWriter) Write([]byte) (int, error) { return w.accept, nil }

// A body cut to the byte budget is still scanned, so it still needs a charge.
func TestResponseMemoryChargesBudgetTruncatedScan(t *testing.T) {
	for _, room := range []bool{true, false} {
		q := &responseQueue{busy: 1, readLimit: 4 << 20, scanLimit: 1 << 40}
		if !room {
			q.scanUsed, q.scanLimit = 1, 1
		}
		old := processResponses.Swap(q)
		defer processResponses.Store(old)
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(bytes.Repeat([]byte("a"), 4*responsePrefix))
		}))
		defer origin.Close()
		addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) { cfg.FetchProxy.TimeoutSeconds = 1 })
		defer cleanup()
		p.editionPtr.Store(&editionSnapshot{fixedBudgetEdition{
			cfg: p.cfgPtr.Load(), sc: p.scannerPtr.Load(), budget: newFixedRemainingBudget(2 * responsePrefix),
		}})
		resp := doGet(t, forwardHTTPClient(t, addr), origin.URL)
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if room && (resp.StatusCode != http.StatusOK || len(body) != 2*responsePrefix) || !room && resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("room %t: status %d, %d bytes", room, resp.StatusCode, len(body))
		}
	}
}

// A client that leaves while its truncated response waits for a scan is recorded
// like one that leaves during the read.
func TestResponseMemoryCancelDuringTruncatedScan(t *testing.T) {
	q := &responseQueue{busy: 1, readLimit: 4 << 20, scanUsed: 1, scanLimit: 1}
	old := processResponses.Swap(q)
	defer processResponses.Store(old)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(bytes.Repeat([]byte("a"), 4*responsePrefix))
	}))
	defer origin.Close()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.ForwardProxy.Enabled = true
	rph := newReceiptProxyHelper(t)
	rph.cfg = cfg
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := audit.New("json", "file", logPath, true, true)
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(cfg, logger, scanner.MustNew(cfg), metrics.New(), WithRecorder(rph.rec), WithReceiptEmitter(rph.emitter))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	p.editionPtr.Store(&editionSnapshot{fixedBudgetEdition{
		cfg: p.cfgPtr.Load(), sc: p.scannerPtr.Load(), budget: newFixedRemainingBudget(2 * responsePrefix),
	}})

	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.buildHandler(p.buildMux()).ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, origin.URL, nil))
	}()
	testwait.For(t, 10*time.Second, func() bool {
		q.mu.Lock()
		defer q.mu.Unlock()
		return len(q.scans) == 1
	}, "the truncated response to wait for its scan")
	leave()
	<-done

	logger.Close()
	data, err := os.ReadFile(filepath.Clean(logPath))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), string(audit.EventRequestCanceled)); n != 1 {
		t.Errorf("cancellation audit lines = %d, want 1", n)
	}
	allowed := 0
	for _, r := range rph.findReceipts(t) {
		if r.ActionRecord.Verdict == config.ActionAllow && r.ActionRecord.Transport == TransportForward {
			allowed++
		}
	}
	if allowed == 0 {
		t.Error("no allow receipt for a request that was sent")
	}
}

// A body that can't be JSON goes straight to its size verdict.
func TestResponseMemoryNonJSONNeedsNoPrefixCopy(t *testing.T) {
	q, lease := newTestResponseQueue(1<<20, 0)
	other, l := lease(), lease()
	defer other.release()
	defer l.release()
	if err := other.wait(t.Context(), &q.reads, 2<<20); err != nil { // the one read allowed past the limit
		t.Fatal(err)
	}
	l.patience = time.Millisecond
	b := &sizeExemptScanBudget{responses: q}
	prefix := append([]byte("<"), make([]byte, 4<<20)...)
	full, inspection, release, err := b.readStructuredAdmitted(t.Context(), prefix, http.NoBody, config.Defaults(), 1, l)
	defer release()
	if full != nil || inspection != nil || err != nil {
		t.Fatalf("read %d bytes, inspection %v, err %v", len(full), inspection, err)
	}
}

// Opaque media is delivered unscanned, so a busy scan queue can't refuse it.
// A second read of a buffered body must not make a copy the lease never charged.
func TestResponseMemoryReusesKeptBody(t *testing.T) {
	const size = 4 * responsePrefix
	for _, tc := range []struct {
		name        string
		rest, limit int
		want        int
		copied      bool
	}{
		{name: "whole body", limit: size, want: size},
		{name: "past the scan limit", limit: size / 2, want: size/2 + 1},
		{name: "past the scan limit with more to come", rest: 100, limit: size / 2, want: size/2 + 1},
		{name: "more to read", rest: 100, limit: 2 * size, want: size + 100, copied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := &responseQueue{busy: 1, readLimit: 4 << 20, scanLimit: 4 << 20}
			b, l := &sizeExemptScanBudget{responses: q}, &responseLease{}
			defer l.release()
			all := bytes.Repeat([]byte("abcdefg"), (size+tc.rest)/7+1)[:size+tc.rest]
			resp := &http.Response{Body: io.NopCloser(bytes.NewReader(all)), ContentLength: -1}
			first, err := b.readUnscanned(t.Context(), resp, size-1, config.Defaults(), l)
			if err != nil || len(first) != size {
				t.Fatalf("first read: %d bytes, err %v", len(first), err)
			}
			var rest io.ReadCloser
			if tc.rest > 0 {
				rest = resp.Body
			}
			resp.Body = keepBody(first, rest)
			body, err := b.readUnscanned(t.Context(), resp, int64(tc.limit), config.Defaults(), l)
			if err != nil || len(body) != tc.want {
				t.Fatalf("second read: %d bytes, want %d, err %v", len(body), tc.want, err)
			}
			if copied := &body[0] != &first[0]; copied != tc.copied {
				t.Fatalf("copied %t, want %t", copied, tc.copied)
			}
			if int64(cap(body)) > l.held {
				t.Fatalf("buffer of %d bytes, charged %d", cap(body), l.held)
			}
			tail, err := io.ReadAll(resp.Body)
			if err != nil || !bytes.Equal(append(body, tail...), all) {
				t.Fatalf("the body changed: %d+%d bytes, want %d, err %v", len(body), len(tail), len(all), err)
			}
		})
	}
}

func TestResponseMemoryKeptBodyExtensionFailure(t *testing.T) {
	broken := errors.New("upstream reset")
	for _, tc := range []struct {
		name      string
		rest      io.Reader
		readLimit int64
		want      error
	}{
		{name: "upstream fails", rest: iotest.ErrReader(broken), readLimit: 4 << 20, want: broken},
		{name: "no room to grow", rest: bytes.NewReader(make([]byte, 100)), readLimit: 5 * responsePrefix, want: errResponseMemory},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := &responseQueue{busy: 1, readLimit: tc.readLimit, scanLimit: 4 << 20}
			b, l := &sizeExemptScanBudget{responses: q}, &responseLease{}
			cfg := config.Defaults()
			cfg.FetchProxy.TimeoutSeconds = 1
			resp := &http.Response{Body: io.NopCloser(bytes.NewReader(make([]byte, 4*responsePrefix))), ContentLength: 4 * responsePrefix}
			first, err := b.readUnscanned(t.Context(), resp, 4*responsePrefix, cfg, l)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body, resp.ContentLength = keepBody(first, io.NopCloser(tc.rest)), -1
			if _, err := b.readResponse(t.Context(), resp, 16*responsePrefix, cfg, l); !errors.Is(err, tc.want) {
				t.Fatalf("err %v, want %v", err, tc.want)
			}
			l.release()
			q.mu.Lock()
			defer q.mu.Unlock()
			if q.readUsed != 0 || q.scanUsed != 0 || len(q.reads) != 0 {
				t.Fatalf("left %d read bytes, %d scan bytes and %d waiters", q.readUsed, q.scanUsed, len(q.reads))
			}
		})
	}
}

// Once a kept body has grown into a larger buffer, only that one is charged, so
// nothing may keep the first alive.
func TestResponseMemoryDropsOutgrownKeptBody(t *testing.T) {
	q := &responseQueue{busy: 1, readLimit: 4 << 20, scanLimit: 4 << 20}
	b, l := &sizeExemptScanBudget{responses: q}, &responseLease{}
	defer l.release()
	resp := &http.Response{Body: io.NopCloser(bytes.NewReader(make([]byte, 8*responsePrefix))), ContentLength: -1}
	first, err := b.readUnscanned(t.Context(), resp, 4*responsePrefix, config.Defaults(), l)
	if err != nil {
		t.Fatal(err)
	}
	old := weak.Make(&first[0])
	resp.Body = keepBody(first, resp.Body)
	body, err := b.readUnscanned(t.Context(), resp, 16*responsePrefix, config.Defaults(), l)
	if err != nil || len(body) != 8*responsePrefix {
		t.Fatalf("%d bytes, err %v", len(body), err)
	}
	runtime.GC()
	if old.Value() != nil {
		t.Fatal("the outgrown buffer is still referenced")
	}
	runtime.KeepAlive(resp)
}

// Media waits for the scan queue only when its metadata is stripped or a
// wording rule reads an image's text, and text under a generic type still waits before it is scanned.
func TestResponseMemoryMediaPolicyScanCharge(t *testing.T) {
	image := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 4*responsePrefix)...)
	gif := append([]byte("GIF89a\x01\x00\x01\x00\x00\x00\x00\x2c"), make([]byte, 4*responsePrefix)...)
	audio := append([]byte("ID3\x04\x00\x00\x00\x00\x00\x00\x2c"), make([]byte, 4*responsePrefix)...)
	text := bytes.Repeat([]byte("plain words "), responsePrefix/2)
	for _, tc := range []struct {
		name, contentType                     string
		body                                  []byte
		strip, wording, mediaOff, responseOff bool
		status                                int
	}{
		{name: "image kept as is", contentType: "image/png", body: image, status: http.StatusOK},
		{name: "image read by wording rules", contentType: "image/png", body: image, wording: true, status: http.StatusServiceUnavailable},
		{name: "image read with media policy off", contentType: "image/png", body: image, wording: true, mediaOff: true, status: http.StatusServiceUnavailable},
		{name: "wording rules on, response layer off", contentType: "image/png", body: image, wording: true, responseOff: true, status: http.StatusServiceUnavailable},
		{name: "wording rules on, response layer and media policy off", contentType: "image/png", body: image, wording: true, mediaOff: true, responseOff: true, status: http.StatusServiceUnavailable},
		{name: "image stripped", contentType: "image/png", body: image, strip: true, status: http.StatusServiceUnavailable},
		{name: "generic image stripped", contentType: "application/octet-stream", body: image, strip: true, status: http.StatusServiceUnavailable},
		{name: "image format never stripped", contentType: "image/gif", body: gif, strip: true, status: http.StatusOK},
		{name: "allowed generic audio", contentType: "application/octet-stream", body: audio, strip: true, status: http.StatusOK},
		{name: "refused image type", contentType: "image/x-icon", body: image, strip: true, status: http.StatusForbidden},
		{name: "generic text", contentType: "application/octet-stream", body: text, status: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := &responseQueue{busy: 1, readLimit: 4 << 20, scanUsed: 1, scanLimit: 1}
			old := processResponses.Swap(q)
			defer processResponses.Store(old)
			cfg := reverseTestConfig()
			cfg.PromptInjectionDetection.Enabled = &tc.wording
			if tc.responseOff {
				cfg.ResponseScanning.Enabled = false
			}
			cfg.MediaPolicy.Enabled = ptrBool(!tc.mediaOff)
			cfg.MediaPolicy.StripImageMetadata = &tc.strip
			stripAudio := false
			cfg.MediaPolicy.StripAudio = &stripAudio
			cfg.MediaPolicy.AllowedImageTypes = []string{"image/png", "image/gif"}
			cfg.FetchProxy.TimeoutSeconds = 1
			srv, _, closeRec := reverseReceiptParitySetup(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				_, _ = w.Write(tc.body)
			}))
			defer closeRec()
			resp := doGet(t, srv.Client(), srv.URL)
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode != tc.status {
				t.Fatalf("status %d, want %d, err %v", resp.StatusCode, tc.status, err)
			}
			if tc.status == http.StatusOK && !bytes.Equal(body, tc.body) {
				t.Fatalf("got %d bytes, want %d", len(body), len(tc.body))
			}
		})
	}
}

func TestResponseMemoryOpaqueMediaSkipsScanQueue(t *testing.T) {
	q := &responseQueue{busy: 1, readLimit: 4 << 20, scanUsed: 1, scanLimit: 1}
	old := processResponses.Swap(q)
	defer processResponses.Store(old)
	cfg := reverseTestConfig()
	allow := false
	cfg.MediaPolicy.StripAudio = &allow
	cfg.FetchProxy.TimeoutSeconds = 1
	cfg.FlightRecorder.RequireReceipts = true
	cfg.ResponseScanning.SizeExemptDomains = []string{"127.0.0.1"}
	srv, dir, closeRec := reverseReceiptParitySetup(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "audio/mpeg")
		_, _ = w.Write(make([]byte, 4*responsePrefix))
	}))
	resp := doGet(t, srv.Client(), srv.URL)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || len(body) != 4*responsePrefix {
		t.Fatalf("status %d, %d bytes, err %v", resp.StatusCode, len(body), err)
	}
	waitForReverseOutcomeReceipt(t, dir)
	closeRec()
}

func TestResponseMemoryGrowsOneBufferAtATime(t *testing.T) {
	const size = 4 << 20
	q := &responseQueue{readLimit: 64 << 20, scanLimit: 64 << 20}
	want := bytes.Repeat([]byte("a"), size)
	type result struct {
		body []byte
		err  error
	}
	done := make(chan result, 2)
	leases := []*responseLease{{queue: q}, {queue: q}}

	q.growing.Lock() // another response is copying
	for _, l := range leases {
		go func() {
			body, err := l.readAll(t.Context(), bytes.NewReader(want[responsePrefix:]), bytes.Clone(want[:responsePrefix]), -1, size+1)
			done <- result{body, err}
		}()
	}
	select {
	case <-done:
		q.growing.Unlock()
		t.Fatal("a buffer grew while another response was copying")
	case <-time.After(100 * time.Millisecond):
	}
	// The copy must not hold up other responses' accounting.
	other := &responseLease{queue: q}
	if err := other.wait(t.Context(), &q.reads, 1<<20); err != nil {
		t.Fatal(err)
	}
	other.release()
	q.growing.Unlock()

	for range leases {
		got := <-done
		if got.err != nil || !bytes.Equal(got.body, want) {
			t.Fatalf("read %d of %d bytes: %v", len(got.body), size, got.err)
		}
	}
	for _, l := range leases {
		l.release()
	}
	if q.readUsed != 0 || q.busy != 0 || q.largeBusy != 0 {
		t.Fatalf("leaked %d read bytes, %d busy, %d large", q.readUsed, q.busy, q.largeBusy)
	}
}

// A long passthrough download must not keep the charge for bytes already sent.
func TestResponseMemoryPassthroughReturnsSentCharge(t *testing.T) {
	const size = 4 << 20
	q, lease := newTestResponseQueue(6<<20, 0)
	l := lease()
	if err := l.wait(t.Context(), &q.reads, size); err != nil {
		t.Fatal(err)
	}
	start := bytes.Repeat([]byte("a"), size)
	during := int64(-1)
	rest := io.MultiReader(readerFunc(func([]byte) (int, error) { during = q.readUsed; return 0, io.EOF }), strings.NewReader("tail"))
	body := l.passthrough(start, rest)
	if _, err := io.CopyN(io.Discard, body, size/2); err != nil || l.held != size {
		t.Fatalf("held %d with half of it unsent: %v", l.held, err)
	}
	left, err := io.ReadAll(body)
	if err != nil || len(left) != size/2+len("tail") || !bytes.HasSuffix(left, []byte("tail")) {
		t.Fatalf("read %d more bytes: %v", len(left), err)
	}
	if during != 0 {
		t.Fatalf("%d bytes charged while the rest streams", during)
	}
	l.release()
	requireNoResponseCharges(t, q)

	// A kept buffer that a smaller second read split stays charged until both
	// parts are sent.
	kept := lease()
	if err := kept.wait(t.Context(), &q.reads, size); err != nil {
		t.Fatal(err)
	}
	during = -1
	resp := &http.Response{Body: keepBody(start, io.NopCloser(readerFunc(func([]byte) (int, error) { during = q.readUsed; return 0, io.EOF })))}
	first, err := kept.reuse(t.Context(), resp, resp.Body.(*keptBody), size/4)
	if err != nil || len(first) != size/4 {
		t.Fatalf("split read: %d bytes, %v", len(first), err)
	}
	body = kept.passthrough(first, resp.Body)
	if _, err := io.CopyN(io.Discard, body, size/2); err != nil || kept.held != size || kept.sent {
		t.Fatalf("held %d with half of the buffer unsent: %v", kept.held, err)
	}
	if left, err := io.ReadAll(body); err != nil || len(left) != size/2 || during != 0 || !kept.sent {
		t.Fatalf("read %d more bytes, %d charged after the buffer: %v", len(left), during, err)
	}
	kept.release()
	requireNoResponseCharges(t, q)

	// Without a memory limit nothing is charged.
	if got, err := io.ReadAll((&responseLease{}).passthrough([]byte("ab"), strings.NewReader("cd"))); err != nil || string(got) != "abcd" {
		t.Fatalf("%q %v", got, err)
	}
}

// The views of a structured response wait for scan memory, and its decoded
// strings are charged while the body arrives.
func TestResponseMemoryAdmitsStructuredViews(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var doc strings.Builder
		doc.WriteString(`["start"`)
		for i := range 100_000 {
			_, _ = fmt.Fprintf(&doc, `,"%x"`, i)
		}
		q, lease := newTestResponseQueue(64<<20, 1)
		b := &sizeExemptScanBudget{responses: q}
		other, l := lease(), lease()
		if err := other.wait(t.Context(), &q.scans, 1); err != nil {
			t.Fatal(err)
		}
		var held, retained int64
		rest := io.MultiReader(strings.NewReader(doc.String()), readerFunc(func([]byte) (int, error) {
			held, retained = l.held, b.inflightBytes.Load()
			return 0, io.EOF
		}), strings.NewReader("]"))
		type result struct {
			view    *structuredResponseInspection
			release sizeExemptScanRelease
			err     error
		}
		done := make(chan result, 1)
		go func() {
			_, view, release, err := b.readStructuredAdmitted(t.Context(), nil, rest, config.Defaults(), 1, l)
			done <- result{view, release, err}
		}()
		synctest.Wait()
		q.mu.Lock()
		scans := len(q.scans)
		q.mu.Unlock()
		if len(done) != 0 || scans != 1 {
			t.Fatal("the response did not wait for scan memory")
		}
		if held < retained {
			t.Errorf("charged %d bytes while retaining %d", held, retained)
		}
		waiting := b.inflightBytes.Load()
		other.release()
		got := <-done
		if got.err != nil || got.view == nil {
			t.Fatal("not admitted", got.err)
		}
		if built := b.inflightBytes.Load(); built <= waiting {
			t.Errorf("views built before admission: %d bytes then, %d after", waiting, built)
		}
		got.release()
		l.release()

		// A refusal while waiting to build them keeps nothing.
		if err := other.wait(t.Context(), &q.scans, 1); err != nil {
			t.Fatal(err)
		}
		refused := lease()
		refused.patience = time.Second
		_, view, release, err := b.readStructuredAdmitted(t.Context(), nil, strings.NewReader(`["a"]`+strings.Repeat(" ", 2*responsePrefix)), config.Defaults(), 1, refused)
		release()
		if view != nil || !errors.Is(err, errResponseMemory) || b.inflightBytes.Load() != 0 {
			t.Fatalf("refusal: %v, %d bytes kept", err, b.inflightBytes.Load())
		}
		for _, l := range []*responseLease{other, refused} {
			l.release()
		}
		requireNoResponseCharges(t, q)
	})
}

// The size-exempt reader copies the prefix first, so that copy is charged first.
func TestResponseMemorySizeExemptChargesPrefixCopy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const size = 2 << 20
		q, lease := newTestResponseQueue(16<<20, 1<<40)
		b := &sizeExemptScanBudget{responses: q}
		prefix := bytes.Repeat([]byte("a"), size)
		read := func(l *responseLease, rest io.Reader) ([]byte, sizeExemptScanRelease, *sizeExemptResponseReadError) {
			return b.readSizeExemptAdmitted(t.Context(), "downloads.vendor.example", prefix, rest, 0, 0, sizeRemedies{}, l)
		}
		l := lease()
		if err := l.wait(t.Context(), &q.reads, size); err != nil {
			t.Fatal(err)
		}
		during := int64(0)
		full, release, failure := read(l, readerFunc(func([]byte) (int, error) { during = l.held; return 0, io.EOF }))
		if failure != nil || len(full) != size || during < 3*size {
			t.Fatalf("read %d bytes with %d charged: %v", len(full), during, failure)
		}
		release()

		// With no room, it waits before copying anything.
		blocked := lease()
		if err := blocked.wait(t.Context(), &q.reads, size); err != nil {
			t.Fatal(err)
		}
		q.readLimit = q.readUsed
		blocked.patience = time.Second
		waiting := func() int {
			q.mu.Lock()
			defer q.mu.Unlock()
			return len(q.reads)
		}
		done := make(chan *sizeExemptResponseReadError, 1)
		go func() {
			_, release, failure := read(blocked, strings.NewReader("b"))
			release()
			done <- failure
		}()
		synctest.Wait()
		if n := waiting(); n != 1 || b.inflightBytes.Load() != 0 {
			t.Fatalf("copied before admission: %d waiting, %d bytes of quota held", n, b.inflightBytes.Load())
		}
		if failure := <-done; failure == nil || !errors.Is(failure.Err, errResponseMemory) || failure.Kind != sizeExemptReadFailureInflight {
			t.Fatalf("refusal = %+v", failure)
		}
		if n := b.inflightBytes.Load(); n != 0 {
			t.Fatalf("a refused read kept %d bytes of the instance quota", n)
		}
		l.release()
		blocked.release()
		requireNoResponseCharges(t, q)
	})
}

// A full instance quota refuses at once, even when memory is also short.
func TestResponseMemoryInstanceQuotaRefusesFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const size = 2 << 20
		q, lease := newTestResponseQueue(4*size, 1<<40)
		b := &sizeExemptScanBudget{responses: q}
		cfg := config.Defaults()
		b.inflightBytes.Store(sizeExemptScanInflightLimit(cfg.ResponseScanning.SizeExemptScanMaxInflightBytes))
		prefix := bytes.Repeat([]byte(" "), size)
		l, other := lease(), lease()
		for _, holder := range []*responseLease{l, other} {
			if err := holder.wait(t.Context(), &q.reads, size); err != nil {
				t.Fatal(err)
			}
		}
		q.readLimit = q.readUsed
		l.patience = time.Minute
		start := time.Now()

		_, _, failure := b.readSizeExemptAdmitted(t.Context(), "downloads.vendor.example", prefix, strings.NewReader("b"), 0, 0, sizeRemedies{}, l)
		if failure == nil || failure.Kind != sizeExemptReadFailureInflight || failure.Err != nil || !strings.Contains(failure.Reason, "size_exempt_scan_max_inflight_bytes") {
			t.Fatalf("size-exempt refusal = %+v", failure)
		}
		_, view, _, err := b.readStructuredAdmitted(t.Context(), prefix, strings.NewReader("{}"), cfg, size, l)
		if view != nil || err != nil {
			t.Fatalf("structured refusal: %v", err)
		}
		if waited := time.Since(start); waited != 0 {
			t.Fatalf("waited %s for memory first", waited)
		}
		l.release()
		other.release()
		requireNoResponseCharges(t, q)
	})
}
