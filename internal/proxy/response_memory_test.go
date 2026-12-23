// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestResponseMemoryQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &responseQueue{limit: 10}
		var holder, first, second responseLease
		if err := holder.acquire(t.Context(), q, 20); err != nil {
			t.Fatal(err)
		}
		holder.resize(4)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a, b := make(chan error, 1), make(chan error, 1)
		go func() { a <- first.acquire(ctx, q, 8) }()
		synctest.Wait()
		go func() { b <- second.acquire(t.Context(), q, 5) }()
		synctest.Wait()
		if len(q.waiting) != 2 || q.used != 4 {
			t.Fatal("smaller waiter passed head")
		}
		cancel()
		if !errors.Is(<-a, errResponseMemory) {
			t.Fatal("missing refusal")
		}
		if err := <-b; err != nil {
			t.Fatal(err)
		}
		if q.used != 9 {
			t.Fatalf("used %d", q.used)
		}
		second.release()
		holder.release()
		if q.used != 0 {
			t.Fatal("leaked charge")
		}
	})
}

func TestResponseMemoryRead(t *testing.T) {
	const large = responsePrefix + 100
	for _, tc := range []struct {
		name           string
		size, declared int
		fail           bool
	}{
		{"small", responsePrefix, -1, false}, {"known", large, large, false}, {"chunked", large, -1, false}, {"short", large, large + 1, true}, {"overrun", large, large - 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := &responseQueue{limit: 1}
			old := processResponses.Swap(q)
			defer processResponses.Store(old)
			b := sizeExemptScanBudget{responses: q}
			var l responseLease
			defer l.release()
			data := bytes.Repeat([]byte("a"), tc.size)
			resp := &http.Response{Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(tc.declared)}
			if tc.declared < 0 {
				resp.TransferEncoding = []string{"chunked"}
			}
			body, err := b.readResponse(t.Context(), resp, large+10, config.Defaults(), &l)
			if (err != nil) != tc.fail || !tc.fail && !bytes.Equal(body, data) {
				t.Fatalf("len %d error %v", len(body), err)
			}
			if (q.used > 0) != (tc.size > responsePrefix) {
				t.Fatalf("charge %d", q.used)
			}
		})
	}
}

type interruptedDelivery struct {
	*httptest.ResponseRecorder
	interrupt func()
}

func (w *interruptedDelivery) Write(_ []byte) (int, error) {
	w.interrupt()
	return 0, io.ErrClosedPipe
}

func TestResponseMemoryDelivery(t *testing.T) {
	for _, mode := range []string{"disconnect", "panic"} {
		t.Run(mode, func(t *testing.T) {
			q := &responseQueue{}
			old := processResponses.Swap(q)
			defer processResponses.Store(old)
			const length = responsePrefix + 10
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write(bytes.Repeat([]byte("x"), length))
			}))
			defer origin.Close()
			h := setupFetchProxyWithReceipts(t, newReceiptProxyHelper(t), nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/fetch?url="+origin.URL, nil)
			var held int64
			w := &interruptedDelivery{ResponseRecorder: httptest.NewRecorder(), interrupt: func() {
				held = q.used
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
			if held != length || q.used != 0 {
				t.Fatalf("charge during delivery %d, after %d", held, q.used)
			}
		})
	}
}

func TestResponseMemoryRefusal(t *testing.T) {
	for _, surface := range []string{"fetch", "forward", "intercept", "reverse"} {
		t.Run(surface, func(t *testing.T) {
			q := &responseQueue{used: 1, limit: 1}
			old := processResponses.Swap(q)
			defer processResponses.Store(old)
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write(bytes.Repeat([]byte("a"), responsePrefix+1))
			})
			configure := func(cfg *config.Config) {
				cfg.FetchProxy.TimeoutSeconds = 1
				cfg.FlightRecorder.RequireReceipts = true
				cfg.ForwardProxy.Enabled = true
			}
			var resp *http.Response
			var check func()
			switch surface {
			case "reverse":
				cfg := reverseTestConfig()
				configure(cfg)
				srv, dir, closeRec := reverseReceiptParitySetup(t, cfg, handler)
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
					findReceiptByLayer(t, extractReceiptsFromDir(t, dir), responseMemoryLayer)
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
				if surface == "fetch" {
					target = "/fetch?url=" + target
				}
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				resp = w.Result()
				check = func() { rph.requireReceipt(t, responseMemoryLayer) }
			}
			defer func() { _ = resp.Body.Close() }()
			data, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get(blockreason.HeaderRetry) != string(blockreason.RetryTransient) {
				t.Fatalf("status %d headers %v body %.120s error %v", resp.StatusCode, resp.Header, data, err)
			}
			check()
			if q.used != 1 || len(q.waiting) != 0 {
				t.Fatal("refusal leaked a charge or waiter")
			}
		})
	}
}

func TestResponseMemoryShutdownAndReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stop := make(chan struct{})
		q := &responseQueue{limit: responsePrefix, stop: stop}
		b := sizeExemptScanBudget{responses: q}
		const length = responsePrefix + 1
		data := bytes.Repeat([]byte("x"), length)
		read := func(l *responseLease, n int, limit int64) error {
			resp := &http.Response{Body: io.NopCloser(bytes.NewReader(data[:n])), ContentLength: int64(n)}
			_, err := b.readResponse(t.Context(), resp, limit, config.Defaults(), l)
			return err
		}
		var holder, waiter, small responseLease
		if err := read(&holder, length, length); err != nil {
			t.Fatal(err)
		}
		// A new cap applies to later reads only. The first scan remains charged.
		result := make(chan error, 1)
		go func() { result <- read(&waiter, length, 2*length) }()
		synctest.Wait()
		if len(q.waiting) != 1 || q.used != length*responseScanCost {
			t.Fatal("outstanding scan lost on cap change")
		}
		if err := read(&small, 128, length); err != nil || small.queue != nil {
			t.Fatal("small read queued")
		}
		holder.resize(length)
		if q.used != length {
			t.Fatal("slow delivery retained scan charge")
		}
		close(stop)
		synctest.Wait()
		if len(result) == 0 {
			t.Fatal("waiter still queued before timeout")
		}
		if !errors.Is(<-result, errResponseMemory) {
			t.Fatal("shutdown did not wake waiter")
		}
		holder.release()
		if q.used != 0 || len(q.waiting) != 0 {
			t.Fatal("leak after shutdown")
		}
	})
}
