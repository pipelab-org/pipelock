// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func requestLimitGet(t *testing.T, client *http.Client, target string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

// requestLimitConnect opens one HTTPS connection and reports a refused tunnel.
func requestLimitConnect(t *testing.T, client *http.Client, target string) error {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// `unlimited` lets every ordinary request through; the same traffic under a
// number stops at that number, on /fetch, the forward proxy and
// uninspected HTTPS tunnels.
func TestRequestLimitUnlimitedAndNumber(t *testing.T) {
	const attempts = 80
	for _, limit := range []config.RequestLimit{config.NoRequestLimit, config.DefaultRequestLimit} {
		for _, route := range []string{"fetch", "forward", "connect"} {
			t.Run(limit.String()+"/"+route, func(t *testing.T) {
				var arrived atomic.Int32
				origin := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					arrived.Add(1)
					w.Header().Set("Content-Type", "text/plain")
					_, _ = io.WriteString(w, "ready")
				}))
				defer origin.Close()
				addr, cleanup := setupForwardProxy(t, func(cfg *config.Config) { cfg.FetchProxy.Monitoring.MaxReqPerMinute = limit })
				defer cleanup()
				client, target := &http.Client{}, "http://"+addr+"/fetch?url="+url.QueryEscape(origin.URL+"/status")
				if route == "forward" {
					client.Transport = &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr})}
					target = origin.URL + "/status"
				}
				if route == "connect" {
					// Uninspected HTTPS counts connections, so open one each time.
					secure := httptest.NewTLSServer(origin.Config.Handler)
					defer secure.Close()
					transport, ok := secure.Client().Transport.(*http.Transport)
					if !ok {
						t.Fatal("unexpected client transport")
					}
					transport.Proxy, transport.DisableKeepAlives = http.ProxyURL(&url.URL{Scheme: "http", Host: addr}), true
					client.Transport, target = transport, secure.URL+"/status"
				}
				defer client.CloseIdleConnections()
				refused := 0
				for range attempts {
					if route == "connect" {
						if err := requestLimitConnect(t, client, target); err != nil {
							if !strings.Contains(err.Error(), http.StatusText(http.StatusTooManyRequests)) {
								t.Fatal(err)
							}
							refused++
						}
						continue
					}
					switch status, _, body := requestLimitGet(t, client, target); status {
					case http.StatusOK:
					case http.StatusTooManyRequests:
						refused++
					default:
						t.Fatalf("status %d: %s", status, body)
					}
				}
				want := attempts
				if limit.Limited() {
					want = int(limit)
				}
				if int(arrived.Load()) != want || refused != attempts-want {
					t.Fatalf("arrived=%d refused=%d, want %d and %d", arrived.Load(), refused, want, attempts-want)
				}
			})
		}
	}
}

// A redirect back to the same site that the request limit refuses must say so,
// not blame a different origin.
func TestRedirectRefusalNamesItsOwnCheck(t *testing.T) {
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "final")
	}))
	origin.Start()
	defer origin.Close()
	explain := true
	oneRequest := func(cfg *config.Config) {
		cfg.ExplainBlocks = &explain
		cfg.FetchProxy.Monitoring.MaxReqPerMinute = 1
	}
	addr, cleanup := setupForwardProxy(t, oneRequest)
	defer cleanup()
	forwardAddr, forwardCleanup := setupForwardProxy(t, oneRequest)
	defer forwardCleanup()
	want := scanner.HintForScanner(scanner.ScannerRateLimit)
	if want == "" {
		t.Fatal("the request limit has no hint")
	}

	_, header, body := requestLimitGet(t, &http.Client{}, "http://"+addr+"/fetch?url="+url.QueryEscape(origin.URL+"/start"))
	var got FetchResponse
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	if !got.Blocked || got.Hint != want || strings.Contains(body+header.Get("X-Pipelock-Hint"), "different origin") {
		t.Fatalf("fetch: blocked=%v hint=%q body=%s", got.Blocked, got.Hint, body)
	}

	// The forward proxy returns redirects to the client, so the refusal comes
	// back on the redirecting request itself.
	forwardOrigin := httptest.NewServer(origin.Config.Handler)
	defer forwardOrigin.Close()
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: forwardAddr})}}
	defer client.CloseIdleConnections()
	status, header, body := requestLimitGet(t, client, forwardOrigin.URL+"/start")
	if status != http.StatusForbidden || header.Get("X-Pipelock-Hint") != want || strings.Contains(body, "different origin") {
		t.Fatalf("forward: status=%d hint=%q body=%s", status, header.Get("X-Pipelock-Hint"), body)
	}
}

func TestRedirectBlockHint(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  *blockedRequestError
		want string
	}{
		{"known check", newRedirectBlockedRequest(scanner.ScannerRateLimit, "over the limit"), scanner.HintForScanner(scanner.ScannerRateLimit)},
		{"unknown check", newRedirectBlockedRequest("", "refused"), "The request was redirected, and the redirect target was refused."},
		{"not a redirect", newEnvelopeBlockedRequest(context.Canceled), ""},
	} {
		if got := redirectBlockHint(tc.err); got != tc.want {
			t.Errorf("%s: hint = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A WebSocket counts once, when it opens.
func TestRequestLimitWebSocketOpenings(t *testing.T) {
	for _, tc := range []struct {
		limit      config.RequestLimit
		wantOpened int
	}{{config.NoRequestLimit, 5}, {2, 2}} {
		t.Run(tc.limit.String(), func(t *testing.T) {
			backend, stop := wsEchoServer(t)
			defer stop()
			addr, cleanup := setupWSProxy(t, func(cfg *config.Config) { cfg.FetchProxy.Monitoring.MaxReqPerMinute = tc.limit })
			defer cleanup()
			opened := 0
			for range 5 {
				conn, err := dialWSConn(addr, backend)
				if err != nil {
					if !strings.Contains(err.Error(), "429") {
						t.Fatal(err)
					}
					continue
				}
				opened++
				_ = conn.Close()
			}
			if opened != tc.wantOpened {
				t.Fatalf("opened %d connections, want %d", opened, tc.wantOpened)
			}
		})
	}
}
