// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

const pageLoadAssets = 600

type pageLoadResult struct {
	connects int32
	arrivals int32
	refused  int32
	failed   int32
}

// runPageLoad fetches one document and its same-origin assets the way a
// browser does: one multiplexed HTTP/2 connection, or six HTTP/1.1 ones.
func runPageLoad(t *testing.T, inspect, h2 bool, limit int, mode string) pageLoadResult {
	t.Helper()
	var out pageLoadResult
	backend, upstreamCA := newIPv4TLSServerForHost(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&out.arrivals, 1)
		switch {
		case strings.HasSuffix(r.URL.Path, ".css"):
			w.Header().Set("Content-Type", "text/css")
			_, _ = io.WriteString(w, "body{margin:0}")
		case strings.HasSuffix(r.URL.Path, ".js"):
			w.Header().Set("Content-Type", "text/javascript")
			_, _ = io.WriteString(w, "var ready=true;")
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html><body>shop</body></html>")
		}
	}), "localhost")
	defer backend.Close()
	backendPool := x509.NewCertPool()
	backendPool.AddCert(upstreamCA)
	proxyAddr, roots, cleanup := setupForwardProxyWithTLSLoggerWrapped(t, nil, func(cfg *config.Config) {
		enforce := mode != config.ModeAudit
		cfg.Enforce = &enforce
		cfg.Mode = mode
		if mode == config.ModeStrict {
			cfg.APIAllowlist = []string{"localhost"}
		}
		cfg.TLSInterception.Enabled = inspect
		cfg.ForwardProxy.MaxTunnelSeconds = 60
		cfg.ForwardProxy.IdleTimeoutSeconds = 30
		cfg.FetchProxy.Monitoring.MaxReqPerMinute = limit
	}, backendPool, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				atomic.AddInt32(&out.connects, 1)
			}
			next.ServeHTTP(w, r)
		})
	})
	defer cleanup()
	if !inspect {
		roots = backendPool
	}
	transport := &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr}),
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: h2,
		MaxConnsPerHost:   6, MaxIdleConnsPerHost: 6,
	}
	if !h2 {
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	_, port, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) {
		req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://localhost:"+port+path, nil)
		if reqErr != nil {
			t.Error(reqErr)
			return
		}
		resp, doErr := client.Do(req)
		if doErr != nil {
			atomic.AddInt32(&out.failed, 1)
			return
		}
		_, copyErr := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if copyErr != nil {
			atomic.AddInt32(&out.failed, 1)
			return
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			atomic.AddInt32(&out.refused, 1)
		} else if resp.StatusCode != http.StatusOK {
			atomic.AddInt32(&out.failed, 1)
		}
	}
	get("/")
	work := make(chan string)
	var wg sync.WaitGroup
	for range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range work {
				get(path)
			}
		}()
	}
	for i := range pageLoadAssets {
		ext := []string{"css", "js"}[i%2]
		work <- fmt.Sprintf("/assets/item-%d.%s", i, ext)
	}
	close(work)
	wg.Wait()
	return out
}

// TestInspectedPageLoad: with HTTPS inspection on, one page's files must load
// as they do without inspection, except in strict mode.
func TestInspectedPageLoad(t *testing.T) {
	const limit, total = 60, pageLoadAssets + 1
	for _, mode := range []string{config.ModeBalanced, config.ModeStrict, config.ModeAudit} {
		for _, inspect := range []bool{false, true} {
			for _, h2 := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/inspect_%t/h2_%t", mode, inspect, h2), func(t *testing.T) {
					t.Parallel()
					got := runPageLoad(t, inspect, h2, limit, mode)
					t.Logf("connects=%d reached_site=%d refused=%d failed=%d", got.connects, got.arrivals, got.refused, got.failed)
					wantRefused := int32(0)
					if inspect && mode == config.ModeStrict {
						wantRefused = total - limit
					}
					if got.refused != wantRefused || got.arrivals != total-wantRefused || got.failed != 0 {
						t.Fatalf("refused=%d arrivals=%d failed=%d, want refused=%d", got.refused, got.arrivals, got.failed, wantRefused)
					}
				})
			}
		}
	}
}

// inspectedLimitProxy is a TLS-inspecting proxy in front of one site, with a
// client per tunnel so a test controls which tunnel a request uses.
type inspectedLimitProxy struct {
	t        *testing.T
	p        *Proxy
	addr     string
	roots    *x509.CertPool
	port     string
	arrivals atomic.Int32
	lastReq  atomic.Pointer[http.Request]
}

func newInspectedLimitProxy(t *testing.T, limit int, mod func(*config.Config)) *inspectedLimitProxy {
	t.Helper()
	e := &inspectedLimitProxy{t: t}
	backend, upstreamCA := newIPv4TLSServerForHost(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.arrivals.Add(1)
		e.lastReq.Store(r.Clone(context.WithoutCancel(r.Context())))
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	}), "localhost")
	t.Cleanup(backend.Close)
	backendPool := x509.NewCertPool()
	backendPool.AddCert(upstreamCA)
	addr, roots, cleanup := setupForwardProxyWithTLSLoggerInstance(t, nil, func(cfg *config.Config) {
		enforce := true
		cfg.Enforce = &enforce
		cfg.APIAllowlist = []string{"localhost"} // strict refuses unlisted hosts
		cfg.ForwardProxy.MaxTunnelSeconds = 60
		cfg.ForwardProxy.IdleTimeoutSeconds = 30
		cfg.FetchProxy.Monitoring.MaxReqPerMinute = limit
		if mod != nil {
			mod(cfg)
		}
	}, backendPool, nil, func(p *Proxy) { e.p = p })
	t.Cleanup(cleanup)
	e.addr, e.roots = addr, roots
	_, port, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	e.port = port
	return e
}

type tunnelClient struct {
	e      *inspectedLimitProxy
	client *http.Client
}

// tunnel returns a client that keeps one tunnel open. It dials on first use.
func (e *inspectedLimitProxy) tunnel(proto int) *tunnelClient {
	transport := &http.Transport{
		Proxy:                 http.ProxyURL(&url.URL{Scheme: "http", Host: e.addr}),
		TLSClientConfig:       &tls.Config{RootCAs: e.roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     proto == 2,
		MaxConnsPerHost:       1,
		ExpectContinueTimeout: time.Second,
	}
	if proto == 1 {
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	e.t.Cleanup(transport.CloseIdleConnections)
	return &tunnelClient{e: e, client: &http.Client{Transport: transport, Timeout: 30 * time.Second}}
}

// tunnelReply is what a test needs from a response already read and closed.
type tunnelReply struct {
	status int
	reason string
}

func (c *tunnelClient) send(method, path string, body io.Reader, header ...string) (tunnelReply, error) {
	c.e.t.Helper()
	req, err := http.NewRequestWithContext(c.e.t.Context(), method, "https://localhost:"+c.e.port+path, body)
	if err != nil {
		c.e.t.Fatal(err)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return tunnelReply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return tunnelReply{}, err
	}
	return tunnelReply{status: resp.StatusCode, reason: resp.Header.Get("X-Pipelock-Block-Reason")}, nil
}

func (c *tunnelClient) want(status int, method, path string, body io.Reader, header ...string) {
	c.e.t.Helper()
	got, err := c.send(method, path, body, header...)
	if err != nil {
		c.e.t.Fatalf("%s %s: %v", method, path, err)
	}
	if got.status != status {
		c.e.t.Fatalf("%s %s: status %d (%s), want %d", method, path, got.status, got.reason, status)
	}
	if status == http.StatusTooManyRequests && got.reason != "rate_limit" {
		c.e.t.Fatalf("%s %s: 429 reason %q, want rate_limit", method, path, got.reason)
	}
}

// allowedDownloads returns how many of n downloads the limit let through.
func (c *tunnelClient) allowedDownloads(n int) int {
	c.e.t.Helper()
	allowed := 0
	for i := range n {
		got, err := c.send(http.MethodGet, fmt.Sprintf("/asset%d.css", i), nil)
		if err != nil {
			c.e.t.Fatal(err)
		}
		if got.status == http.StatusOK {
			allowed++
		}
	}
	return allowed
}

// TestInspectedSendsStillCount: downloads neither use up the limit nor hide a
// send from it, and a full window of sends does not break later downloads.
func TestInspectedSendsStillCount(t *testing.T) {
	const limit = 5
	for _, proto := range []int{1, 2} {
		t.Run(fmt.Sprintf("http%d", proto), func(t *testing.T) {
			t.Parallel()
			e := newInspectedLimitProxy(t, limit, nil)
			c := e.tunnel(proto)
			if got := c.allowedDownloads(3 * limit); got != 3*limit {
				t.Fatalf("downloads allowed = %d, want %d", got, 3*limit)
			}
			// The first send claims the CONNECT's slot, so exactly limit sends pass.
			c.want(http.StatusOK, http.MethodPost, "/send", strings.NewReader("a=1"))
			c.want(http.StatusOK, http.MethodPut, "/send", strings.NewReader("a=1"))
			c.want(http.StatusOK, http.MethodDelete, "/send", nil)
			c.want(http.StatusOK, http.MethodGet, "/send", strings.NewReader("a=1"))
			c.want(http.StatusOK, http.MethodPost, "/send", nil)
			before := e.arrivals.Load()
			c.want(http.StatusTooManyRequests, http.MethodPost, "/send", strings.NewReader("a=1"))
			// A new connection to the site is refused while the window is full.
			if got, err := e.tunnel(proto).send(http.MethodGet, "/new.css", nil); err == nil || !strings.Contains(err.Error(), "Too Many Requests") {
				t.Fatalf("CONNECT with a full window: reply=%v err=%v, want 429", got, err)
			}
			// An uncounted download is still scanned in full.
			c.want(http.StatusForbidden, http.MethodGet, "/a.css?k=AKIA"+"IOSFODNN7"+"EXAMPLE", nil)
			if got := e.arrivals.Load(); got != before {
				t.Fatalf("refused requests reached the site: arrivals %d, want %d", got, before)
			}
			c.want(http.StatusOK, http.MethodGet, "/after.css", nil)
		})
	}
}

// slowBody yields its data only after a delay, so the server admits the request
// headers before it can know whether a body follows.
type slowBody struct {
	delay time.Duration
	data  io.Reader
	once  sync.Once
}

func (b *slowBody) Read(p []byte) (int, error) {
	b.once.Do(func() {
		timer := time.NewTimer(b.delay)
		defer timer.Stop()
		<-timer.C
	})
	return b.data.Read(p)
}

// TestInspectedGetCarryingDataCounts: a GET is a download only when the proxy
// knows it carries no body and names no other method.
func TestInspectedGetCarryingDataCounts(t *testing.T) {
	unknownLength := func(s string) func() io.Reader {
		return func() io.Reader { return struct{ io.Reader }{strings.NewReader(s)} }
	}
	for _, tc := range []struct {
		name   string
		protos []int
		body   func() io.Reader
		header []string
		counts bool
	}{
		{"unknown length with a body", []int{1, 2}, unknownLength("data"), nil, true},
		{"expect continue with a body", []int{1, 2}, func() io.Reader { return strings.NewReader("data") }, []string{"Expect", "100-continue"}, true},
		{"body found after the wait", []int{1, 2}, func() io.Reader {
			return &slowBody{delay: unknownLengthBodyWait + 300*time.Millisecond, data: strings.NewReader("data")}
		}, nil, true},
		{"empty HTTP/2 body", []int{2}, func() io.Reader { return struct{ io.Reader }{strings.NewReader("")} }, nil, false},
		{"method override", []int{1, 2}, nil, []string{"X-HTTP-Method-Override", "DELETE"}, true},
		{"image hint", []int{1, 2}, nil, []string{"Sec-Fetch-Dest", "image"}, false},
	} {
		for _, proto := range tc.protos {
			t.Run(fmt.Sprintf("%s/http%d", tc.name, proto), func(t *testing.T) {
				t.Parallel()
				e := newInspectedLimitProxy(t, 1, nil)
				c := e.tunnel(proto)
				var body io.Reader
				if tc.body != nil {
					body = tc.body()
				}
				c.want(http.StatusOK, http.MethodGet, "/first", body, tc.header...)
				// The limit is one: a counted GET leaves nothing for this send.
				want := http.StatusOK
				if tc.counts {
					want = http.StatusTooManyRequests
				}
				c.want(want, http.MethodPost, "/second", nil)
			})
		}
	}
}

// TestInspectedUpgradeCannotSwitchProtocols: the handshake headers never reach
// the site, so an uncounted GET cannot become an unmetered two-way stream.
func TestInspectedUpgradeCannotSwitchProtocols(t *testing.T) {
	e := newInspectedLimitProxy(t, 5, nil)
	c := e.tunnel(1)
	for _, header := range [][]string{
		{"Connection", "Upgrade"},
		{"Connection", "Upgrade", "Upgrade", "websocket"},
	} {
		c.want(http.StatusOK, http.MethodGet, "/socket", nil, header...)
		got := e.lastReq.Load().Header
		if len(got.Values("Upgrade")) != 0 || len(got.Values("Connection")) != 0 {
			t.Fatalf("site received %v after %v", got, header)
		}
	}
}

func modeFromYAML(t *testing.T, line string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(path, []byte("version: 1\napi_allowlist: [localhost]\n"+line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load %q: %v", line, err)
	}
	return cfg.Mode
}

// TestInspectedLimitReload: an open tunnel keeps the counting it started with,
// and a new tunnel gets the reloaded mode. Modes come from real config files so
// an omitted, blank or null mode is covered as well as an explicit one.
func TestInspectedLimitReload(t *testing.T) {
	const limit, tries = 3, 8
	const strict, balanced, omitted = "mode: strict", "mode: balanced", "# no mode"
	allowed := map[string]int{strict: limit, balanced: tries, omitted: tries, "mode:": tries, "mode: null": tries}
	for _, tc := range []struct{ before, after string }{
		{balanced, strict},
		{strict, balanced},
		{omitted, strict},
		{strict, omitted},
		{"mode:", "mode: null"},
		{balanced, balanced},
		{strict, strict},
	} {
		t.Run(tc.before+" to "+tc.after, func(t *testing.T) {
			t.Parallel()
			first, second := modeFromYAML(t, tc.before), modeFromYAML(t, tc.after)
			e := newInspectedLimitProxy(t, limit, func(cfg *config.Config) { cfg.Mode = first })
			old := e.tunnel(2)
			old.want(http.StatusOK, http.MethodGet, "/", nil)
			next := e.p.CurrentConfig().Clone()
			next.Mode = second
			next.Logging.IncludeAllowed = !next.Logging.IncludeAllowed // an unrelated edit in every case
			if !e.p.Reload(next, scanner.MustNew(next)) {
				t.Fatal("reload refused")
			}
			// The first request already used the CONNECT's slot.
			wantOld := allowed[tc.before]
			if tc.before == strict {
				wantOld = limit - 1
			}
			if got := old.allowedDownloads(tries); got != wantOld {
				t.Errorf("open tunnel allowed %d of %d downloads, want %d", got, tries, wantOld)
			}
			if got := e.tunnel(2).allowedDownloads(tries); got != allowed[tc.after] {
				t.Errorf("new tunnel allowed %d of %d downloads, want %d", got, tries, allowed[tc.after])
			}
		})
	}
}

// TestInspectedDownloadRefusals: skipping the limit skips nothing else. A
// refused destination still feeds adaptive scoring and the kill switch still
// stops every download.
func TestInspectedDownloadRefusals(t *testing.T) {
	const host, targetURL = "api.vendor.example", "https://api.vendor.example/page.css"
	serve := func(t *testing.T, mod func(*config.Config), kill bool) (*httptest.ResponseRecorder, *interceptMockRecorder, int) {
		t.Helper()
		_, _, cfg, _, logger, m := testInterceptSetup(t)
		enforce := true
		cfg.Enforce = &enforce
		cfg.AdaptiveEnforcement.Enabled = true
		cfg.KillSwitch.Enabled = kill
		mod(cfg)
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		rec, calls := &interceptMockRecorder{}, 0
		rt := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("ordinary page")), Request: r}, nil
		})
		h := newInterceptHandler(&InterceptContext{TargetHost: host, TargetPort: "443", Config: cfg, Scanner: sc, Logger: logger, Metrics: m, Recorder: rec, KillSwitch: killswitch.New(cfg), ClientIP: "192.0.2.10"}, rt)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, targetURL, nil))
		return w, rec, calls
	}
	t.Run("control", func(t *testing.T) {
		if w, rec, calls := serve(t, func(*config.Config) {}, false); w.Code != http.StatusOK || calls != 1 || len(rec.signals) != 0 {
			t.Fatalf("status=%d calls=%d signals=%v", w.Code, calls, rec.signals)
		}
	})
	t.Run("blocked destination raises the score", func(t *testing.T) {
		w, rec, calls := serve(t, func(cfg *config.Config) { cfg.FetchProxy.Monitoring.Blocklist = []string{host} }, false)
		if w.Code != http.StatusForbidden || calls != 0 || !slices.Contains(rec.signals, session.SignalBlock) {
			t.Fatalf("status=%d calls=%d signals=%v, want 403, 0 and a block signal", w.Code, calls, rec.signals)
		}
	})
	t.Run("kill switch", func(t *testing.T) {
		w, _, calls := serve(t, func(*config.Config) {}, true)
		if w.Code == http.StatusOK || calls != 0 || w.Header().Get("X-Pipelock-Block-Reason") != "kill_switch_active" {
			t.Fatalf("status=%d calls=%d reason=%q", w.Code, calls, w.Header().Get("X-Pipelock-Block-Reason"))
		}
	})
}

// TestInspectedDownloadCapsAdaptiveCleanCredit verifies that rate-exempt
// tunnel downloads cannot earn adaptive clean-request credit past the
// per-base-domain max_requests_per_minute ceiling, while staying within that
// ceiling still grants recovery and leaves request-rate slots untouched.
func TestInspectedDownloadCapsAdaptiveCleanCredit(t *testing.T) {
	const limit = 2
	for _, mode := range []string{config.ModeBalanced, config.ModeAudit} {
		t.Run(mode, func(t *testing.T) {
			_, _, cfg, _, logger, m := testInterceptSetup(t)
			enforce := mode != config.ModeAudit
			cfg.Enforce = &enforce
			cfg.Mode = mode
			cfg.FetchProxy.Monitoring.MaxReqPerMinute = limit
			cfg.AdaptiveEnforcement.Enabled = true
			cfg.AdaptiveEnforcement.DecayPerCleanRequest = 1
			cfg.AdaptiveEnforcement.CleanRequestsToDeescalate = 1
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)

			var cleanCredits int
			rec := &countingCleanRecorder{onClean: func() { cleanCredits++ }}
			rt := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"text/plain"}},
					Body:       io.NopCloser(strings.NewReader("ordinary page")),
					Request:    r,
				}, nil
			})
			send := func(host, method string, body io.Reader) int {
				t.Helper()
				h := newInterceptHandler(&InterceptContext{
					TargetHost: host, TargetPort: "443",
					Config: cfg, Scanner: sc, Logger: logger, Metrics: m,
					Recorder: rec, KillSwitch: killswitch.New(cfg), ClientIP: "192.0.2.10",
				}, rt)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), method, "https://"+host+"/app.js", body))
				return w.Code
			}

			// Rotate subdomains of the same base domain; all share one cap.
			hosts := []string{"a.vendor.example", "b.vendor.example", "c.vendor.example", "d.vendor.example", "e.vendor.example"}
			for _, host := range hosts {
				if code := send(host, http.MethodGet, nil); code != http.StatusOK {
					t.Fatalf("download to %s status=%d, want 200", host, code)
				}
			}
			if cleanCredits != limit {
				t.Fatalf("rate-exempt downloads earned %d clean credits, want cap %d", cleanCredits, limit)
			}

			// Counted POST requests are unaffected by the download credit cap
			// and still consume normal request-rate slots.
			if code := send("a.vendor.example", http.MethodPost, strings.NewReader("payload")); code != http.StatusOK {
				t.Fatalf("counted POST status=%d, want 200", code)
			}
			if cleanCredits != limit+1 {
				t.Fatalf("counted POST did not earn clean credit: got %d, want %d", cleanCredits, limit+1)
			}
		})
	}
}

type countingCleanRecorder struct {
	interceptMockRecorder
	onClean func()
}

func (r *countingCleanRecorder) RecordClean(decay float64) {
	r.interceptMockRecorder.RecordClean(decay)
	if r.onClean != nil {
		r.onClean()
	}
}

// TestInspectedDownloadRescan: a URL allowed on the issuer rescan is still one
// request. It uses no slot as a download and exactly one in strict mode.
func TestInspectedDownloadRescan(t *testing.T) {
	first, second := joinedCardHalves()
	query := "wo=" + first + "&site=" + second
	issued := joinedDetailURL(delegationSourceHost, query)
	page := "https://" + delegationSourceHost + "/records/list"
	for _, tc := range []struct {
		mode  string
		limit int
		want  []int // the issued link, visited repeatedly after the page
	}{
		{config.ModeBalanced, 1, []int{http.StatusOK, http.StatusOK, http.StatusOK}},
		{config.ModeStrict, 3, []int{http.StatusOK, http.StatusOK, http.StatusTooManyRequests}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			e := newSameOriginEnv(t, func(cfg *config.Config) {
				cfg.Mode = tc.mode
				cfg.APIAllowlist = []string{delegationSourceHost}
				cfg.FetchProxy.Monitoring.MaxReqPerMinute = tc.limit
			})
			e.servePage(joinedDetailPath + "?" + query)
			send := e.openTunnel()
			if got := send(issued); got != http.StatusForbidden {
				t.Fatalf("premise: unissued link status = %d, want 403", got)
			}
			if got := send(page); got != http.StatusOK {
				t.Fatalf("page status = %d", got)
			}
			for i, want := range tc.want {
				if got := send(issued); got != want {
					t.Fatalf("issued link visit %d status = %d, want %d", i, got, want)
				}
			}
		})
	}
}

// TestInspectedDownloadRecordsNoRateCheck: nothing may say the limit was
// checked and passed for a request that skipped it.
func TestInspectedDownloadRecordsNoRateCheck(t *testing.T) {
	e := newInspectedLimitProxy(t, 2, nil)
	rph := newReceiptProxyHelperWithMetrics(t, e.p.metrics)
	e.p.receiptEmitterPtr.Store(rph.emitter)
	c := e.tunnel(2)
	sample := func(check, transport, outcome string, want float64) {
		t.Helper()
		assertMetricSampleValue(t, e.p.metrics, `pipelock_url_check_decisions_total{check="`+check+`",outcome="`+outcome+`",part="url",transport="`+transport+`"}`, want)
	}
	c.want(http.StatusOK, http.MethodGet, "/a.css", nil)
	sample("ratelimit", TransportConnect, "allowed", 1)
	sample("ratelimit", "intercept", "not_evaluated", 1)
	sample("ratelimit", "intercept", "allowed", 0)
	sample("databudget", "intercept", "allowed", 1)
	c.want(http.StatusOK, http.MethodPost, "/send", nil)
	sample("ratelimit", "intercept", "not_evaluated", 1)
	sample("ratelimit", "intercept", "allowed", 1)

	c.client.CloseIdleConnections()
	downloads := 0
	for _, r := range rph.findReceipts(t) {
		if r.ActionRecord.Method != http.MethodGet {
			continue
		}
		downloads++
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if text := strings.ToLower(string(raw)); strings.Contains(text, "ratelimit") || strings.Contains(text, "rate_limit") || strings.Contains(text, "rate limit") {
			t.Errorf("download receipt mentions the limit: %s", raw)
		}
	}
	if downloads == 0 {
		t.Fatal("no receipt for the download")
	}
}

func TestIsTunnelDownload(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*http.Request)
		want bool
	}{
		{"get", func(*http.Request) {}, true},
		{"head", func(r *http.Request) { r.Method = http.MethodHead }, true},
		{"options", func(r *http.Request) { r.Method = http.MethodOptions }, false},
		{"bodyless post", func(r *http.Request) { r.Method = http.MethodPost }, false},
		{"lowercase get is another method", func(r *http.Request) { r.Method = "get" }, false},
		{"sized body", func(r *http.Request) { r.ContentLength = 1 }, false},
		{"chunked body", func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, false},
		{"unknown length body", func(r *http.Request) {
			r.ContentLength, r.Body = -1, io.NopCloser(strings.NewReader("x"))
		}, false},
		{"trailers", func(r *http.Request) { r.Trailer = http.Header{"X-Data": nil} }, false},
		{"extended connect", func(r *http.Request) { r.Method = http.MethodConnect }, false},
		{"override", func(r *http.Request) { r.Header.Set("X-HTTP-Method-Override", "DELETE") }, false},
		{"short override", func(r *http.Request) { r.Header.Set("X-Method-Override", "DELETE") }, false},
		{"microsoft override", func(r *http.Request) { r.Header.Set("X-HTTP-Method", "DELETE") }, false},
		{"empty override", func(r *http.Request) { r.Header.Set("X-HTTP-Method-Override", "") }, false},
		{"upgrade named only in connection", func(r *http.Request) { r.Header.Set("Connection", "Upgrade") }, true},
		{"upgrade", func(r *http.Request) { r.Header.Set("Upgrade", "websocket") }, false},
		{"empty upgrade", func(r *http.Request) { r.Header.Set("Upgrade", "") }, false},
		{"image hint on post", func(r *http.Request) {
			r.Method = http.MethodPost
			r.Header.Set("Sec-Fetch-Dest", "image")
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.vendor.example/a", nil)
			if err != nil {
				t.Fatal(err)
			}
			tc.mod(r)
			if got := isTunnelDownload(r); got != tc.want {
				t.Fatalf("got %t want %t", got, tc.want)
			}
		})
	}
}
