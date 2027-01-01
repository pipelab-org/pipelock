// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestHeaderForwardedCoreFloor(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		for _, ignored := range []bool{false, true} {
			for _, name := range []string{"User-Agent", "Accept", "Content-Type", "X-Custom"} {
				t.Run(mode+"/"+name+"/ignored="+strconv.FormatBool(ignored), func(t *testing.T) {
					cfg := testScannerConfig()
					cfg.RequestBodyScanning.HeaderMode = mode
					if ignored {
						cfg.RequestBodyScanning.IgnoreHeaders = append(cfg.RequestBodyScanning.IgnoreHeaders, name)
					}
					sc := scanner.MustNew(cfg)
					defer sc.Close()
					h := http.Header{}
					h.Set(name, fakeAPIKey())
					got := scanRequestHeaders(context.Background(), h, cfg, sc)
					if got == nil || got.Clean || got.Action != config.ActionBlock {
						t.Fatalf("missing core block: %+v", got)
					}
				})
			}
		}
	}
}

func TestHeaderForwardedNonCoreSelection(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		t.Run(mode, func(t *testing.T) {
			cfg := testScannerConfig()
			cfg.RequestBodyScanning.HeaderMode = mode
			cfg.RequestBodyScanning.IgnoreHeaders = append(cfg.RequestBodyScanning.IgnoreHeaders, "X-Custom")
			sc := scanner.MustNew(cfg)
			defer sc.Close()
			h := http.Header{"X-Custom": {fakeNonCoreAPIKey()}}
			if got := scanRequestHeaders(context.Background(), h, cfg, sc); got != nil {
				t.Fatalf("unselected non-core value: %+v", got)
			}
			h = http.Header{"Authorization": {fakeNonCoreAPIKey()}}
			if got := scanRequestHeaders(context.Background(), h, cfg, sc); got == nil || got.Clean {
				t.Fatal("selected non-core value must be scanned")
			}
		})
	}
}

func TestHeaderForwardedConnectionNomination(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		cfg := testScannerConfig()
		cfg.RequestBodyScanning.HeaderMode = mode
		sc := scanner.MustNew(cfg)
		h := http.Header{"Connection": {"keep-alive, x-hop"}, "X-Hop": {fakeAPIKey()}}
		if got := scanRequestHeaders(context.Background(), h, cfg, sc); got != nil {
			t.Fatalf("%s stripped header: %+v", mode, got)
		}
		sc.Close()
	}
}

func realisticRequestHeaders(userAgent string) http.Header {
	return http.Header{
		"User-Agent":                {userAgent},
		"Accept":                    {"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
		"Content-Type":              {"multipart/form-data; boundary=----FormBoundarySimpleExample; charset=utf-8"},
		"Referer":                   {"https://api.vendor.example/docs?view=overview"},
		"Origin":                    {"https://api.vendor.example"},
		"If-None-Match":             {`W/"build-20261210-release-42"`},
		"Cache-Control":             {"no-cache, max-age=0"},
		"Accept-Language":           {"en-US,en;q=0.9"},
		"Accept-Encoding":           {"gzip, deflate, br"},
		"Connection":                {"keep-alive"},
		"Sec-Fetch-Dest":            {"document"},
		"Sec-Fetch-Mode":            {"navigate"},
		"Sec-Fetch-Site":            {"same-origin"},
		"Sec-Fetch-User":            {"?1"},
		"Upgrade-Insecure-Requests": {"1"},
		"Dnt":                       {"1"},
		"Pragma":                    {"no-cache"},
		"Authorization":             {"Bearer ordinary-session-value"},
	}
}

func TestHeaderRealisticCleanFixtures(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		cfg := testScannerConfig()
		cfg.RequestBodyScanning.HeaderMode = mode
		sc := scanner.MustNew(cfg)
		for _, ua := range []string{
			"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			"curl/8.11.0", "git/2.47.0", "GitHub CLI 2.63.0", "claude-code/2.0.0",
			"pip/24.3.1 python/3.12.7", "npm/10.9.0 node/v22.11.0 linux x64",
		} {
			if got := scanRequestHeaders(context.Background(), realisticRequestHeaders(ua), cfg, sc); got != nil {
				t.Errorf("%s %s false positive: %+v", mode, ua, got)
			}
		}
		sc.Close()
	}
}

func BenchmarkScanRequestHeaders_RealisticHeaders(b *testing.B) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		b.Run(mode, func(b *testing.B) {
			cfg := testScannerConfig()
			cfg.RequestBodyScanning.HeaderMode = mode
			sc := scanner.MustNew(cfg)
			defer sc.Close()
			h := realisticRequestHeaders("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if got := scanRequestHeaders(context.Background(), h, cfg, sc); got != nil {
					b.Fatalf("unexpected finding: %+v", got)
				}
			}
		})
	}
}

func TestHeaderForwardedOptOut(t *testing.T) {
	for _, control := range []string{"enabled", "scan_headers"} {
		cfg := testScannerConfig()
		if control == "enabled" {
			cfg.RequestBodyScanning.Enabled = false
		} else {
			cfg.RequestBodyScanning.ScanHeaders = false
		}
		p := &Proxy{}
		blocked, finding, _, err := p.evalHeaderDLP(t.Context(), headerDLPParams{cfg: cfg, headers: http.Header{"User-Agent": {fakeAPIKey()}}})
		if blocked || finding || err != nil {
			t.Fatalf("%s opt-out ignored: %v %v %v", control, blocked, finding, err)
		}
	}
}

func TestHeaderForwardedTransportParity(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		t.Run(mode, func(t *testing.T) {
			t.Run("forward", func(t *testing.T) {
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					t.Error("blocked request reached upstream")
					w.WriteHeader(http.StatusOK)
				}))
				defer upstream.Close()
				addr, cleanup := setupForwardProxy(t, func(cfg *config.Config) {
					cfg.RequestBodyScanning.Enabled = true
					cfg.RequestBodyScanning.ScanHeaders = true
					cfg.RequestBodyScanning.HeaderMode = mode
					cfg.RequestBodyScanning.IgnoreHeaders = []string{"User-Agent"}
				})
				defer cleanup()
				transport := &http.Transport{Proxy: func(_ *http.Request) (*url.URL, error) { return &url.URL{Scheme: "http", Host: addr}, nil }}
				defer transport.CloseIdleConnections()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, upstream.URL, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("User-Agent", fakeAPIKey())
				resp, err := (&http.Client{Transport: transport}).Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("status=%d", resp.StatusCode)
				}
			})
			t.Run("reverse", func(t *testing.T) {
				cfg := reverseTestConfig()
				cfg.RequestBodyScanning.Enabled = true
				cfg.RequestBodyScanning.ScanHeaders = true
				cfg.RequestBodyScanning.HeaderMode = mode
				cfg.RequestBodyScanning.IgnoreHeaders = []string{"User-Agent"}
				proxy := reverseTestSetup(t, cfg, func(w http.ResponseWriter, _ *http.Request) {
					t.Error("blocked request reached upstream")
					w.WriteHeader(http.StatusOK)
				})
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxy.URL+"/data", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("User-Agent", fakeAPIKey())
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("status=%d", resp.StatusCode)
				}
			})
			t.Run("intercept", func(t *testing.T) {
				upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					t.Error("blocked request reached upstream")
					w.WriteHeader(http.StatusOK)
				}))
				defer upstream.Close()
				cache, pool, cfg, _, _, m := testInterceptSetup(t)
				cfg.RequestBodyScanning.Enabled = true
				cfg.RequestBodyScanning.ScanHeaders = true
				cfg.RequestBodyScanning.HeaderMode = mode
				cfg.RequestBodyScanning.IgnoreHeaders = []string{"User-Agent"}
				sc := scanner.MustNew(cfg)
				defer sc.Close()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, upstream.URL+"/data", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("User-Agent", fakeAPIKey())
				resp := interceptAndRequest(t, upstream, cache, pool, cfg, sc, audit.NewNop(), m, req)
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("status=%d", resp.StatusCode)
				}
			})
			t.Run("redirect", func(t *testing.T) {
				p, cfg, sc := redirectPolicyTestProxy(t)
				cfg.RequestBodyScanning.Enabled = true
				cfg.RequestBodyScanning.ScanHeaders = true
				cfg.RequestBodyScanning.HeaderMode = mode
				cfg.RequestBodyScanning.IgnoreHeaders = []string{"User-Agent"}
				redirectReq, originalReq := redirectPolicyRequests(t, cfg, sc)
				redirectReq.Header.Set("User-Agent", fakeAPIKey())
				err := p.client.CheckRedirect(redirectReq, []*http.Request{originalReq})
				blocked, ok := blockedRequestErrorFrom(err)
				if !ok || blocked.layer != "header_dlp" {
					t.Fatalf("redirect finding=%v", err)
				}
			})
		})
	}
}

func TestHeaderForwardedCoreAudienceAndReceipt(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		cfg := testScannerConfig()
		cfg.RequestBodyScanning.HeaderMode = mode
		cfg.RequestBodyScanning.SensitiveHeaders = []string{"X-Other"}
		cfg.RequestBodyScanning.IgnoreHeaders = []string{"Private-Token", "Authorization"}
		cfg.RequestBodyScanning.Action = config.ActionWarn
		sc := scanner.MustNew(cfg)
		h := http.Header{"Private-Token": {fakeGitLabPAT()}}
		calls := 0
		receiptErr := errors.New("receipt unavailable")
		got := scanRequestHeadersForTargetWithAudience(t.Context(), h, cfg, sc, "https://gitlab.com/api/v4/user", nil, func(allows []scanner.CredentialAudienceAllow) error {
			calls++
			if len(allows) != 1 {
				t.Fatalf("audience allows=%+v", allows)
			}
			return receiptErr
		})
		if got == nil || !errors.Is(got.CredentialAudienceReceiptErr, receiptErr) || calls != 1 {
			t.Fatalf("%s lost required receipt error: %+v calls=%d", mode, got, calls)
		}
		got = scanRequestHeadersForTarget(t.Context(), h, cfg, sc, "https://api.vendor.example/data")
		action, hard := headerDLPDecision(got, cfg)
		if action != config.ActionBlock || !hard {
			t.Fatalf("%s core floor downgraded: %+v", mode, got)
		}
		h = http.Header{"Authorization": {buildSigV4Authorization(sigV4HeaderTestKey())}}
		if got := scanRequestHeadersForTarget(t.Context(), h, cfg, sc, sigV4HeaderAWSTarget); got != nil {
			t.Fatalf("%s SigV4 carve-out lost: %+v", mode, got)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		h = http.Header{"User-Agent": {"ordinary"}}
		if got := scanRequestHeaders(ctx, h, cfg, sc); got == nil || got.ScanError == "" {
			t.Fatalf("%s unfinished scan passed: %+v", mode, got)
		}
		sc.Close()
	}
}

func TestHeaderCoreOnlyRepresentations(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		cfg := testScannerConfig()
		cfg.RequestBodyScanning.HeaderMode = mode
		key := fakeAPIKey()
		name := http.CanonicalHeaderKey("X-" + key)
		cfg.RequestBodyScanning.IgnoreHeaders = []string{"X-Part-A", "X-Part-B", name}
		sc := scanner.MustNew(cfg)
		h := http.Header{"X-Part-A": {key[:10]}, "X-Part-B": {key[10:]}}
		if got := scanRequestHeaders(t.Context(), h, cfg, sc); got != nil {
			t.Fatalf("%s core-only selection scanned joined values: %+v", mode, got)
		}
		// ignore_headers names are operator text, so "all" mode does not scan
		// them. "sensitive" mode has no ignore list and the client chose the name.
		got := scanRequestHeaders(t.Context(), http.Header{name: {"ordinary"}}, cfg, sc)
		if found := got != nil; found != (mode == config.HeaderModeSensitive) {
			t.Fatalf("%s header name finding = %+v", mode, got)
		}
		sc.Close()
	}
}

func TestRewrittenRequestHeadersMatchesHopByHopAndTransport(t *testing.T) {
	probe := http.Header{
		"Connection":      {"X-Hop-One, X-Hop-Two"},
		"X-Hop-One":       {"v1"},
		"X-Hop-Two":       {"v2"},
		"User-Agent":      {"curl/8.0"},
		"Accept":          {"*/*"},
		"Content-Type":    {"application/json"},
		"Host":            {"api.vendor.example"},
		"Content-Length":  {"0"},
		"Accept-Encoding": {"gzip"},
	}
	for _, h := range hopByHopHeaders {
		if h != "Connection" {
			probe.Set(h, "hop")
		}
	}
	rewritten := rewrittenRequestHeaders(probe)
	stripped := probe.Clone()
	removeHopByHopHeaders(stripped)
	stripped.Del("Host")
	stripped.Del("Content-Length")
	stripped.Del("Accept-Encoding")
	for name := range probe {
		canonical := http.CanonicalHeaderKey(name)
		_, isRewritten := rewritten[canonical]
		_, stillPresent := stripped[canonical]
		if canonical == "Upgrade" {
			// httputil.ReverseProxy forwards Upgrade on upgrade requests,
			// so it is scanned even where the forward path strips it.
			if isRewritten {
				t.Fatal("Upgrade must not be skipped as stripped")
			}
			continue
		}
		if isRewritten == stillPresent {
			t.Fatalf("header %q mismatch: rewritten=%v stillPresent=%v", canonical, isRewritten, stillPresent)
		}
	}
}

func TestProxy_ReloadHeaderForwardedCoreFloor(t *testing.T) {
	makeCfg := func(mode string, scanHeaders bool, ignore []string, ua string) *config.Config {
		cfg := testScannerConfig()
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.ScanHeaders = scanHeaders
		cfg.RequestBodyScanning.HeaderMode = mode
		cfg.RequestBodyScanning.IgnoreHeaders = ignore
		cfg.RequestBodyScanning.Action = config.ActionBlock
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
			Name:     "Reload Non-Core Marker",
			Regex:    `NONCORE_RELOAD_MARKER_[0-9]{4}`,
			Severity: config.SeverityMedium,
			Action:   config.ActionBlock,
		})
		if ua != "" {
			cfg.FetchProxy.UserAgent = ua
		}
		cfg.ApplyDefaults()
		return cfg
	}

	initCfg := makeCfg(config.HeaderModeSensitive, true, nil, "")
	p := nestedURLReloadProxy(t, initCfg)

	eval := func(headers http.Header) (bool, bool) {
		t.Helper()
		blocked, finding, _, err := p.evalHeaderDLP(t.Context(), headerDLPParams{
			headers: headers,
			cfg:     p.cfgPtr.Load(),
			sc:      p.scannerPtr.Load(),
			logger:  p.logger,
			target:  "https://api.vendor.example/data",
		})
		if err != nil {
			t.Fatalf("unexpected header DLP error: %v", err)
		}
		return blocked, finding
	}

	reload := func(cfg *config.Config) {
		t.Helper()
		if !p.Reload(cfg, scanner.MustNew(cfg)) {
			t.Fatal("Reload reported failure")
		}
	}

	cleanH := realisticRequestHeaders("curl/8.11.0")
	coreH := http.Header{"User-Agent": {fakeAPIKey()}}
	nonCoreH := http.Header{"User-Agent": {"NONCORE_RELOAD_MARKER_1234"}}

	// 1. First load (sensitive): clean passes, core blocks, non-core passes.
	if b, f := eval(cleanH); b || f {
		t.Fatalf("first load clean header flagged: blocked=%v finding=%v", b, f)
	}
	if b, _ := eval(coreH); !b {
		t.Fatal("first load sensitive mode did not block core key in User-Agent")
	}
	if b, f := eval(nonCoreH); b || f {
		t.Fatalf("first load sensitive mode flagged non-core marker in User-Agent: blocked=%v finding=%v", b, f)
	}

	// 2. First reload (all, default ignore_headers): non-core and core both block.
	reload(makeCfg(config.HeaderModeAll, true, nil, ""))
	if b, f := eval(cleanH); b || f {
		t.Fatalf("all-mode reload flagged clean header: blocked=%v finding=%v", b, f)
	}
	if b, _ := eval(nonCoreH); !b {
		t.Fatal("all-mode reload did not block non-core marker in User-Agent")
	}
	if b, _ := eval(coreH); !b {
		t.Fatal("all-mode reload did not block core key in User-Agent")
	}

	// 3. Reload (all, explicit ignore_headers: [User-Agent]): non-core skipped, core still blocks.
	reload(makeCfg(config.HeaderModeAll, true, []string{"User-Agent"}, ""))
	if b, f := eval(nonCoreH); b || f {
		t.Fatalf("explicit ignore_headers did not skip non-core marker: blocked=%v finding=%v", b, f)
	}
	if b, _ := eval(coreH); !b {
		t.Fatal("explicit ignore_headers bypassed immutable core floor")
	}

	// 4. Unrelated reload: posture must persist.
	reload(makeCfg(config.HeaderModeAll, true, []string{"User-Agent"}, "pipelock-reload-test/1.0"))
	if b, f := eval(nonCoreH); b || f {
		t.Fatalf("unrelated reload changed non-core ignore posture: blocked=%v finding=%v", b, f)
	}
	if b, _ := eval(coreH); !b {
		t.Fatal("unrelated reload dropped immutable core floor")
	}

	// 5. Explicit opt-out reload (scan_headers: false): header scanning disabled.
	reload(makeCfg(config.HeaderModeAll, false, nil, ""))
	if b, f := eval(coreH); b || f {
		t.Fatalf("scan_headers=false reload still blocked header: blocked=%v finding=%v", b, f)
	}

	// 6. Restore reload (scan_headers: true, sensitive): core floor returns without restart.
	reload(makeCfg(config.HeaderModeSensitive, true, nil, ""))
	if b, _ := eval(coreH); !b {
		t.Fatal("restoring scan_headers=true did not re-enable core floor")
	}
}

// TestReverseHeaderSkipMatchesForwardedHeaders sends credentials in headers
// that header DLP could treat as stripped while net/http/httputil forwards
// them: a Connection nomination padded with a non-ASCII space, and Upgrade
// on an upgrade request. Each must be refused before reaching the upstream.
func TestReverseHeaderSkipMatchesForwardedHeaders(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		for _, tc := range []struct {
			name  string
			setup func(h http.Header, key string)
		}{
			{"unicode-padded nomination", func(h http.Header, key string) {
				h.Set("Connection", "\u00a0X-Leak\u00a0")
				h.Set("X-Leak", key)
			}},
			{"upgrade value", func(h http.Header, key string) {
				h.Set("Connection", "Upgrade")
				h.Set("Upgrade", key)
			}},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				cfg := reverseTestConfig()
				cfg.RequestBodyScanning.Enabled = true
				cfg.RequestBodyScanning.ScanHeaders = true
				cfg.RequestBodyScanning.HeaderMode = mode
				proxy := reverseTestSetup(t, cfg, func(w http.ResponseWriter, _ *http.Request) {
					t.Error("credential header reached upstream")
					w.WriteHeader(http.StatusOK)
				})
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxy.URL+"/data", nil)
				if err != nil {
					t.Fatal(err)
				}
				tc.setup(req.Header, fakeAPIKey())
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("status=%d, want 403", resp.StatusCode)
				}
			})
		}
	}
}

// TestConnectionNominationsTrimMatchesHTTPUtil pins the ASCII-only trim that
// net/http/httputil uses, so the skip set and the forwarded set agree.
func TestConnectionNominationsTrimMatchesHTTPUtil(t *testing.T) {
	h := http.Header{"Connection": {" X-A ,\tX-B\t, \u00a0X-C\u00a0, ,close"}}
	got := connectionNominations(h)
	want := []string{"X-A", "X-B", "\u00a0X-C\u00a0", "close"}
	if len(got) != len(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	if _, skipped := rewrittenRequestHeaders(h)["X-C"]; skipped {
		t.Fatal("a name httputil does not strip must not be skipped")
	}
}
