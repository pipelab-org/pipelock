// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/contract/runtime/contractruntimetest"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// methodMarker is a harmless token that only the test's own pattern matches.
const methodMarker = "SAMPLE-MARKER-1234"

func addMethodMarkerPattern(cfg *config.Config) {
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "Sample Marker", Regex: `SAMPLE-MARKER-[0-9]{4}`, Severity: config.SeverityMedium,
	})
}

type methodUpstream struct {
	mu      sync.Mutex
	methods []string
}

func (u *methodUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.methods = append(u.methods, r.Method)
	u.mu.Unlock()
	_, _ = w.Write([]byte("ok"))
}

func (u *methodUpstream) seen() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.methods...)
}

func sendMethod(t *testing.T, client *http.Client, method, target string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, nil)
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

func methodAuditLog(t *testing.T) (*audit.Logger, func() string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	logger, err := audit.New("json", "file", path, true, true)
	if err != nil {
		t.Fatal(err)
	}
	return logger, func() string {
		logger.Close()
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
}

// methodTransport starts one forwarding surface. finish stops it and returns
// its audit log.
type methodTransport struct {
	name  string
	start func(t *testing.T, upstream http.Handler, cfgMod func(*config.Config)) (client *http.Client, target string, finish func() string)
}

func methodTransports() []methodTransport {
	viaProxy := func(addr string, roots *x509.CertPool) *http.Client {
		return &http.Client{Transport: &http.Transport{
			Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
			TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		}}
	}
	return []methodTransport{
		{"forward", func(t *testing.T, h http.Handler, mod func(*config.Config)) (*http.Client, string, func() string) {
			up := httptest.NewServer(h)
			t.Cleanup(up.Close)
			logger, read := methodAuditLog(t)
			addr, _, stop := setupForwardProxyWithLogger(t, logger, mod)
			return viaProxy(addr, nil), up.URL, func() string { stop(); return read() }
		}},
		{"intercept", func(t *testing.T, h http.Handler, mod func(*config.Config)) (*http.Client, string, func() string) {
			up := httptest.NewTLSServer(h)
			t.Cleanup(up.Close)
			roots := x509.NewCertPool()
			roots.AddCert(up.Certificate())
			logger, read := methodAuditLog(t)
			addr, pool, stop := setupForwardProxyWithTLSLogger(t, logger, mod, roots)
			return viaProxy(addr, pool), up.URL, func() string { stop(); return read() }
		}},
		{"reverse", func(t *testing.T, h http.Handler, mod func(*config.Config)) (*http.Client, string, func() string) {
			cfg := reverseTestConfig()
			mod(cfg)
			up := newIPv4Server(t, h)
			t.Cleanup(up.Close)
			upstreamURL, err := url.Parse(up.URL)
			if err != nil {
				t.Fatal(err)
			}
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			var cfgPtr atomic.Pointer[config.Config]
			var scPtr atomic.Pointer[scanner.Scanner]
			cfgPtr.Store(cfg)
			scPtr.Store(sc)
			logger, read := methodAuditLog(t)
			srv := newIPv4Server(t, NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, logger, metrics.New(), killswitch.New(cfg), nil, nil))
			return srv.Client(), srv.URL, func() string { srv.Close(); return read() }
		}},
	}
}

func TestRequestMethodForwardedWhenClean(t *testing.T) {
	for _, tr := range methodTransports() {
		t.Run(tr.name, func(t *testing.T) {
			up := &methodUpstream{}
			client, target, finish := tr.start(t, up, addMethodMarkerPattern)
			// Standard, WebDAV, versioning and private methods clients use.
			want := []string{
				http.MethodGet, http.MethodDelete, "QUERY", "PROPFIND", "MKCOL", "REPORT", "SEARCH",
				"VERSION-CONTROL", "BASELINE-CONTROL", "PURGE", withheldRequestMethod,
			}
			for _, method := range want {
				if code, _, body := sendMethod(t, client, method, target+"/"); code != http.StatusOK {
					t.Fatalf("%s: status %d body %q", method, code, body)
				}
			}
			log := finish()
			if got := strings.Join(up.seen(), " "); got != strings.Join(want, " ") {
				t.Fatalf("upstream methods = %s, want %s", got, strings.Join(want, " "))
			}
			if tr.name != "reverse" && !strings.Contains(log, `"method":"PROPFIND"`) {
				t.Fatal("a cleared custom method must stay visible in the audit log")
			}
		})
	}
}

func TestRequestMethodFindingRefused(t *testing.T) {
	for _, tr := range methodTransports() {
		for name, mod := range map[string]func(*config.Config){
			"default":              func(*config.Config) {},
			"warn action":          func(c *config.Config) { c.RequestBodyScanning.Action = config.ActionWarn },
			"body scanning off":    func(c *config.Config) { c.RequestBodyScanning.Enabled = false },
			"adaptive enforcement": func(c *config.Config) { c.AdaptiveEnforcement.Enabled = true },
		} {
			t.Run(tr.name+"/"+name, func(t *testing.T) {
				up := &methodUpstream{}
				client, target, finish := tr.start(t, up, func(c *config.Config) {
					addMethodMarkerPattern(c)
					mod(c)
				})
				// The query keeps the URL rescan path in play.
				code, header, body := sendMethod(t, client, methodMarker, target+"/?q=1")
				log := finish()
				if code != http.StatusForbidden || header.Get(blockreason.HeaderReason) != string(blockreason.DLPMatch) {
					t.Fatalf("status = %d reason = %q body = %q", code, header.Get(blockreason.HeaderReason), body)
				}
				if got := up.seen(); len(got) != 0 {
					t.Fatalf("upstream received %v", got)
				}
				if strings.Contains(log+body, methodMarker) {
					t.Fatalf("matched method was recorded:\n%s\n%s", log, body)
				}
				if !strings.Contains(log, scanner.RequestMethodDLPPrefix+"Sample Marker") {
					t.Fatalf("refusal was not logged:\n%s", log)
				}
			})
		}
	}
}

// A match that policy lets through reaches the upstream unchanged but is never
// written to a record, including records made from the response or a redirect.
func TestRequestMethodObservedButNotRecorded(t *testing.T) {
	enforce := false
	const responseMarker = "sample response marker"
	for _, tr := range methodTransports() {
		for name, tt := range map[string]struct {
			mod    func(*config.Config)
			reason string
		}{
			"audit mode":   {func(c *config.Config) { c.Enforce = &enforce }, scanner.RequestMethodDLPPrefix + "Sample Marker"},
			"warn pattern": {func(c *config.Config) { c.DLP.Patterns[len(c.DLP.Patterns)-1].Action = config.ActionWarn }, ""},
		} {
			t.Run(tr.name+"/"+name, func(t *testing.T) {
				var mu sync.Mutex
				var seen []string
				upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					seen = append(seen, r.Method+" "+r.URL.Path)
					mu.Unlock()
					if r.URL.Path == "/start" && tr.name == "forward" {
						http.Redirect(w, r, "/end", http.StatusTemporaryRedirect)
						return
					}
					w.Header().Set("Content-Type", "text/plain")
					_, _ = w.Write([]byte(responseMarker))
				})
				client, target, finish := tr.start(t, upstream, func(c *config.Config) {
					addMethodMarkerPattern(c)
					tt.mod(c)
					c.ResponseScanning.Enabled = true
					c.ResponseScanning.Action = config.ActionWarn
					c.ResponseScanning.Patterns = append(c.ResponseScanning.Patterns, config.ResponseScanPattern{Name: "Sample Response", Regex: responseMarker})
				})
				code, _, body := sendMethod(t, client, methodMarker, target+"/start")
				log := finish()
				mu.Lock()
				defer mu.Unlock()
				if code != http.StatusOK || len(seen) == 0 || seen[0] != methodMarker+" /start" {
					t.Fatalf("status = %d body = %q upstream = %v", code, body, seen)
				}
				if tr.name == "forward" && (len(seen) != 2 || seen[1] != methodMarker+" /end") {
					t.Fatalf("redirect hop = %v", seen)
				}
				if strings.Contains(log, methodMarker) {
					t.Fatalf("matched method was recorded:\n%s", log)
				}
				if strings.Contains(log, "request was refused") {
					t.Fatalf("forwarded method was reported as refused:\n%s", log)
				}
				if !strings.Contains(log, `"method":"OTHER"`) || !strings.Contains(log, "Sample Response") || !strings.Contains(log, tt.reason) {
					t.Fatalf("expected records are missing:\n%s", log)
				}
			})
		}
	}
}

func TestRequestMethodContractUsesExtensionMethod(t *testing.T) {
	cfg := reverseTestConfig()
	addMethodMarkerPattern(cfg)
	cfg.DLP.Patterns[len(cfg.DLP.Patterns)-1].Action = config.ActionWarn
	const host = "api.vendor.example"
	rule := contractruntimetest.HTTPEnforceRule("r-custom", host, "/sample", methodMarker)
	upstream := &methodUpstream{}
	proxy := reverseLiveLockSetupWithConfig(t, cfg, host, testContractLoader(t, contractruntime.ModeLive, rule), nil, upstream.ServeHTTP)

	checkStatus := func(method string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, proxy.URL+"/sample", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(AgentHeader, "agent-a")
		resp, err := proxy.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("method %s: status = %d, want %d", method, resp.StatusCode, want)
		}
	}
	checkStatus(methodMarker, http.StatusOK)
	checkStatus(http.MethodGet, http.StatusForbidden)
	if got := upstream.seen(); len(got) != 1 || got[0] != methodMarker {
		t.Fatalf("upstream methods = %v, want [%s]", got, methodMarker)
	}
}

func TestRequestMethodExactTaskBindingUsesWireMethod(t *testing.T) {
	cfg := testScannerConfig()
	addMethodMarkerPattern(cfg)
	cfg.DLP.Patterns[len(cfg.DLP.Patterns)-1].Action = config.ActionWarn
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	r := httptest.NewRequestWithContext(t.Context(), methodMarker, "http://api.vendor.example/sample", nil)
	admitted, _ := admitRequestMethod(r, cfg, sc, scanner.DLPWarnContext{}, nil)
	got := forwardRequestTaskAction(admitted, nil)
	want := forwardRequestTaskAction(r, nil)
	if !got.Valid() || got != want || admitted.Method != withheldRequestMethod {
		t.Fatalf("task binding = %+v, want %+v, recorded method = %q", got, want, admitted.Method)
	}
	decision := taintDecision{ActionRef: httpActionRef(session.ActionClassNetwork, got.Method, r.URL)}
	if recordedHTTPAuthorityRef(admitted, decision) != "" || recordedHTTPAuthorityRef(r, decision) != decision.ActionRef {
		t.Fatal("envelope authority reference was not withheld only for the matched method")
	}
}

func TestAdmitRequestMethodCoreFloorInAuditMode(t *testing.T) {
	cfg := testScannerConfig()
	enforce := false
	cfg.Enforce = &enforce
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	r := httptest.NewRequestWithContext(t.Context(), fakeAPIKey(), "http://api.vendor.example/", nil)
	got, finding := admitRequestMethod(r, cfg, sc, scanner.DLPWarnContext{}, nil)
	if !finding.refused() || got.Method != withheldRequestMethod {
		t.Fatalf("core credential must be refused in audit mode: %+v", finding)
	}
}

func TestKillSwitchDenialWithholdsRequestText(t *testing.T) {
	cfg := testScannerConfig()
	cfg.KillSwitch.Enabled = true
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	logger, read := methodAuditLog(t)
	m := metrics.New()
	p, err := New(cfg, logger, sc, m, WithKillSwitch(killswitch.New(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	handler := p.buildHandler(p.buildMux())
	for _, tc := range []struct {
		target   string
		endpoint string
		status   int
	}{
		{"http://api.vendor.example/" + methodMarker, killSwitchEgressEndpoint, http.StatusForbidden},
		{"/" + methodMarker, "unmatched", http.StatusServiceUnavailable},
		{"/fetch", "/fetch", http.StatusServiceUnavailable},
	} {
		r := httptest.NewRequestWithContext(t.Context(), methodMarker, tc.target, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.status || strings.Contains(w.Body.String(), methodMarker) {
			t.Fatalf("status = %d, want %d, body = %q", w.Code, tc.status, w.Body.String())
		}
	}
	scrape := httptest.NewRecorder()
	m.PrometheusHandler().ServeHTTP(scrape, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	log := read()
	if strings.Contains(log+scrape.Body.String(), methodMarker) {
		t.Fatalf("unscanned request text was recorded:\n%s", log)
	}
	for _, endpoint := range []string{killSwitchEgressEndpoint, "unmatched", "/fetch"} {
		if !strings.Contains(log, `"endpoint":"`+endpoint+`"`) {
			t.Fatalf("denial for %q was not logged:\n%s", endpoint, log)
		}
	}
}

func TestAdmitRequestMethodIncompleteScan(t *testing.T) {
	cfg := testScannerConfig()
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := httptest.NewRequestWithContext(ctx, "CUSTOM", "http://api.vendor.example/", nil)
	got, refusal := admitRequestMethod(r, cfg, sc, scanner.DLPWarnContext{}, nil)
	if !refusal.refused() || refusal.err == nil || got.Method != withheldRequestMethod {
		t.Fatalf("unfinished scan admitted the method: %q %+v", got.Method, refusal)
	}
	if r.Method != "CUSTOM" {
		t.Fatal("caller's request was changed")
	}
}

func TestHeaderNameFindings(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		t.Run(mode, func(t *testing.T) {
			cfg := testScannerConfig()
			cfg.RequestBodyScanning.HeaderMode = mode
			sc := scanner.MustNew(cfg)
			defer sc.Close()
			got := scanRequestHeaders(t.Context(), http.Header{"X-Request-Id": {"42"}, fakeAPIKey(): {"1"}}, cfg, sc)
			if got == nil || got.Clean {
				t.Fatal("credential in a header name must be found")
			}
			if strings.Contains(got.HeaderName, fakeAPIKey()) {
				t.Fatalf("finding repeats the matched name: %q", got.HeaderName)
			}
			ordinary := http.Header{
				"X-Request-Id": {"42"}, "X-Amz-Content-Sha256": {"UNSIGNED-PAYLOAD"}, "Idempotency-Key": {"order-42"},
				"Anthropic-Version": {"2023-06-01"}, "Sec-Ch-Ua-Platform": {`"Linux"`}, "Traceparent": {"00-0-0-00"},
			}
			if got := scanRequestHeaders(t.Context(), ordinary, cfg, sc); got != nil {
				t.Fatalf("ordinary headers flagged: %+v", got)
			}
			if mode == config.HeaderModeAll {
				return // the joined view also matches, so the source is "(multiple)"
			}
			// A value finding still names its header.
			got = scanRequestHeaders(t.Context(), http.Header{"X-Custom": {fakeAPIKey()}}, cfg, sc)
			if got == nil || got.HeaderName != "X-Custom" {
				t.Fatalf("value finding = %+v", got)
			}
		})
	}
}

func TestInformationalHeaderNameWithheldFromValueFinding(t *testing.T) {
	t.Parallel()
	const name = "X-Sample-Header"
	const value = "SAMPLE-VALUE"
	cfg := testScannerConfig()
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{Name: "Sample Header", Regex: "^" + name + "$", Severity: config.SeverityMedium, Action: config.ActionWarn},
		config.DLPPattern{Name: "Sample Value", Regex: "^" + value + "$", Severity: config.SeverityMedium},
	)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	for _, tc := range []struct{ name, want string }{
		{"X-Custom", "X-Custom"},
		{name, matchedHeaderName},
	} {
		got := scanRequestHeaders(t.Context(), http.Header{tc.name: {value}}, cfg, sc)
		if got == nil || got.HeaderName != tc.want {
			t.Errorf("finding for %q = %+v, want source %q", tc.name, got, tc.want)
		}
	}
}

// Events raised while the body is scanned keep a matched method out too.
func TestRequestMethodWithheldFromBodyScanEvents(t *testing.T) {
	const bodyMarker = "SAMPLE-BODY-5678"
	for _, tr := range methodTransports() {
		t.Run(tr.name, func(t *testing.T) {
			up := &methodUpstream{}
			client, target, finish := tr.start(t, up, func(c *config.Config) {
				addMethodMarkerPattern(c)
				c.DLP.Patterns[len(c.DLP.Patterns)-1].Action = config.ActionWarn
				c.DLP.Patterns = append(c.DLP.Patterns, config.DLPPattern{
					Name: "Sample Body", Regex: bodyMarker, Severity: config.SeverityMedium,
				})
				c.RequestBodyScanning.Enabled = true
				c.RequestBodyScanning.DisablePatterns = []string{"Sample Body"}
			})
			req, err := http.NewRequestWithContext(t.Context(), methodMarker, target+"/", strings.NewReader("note "+bodyMarker))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "text/plain")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			log := finish()
			if got := up.seen(); resp.StatusCode != http.StatusOK || len(got) != 1 || got[0] != methodMarker {
				t.Fatalf("status = %d upstream = %v", resp.StatusCode, got)
			}
			if !strings.Contains(log, "Sample Body") {
				t.Fatalf("body event is missing:\n%s", log)
			}
			if strings.Contains(log, methodMarker) {
				t.Fatalf("matched method was recorded:\n%s", log)
			}
		})
	}
}
