// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,*/*;q=0.8"

	refusalForward       = "forward"
	refusalForwardWS     = "forward upgrade"
	refusalConnect       = "connect"
	refusalFetch         = "fetch"
	refusalWS            = "ws"
	refusalIntercept     = "intercept"
	refusalReverse       = "reverse request"
	refusalReverseAnswer = "reverse response"
)

func TestPrefersHTML(t *testing.T) {
	for _, tc := range []struct {
		name   string
		accept []string
		want   bool
	}{
		{"browser", []string{browserAccept}, true},
		{"html alone", []string{"text/html"}, true},
		{"html ties with json", []string{"application/json, text/html"}, true},
		{"parameters and case", []string{"Text/HTML; charset=utf-8; q=0.9, */*;q=0.1"}, true},
		{"split across header lines", []string{"application/json;q=0.5", "text/html"}, true},
		{"specific quality beats a wildcard", []string{"text/html;q=0.5, application/json;q=0.4, text/plain;q=0.4, */*"}, true},
		{"absent", nil, false},
		{"empty", []string{""}, false},
		{"any type", []string{"*/*"}, false},
		{"any text", []string{"text/*"}, false},
		{"xhtml alone", []string{"application/xhtml+xml"}, false},
		{"json preferred", []string{"text/html;q=0.8, application/json"}, false},
		{"plain preferred", []string{"text/html;q=0.8, text/plain;q=0.9"}, false},
		{"wildcard preferred", []string{"text/html;q=0.5, */*;q=0.8"}, false},
		{"type wildcard preferred", []string{"text/html;q=0.5, application/*"}, false},
		{"html refused", []string{"text/html;q=0"}, false},
		{"quality not a number", []string{"text/html;q=NaN"}, false},
		{"quality out of range", []string{"text/html;q=2"}, false},
		{"quality malformed", []string{"text/html;q=high"}, false},
		{"api client", []string{"application/json, text/plain, */*"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := prefersHTML(tc.accept); got != tc.want {
				t.Fatalf("prefersHTML(%q) = %v, want %v", tc.accept, got, tc.want)
			}
		})
	}
}

// refusalRig drives one refusal through each transport's real entry point.
type refusalRig struct {
	proxy *Proxy
	serve func(transport string, r *http.Request) *httptest.ResponseRecorder
}

func newRefusalRig(t *testing.T, cfg *config.Config, logger *audit.Logger) refusalRig {
	t.Helper()
	cfg.Internal = nil
	cfg.Enforce = ptrBool(true)
	cfg.ForwardProxy.Enabled = true
	cfg.WebSocketProxy.Enabled = true
	cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.vendor.example"}
	cfg.TLSInterception.MaxResponseBytes = 1024 * 1024
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, logger, sc, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "audio/mpeg")
		w.Header().Set("Set-Cookie", "upstream=1")
		_, _ = w.Write([]byte("fake audio"))
	}))
	t.Cleanup(upstream.Close)
	front := p.buildHandler(p.buildMux())
	return refusalRig{proxy: p, serve: func(transport string, r *http.Request) *httptest.ResponseRecorder {
		t.Helper()
		handler := front
		switch transport {
		case refusalIntercept:
			ic := &InterceptContext{
				Proxy: p, TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: p.logger, Metrics: p.metrics,
				ClientIP: adaptiveSessionKeyHTTPTest, Agent: agentAnonymous, SessionMgr: p.sessionMgrPtr.Load(), RequestID: receiptcontent.NewRequestID(),
			}
			if ic.SessionMgr != nil {
				ic.Recorder = ic.SessionMgr.GetOrCreate(adaptiveSessionKeyHTTPTest)
			}
			handler = newInterceptHandler(ic, &interceptMockRT{})
		case refusalReverse, refusalReverseAnswer:
			target, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			rp := NewReverseProxy(target, p.ConfigPtr(), p.ScannerPtr(), p.logger, p.metrics, nil, nil, nil)
			rp.SetOwnerProxy(p)
			handler = rp
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}}
}

func refusedRequest(t *testing.T, transport, accept string) *http.Request {
	t.Helper()
	target := "https://api.vendor.example/page?token=" + testRefusalSecret()
	method := http.MethodGet
	switch transport {
	case refusalConnect:
		method, target = http.MethodConnect, "blocked.vendor.example:443"
	case refusalFetch:
		target = "/fetch?url=" + url.QueryEscape(target)
	case refusalWS:
		target = "/ws?url=" + url.QueryEscape(strings.Replace(target, "https://", "wss://", 1))
	case refusalReverseAnswer:
		target = "/clip"
	}
	r := httptest.NewRequestWithContext(t.Context(), method, target, nil)
	if accept != "" {
		r.Header.Set("Accept", accept)
	}
	if transport == refusalForwardWS {
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
	}
	return r
}

func testRefusalSecret() string { return "gh" + "p_" + strings.Repeat("aB3c", 9) }

// Every refusal names the audited request in its body, in the format the client
// asked for, and offers the lookup command only where the header does.
func TestRefusalBodiesCarryRequestReference(t *testing.T) {
	const card, text, jsonBody = "card", "text", "json"
	for _, tc := range []struct{ transport, browser, other string }{
		{refusalForward, card, text},
		{refusalForwardWS, text, text},
		{refusalConnect, text, text},
		{refusalFetch, jsonBody, jsonBody},
		{refusalWS, text, text},
		{refusalIntercept, card, text},
		{refusalReverse, card, jsonBody},
		{refusalReverseAnswer, card, jsonBody},
	} {
		for _, output := range []string{config.OutputFile, config.DefaultLogOutput} {
			for _, accept := range []string{browserAccept, "*/*", ""} {
				t.Run(tc.transport+"/"+output+"/"+accept, func(t *testing.T) {
					logPath := ""
					if output == config.OutputFile {
						logPath = filepath.Join(t.TempDir(), "audit.jsonl")
					}
					var console bytes.Buffer
					logger, err := audit.NewWithStream("json", output, logPath, false, true, &console)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(logger.Close)
					rig := newRefusalRig(t, config.Defaults(), logger)
					w := rig.serve(tc.transport, refusedRequest(t, tc.transport, accept))

					id, body := w.Header().Get(blockreason.HeaderRequestID), w.Body.String()
					if w.Code != http.StatusForbidden || !receiptcontent.ValidRequestID(id) || w.Header().Get(blockreason.HeaderReason) == "" {
						t.Fatalf("not a correlated refusal: %d %v %s", w.Code, w.Header(), body)
					}
					lookup := "pipelock explain event " + id
					if got := w.Header().Get(blockreason.HeaderOperator); (got == lookup) != (output == config.OutputFile) {
						t.Fatalf("operator header = %q with %s logging", got, output)
					}
					if strings.Contains(body, testRefusalSecret()) || w.Header().Get("Set-Cookie") != "" {
						t.Fatalf("refusal carries request or upstream content: %v %s", w.Header(), body)
					}
					want := tc.other
					if accept == browserAccept {
						want = tc.browser
					}
					contentType := w.Header().Get("Content-Type")
					switch want {
					case card:
						if contentType != "text/html; charset=utf-8" || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
							w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") != blockCardCSP {
							t.Fatalf("card headers = %v", w.Header())
						}
						if !strings.Contains(body, "Blocked by Pipelock") || !strings.Contains(body, "Reference ID: <code>"+id+"</code>") {
							t.Fatalf("card = %s", body)
						}
						if strings.Contains(body, "explain event") != (output == config.OutputFile) {
							t.Fatalf("card and header disagree about the lookup command: %s", body)
						}
						for _, forbidden := range []string{"<script", "http://", "https://", "src=", "GitHub", "blocklist", "media_policy", "allowlist", "exempt"} {
							if strings.Contains(body, forbidden) {
								t.Errorf("card contains %q: %s", forbidden, body)
							}
						}
					case text:
						if !strings.HasPrefix(contentType, "text/plain") || !strings.HasSuffix(body, " [Pipelock ref: "+id+"]\n") || strings.Count(body, id) != 1 {
							t.Fatalf("text refusal = %s %q", contentType, body)
						}
					case jsonBody:
						var got struct {
							Blocked     bool   `json:"blocked"`
							BlockReason string `json:"block_reason"`
							RequestID   string `json:"request_id"`
						}
						if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || contentType != "application/json" || !got.Blocked || got.RequestID != id {
							t.Fatalf("JSON refusal = %s %s (%v)", contentType, body, err)
						}
					}
				})
			}
		}
	}
}

// Asking for a page must not reveal anything block_all hides: a browser gets
// the same fixed refusal as any other client, whatever caused it.
func TestUniformRefusalIgnoresBlockCard(t *testing.T) {
	for _, transport := range []string{refusalForward, refusalConnect, refusalFetch, refusalWS, refusalIntercept, refusalReverse} {
		t.Run(transport, func(t *testing.T) {
			logger, err := audit.New("json", config.OutputFile, filepath.Join(t.TempDir(), "audit.jsonl"), false, true)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(logger.Close)
			cfg := adaptiveConfigBlockAll()
			cfg.DefaultAgentIdentity = ""
			cfg.BindDefaultAgentIdentity = false
			rig := newRefusalRig(t, cfg, logger)
			escalateRec(rig.proxy.sessionMgrPtr.Load().GetOrCreate(adaptiveSessionKeyHTTPTest), 1)
			curl := rig.serve(transport, refusedRequest(t, transport, "*/*"))
			browser := rig.serve(transport, refusedRequest(t, transport, browserAccept))
			if curl.Header().Get(blockreason.HeaderReason) != string(blockreason.EscalationLevel) {
				t.Fatalf("not a uniform refusal: %d %v %s", curl.Code, curl.Header(), curl.Body.String())
			}
			if browser.Code != curl.Code || !reflect.DeepEqual(browser.Result().Header, curl.Result().Header) || browser.Body.String() != curl.Body.String() {
				t.Fatalf("uniform refusals differ:\n%v %s\n%v %s", curl.Header(), curl.Body.String(), browser.Header(), browser.Body.String())
			}
			for _, leak := range []string{"req-", "request_id", "Pipelock ref", "explain event", "<html"} {
				if strings.Contains(browser.Body.String(), leak) {
					t.Errorf("uniform refusal contains %q: %s", leak, browser.Body.String())
				}
			}
			if browser.Header().Get(blockreason.HeaderRequestID) != "" || browser.Header().Get("Content-Security-Policy") != "" {
				t.Errorf("uniform refusal headers = %v", browser.Header())
			}
		})
	}
}

func TestBlockCardShowsOnlyCoarseReason(t *testing.T) {
	for _, reason := range blockreason.AllReasons() {
		page := string(renderBlockCard(blockreason.Info{Reason: reason, Layer: "core_dlp"}, refusalStyle{htmlCard: true}))
		if label := blockCardLabel(reason); label == "" || strings.Contains(page, string(reason)) || strings.Contains(page, "core_dlp") {
			t.Errorf("%s: label %q in %s", reason, label, page)
		}
		if strings.Contains(page, "Reference ID") || strings.Contains(page, "explain event") {
			t.Errorf("%s: card without an ID points at a record: %s", reason, page)
		}
	}
	forged := string(renderBlockCard(blockreason.Info{Reason: "<b>x</b>", RequestID: "req-<script>"}, refusalStyle{htmlCard: true}))
	if strings.Contains(forged, "<b>") || strings.Contains(forged, "<script") || strings.Contains(forged, "req-") {
		t.Errorf("unvalidated text reached the card: %s", forged)
	}
}

func TestWithRequestReference(t *testing.T) {
	id := receiptcontent.NewRequestID()
	for _, tc := range []struct{ name, body, id, want string }{
		{"appended", "blocked: x", id, "blocked: x [Pipelock ref: " + id + "]"},
		{"already named", "blocked: " + id, id, "blocked: " + id},
		{"no ID", "blocked: x", "", "blocked: x"},
		{"malformed ID", "blocked: x", "req-<b>", "blocked: x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := withRequestReference(tc.body, tc.id); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// Validators copied from upstream describe a body the card replaced.
func TestBlockCardDropsUpstreamRepresentationHeaders(t *testing.T) {
	w := httptest.NewRecorder()
	for _, name := range []string{"Content-Encoding", "Etag", "Last-Modified"} {
		w.Header().Set(name, "upstream")
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example/", nil)
	r.Header.Set("Accept", "text/html")
	writeBlockedError(withBlockCard(w, r), blockInfoFor(blockreason.MediaPolicy, ""), "blocked: x", http.StatusForbidden)
	for _, name := range []string{"Content-Encoding", "Etag", "Last-Modified"} {
		if got := w.Header().Get(name); got != "" {
			t.Errorf("%s = %q", name, got)
		}
	}
}

// Forward and intercept 206/304 refusals must honor the client's refusal style,
// serving the static HTML block card for page loads and JSON for non-browser clients.
func TestFullResponseIncompleteBlockCard(t *testing.T) {
	for _, transport := range []string{refusalForward, refusalIntercept} {
		for _, status := range []int{http.StatusPartialContent, http.StatusNotModified} {
			for _, output := range []string{config.OutputFile, config.DefaultLogOutput} {
				for _, accept := range []string{browserAccept, "*/*"} {
					name := transport + "/" + http.StatusText(status) + "/" + output + "/" + accept
					t.Run(name, func(t *testing.T) {
						logPath := ""
						if output == config.OutputFile {
							logPath = filepath.Join(t.TempDir(), "audit.jsonl")
						}
						var console bytes.Buffer
						logger, err := audit.NewWithStream("json", output, logPath, false, true, &console)
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(logger.Close)
						cfg := config.Defaults()
						cfg.Internal = nil
						cfg.Enforce = ptrBool(true)
						cfg.ForwardProxy.Enabled = true
						cfg.TLSInterception.MaxResponseBytes = 1024 * 1024
						sc := scanner.MustNew(cfg)
						t.Cleanup(sc.Close)
						p, err := New(cfg, logger, sc, metrics.New())
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(p.Close)

						rt := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
							return &http.Response{
								StatusCode: status,
								Header:     http.Header{"Content-Type": {"text/html"}, "Set-Cookie": {"origin=1"}},
								Body:       http.NoBody,
								Request:    r,
							}, nil
						})
						var handler http.Handler
						var target string
						if transport == refusalForward {
							p.client.Transport = rt
							handler = p.buildHandler(p.buildMux())
							target = "http://api.vendor.example/page"
						} else {
							ic := &InterceptContext{
								Proxy: p, TargetHost: "api.vendor.example", TargetPort: "443",
								Config: cfg, Scanner: sc, Logger: p.logger, Metrics: p.metrics,
								ClientIP: adaptiveSessionKeyHTTPTest, Agent: agentAnonymous,
								SessionMgr: p.sessionMgrPtr.Load(), RequestID: receiptcontent.NewRequestID(),
							}
							handler = newInterceptHandler(ic, rt)
							target = "https://api.vendor.example/page"
						}

						r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
						r.Header.Set("Accept", accept)
						w := httptest.NewRecorder()
						handler.ServeHTTP(w, r)

						id, body := w.Header().Get(blockreason.HeaderRequestID), w.Body.String()
						if w.Code != http.StatusForbidden || !receiptcontent.ValidRequestID(id) ||
							w.Header().Get(blockreason.HeaderReason) != string(blockreason.ResponseIncomplete) {
							t.Fatalf("unexpected refusal: status=%d headers=%v body=%s", w.Code, w.Header(), body)
						}
						if w.Header().Get("Set-Cookie") != "" {
							t.Fatalf("origin Set-Cookie leaked into refusal: %v", w.Header())
						}
						if accept == browserAccept {
							if w.Header().Get("Content-Type") != "text/html; charset=utf-8" ||
								w.Header().Get("X-Content-Type-Options") != "nosniff" ||
								w.Header().Get("Cache-Control") != "no-store" ||
								w.Header().Get("Content-Security-Policy") != blockCardCSP {
								t.Fatalf("block card headers = %v", w.Header())
							}
							if !strings.Contains(body, "Blocked by Pipelock") ||
								!strings.Contains(body, "Reference ID: <code>"+id+"</code>") {
								t.Fatalf("block card body = %s", body)
							}
							if strings.Contains(body, "explain event") != (output == config.OutputFile) {
								t.Fatalf("lookup command mismatch for output=%s: %s", output, body)
							}
						} else {
							var got struct {
								Blocked     bool   `json:"blocked"`
								BlockReason string `json:"block_reason"`
								RequestID   string `json:"request_id"`
							}
							if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil ||
								w.Header().Get("Content-Type") != "application/json" ||
								!got.Blocked || got.BlockReason != string(blockreason.ResponseIncomplete) || got.RequestID != id {
								t.Fatalf("JSON refusal = %s %s (%v)", w.Header().Get("Content-Type"), body, err)
							}
						}
					})
				}
			}
		}
	}
}
