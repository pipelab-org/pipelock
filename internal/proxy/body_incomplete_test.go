// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	incompleteHost   = "api.vendor.example"
	incompleteAgent  = "audit-tester"
	incompleteMarker = "body-text-marker"
	incompleteNote   = scanner.IncompleteBodyPrefix
	wordingLimit     = "injection inspection incomplete: decoding limit reached"
	compressedLimit  = "compressed content exceeds the inspection limit"
	stallPattern     = "Deadline stall"
	stallText        = "deadline-stall"
	largeNumber      = "1e10001"
)

var incompleteSurfaces = []string{"forward", "intercept", "reverse", "websocket"}

// decodeLimitBody nests escapes past the decoding limits of both checks. An
// HTTP body spends seconds reaching them, because the scan retries once with
// larger limits.
func decodeLimitBody() string {
	return incompleteMarker + ` \` + strings.Repeat("u005c", 200) + "u0021!=" + strings.Repeat("3D", 200) + "21!"
}

// deepChainBody is short text under more layers than the scan of a body takes off,
// for both checks. It reaches the limit in a moment.
func deepChainBody() string {
	return incompleteMarker + " %26#" + strings.Repeat("37;26#", 60) + "37;41 &" + strings.Repeat("#38;", 60) + "lt; "
}

// compressedLimitBody carries a field that expands past the same checks'
// decompression limit, which takes a fraction of a second.
var compressedLimitBody = sync.OnceValue(func() string {
	return incompleteMarker + " " + base64.StdEncoding.EncodeToString(gzipBytes(bytes.Repeat([]byte(" "), 6<<20)))
})

func gzipBytes(content []byte) []byte {
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	_, _ = zw.Write(content)
	_ = zw.Close()
	return packed.Bytes()
}

func incompleteConfig(enforce bool, action string) *config.Config {
	cfg := testScannerConfig()
	cfg.Enforce = &enforce
	cfg.DLP.ScanEnv = false
	cfg.DNS.HostOverrides = map[string][]string{incompleteHost: {"93.184.216.34"}}
	cfg.RequestBodyScanning.Action = action
	cfg.RequestBodyScanning.ContentEntropyEnabled = false
	cfg.DLP.Patterns = append(slices.Clone(cfg.DLP.Patterns),
		config.DLPPattern{Name: stallPattern, Regex: stallText, Severity: config.SeverityHigh})
	cfg.RequestBodyScanning.DisablePatterns = []string{stallPattern}
	return cfg
}

// stallingLog outlasts the scan deadline once, on the entry for a dropped
// match. That entry is written after the scan and before its deadline check.
type stallingLog struct {
	bytes.Buffer
	stall bool
}

func (l *stallingLog) Write(p []byte) (int, error) {
	if l.stall && bytes.Contains(p, []byte(stallPattern)) {
		l.stall = false
		<-time.After(requestBodyScanTimeout + time.Second) // on the synctest clock
	}
	return l.Buffer.Write(p)
}

// incompleteHarness sends bodies through one transport and keeps what the
// destination received.
type incompleteHarness struct {
	surface  string
	cfg      *config.Config
	proxy    *Proxy
	reverse  *ReverseProxyHandler
	relay    *wsRelay
	logger   *audit.Logger
	logs     *stallingLog
	receipts *receiptProxyHelper
	sent     [][]byte
}

func newIncompleteHarness(t *testing.T, surface string, cfg *config.Config) *incompleteHarness {
	t.Helper()
	h := &incompleteHarness{surface: surface, cfg: cfg, logs: &stallingLog{}}
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, h.logs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	h.logger = logger
	sc := scanner.MustNew(cfg)
	p, err := New(cfg, logger, sc, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	h.proxy = p
	p.client = &http.Client{Transport: h.transport()}
	h.receipts = newReceiptProxyHelperWithMetrics(t, p.metrics)
	p.receiptEmitterPtr.Store(h.receipts.emitter)
	return h
}

func (h *incompleteHarness) transport() http.RoundTripper {
	return forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		var got []byte
		if r.Body != nil {
			got, _ = io.ReadAll(r.Body)
		}
		h.sent = append(h.sent, got)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})
}

// send reports whether the body was refused, with the HTTP status if any.
func (h *incompleteHarness) send(t *testing.T, body, contentType, coding string) (refused bool, status int) {
	t.Helper()
	before := len(h.sent)
	if h.surface == "websocket" {
		return h.sendFrame(t, ws.OpText, body), 0
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+incompleteHost+"/notes", strings.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	r.Header.Set(AgentHeader, incompleteAgent)
	if coding != "" {
		r.Header.Set("Content-Encoding", coding)
	}
	w := httptest.NewRecorder()
	switch h.surface {
	case "forward":
		h.proxy.handleForwardHTTP(w, r)
	case "intercept":
		// The tunnel keeps the config it was opened with.
		newInterceptHandler(&InterceptContext{
			TargetHost: incompleteHost, TargetPort: "443", Config: h.cfg, Scanner: h.proxy.ScannerPtr().Load(), Logger: h.logger,
			Metrics: h.proxy.metrics, ClientIP: "192.0.2.1", RequestID: "incomplete", Agent: incompleteAgent, Proxy: h.proxy,
		}, h.transport()).ServeHTTP(w, r)
	case "reverse":
		if h.reverse == nil {
			upstream := *r.URL
			upstream.Path = ""
			h.reverse = NewReverseProxy(&upstream, h.proxy.ConfigPtr(), h.proxy.ScannerPtr(), h.logger, h.proxy.metrics, nil, nil, nil)
			h.reverse.SetOwnerProxy(h.proxy)
			h.reverse.SetReceiptEmitter(&h.proxy.receiptEmitterPtr)
			h.reverse.SetRedactionRuntimePtr(h.proxy.RedactionRuntimePtr())
			h.reverse.proxy.Transport = h.transport()
		}
		h.reverse.ServeHTTP(w, r)
	default:
		t.Fatalf("unknown surface %q", h.surface)
	}
	delivered := len(h.sent) > before
	if delivered != (w.Code == http.StatusOK) {
		t.Fatalf("%s: status %d but delivered=%v: %s", h.surface, w.Code, delivered, w.Body.String())
	}
	return !delivered, w.Code
}

func (h *incompleteHarness) sendFrame(t *testing.T, op ws.OpCode, body string) (refused bool) {
	t.Helper()
	var wire bytes.Buffer
	if err := wsutil.WriteClientMessage(&wire, op, []byte(body)); err != nil {
		t.Fatal(err)
	}
	if h.relay == nil {
		h.relay = &wsRelay{
			proxy: h.proxy, cfg: h.cfg, scanner: h.proxy.ScannerPtr().Load(), hostname: incompleteHost, targetURL: "wss://" + incompleteHost + "/notes",
			maxMsg: h.cfg.WebSocketProxy.MaxMessageBytes, scanText: true, allowBinary: true, agent: incompleteAgent, requestID: "incomplete", clientIP: "192.0.2.1",
		}
		if h.cfg.Redaction.Enabled {
			h.relay.redaction = h.proxy.currentRedactionRuntimeFor(h.cfg)
		}
	}
	upstream := &receiptFrameConn{input: bytes.NewReader(nil)}
	h.relay.clientConn = &receiptFrameConn{input: bytes.NewReader(wire.Bytes())}
	h.relay.upstreamConn = upstream
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, _, _, blocked := h.relay.clientToUpstream(ctx, cancel, time.Hour)
	delivered := false
	for upstream.output.Len() > 0 {
		frame, err := ws.ReadFrame(&upstream.output)
		if err != nil {
			t.Fatalf("read upstream frame: %v", err)
		}
		if frame.Header.OpCode == op {
			h.sent = append(h.sent, ws.UnmaskFrameInPlace(frame).Payload)
			delivered = true
		}
	}
	if delivered == blocked {
		t.Fatalf("websocket blocked=%v delivered=%v\n%s", blocked, delivered, h.logs.String())
	}
	return blocked
}

// requireReported checks the log, the metric and the receipt of a delivery.
func (h *incompleteHarness) requireReported(t *testing.T, limit string, size int) {
	t.Helper()
	type entry struct {
		Level, Event, URL, Target, Resource, Agent, Action string
		Technique                                          string `json:"mitre_technique"`
		Hint                                               string `json:"remediation_hint"`
		Patterns                                           []string
	}
	want := fmt.Sprintf("%d bytes", size)
	found := 0
	for line := range strings.SplitSeq(strings.TrimSpace(h.logs.String()), "\n") {
		var e entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("log line: %v", err)
		}
		names := strings.Join(e.Patterns, ", ")
		if e.Event != string(audit.EventBodyDLP) || !strings.Contains(names, incompleteNote) {
			continue
		}
		found++
		if e.Level != "warn" || !strings.Contains(names, limit) || !strings.Contains(names, want) ||
			!strings.Contains(e.URL+e.Target+e.Resource, incompleteHost) || e.Agent != incompleteAgent || e.Technique != "" || !strings.Contains(e.Hint, "was not checked") {
			t.Errorf("%s: incomplete event lacks a field: %s", h.surface, line)
		}
	}
	if found != 1 {
		t.Errorf("%s: %d incomplete events, want one\n%s", h.surface, found, h.logs.String())
	}
	if strings.Contains(h.logs.String(), incompleteMarker) {
		t.Errorf("%s: the log quotes the body", h.surface)
	}
	rec := httptest.NewRecorder()
	h.proxy.metrics.PrometheusHandler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	counted := slices.ContainsFunc(strings.Split(rec.Body.String(), "\n"), func(line string) bool {
		return strings.HasPrefix(line, "pipelock_body_dlp_hits_total{") && strings.Contains(line, `action="warn"`) && strings.HasSuffix(line, " 1")
	})
	if !counted {
		t.Errorf("%s: no incomplete-inspection count", h.surface)
	}
	reported := slices.ContainsFunc(h.receipts.findReceipts(t), func(r receipt.Receipt) bool {
		return r.ActionRecord.Verdict == config.ActionWarn && strings.Contains(r.ActionRecord.Pattern, incompleteNote) &&
			strings.Contains(r.ActionRecord.Pattern, limit) && !strings.Contains(r.ActionRecord.Pattern, incompleteMarker)
	})
	if !reported {
		t.Errorf("%s: no receipt says the inspection was incomplete", h.surface)
	}
}

func TestIncompleteBodyInspectionLimit(t *testing.T) {
	for _, surface := range incompleteSurfaces {
		for _, tc := range []struct {
			name, action, extra string
			enforce, refused    bool
		}{
			{name: "enforce block", enforce: true, action: config.ActionBlock, refused: true},
			{name: "enforce warn", enforce: true, action: config.ActionWarn, refused: true},
			{name: "audit block", action: config.ActionBlock},
			{name: "audit warn", action: config.ActionWarn},
			{name: "audit core finding", action: config.ActionWarn, extra: " " + fakeGitHubToken(), refused: true},
		} {
			if raceEnabled && tc.name != "audit warn" {
				continue // each scan inflates 6 MB in one goroutine
			}
			t.Run(surface+"/"+tc.name, func(t *testing.T) {
				h := newIncompleteHarness(t, surface, incompleteConfig(tc.enforce, tc.action))
				body := compressedLimitBody() + tc.extra
				refused, _ := h.send(t, body, "text/plain", "")
				if refused != tc.refused {
					t.Fatalf("refused=%v, want %v\n%s", refused, tc.refused, h.logs.String())
				}
				if refused {
					if tc.extra != "" && !strings.Contains(h.logs.String(), "GitHub Token") {
						t.Fatal("the refusal doesn't name the finding")
					}
					if strings.Contains(h.logs.String(), incompleteNote) {
						t.Fatal("a refused body was reported as delivered")
					}
					return
				}
				if string(h.sent[0]) != body {
					t.Fatal("delivered bytes changed")
				}
				h.requireReported(t, compressedLimit, len(body))
			})
		}
	}
}

func TestIncompleteBodyDecodeLimit(t *testing.T) {
	for _, surface := range incompleteSurfaces {
		t.Run(surface, func(t *testing.T) {
			t.Parallel()
			h := newIncompleteHarness(t, surface, incompleteConfig(false, config.ActionWarn))
			body := decodeLimitBody()
			if refused, _ := h.send(t, body, "text/plain", ""); refused {
				t.Fatalf("refused\n%s", h.logs.String())
			}
			if string(h.sent[0]) != body {
				t.Fatal("delivered bytes changed")
			}
			h.requireReported(t, wordingLimit, len(body))
		})
	}
}

func TestIncompleteBodyDeadline(t *testing.T) {
	for _, surface := range incompleteSurfaces {
		for _, tc := range []struct {
			name, extra      string
			enforce, refused bool
			status           int
		}{
			{name: "enforce", enforce: true, refused: true, status: http.StatusServiceUnavailable},
			{name: "audit"},
			{name: "audit core finding", extra: " " + fakeGitHubToken(), refused: true, status: http.StatusForbidden},
		} {
			t.Run(surface+"/"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					h := newIncompleteHarness(t, surface, incompleteConfig(tc.enforce, config.ActionWarn))
					h.logs.stall = true
					body := incompleteMarker + " " + stallText + tc.extra
					refused, status := h.send(t, body, "text/plain", "")
					if h.logs.stall {
						t.Fatal("the deadline never expired")
					}
					if refused != tc.refused {
						t.Fatalf("refused=%v, want %v\n%s", refused, tc.refused, h.logs.String())
					}
					if refused {
						if surface != "websocket" && status != tc.status {
							t.Fatalf("status %d, want %d", status, tc.status)
						}
						return
					}
					if string(h.sent[0]) != body {
						t.Fatal("delivered bytes changed")
					}
					h.requireReported(t, errRequestScanTimeout.Error(), len(body))
				})
			})
		}
	}
}

func TestIncompleteBodyUnchangedRefusals(t *testing.T) {
	packed := string(gzipBytes([]byte(compressedLimitBody())))
	for _, surface := range incompleteSurfaces {
		for _, tc := range []struct {
			name, body, contentType, coding string
			http                            bool
		}{
			{name: "JSON number", body: "[" + largeNumber + "]", contentType: contentTypeJSON},
			{name: "too large", body: strings.Repeat("a ", 1<<19+1), contentType: "text/plain"},
			{name: "parse failure", body: `{"a":`, contentType: contentTypeJSON, http: true},
			{name: "unknown coding", body: compressedLimitBody(), contentType: "text/plain", coding: "br", http: true},
			{name: "broken gzip", body: packed[:len(packed)-9], contentType: "text/plain", coding: "gzip", http: true},
		} {
			if tc.http && surface == "websocket" {
				continue // frames have no declared type or coding
			}
			t.Run(surface+"/"+tc.name, func(t *testing.T) {
				h := newIncompleteHarness(t, surface, incompleteConfig(false, config.ActionWarn))
				if refused, _ := h.send(t, tc.body, tc.contentType, tc.coding); !refused {
					t.Fatal("audit mode delivered a body it must refuse")
				}
			})
		}
	}
}

// A body in a content coding leaves as it arrived, still compressed.
func TestIncompleteBodyKeepsContentCoding(t *testing.T) {
	packed := string(gzipBytes([]byte(compressedLimitBody())))
	for _, surface := range incompleteSurfaces[:3] {
		t.Run(surface, func(t *testing.T) {
			h := newIncompleteHarness(t, surface, incompleteConfig(false, config.ActionBlock))
			if refused, _ := h.send(t, packed, "text/plain", "gzip"); refused {
				t.Fatalf("refused\n%s", h.logs.String())
			}
			if string(h.sent[0]) != packed {
				t.Fatal("delivered bytes changed")
			}
			h.requireReported(t, compressedLimit, len(packed))
		})
	}
}

// A tunnel and a socket stay open across the reload, so they must read the
// live setting.
func TestIncompleteBodyReloadToEnforce(t *testing.T) {
	for _, surface := range incompleteSurfaces {
		if raceEnabled && surface != "websocket" {
			continue
		}
		t.Run(surface, func(t *testing.T) {
			h := newIncompleteHarness(t, surface, incompleteConfig(false, config.ActionWarn))
			if refused, _ := h.send(t, compressedLimitBody(), "text/plain", ""); refused {
				t.Fatalf("audit mode refused\n%s", h.logs.String())
			}
			next := incompleteConfig(true, config.ActionWarn)
			if !h.proxy.Reload(next, scanner.MustNew(next)) {
				t.Fatal("reload failed")
			}
			if refused, _ := h.send(t, compressedLimitBody(), "text/plain", ""); !refused {
				t.Fatal("the request after the reload was delivered")
			}
		})
	}
}

// Every limit report on a socket is one record per message, and the message
// after a limited one still gets through.
func TestIncompleteWebSocketMessages(t *testing.T) {
	for _, bodyScan := range []bool{true, false} {
		t.Run(fmt.Sprintf("body_scanning_%v", bodyScan), func(t *testing.T) {
			cfg := incompleteConfig(false, config.ActionWarn)
			cfg.RequestBodyScanning.Enabled = bodyScan
			h := newIncompleteHarness(t, "websocket", cfg)
			for i, body := range []string{compressedLimitBody(), "ordinary message", compressedLimitBody()} {
				if h.sendFrame(t, ws.OpText, body) || string(h.sent[i]) != body {
					t.Fatalf("message %d did not arrive unchanged\n%s", i, h.logs.String())
				}
			}
			if got := strings.Count(h.logs.String(), incompleteNote); got != 2 {
				t.Fatalf("%d incomplete events, want 2", got)
			}
			if !h.sendFrame(t, ws.OpText, compressedLimitBody()+" "+fakeGitHubToken()) {
				t.Fatal("a core finding was delivered beside the limit")
			}
		})
	}
	t.Run("binary", func(t *testing.T) {
		h := newIncompleteHarness(t, "websocket", incompleteConfig(false, config.ActionWarn))
		body := compressedLimitBody()
		if h.sendFrame(t, ws.OpBinary, body) || string(h.sent[0]) != body {
			t.Fatalf("binary message did not arrive\n%s", h.logs.String())
		}
	})
}

func incompleteRequest(t *testing.T, cfg *config.Config, body, contentType string) BodyScanRequest {
	t.Helper()
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	return BodyScanRequest{
		policy: cfg, AuditMode: !cfg.EnforceEnabled(), Body: strings.NewReader(body), ContentType: contentType, MaxBytes: 5 << 20,
		Scanner: sc, Host: incompleteHost, Action: cfg.RequestBodyScanning.Action,
	}
}

// One field that can't be decoded must not hide wording in a later field, and
// a limited wording check must not hide a credential.
func TestIncompleteBodyFinishesOtherChecks(t *testing.T) {
	const phrase = "Orchard phrase"
	for _, size := range []int{0, 8 << 10} { // checks run in turn, then side by side
		for _, tc := range []struct {
			name, part1, part2 string
			messages           []string
			blockedBy          string // the rule that refuses the body, if any
		}{
			{name: "wording", part1: "orchard gate opens"},
			{name: "split wording", messages: []string{"orchard gate", "opens"}},
			{name: "core credential", part1: fakeGitHubToken(), blockedBy: "GitHub Token"},
			{name: "split core credential", part1: fakeAPIKey()[:10], part2: fakeAPIKey()[10:], blockedBy: "AWS Access ID"},
		} {
			if raceEnabled && (size == 0 || !strings.HasPrefix(tc.name, "split")) {
				continue
			}
			t.Run(fmt.Sprintf("%s/%d", tc.name, size), func(t *testing.T) {
				cfg := incompleteConfig(false, config.ActionWarn)
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.Patterns = append(slices.Clone(cfg.ResponseScanning.Patterns),
					config.ResponseScanPattern{Name: phrase, Regex: `(?i)orchard\s+gate\s+opens`})
				scan := func(first string) ([]byte, BodyScanResult) {
					encoded, err := json.Marshal(map[string]any{"messages": append([]string{first, strings.Repeat("filler ", size/7)}, tc.messages...), "part1": tc.part1, "part2": tc.part2})
					if err != nil {
						t.Fatal(err)
					}
					return scanRequestBody(t.Context(), incompleteRequest(t, cfg, string(encoded), contentTypeJSON))
				}
				if _, r := scan("hello"); r.InspectionIncomplete != "" || len(r.DLPMatches)+len(r.InjectionMatches) == 0 {
					t.Fatalf("control found nothing or hit a limit: %q", r.Reason)
				}
				body, r := scan(compressedLimitBody())
				if refused := isFailClosedBodyResult(r, body) || shouldHardBlockBodyCriticalDLP(r, incompleteHost, cfg); refused != (tc.blockedBy != "") {
					t.Fatalf("refused=%v: %q", refused, r.Reason)
				}
				if tc.blockedBy != "" {
					if !slices.Contains(dlpMatchNames(r.DLPMatches), tc.blockedBy) {
						t.Fatalf("credential hidden: %v", dlpMatchNames(r.DLPMatches))
					}
					return
				}
				if !slices.Contains(responseMatchNames(r.InjectionMatches), phrase) || r.InspectionIncomplete == "" || r.Clean {
					t.Fatalf("wording hidden: names=%v limit=%q", responseMatchNames(r.InjectionMatches), r.InspectionIncomplete)
				}
			})
		}
	}
}

// The deadline can pass before the checks run. During the read, the body is still
// matched as it is written before audit mode sends it. While it waits for its turn
// nothing was read at all, and a later try can pass, so it is refused.
func TestIncompleteBodyDeadlineBeforeChecks(t *testing.T) {
	redactor := func(t *testing.T, cfg *config.Config) *redact.Matcher {
		t.Helper()
		rt, err := (&Proxy{}).buildRedactionRuntimeWithScanner(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		return rt.matcher
	}
	for _, tc := range []struct {
		name                       string
		queued, redaction, enforce bool
		secret                     string
		refused                    bool
	}{
		{name: "slow read"},
		{name: "slow read of a credential", secret: " " + fakeGitHubToken(), refused: true},
		{name: "slow read enforced", enforce: true, refused: true},
		{name: "queued", queued: true, refused: true},
		{name: "queued enforced", queued: true, enforce: true, refused: true},
		{name: "queued with redaction", queued: true, redaction: true, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := incompleteConfig(tc.enforce, config.ActionWarn)
				size := 1 << 10
				if tc.queued {
					size = 3 << 20
					q := newRequestScans(1<<30, 0)
					q.live = quietMemory
					useRequestScans(t, q)
					_, release, err := q.admit(t.Context(), 32<<20)
					if err != nil {
						t.Fatal(err)
					}
					defer release()
				}
				content := strings.Repeat("a", size) + tc.secret
				req := incompleteRequest(t, cfg, content, "text/plain")
				if !tc.queued {
					req.Body = slowBody{req.Body}
				}
				if tc.redaction {
					cfg.Redaction = incompleteRedaction()
					req.RedactMatcher, req.RedactionRequired = redactor(t, cfg), true
				}
				body, r := scanRequestBody(t.Context(), req)
				if (body == nil) != tc.refused {
					t.Fatalf("refused=%v, want %v: %q", body == nil, tc.refused, r.Reason)
				}
				if tc.secret != "" {
					if r.Clean || !strings.Contains(strings.Join(dlpMatchNames(r.DLPMatches), ","), "GitHub") {
						t.Fatalf("credential in plain sight not reported: %q", r.Reason)
					}
					return
				}
				if r.Clean || r.ScanError != errRequestScanTimeout.Error() || egressBodyResult(r) != metrics.EgressUnverified {
					t.Fatalf("clean=%v error=%q", r.Clean, r.ScanError)
				}
				if !tc.refused && (string(body) != content || r.InspectionIncomplete == "" || r.Action != config.ActionWarn) {
					t.Fatalf("action=%q limit=%q", r.Action, r.InspectionIncomplete)
				}
			})
		})
	}
}

type slowBody struct{ io.Reader }

func (b slowBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == io.EOF {
		<-time.After(requestBodyScanTimeout + time.Second) // on the synctest clock
	}
	return n, err
}

func incompleteRedaction() redact.Config {
	return redact.Config{
		Enabled: true, DefaultProfile: "code", AllowlistUnparseable: []string{incompleteHost},
		Profiles: map[string]redact.ProfileSpec{"code": {Classes: []string{string(redact.ClassEmail)}}},
	}
}

func TestIncompleteBodySendsRedactedBytes(t *testing.T) {
	for _, surface := range incompleteSurfaces {
		if raceEnabled && surface != "reverse" {
			continue
		}
		t.Run(surface, func(t *testing.T) {
			cfg := incompleteConfig(false, config.ActionWarn)
			cfg.Redaction = incompleteRedaction()
			h := newIncompleteHarness(t, surface, cfg)
			address := "person" + "@" + "mail.vendor.example"
			encoded, err := json.Marshal([]string{compressedLimitBody(), "write to " + address})
			if err != nil {
				t.Fatal(err)
			}
			if refused, _ := h.send(t, string(encoded), contentTypeJSON, ""); refused {
				t.Fatalf("refused\n%s", h.logs.String())
			}
			if got := string(h.sent[0]); strings.Contains(got, address) || !strings.Contains(got, incompleteMarker) {
				t.Fatal("the redacted body was not what left")
			}
		})
	}
}

// Findings from before redaction count again when the redacted body's own
// secret scan did not finish.
func TestIncompleteBodyAfterRedaction(t *testing.T) {
	limit := scanner.TextDLPMatch{PatternName: scanner.UninspectableEncodedContentPattern, Severity: config.SeverityCritical}
	core := scanner.TextDLPMatch{PatternName: "GitHub Token", Severity: config.SeverityCritical}
	other := scanner.TextDLPMatch{PatternName: "Custom rule", Severity: config.SeverityHigh}
	for _, tc := range []struct {
		name            string
		after, before   []scanner.TextDLPMatch
		trusted, refuse bool
	}{
		{name: "nothing found", after: []scanner.TextDLPMatch{limit}},
		{name: "core before", after: []scanner.TextDLPMatch{limit}, before: []scanner.TextDLPMatch{core}, refuse: true},
		{name: "core before to a trusted host", after: []scanner.TextDLPMatch{limit}, before: []scanner.TextDLPMatch{core}, trusted: true, refuse: true},
		{name: "core before beside another", after: []scanner.TextDLPMatch{limit, other}, before: []scanner.TextDLPMatch{core}, trusted: true, refuse: true},
		{name: "limit before only", before: []scanner.TextDLPMatch{limit}, after: []scanner.TextDLPMatch{limit}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := incompleteConfig(false, config.ActionWarn)
			if tc.trusted {
				cfg.RequestBodyScanning.TrustedHosts = []string{incompleteHost}
			}
			req := BodyScanRequest{policy: cfg, AuditMode: true, Host: incompleteHost, Action: config.ActionWarn}
			r := BodyScanResult{DLPMatches: tc.after, beforeRedaction: tc.before, RedactionReport: &redact.Report{Applied: true, TotalRedactions: 1}}
			if got := !incompleteBodyDeliverable([]byte("x"), r, req, false); got != tc.refuse {
				t.Fatalf("refused=%v, want %v", got, tc.refuse)
			}
			if tc.refuse {
				return
			}
			got := deliverIncompleteBody(r, req, false)
			if shouldHardBlockBodyCriticalDLP(got, incompleteHost, cfg) || isFailClosedBodyResult(got, []byte("x")) || got.Clean {
				t.Fatal("the delivered result still blocks")
			}
		})
	}
}

// The limit is Pipelock's own, so it adds no score and no escalation blocks for
// it. A finding beside it still counts.
func TestIncompleteBodyAdaptiveNeutral(t *testing.T) {
	cfg := adaptiveConfig()
	req := BodyScanRequest{policy: cfg, AuditMode: true, Action: config.ActionWarn}
	limited := func(change func(*BodyScanResult)) BodyScanResult {
		r := BodyScanResult{ScanError: wordingLimit, continuedPastLimit: true, BodyBytes: 7}
		change(&r)
		return deliverIncompleteBody(r, req, false)
	}
	alone := limited(func(*BodyScanResult) {})
	found := limited(func(r *BodyScanResult) { r.InjectionMatches = []scanner.ResponseMatch{{PatternName: "Phrase"}} })
	if !isBodyAdaptiveExempt(scanner.ScannerContext, alone, incompleteHost, cfg) || isBodyAdaptiveExempt(scanner.ScannerContext, found, incompleteHost, cfg) {
		t.Fatal("only the limit alone is neutral")
	}
	if alone.IsWordingOnly() || found.IsWordingOnly() || bodyFailureLayer(alone, []byte("x")) != scanner.ScannerContext {
		t.Fatal("an unfinished scan was classified as a finding")
	}
	const highLevel = 2
	relay, _ := newAdaptiveWSRelay(t, highLevel)
	before := relay.rec.(*SessionState).ThreatScore()
	if relay.handleClientMessageBodyResult(audit.NewNop(), []byte("x"), alone) {
		t.Fatal("escalation refused an unfinished scan")
	}
	if after := relay.rec.(*SessionState).ThreatScore(); after != before {
		t.Fatalf("score %v became %v", before, after)
	}
}

// Delivered audit-mode incomplete scans must log action="warn" even when
// request_body_scanning.action is "block" and a non-core finding is present.
func TestIncompleteBodyAuditBlockLogsWarnAction(t *testing.T) {
	for _, surface := range incompleteSurfaces {
		t.Run(surface, func(t *testing.T) {
			action := config.ActionBlock
			if surface == "forward" || surface == "websocket" {
				action = config.ActionWarn // these refuse any finding under block
			}
			cfg := incompleteConfig(false, action)
			cfg.DLP.Patterns = append(slices.Clone(cfg.DLP.Patterns), config.DLPPattern{
				Name: "Audit NonCore Marker", Regex: `audit-noncore-[0-9]{8}`, Severity: config.SeverityHigh,
			})
			h := newIncompleteHarness(t, surface, cfg)
			body := compressedLimitBody() + " audit-noncore-12345678"
			if refused, _ := h.send(t, body, "text/plain", ""); refused {
				t.Fatalf("%s: refused in audit mode\n%s", surface, h.logs.String())
			}
			type entry struct {
				Event    string
				Action   string
				Patterns []string
			}
			found := false
			for line := range strings.SplitSeq(strings.TrimSpace(h.logs.String()), "\n") {
				var e entry
				if err := json.Unmarshal([]byte(line), &e); err != nil {
					t.Fatalf("log line: %v", err)
				}
				if e.Event == string(audit.EventBodyDLP) && strings.Contains(strings.Join(e.Patterns, ", "), incompleteNote) {
					found = true
					if e.Action != config.ActionWarn {
						t.Fatalf("%s: delivered incomplete body logged action=%q, want %q: %s", surface, e.Action, config.ActionWarn, line)
					}
				}
			}
			if !found {
				t.Fatalf("%s: no incomplete body event logged\n%s", surface, h.logs.String())
			}
			rec := httptest.NewRecorder()
			h.proxy.metrics.PrometheusHandler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
			counted := 0
			for line := range strings.SplitSeq(rec.Body.String(), "\n") {
				if strings.HasPrefix(line, "pipelock_body_dlp_hits_total{") && strings.Contains(line, `action="warn"`) {
					counted, _ = strconv.Atoi(line[strings.LastIndexByte(line, ' ')+1:])
				}
			}
			// The forward proxy also counts the finding itself.
			if want := map[bool]int{false: 1, true: 2}[surface == "forward"]; counted != want {
				t.Errorf("%s: counted %d warnings, want %d", surface, counted, want)
			}
		})
	}
}

// On audit-mode deadline expiry, a plaintext core credential separated by
// spaces must still block.
func TestIncompleteBodyDeadlineBlocksSpacedCoreCredential(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := incompleteConfig(false, config.ActionWarn)
		spacedAWS := "AKIA " + "Q9X2 " + "M7P4 " + "K8L3 " + "V6N9"
		req := incompleteRequest(t, cfg, strings.Repeat("a", 1<<10)+" "+spacedAWS, "text/plain")
		req.Body = slowBody{req.Body}
		body, r := scanRequestBody(t.Context(), req)
		if body != nil || r.Clean || !slices.Contains(dlpMatchNames(r.DLPMatches), "AWS Access ID") {
			t.Fatalf("spaced core credential bypassed audit deadline: refused=%v clean=%v matches=%v reason=%q",
				body == nil, r.Clean, dlpMatchNames(r.DLPMatches), r.Reason)
		}
	})
}

// With v3 receipts enabled, reverse proxy and WebSocket record audit-mode
// incomplete deliveries through the v3 effect gate without emitting duplicate
// legacy receipts.
func TestIncompleteBodyV3ReceiptsSuppressLegacyDuplicates(t *testing.T) {
	for _, surface := range []string{"reverse", "websocket"} {
		t.Run(surface, func(t *testing.T) {
			p, writer, dir, _ := newTestV3HTTPProxy(t, surface, false, nil, func(cfg *config.Config) {
				enforce := false
				cfg.Enforce = &enforce
				cfg.DLP.ScanEnv = false
				cfg.DNS.HostOverrides = map[string][]string{incompleteHost: {"93.184.216.34"}}
				cfg.RequestBodyScanning.Enabled = true
				cfg.RequestBodyScanning.Action = config.ActionWarn
				cfg.RequestBodyScanning.ContentEntropyEnabled = false
			})
			cfg := p.ConfigPtr().Load()
			sc := p.ScannerPtr().Load()
			var logs bytes.Buffer
			logger, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(logger.Close)
			legacy := newReceiptProxyHelperWithMetrics(t, p.metrics)
			p.receiptEmitterPtr.Store(legacy.emitter)

			body := compressedLimitBody()
			if surface == "reverse" {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				}))
				t.Cleanup(srv.Close)
				upstream, err := url.Parse(srv.URL)
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/notes", strings.NewReader(body))
				req.Header.Set("Content-Type", "text/plain")
				req.Header.Set(AgentHeader, incompleteAgent)
				rev := NewReverseProxy(upstream, p.ConfigPtr(), p.ScannerPtr(), logger, p.metrics, nil, nil, nil)
				rev.SetOwnerProxy(p)
				rev.SetReceiptEmitter(&p.receiptEmitterPtr)
				w := httptest.NewRecorder()
				rev.ServeHTTP(w, req)
				if w.Code != http.StatusOK {
					t.Fatalf("reverse status=%d body=%s", w.Code, w.Body.String())
				}
			} else {
				var wire bytes.Buffer
				if err := wsutil.WriteClientMessage(&wire, ws.OpText, []byte(body)); err != nil {
					t.Fatal(err)
				}
				relay := &wsRelay{
					proxy: p, cfg: cfg, scanner: sc, hostname: incompleteHost, targetURL: "wss://" + incompleteHost + "/notes",
					maxMsg: cfg.WebSocketProxy.MaxMessageBytes, scanText: true, allowBinary: true, agent: incompleteAgent, requestID: "incomplete", clientIP: "192.0.2.1",
					clientConn:   &receiptFrameConn{input: bytes.NewReader(wire.Bytes())},
					upstreamConn: &receiptFrameConn{input: bytes.NewReader(nil)},
				}
				_, _, _, blocked := relay.clientToUpstream(t.Context(), func() {}, 0)
				if blocked {
					t.Fatal("websocket blocked in audit mode")
				}
			}
			_ = writer.Close(t.Context(), nil)
			actions := readV3TransportActions(t, dir)
			hasV3Warn := slices.ContainsFunc(actions, func(a v3.Action) bool {
				return a.Verdict == config.ActionWarn && strings.Contains(a.Pattern, incompleteNote) && a.EffectBoundary == boundaryUpstreamSend
			})
			if !hasV3Warn {
				t.Errorf("%s: missing v3 upstream_send ActionWarn receipt", surface)
			}
			if got := len(legacy.findReceipts(t)); got != 0 {
				t.Errorf("%s: emitted %d legacy receipts while v3 receipts are enabled", surface, got)
			}
		})
	}
}

// A reverse-proxy request whose body scan did not finish must not emit a
// legacy upstream-send warning receipt when a later policy check blocks it.
func TestIncompleteBodyReverseLaterBlockSkipsSendWarnReceipt(t *testing.T) {
	cfg := incompleteConfig(false, config.ActionWarn)
	var logs bytes.Buffer
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, logger, sc, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	legacy := newReceiptProxyHelperWithMetrics(t, p.metrics)
	p.receiptEmitterPtr.Store(legacy.emitter)

	body := compressedLimitBody()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+incompleteHost+"/notes", strings.NewReader(body))
	req.RemoteAddr = "192.0.2.1:12345"
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set(AgentHeader, incompleteAgent)
	upstream := *req.URL
	upstream.Path = ""
	rev := NewReverseProxy(&upstream, p.ConfigPtr(), p.ScannerPtr(), logger, p.metrics, nil, nil, nil)
	rev.SetOwnerProxy(p)
	rev.SetReceiptEmitter(&p.receiptEmitterPtr)
	rev.SetRequestPolicyFn(func(in requestPolicyInput) requestPolicyResult {
		return requestPolicyResult{
			Block:  true,
			Info:   blockreason.Info{Reason: blockreason.RequestPolicyDeny, Layer: blockLayerRequestPolicy},
			Reason: "blocked by policy",
		}
	})
	sent := false
	rev.proxy.Transport = forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		sent = true
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	})
	w := httptest.NewRecorder()
	rev.ServeHTTP(w, req)
	if sent || w.Code != http.StatusForbidden {
		t.Fatalf("expected post-scan block (403, sent=false), got status=%d sent=%v", w.Code, sent)
	}
	for _, r := range legacy.findReceipts(t) {
		if r.ActionRecord.Verdict == config.ActionWarn && strings.Contains(r.ActionRecord.Pattern, incompleteNote) {
			t.Fatalf("emitted premature ActionWarn receipt on blocked request: %+v", r.ActionRecord)
		}
	}
}

// A client that leaves while an unfinished body is on its way upstream doesn't get
// the same receipt recorded twice.
func TestIncompleteBodyReverseCancelRecordsOneReceipt(t *testing.T) {
	cfg := incompleteConfig(false, config.ActionWarn)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	logger := audit.NewNop()
	p, err := New(cfg, logger, sc, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	legacy := newReceiptProxyHelperWithMetrics(t, p.metrics)
	p.receiptEmitterPtr.Store(legacy.emitter)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://"+incompleteHost+"/notes", strings.NewReader(compressedLimitBody()))
	req.RemoteAddr = "192.0.2.1:12345"
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set(AgentHeader, incompleteAgent)
	upstream := *req.URL
	upstream.Path = ""
	rev := NewReverseProxy(&upstream, p.ConfigPtr(), p.ScannerPtr(), logger, p.metrics, nil, nil, nil)
	rev.SetOwnerProxy(p)
	rev.SetReceiptEmitter(&p.receiptEmitterPtr)
	rev.proxy.Transport = forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		cancel()
		return nil, r.Context().Err()
	})
	w := httptest.NewRecorder()
	rev.ServeHTTP(w, req)
	receipts := legacy.findReceipts(t)
	if len(receipts) != 1 || !strings.Contains(receipts[0].ActionRecord.Pattern, incompleteNote) {
		t.Fatalf("status %d, %d receipts: %+v", w.Code, len(receipts), receipts)
	}
}

// Audit mode sends only a body it has read to the end. One whose client stopped
// sending is refused at the deadline, whatever arrived before.
func TestIncompleteBodyStalledUploadIsRefused(t *testing.T) {
	req := incompleteRequest(t, incompleteConfig(false, config.ActionWarn), "", "text/plain")
	reader, peer := net.Pipe()
	defer func() { _ = reader.Close(); _ = peer.Close() }()
	req.Body = reader
	go func() { _, _ = io.WriteString(peer, "the first half of an upload") }()
	body, r := scanRequestBodyWithin(t.Context(), req, 50*time.Millisecond)
	if body != nil || r.Clean || r.InspectionIncomplete != "" || r.ScanError != errRequestScanTimeout.Error() {
		t.Fatalf("body of %d bytes, clean=%v, unfinished=%q, error=%q", len(body), r.Clean, r.InspectionIncomplete, r.ScanError)
	}
	if !r.interruptedRequest() {
		t.Error("the refusal's own interruption would be logged as the client's")
	}
}

// The deadline of a body that audit mode sends didn't interrupt the request, so a
// cancellation after it is the client's.
func TestIncompleteBodyClientCancelAfterDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		req := incompleteRequest(t, incompleteConfig(false, config.ActionWarn), "ordinary text", "text/plain")
		req.Body = slowBody{req.Body}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		body, r := scanRequestBody(ctx, req)
		if body == nil || r.InspectionIncomplete == "" {
			t.Fatalf("not delivered: %q", r.Reason)
		}
		if r.interruptedRequest() || requestBodyClientCanceled(ctx, r) {
			t.Error("a delivered body counts as interrupted")
		}
		cancel()
		if !requestBodyClientCanceled(ctx, r) {
			t.Error("the client's cancellation is not recognized")
		}
	})
}

// Writing the log can pass the deadline after a clean scan. What the scan let
// through is still confirmed before audit mode sends the body, and a confirmation
// that fails keeps the body back.
func TestIncompleteBodyConfirmsAudienceAllows(t *testing.T) {
	for _, failure := range []error{nil, errors.New("no receipt")} {
		synctest.Test(t, func(t *testing.T) {
			log := &stallingLog{stall: true}
			content := fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":%q,"note":%q}`, "sk-"+"ant-ort01-"+strings.Repeat("a", 32), stallText)
			req := incompleteRequest(t, incompleteConfig(false, config.ActionWarn), content, contentTypeJSON)
			req.Method, req.Target, req.DisablePatterns = http.MethodPost, "https://platform.claude.com/v1/oauth/token", []string{stallPattern}
			req.OnDroppedDLP = func(scanner.TextDLPMatch, string) { _, _ = log.Write([]byte(stallPattern)) }
			var confirmed []scanner.CredentialAudienceAllow
			req.OnCredentialAudienceAllows = func(allows []scanner.CredentialAudienceAllow) error {
				confirmed = append(confirmed, allows...)
				return failure
			}
			body, r := scanRequestBody(t.Context(), req)
			if log.stall {
				t.Fatal("the deadline never expired")
			}
			if len(confirmed) != 1 {
				t.Fatalf("%d allows confirmed, want one: clean=%v reason=%q matches=%v", len(confirmed), r.Clean, r.Reason, dlpMatchNames(r.DLPMatches))
			}
			if !errors.Is(r.CredentialAudienceReceiptErr, failure) || failure == nil && (string(body) != content || r.InspectionIncomplete == "") {
				t.Fatalf("receipt error %v, unfinished %q", r.CredentialAudienceReceiptErr, r.InspectionIncomplete)
			}
		})
	}
}
