// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// dlpLayerLabel is the scanner layer label that DLP-stage blocks emit. Used
// as the expected value across multiple table cases here.
const dlpLayerLabel = "dlp"

func TestRequestBodyInspectionLimitHintKeepsUnreadUpload(t *testing.T) {
	unread := "; upload unread, " + scanner.IncompleteFileGovernedSuffix
	encoded := scanner.UninspectableEncodedContentPattern
	previous := "request body contains secret: " + encoded + unread
	current := scanner.RequestBodyInspectionLimitPrefix + encoded + unread
	var hints []string
	for _, reason := range []string{previous, current} {
		w := httptest.NewRecorder()
		setBodyResultHint(w, scanner.ScannerBodyDLP, reason)
		hints = append(hints, w.Header().Get("X-Pipelock-Hint"))
	}
	if hints[0] == "" || hints[0] != hints[1] ||
		!strings.Contains(hints[0], "encoded content exceeds") ||
		!strings.Contains(hints[0], "upload could not be fully read") {
		t.Fatalf("hints=%q", hints)
	}
}

func TestBodySizeResultHint(t *testing.T) {
	for _, reason := range []string{
		"request body exceeds max_body_bytes (1024)",
		"multipart headers exceed max_body_bytes (1024)",
		"multipart part exceeds max_body_bytes (1024)",
	} {
		t.Run(reason, func(t *testing.T) {
			w := httptest.NewRecorder()
			setBodyResultHint(w, scanner.ScannerParser, reason)
			if got := w.Header().Get("X-Pipelock-Hint"); got != "Request blocked: a protective request ceiling was exceeded." {
				t.Fatalf("hint = %q", got)
			}
		})
	}
}

func TestStrictDomainRefusalHeaders(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, method, target string
	}{
		{TransportFetch, http.MethodGet, "/fetch?url=" + url.QueryEscape("https://catalogue.example/gallery")},
		{TransportForward, http.MethodGet, "http://catalogue.example/gallery"},
		{TransportConnect, http.MethodConnect, "catalogue.example:443"},
		{TransportWS, http.MethodGet, "/ws?url=" + url.QueryEscape("ws://catalogue.example/gallery")},
		{"nested", http.MethodGet, "http://api.vendor.example/link?url=" + url.QueryEscape("https://catalogue.example/gallery")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Mode = config.ModeStrict
			cfg.APIAllowlist = []string{"api.vendor.example"}
			cfg.ForwardProxy.Enabled = true
			cfg.WebSocketProxy.Enabled = true
			p := newTestProxyWithConfig(t, cfg)
			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, nil)
			w := httptest.NewRecorder()
			p.Handler().ServeHTTP(w, req)
			resp := w.Result()
			defer func() { _ = resp.Body.Close() }()
			requestID := assertBlockRequestIDWithoutLookup(t, resp.Header)
			if got := resp.Header.Get(blockreason.HeaderSeverity); got != string(blockreason.SeverityCritical) {
				t.Errorf("severity header = %q, want critical", got)
			}
			if got := resp.Header.Get(blockreason.HeaderRetry); got != string(blockreason.RetryPolicy) {
				t.Errorf("retry header = %q, want policy", got)
			}
			info, ok := blockreason.FromHeader(resp.Header)
			if resp.StatusCode != http.StatusForbidden || !ok || info.RequestID != requestID || info.Reason != "domain_not_allowed" ||
				info.Layer != scanner.ScannerAllowlist || info.Severity != blockreason.SeverityCritical || info.Retry != blockreason.RetryPolicy {
				t.Fatalf("status %d, block info %+v, want strict domain policy refusal", resp.StatusCode, info)
			}
		})
	}
}

func TestReasonFromScanner_AllMappedLayers(t *testing.T) {
	t.Parallel()
	cases := map[string]blockreason.Reason{
		scanner.ScannerScheme:           blockreason.SchemeBlocked,
		scanner.ScannerAllowlist:        blockreason.DomainNotAllowed,
		scanner.ScannerBlocklist:        blockreason.DomainBlocklist,
		scanner.ScannerSSRF:             blockreason.SSRFPrivateIP,
		scanner.ScannerCoreSSRF:         blockreason.SSRFPrivateIP,
		scanner.ScannerSSRFMetadata:     blockreason.SSRFMetadata,
		scanner.ScannerEntropy:          blockreason.PathEntropy,
		scanner.ScannerSubdomainEntropy: blockreason.SubdomainEntropy,
		scanner.ScannerLength:           blockreason.URLLength,
		scanner.ScannerRateLimit:        blockreason.RateLimit,
		scanner.ScannerDataBudget:       blockreason.DataBudget,
		scanner.ScannerDLP:              blockreason.DLPMatch,
		scanner.ScannerCoreDLP:          blockreason.DLPMatch,
		scanner.ScannerParser:           blockreason.ParseError,
		scanner.ScannerContext:          blockreason.ParseError,
		scannerLabelBodyDLP:             blockreason.DLPMatch,
		scannerLabelBodyPromptInjection: blockreason.PromptInjection,
		scannerLabelBodyEntropy:         blockreason.BodyEntropy,
		scannerLabelAddressProtection:   blockreason.DLPMatch,
		scannerLabelRedaction:           blockreason.RedactionFailure,
		scannerLabelUnavailable:         blockreason.PatternUnavailable,
	}
	for label, want := range cases {
		t.Run(label, func(t *testing.T) {
			got := reasonFromScanner(label)
			if got != want {
				t.Errorf("reasonFromScanner(%q) = %q, want %q", label, got, want)
			}
		})
	}
}

func TestReasonFromScanner_UnknownLayerReturnsParseError(t *testing.T) {
	t.Parallel()
	// Unknown layer must not return an empty Reason; that would emit an
	// empty header on the wire. ParseError is the documented sentinel.
	got := reasonFromScanner("nonexistent_layer")
	if got != blockreason.ParseError {
		t.Errorf("unknown layer = %q, want ParseError", got)
	}
}

func TestReasonFromResult_DisambiguatesEntropyGate(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		result scanner.Result
		want   blockreason.Reason
	}{
		{"query param", scanner.Result{Scanner: scanner.ScannerEntropy, Reason: `high entropy query param "sig" (4.50 > 4.00 threshold)`}, blockreason.QueryEntropy},
		{"query key", scanner.Result{Scanner: scanner.ScannerEntropy, Reason: `high entropy query key "opaque" (4.50 > 4.00 threshold)`}, blockreason.QueryEntropy},
		{"path", scanner.Result{Scanner: scanner.ScannerEntropy, Reason: "high entropy path segment (4.50 > 4.00 threshold)"}, blockreason.PathEntropy},
		{"unknown entropy prose", scanner.Result{Scanner: scanner.ScannerEntropy, Reason: "future entropy finding"}, blockreason.PathEntropy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := reasonFromResult(tc.result); got != tc.want {
				t.Fatalf("reasonFromResult(%#v) = %q, want %q", tc.result, got, tc.want)
			}
		})
	}
}

func TestWriteBlockedError_EntropyReasonMatchesGate(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		result scanner.Result
		want   blockreason.Reason
	}{
		{"query", scanner.Result{Scanner: scanner.ScannerEntropy, Reason: `high entropy query param "sig" (4.50 > 4.00 threshold)`}, blockreason.QueryEntropy},
		{"path", scanner.Result{Scanner: scanner.ScannerEntropy, Reason: "high entropy path segment (4.50 > 4.00 threshold)"}, blockreason.PathEntropy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			writeBlockedError(w, blockInfoForResult(tc.result), "blocked: "+tc.result.Reason, http.StatusForbidden)
			if got := w.Header().Get(blockreason.HeaderReason); got != string(tc.want) {
				t.Fatalf("%s = %q, want %q", blockreason.HeaderReason, got, tc.want)
			}
			if got := w.Header().Get(blockreason.HeaderLayer); got != scanner.ScannerEntropy {
				t.Fatalf("%s = %q, want %q", blockreason.HeaderLayer, got, scanner.ScannerEntropy)
			}
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), tc.result.Reason) {
				t.Fatalf("response = status %d body %q, want unchanged block body", w.Code, w.Body.String())
			}
		})
	}
}

func TestBlockInfo_DerivesTripleAndLayer(t *testing.T) {
	t.Parallel()
	for _, scannerLabel := range []string{scanner.ScannerDLP, scanner.ScannerCoreDLP} {
		t.Run(scannerLabel, func(t *testing.T) {
			got := blockInfo(scannerLabel)
			if got.Reason != blockreason.DLPMatch {
				t.Errorf("Reason = %q, want %q", got.Reason, blockreason.DLPMatch)
			}
			if got.Severity != blockreason.SeverityCritical {
				t.Errorf("Severity = %q, want %q", got.Severity, blockreason.SeverityCritical)
			}
			if got.Retry != blockreason.RetryNone {
				t.Errorf("Retry = %q, want %q", got.Retry, blockreason.RetryNone)
			}
			if got.Layer != scannerLabel {
				t.Errorf("Layer = %q, want %q", got.Layer, scannerLabel)
			}
		})
	}
}

func TestBlockInfoFor_NoLayerWhenEmpty(t *testing.T) {
	t.Parallel()
	got := blockInfoFor(blockreason.AirlockActive, "")
	if got.Reason != blockreason.AirlockActive {
		t.Errorf("Reason = %q, want %q", got.Reason, blockreason.AirlockActive)
	}
	if got.Severity != blockreason.SeverityCritical {
		t.Errorf("Severity = %q, want %q", got.Severity, blockreason.SeverityCritical)
	}
	if got.Retry != blockreason.RetryTransient {
		t.Errorf("Retry = %q, want %q", got.Retry, blockreason.RetryTransient)
	}
	if got.Layer != "" {
		t.Errorf("Layer = %q, want empty", got.Layer)
	}
}

func TestBlockInfoFor_LayerSetWhenProvided(t *testing.T) {
	t.Parallel()
	got := blockInfoFor(blockreason.EnvelopeVerifyFailed, "mediation_envelope")
	if got.Layer != "mediation_envelope" {
		t.Errorf("Layer = %q, want mediation_envelope", got.Layer)
	}
}

func TestWriteBlockedError_SetsHeadersBeforeStatus(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	info := blockInfoFor(blockreason.DLPMatch, scanner.ScannerDLP)
	writeBlockedError(w, info, "blocked: dlp", 403)

	if got := w.Code; got != 403 {
		t.Errorf("status = %d, want 403", got)
	}
	if got := w.Header().Get(blockreason.HeaderReason); got != "dlp_match" {
		t.Errorf("HeaderReason = %q, want dlp_match", got)
	}
	if got := w.Header().Get(blockreason.HeaderVersion); got != "1" {
		t.Errorf("HeaderVersion = %q, want 1", got)
	}
	if got := w.Header().Get(blockreason.HeaderSeverity); got != "critical" {
		t.Errorf("HeaderSeverity = %q, want critical", got)
	}
	if got := w.Header().Get(blockreason.HeaderRetry); got != string(blockreason.RetryNone) {
		t.Errorf("HeaderRetry = %q, want none", got)
	}
	if got := w.Header().Get(blockreason.HeaderLayer); got != dlpLayerLabel {
		t.Errorf("HeaderLayer = %q, want %s", got, dlpLayerLabel)
	}
	// Body still carries the human-readable message; headers are additive.
	if w.Body.String() == "" {
		t.Errorf("body empty; expected human-readable block message")
	}
}

// The stripper sits in front of the proxy handler, which hijacks CONNECT
// tunnels and flushes streams through type assertions on the writer.
func TestLookupHintStripperKeepsHijackAndFlush(t *testing.T) {
	var (
		_ http.Hijacker = (*lookupHintFlushHijacker)(nil)
		_ http.Flusher  = (*lookupHintFlushHijacker)(nil)
	)
	p := &Proxy{omitEventLookupHints: true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w = p.eventLookupWriter(w)
		w.Header().Set(blockreason.HeaderOperator, "pipelock explain event req-1")
		w.Header().Set(blockreason.HeaderRequestID, "req-1")
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "writer cannot hijack", http.StatusInternalServerError)
			return
		}
		conn, buf, err := hijacker.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nX-Hijacked: yes\r\nContent-Length: 0\r\n\r\n")
		_ = buf.Flush()
	}))
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Header.Get("X-Hijacked") != "yes" {
		t.Errorf("hijack did not pass through: status %d, headers %v", resp.StatusCode, resp.Header)
	}
}

func TestLookupHintStripperRemovesOperatorOnEveryWritePath(t *testing.T) {
	tests := []struct {
		name  string
		write func(http.ResponseWriter)
	}{
		{"write header", func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }},
		{"implicit header on write", func(w http.ResponseWriter) { _, _ = w.Write([]byte("blocked")) }},
		{"flush", func(w http.ResponseWriter) { w.(http.Flusher).Flush() }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			p := &Proxy{omitEventLookupHints: true}
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w = p.eventLookupWriter(w)
				w.Header().Set(blockreason.HeaderOperator, "pipelock explain event req-1")
				w.Header().Set(blockreason.HeaderRequestID, "req-1")
				tc.write(w)
			}).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
			if got := rec.Result().Header.Get(blockreason.HeaderOperator); got != "" {
				t.Errorf("operator header survived: %q", got)
			}
			if rec.Result().Header.Get(blockreason.HeaderRequestID) != "req-1" {
				t.Error("the request ID header must be kept")
			}
		})
	}
}

// TestEventLookupHintFollowsAuditLogger pins the default for the main
// proxy listener: a refusal offers the explain command only when blocked
// events are appended to a JSON file. JSON on stdout is not that file.
func TestEventLookupHintFollowsAuditLogger(t *testing.T) {
	newLogger := func(t *testing.T, format, output string, includeBlocked bool) *audit.Logger {
		t.Helper()
		var stream strings.Builder
		filePath := ""
		if output == "file" || output == "both" {
			filePath = filepath.Join(t.TempDir(), "audit.jsonl")
		}
		logger, err := audit.NewWithStream(format, output, filePath, false, includeBlocked, &stream)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(logger.Close)
		return logger
	}
	for _, tc := range []struct {
		name     string
		logger   func(t *testing.T) *audit.Logger
		override *bool
		want     bool
	}{
		{name: "no-op logger", logger: func(*testing.T) *audit.Logger { return audit.NewNop() }},
		{name: "text console", logger: func(t *testing.T) *audit.Logger { return newLogger(t, "text", "stdout", true) }},
		{name: "json console", logger: func(t *testing.T) *audit.Logger { return newLogger(t, "json", "stdout", true) }},
		{name: "blocked events off", logger: func(t *testing.T) *audit.Logger { return newLogger(t, "json", "file", false) }},
		{name: "json file", logger: func(t *testing.T) *audit.Logger { return newLogger(t, "json", "file", true) }, want: true},
		{name: "text file", logger: func(t *testing.T) *audit.Logger { return newLogger(t, "text", "file", true) }, want: true},
		{name: "text both", logger: func(t *testing.T) *audit.Logger { return newLogger(t, "text", "both", true) }, want: true},
		{name: "explicit on", logger: func(*testing.T) *audit.Logger { return audit.NewNop() }, override: ptrBool(true), want: true},
		{name: "explicit off", logger: func(t *testing.T) *audit.Logger { return newLogger(t, "json", "file", true) }, override: ptrBool(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Proxy{logger: tc.logger(t)}
			if tc.override != nil {
				WithEventLookupHints(*tc.override)(p)
			}
			rec := httptest.NewRecorder()
			w := p.eventLookupWriter(rec)
			w.Header().Set(blockreason.HeaderOperator, "pipelock explain event req-1")
			w.Header().Set(blockreason.HeaderRequestID, "req-1")
			w.WriteHeader(http.StatusForbidden)
			if got := rec.Header().Get(blockreason.HeaderOperator) != ""; got != tc.want {
				t.Fatalf("lookup command offered = %v, want %v", got, tc.want)
			}
			if rec.Header().Get(blockreason.HeaderRequestID) != "req-1" {
				t.Fatal("request ID must survive regardless of the lookup command")
			}
		})
	}
}

// TestLookupHintStripperMirrorsWriterCapabilities pins that the stripper never
// claims a capability the wrapped writer lacks. CONNECT and WebSocket code
// type-assert http.Hijacker and answer 500 when it is missing; a wrapper that
// always claimed it would send them down the hijack-failed path instead.
func TestLookupHintStripperMirrorsWriterCapabilities(t *testing.T) {
	recorder := httptest.NewRecorder() // flushes, cannot hijack
	for _, tc := range []struct {
		name                string
		writer              http.ResponseWriter
		wantFlush, wantJack bool
	}{
		{name: "plain", writer: struct{ http.ResponseWriter }{recorder}},
		{name: "flusher", writer: recorder, wantFlush: true},
		{name: "hijacker", writer: struct {
			http.ResponseWriter
			http.Hijacker
		}{recorder, nil}, wantJack: true},
		{name: "both", writer: struct {
			http.ResponseWriter
			http.Flusher
			http.Hijacker
		}{recorder, recorder, nil}, wantFlush: true, wantJack: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newLookupHintStripper(tc.writer)
			if _, ok := w.(http.Flusher); ok != tc.wantFlush {
				t.Errorf("Flusher = %v, want %v", ok, tc.wantFlush)
			}
			if _, ok := w.(http.Hijacker); ok != tc.wantJack {
				t.Errorf("Hijacker = %v, want %v", ok, tc.wantJack)
			}
			w.Header().Set(blockreason.HeaderOperator, "pipelock explain event req-1")
			w.WriteHeader(http.StatusForbidden)
			if w.Header().Get(blockreason.HeaderOperator) != "" {
				t.Error("operator command was not stripped")
			}
		})
	}
}
