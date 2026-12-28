// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

type blockedBodyTestOptions struct {
	onBodyDLP func(map[string]any)
	tune      func(*config.Config)
	header    http.Header
	prepare   func(*http.Request)
	marker    string
	// relayContext wraps the WebSocket relay's context.
	relayContext func(context.Context, context.CancelFunc) context.Context
}

// blockedBodyEvents sends one body through a transport that must refuse it and
// returns the block events the audit log recorded.
func blockedBodyEvents(t *testing.T, surface, body string, opts blockedBodyTestOptions) []map[string]any {
	t.Helper()
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionWarn
	cfg.RequestBodyScanning.ContentEntropyEnabled = false
	cfg.AdaptiveEnforcement.Enabled = false
	cfg.ResponseScanning.Enabled = true
	if opts.tune != nil {
		opts.tune(cfg)
	}
	var log bytes.Buffer
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, &log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	m := metrics.New()
	p, err := New(cfg, logger, sc, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		t.Errorf("%s forwarded the body", surface)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	p.client = &http.Client{Transport: rt}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example/notes", strings.NewReader(body))
	r.ContentLength = -1 // a length over the limit is refused before the read
	r.Header.Set("Content-Type", "application/json")
	for name, values := range opts.header {
		r.Header[name] = values
	}
	if opts.prepare != nil {
		opts.prepare(r)
	}
	w := httptest.NewRecorder()
	switch surface {
	case "forward":
		p.handleForwardHTTP(w, r)
	case "intercept":
		newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: logger, Metrics: m, ClientIP: "192.0.2.1", RequestID: "blocked-body", Proxy: p}, rt).ServeHTTP(w, r)
	case "reverse":
		var cfgPtr atomic.Pointer[config.Config]
		var scPtr atomic.Pointer[scanner.Scanner]
		cfgPtr.Store(cfg)
		scPtr.Store(sc)
		rp := NewReverseProxy(&url.URL{Scheme: "http", Host: "api.vendor.example"}, &cfgPtr, &scPtr, logger, m, nil, nil, nil)
		rp.proxy.Transport = rt
		rp.ServeHTTP(w, r)
	case "websocket":
		var wire bytes.Buffer
		if err := wsutil.WriteClientMessage(&wire, ws.OpText, []byte(body)); err != nil {
			t.Fatal(err)
		}
		relay := &wsRelay{
			proxy: p, cfg: cfg, scanner: sc, hostname: "api.vendor.example", targetURL: "wss://api.vendor.example/notes",
			maxMsg: cfg.WebSocketProxy.MaxMessageBytes, scanText: true,
			clientConn:   &receiptFrameConn{input: bytes.NewReader(wire.Bytes())},
			upstreamConn: &receiptFrameConn{input: bytes.NewReader(nil)},
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if opts.relayContext != nil {
			ctx = opts.relayContext(ctx, cancel)
		}
		if _, _, _, blocked := relay.clientToUpstream(ctx, cancel, time.Minute); !blocked {
			t.Fatal("websocket delivered the body")
		}
		w.Code = http.StatusForbidden
	}
	if w.Code != http.StatusForbidden {
		t.Fatalf("%s status = %d, want 403: %s", surface, w.Code, w.Body)
	}
	if opts.marker != "" {
		if strings.Contains(w.Body.String(), opts.marker) {
			t.Error("client response contains private input marker")
		}
		if strings.Contains(log.String(), opts.marker) {
			t.Error("audit log contains private input marker")
		}
	}
	var events []map[string]any
	for line := range strings.Lines(log.String()) {
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		if event["event"] == string(audit.EventBodyDLP) && opts.onBodyDLP != nil {
			opts.onBodyDLP(event)
		}
		if event["event"] == string(audit.EventBlocked) || event["event"] == string(audit.EventWSBlocked) {
			events = append(events, event)
		}
	}
	return events
}

// A body whose scan could not finish is refused on every path. Each path has
// to record that block once, with the size of the body and nothing else from
// it, so an operator can tell a large request from a small odd one.
func TestUnfinishedBodyScanLogsOneBlockWithSize(t *testing.T) {
	// Unpacks past the inspection limit, so the scan cannot finish.
	oversized := base64.StdEncoding.EncodeToString(gzipUpload(t, strings.Repeat(" ", 9<<20)))
	body := `{"file":"` + oversized + `"}`
	for _, surface := range []string{"forward", "intercept", "websocket", "reverse"} {
		t.Run(surface, func(t *testing.T) {
			events := blockedBodyEvents(t, surface, body, blockedBodyTestOptions{})
			if len(events) != 1 {
				t.Fatalf("block events = %d, want 1: %v", len(events), events)
			}
			if events[0]["scanner"] != scanner.ScannerContext || events[0]["block_class"] != audit.BlockClassInfrastructureError || events[0]["mitre_technique"] != nil {
				t.Errorf("unfinished inspection classified as a finding: %v", events[0])
			}
			if got := events[0]["body_bytes"]; got != float64(len(body)) {
				t.Errorf("body_bytes = %v, want %d", got, len(body))
			}
			if reason, _ := events[0]["reason"].(string); reason == "" || strings.Contains(reason, "body_bytes") {
				t.Errorf("reason = %q", reason)
			}
		})
	}
}

func TestBodyNumberLimitIsNotExfiltration(t *testing.T) {
	for _, surface := range []string{"forward", "intercept", "reverse", "websocket"} {
		t.Run(surface, func(t *testing.T) {
			events := blockedBodyEvents(t, surface, `[1e10001]`, blockedBodyTestOptions{tune: func(cfg *config.Config) { cfg.RequestBodyScanning.Action = config.ActionBlock }})
			if len(events) != 1 || events[0]["mitre_technique"] != nil || events[0]["block_class"] != audit.BlockClassInfrastructureError {
				t.Errorf("number limit classified as a finding: %v", events)
			}
		})
	}
}

// The companion body_dlp event must agree with the block even when a
// collector processes each record independently.
func TestBodyDLPInspectionEvidence(t *testing.T) {
	packed := base64.StdEncoding.EncodeToString(gzipUpload(t, strings.Repeat(" ", 9<<20)))
	for _, surface := range []string{"forward", "reverse"} {
		for _, tc := range []struct {
			name, note, file string
			finding          bool
		}{
			{"limit", "ordinary", packed, false},
			{"finding", "ordinary-example-marker", "ordinary", true},
			{"mixed", "ordinary-example-marker", packed, true},
		} {
			t.Run(surface+"/"+tc.name, func(t *testing.T) {
				var seen int
				body := fmt.Sprintf(`{"note":%q,"file":%q}`, tc.note, tc.file)
				blockedBodyEvents(t, surface, body, blockedBodyTestOptions{
					tune: func(cfg *config.Config) {
						cfg.RequestBodyScanning.Action = config.ActionBlock
						cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
							Name: "example marker", Regex: "ordinary-example-marker", Severity: config.SeverityHigh,
						})
					},
					onBodyDLP: func(event map[string]any) {
						seen++
						if event["request_id"] == nil || event["action"] != config.ActionBlock || event["patterns"] == nil {
							t.Error("missing body inspection evidence")
						}
						if tc.finding {
							if event["mitre_technique"] != "T1048" || event["block_class"] != nil {
								t.Error("lost DLP finding")
							}
						} else if event["mitre_technique"] != nil || event["block_class"] != audit.BlockClassInfrastructureError {
							t.Error("inspection limit reported as exfiltration")
						}
					},
				})
				if seen != 1 {
					t.Errorf("got %d body_dlp events", seen)
				}
			})
		}
	}
}

// A finding that blocks a WebSocket message takes a branch of its own.
func TestWebSocketFindingBlockLogsSize(t *testing.T) {
	body := `{"key":"` + "AKIA" + "Q9W8E7R6T5Y4U3I2" + `"}`
	events := blockedBodyEvents(t, "websocket", body, blockedBodyTestOptions{tune: func(cfg *config.Config) {
		cfg.RequestBodyScanning.Action = config.ActionBlock
	}})
	if len(events) != 1 || events[0]["body_bytes"] != float64(len(body)) {
		t.Fatalf("block events = %v, want one with body_bytes %d", events, len(body))
	}
}

// The size is what was received, before decompression, and is left out when
// the body was not read to its end.
func TestBlockedBodySizeIsTheReceivedSize(t *testing.T) {
	small := func(cfg *config.Config) { cfg.RequestBodyScanning.MaxBodyBytes = 64 }
	packed := string(gzipUpload(t, strings.Repeat("a", 4096)))
	for _, tt := range []struct {
		name, body string
		header     http.Header
		want       any
	}{
		{"unpacks past the limit", packed, http.Header{"Content-Encoding": {"gzip"}}, float64(len(packed))},
		{"longer than the limit", strings.Repeat("a", 65), nil, nil},
		{"unsupported coding is not read", "abc", http.Header{"Content-Encoding": {"br"}}, nil},
	} {
		for _, surface := range []string{"forward", "intercept", "reverse"} {
			t.Run(tt.name+"/"+surface, func(t *testing.T) {
				events := blockedBodyEvents(t, surface, tt.body, blockedBodyTestOptions{tune: small, header: tt.header})
				if len(events) != 1 {
					t.Fatalf("block events = %d, want 1: %v", len(events), events)
				}
				if got, present := events[0]["body_bytes"]; got != tt.want || present != (tt.want != nil) {
					t.Errorf("body_bytes = %v (present %v), want %v", got, present, tt.want)
				}
			})
		}
	}
}

func TestBlockedBodyDiagnosticsOmitPrivateInput(t *testing.T) {
	marker := "private" + "-input-marker"
	multipart := http.Header{"Content-Type": {"multipart/form-data; boundary=sample"}}
	for _, tc := range []struct {
		name, body, reason string
		header             http.Header
	}{
		{"multipart header", "--sample\r\n" + marker + " no colon\r\n\r\ntext\r\n--sample--\r\n", "multipart parse error", multipart},
		{"multipart encoding", "--sample\r\nContent-Transfer-Encoding: " + marker + "\r\n\r\ntext\r\n--sample--\r\n", "unsupported multipart part content-transfer-encoding", multipart},
		{"multipart cut off", marker, "body ended before the next part", multipart},
		{"multipart header line", "--sample\r\nX-Example: a\r\n" + marker + "\r\n\r\ntext\r\n--sample--\r\n", "multipart", multipart},
		{"json cut off", `{"note":"` + marker, "decoding JSON body for DLP: unexpected EOF", http.Header{"Content-Type": {"application/json"}}},
		{"quoted printable", "--sample\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=" + marker + "\r\n--sample--\r\n", "quoted-printable", multipart},
		{"base64", "--sample\r\nContent-Transfer-Encoding: base64\r\n\r\n!" + marker + "\r\n--sample--\r\n", "at input byte 0", multipart},
		{"stacked content encoding", "text", scanner.UnscannedEncodingSuffix, http.Header{"Content-Encoding": {"br, " + marker}}},
		{"known content encoding", "text", `Content-Encoding "zstd"; `, http.Header{"Content-Encoding": {"ZSTD"}}},
		{"content encoding", "text", scanner.UnscannedEncodingSuffix, http.Header{"Content-Encoding": {marker}}},
	} {
		for _, surface := range []string{"forward", "intercept", "reverse"} {
			t.Run(tc.name+"/"+surface, func(t *testing.T) {
				events := blockedBodyEvents(t, surface, tc.body, blockedBodyTestOptions{header: tc.header, marker: marker})
				if len(events) != 1 {
					t.Fatalf("got %d block events, want 1", len(events))
				}
				reason, _ := events[0]["reason"].(string)
				if !strings.Contains(reason, tc.reason) {
					t.Errorf("audit reason lacks %q", tc.reason)
				}
			})
		}
	}
}

// A failed read can carry text from the other side. The refusal names only its kind.
func TestReadFailureReasonOmitsTheError(t *testing.T) {
	marker := "private" + "-input-marker"
	for want, err := range map[string]error{
		"error reading request body: unexpected EOF":            io.ErrUnexpectedEOF,
		"error reading request body: context canceled":          context.Canceled,
		"error reading request body: context deadline exceeded": context.DeadlineExceeded,
		"error reading request body: read failed":               errors.New("peer sent"),
	} {
		body := io.MultiReader(strings.NewReader("text"), iotest.ErrReader(fmt.Errorf("%s: %w", marker, err)))
		replay, result := scanRequestBody(t.Context(), BodyScanRequest{Body: body, MaxBytes: 1 << 10})
		if replay != nil || result.Clean || result.Reason != want {
			t.Errorf("replay %d bytes, clean %v, reason %q, want %q", len(replay), result.Clean, result.Reason, want)
		}
		if result.BodyBytes != 0 {
			t.Errorf("body_bytes = %d for a body that was not read to its end", result.BodyBytes)
		}
	}
}

func TestProtocolScanEncodingRefusalOmitsTheHeader(t *testing.T) {
	marker := "private" + "-input-marker"
	for _, coding := range []string{marker, "gzip, " + marker} {
		_, _, _, err := readForwardBodyForProtocolScan(strings.NewReader("text"), coding, 1<<10, nil)
		if err == nil || !strings.Contains(err.Error(), scanner.UnscannedEncodingSuffix) || strings.Contains(err.Error(), marker) {
			t.Errorf("error = %v, want a refusal without the header text", err)
		}
	}
}

func TestTrailerRefusalLogsFullyReadBodySize(t *testing.T) {
	const body = "test payload"
	withTrailer := func(r *http.Request) {
		r.Trailer = http.Header{"X-Example": {"placeholder"}}
	}
	for _, surface := range []string{"forward", "intercept", "reverse"} {
		t.Run(surface, func(t *testing.T) {
			events := blockedBodyEvents(t, surface, body, blockedBodyTestOptions{prepare: withTrailer})
			if len(events) != 1 || events[0]["body_bytes"] != float64(len(body)) {
				t.Fatalf("block events = %v, want one with body_bytes %d", events, len(body))
			}
		})
	}
}

func TestBodyBlockDetailPreservesFindings(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "example warning", Regex: "ordinary-example-marker", Severity: config.SeverityHigh, Action: config.ActionWarn,
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	warning := sc.ScanTextForDLP(t.Context(), "ordinary-example-marker")
	if !warning.Clean || len(warning.InformationalMatches) != 1 || !warning.InformationalMatches[0].Warn {
		t.Fatal("expected one warning without enforcement")
	}
	limit := scanner.TextDLPMatch{PatternName: scanner.UninspectableEncodedContentPattern}
	found := scanner.TextDLPMatch{PatternName: "example"}
	for _, tc := range []struct {
		name   string
		result BodyScanResult
		want   string
	}{
		{"unfinished", BodyScanResult{ScanError: "interrupted"}, audit.BlockClassInfrastructureError},
		{"limit", BodyScanResult{ScanError: "interrupted", DLPMatches: []scanner.TextDLPMatch{limit}}, audit.BlockClassInfrastructureError},
		{"warning before stop", BodyScanResult{ScanError: "interrupted", DLPMatches: []scanner.TextDLPMatch{limit, warning.InformationalMatches[0]}}, ""},
		{"mixed", BodyScanResult{ScanError: "interrupted", DLPMatches: []scanner.TextDLPMatch{limit, found}}, ""},
		{"entropy", BodyScanResult{ScanError: "interrupted", EntropyFinding: &ContentEntropyFinding{}}, ""},
		{"complete", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{found}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := bodyBlockDetail(tc.result).Class; got != tc.want {
				t.Errorf("block class = %q, want %q", got, tc.want)
			}
		})
	}
}
