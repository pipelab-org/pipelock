// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

type blockedBodyTestOptions struct {
	tune    func(*config.Config)
	header  http.Header
	prepare func(*http.Request)
	marker  string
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
		// Nothing listens here, so a body that got through would be a 502.
		upstream := &url.URL{Scheme: "http", Host: "127.0.0.1:1"}
		NewReverseProxy(upstream, &cfgPtr, &scPtr, logger, m, nil, nil, nil).ServeHTTP(w, r)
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
			if got := events[0]["body_bytes"]; got != float64(len(body)) {
				t.Errorf("body_bytes = %v, want %d", got, len(body))
			}
			if reason, _ := events[0]["reason"].(string); reason == "" || strings.Contains(reason, "body_bytes") {
				t.Errorf("reason = %q", reason)
			}
		})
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
				if got := events[0]["body_bytes"]; got != tt.want {
					t.Errorf("body_bytes = %v, want %v", got, tt.want)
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
		{"quoted printable", "--sample\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=" + marker + "\r\n--sample--\r\n", "quoted-printable", multipart},
		{"base64", "--sample\r\nContent-Transfer-Encoding: base64\r\n\r\n!" + marker + "\r\n--sample--\r\n", "at input byte 0", multipart},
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

func TestReverseUnreadBodyBlockOmitsAddressText(t *testing.T) {
	const addressPrefix = "0x742daa"
	body := "Rar!\x1a\x07\x01\x00 " + addressPrefix + "aaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "f2bd3e"
	events := blockedBodyEvents(t, "reverse", body, blockedBodyTestOptions{
		header: http.Header{"Content-Type": {"application/octet-stream"}},
		tune: func(cfg *config.Config) {
			cfg.Enforce = ptrBool(true)
			cfg.RequestBodyScanning.Action = config.ActionBlock
			cfg.AddressProtection.Enabled = true
			cfg.AddressProtection.Action = config.ActionBlock
			cfg.AddressProtection.UnknownAction = config.ActionAllow
			cfg.AddressProtection.Similarity.PrefixLength = 4
			cfg.AddressProtection.Similarity.SuffixLength = 4
			cfg.AddressProtection.Chains.ETH = ptrBool(true)
			cfg.AddressProtection.AllowedAddresses = []string{"0x742d35cc6634c0532925a3b844bc9e7595f2bd3e"}
		},
	})
	if len(events) != 1 || events[0]["body_bytes"] != float64(len(body)) {
		t.Fatalf("expected one block event with the received size, got %v", events)
	}
	reason, _ := events[0]["reason"].(string)
	if !strings.Contains(reason, "address poisoning") || !strings.Contains(reason, "RAR upload not fully read") {
		t.Fatal("audit reason lost a refusal diagnostic")
	}
	if strings.Contains(reason, addressPrefix) {
		t.Fatal("audit reason contains a fragment of the address supplied in the body")
	}
}
