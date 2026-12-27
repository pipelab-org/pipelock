// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestProxyA2AResponseStricterAction(t *testing.T) {
	for _, transport := range []string{"forward", "intercept"} {
		for _, action := range []string{config.ActionWarn, config.ActionAsk, config.ActionBlock} {
			for _, direction := range []string{"response", "stream"} {
				t.Run(transport+"/"+action+"/"+direction, func(t *testing.T) {
					cfg := config.Defaults()
					cfg.Internal = nil
					cfg.A2AScanning.Enabled = true
					cfg.A2AScanning.Action = config.ActionWarn
					cfg.RequestBodyScanning.Enabled = false
					cfg.ResponseScanning.Action = action
					cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
					cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.example"}
					body := `{"url":"https://blocked.example/message"}`
					contentType := "application/a2a+json"
					if direction == "stream" {
						contentType = "text/event-stream"
						body = "data: " + body + "\n\n"
					}
					w, hits, met := driveProxyA2AHardening(t, transport, `{"text":"hello"}`, body, contentType, cfg)
					if hits != 1 {
						t.Fatalf("response scan must decide after reaching upstream: hits=%d", hits)
					}
					wantBlock := action == config.ActionBlock || action == config.ActionAsk
					if direction == "stream" {
						if w.Body.Len() != 0 {
							t.Fatalf("single-event finding must be withheld: %.300s", w.Body.String())
						}
						families, err := met.Registry().Gather()
						if err != nil {
							t.Fatal(err)
						}
						metricName := "pipelock_scanner_hits_total"
						if transport == "intercept" {
							metricName = "pipelock_tls_response_blocked_total"
						}
						var blocks float64
						for _, family := range families {
							if family.GetName() == metricName {
								for _, metric := range family.GetMetric() {
									blocks += metric.GetCounter().GetValue()
								}
							}
						}
						want := float64(0)
						if wantBlock {
							want = 1
						}
						if blocks != want {
							t.Fatalf("stream finding must retain stricter action: blocks=%g want=%g", blocks, want)
						}
					} else if wantBlock && w.Code != http.StatusForbidden {
						t.Fatalf("stricter response action must win: status=%d body=%.300s", w.Code, w.Body.String())
					} else if action == config.ActionWarn && (w.Code != http.StatusOK || w.Body.String() != body) {
						t.Fatalf("warn finding must retain response: status=%d body=%.300s", w.Code, w.Body.String())
					}
				})
			}
		}
	}
}

func TestA2AResponseDecisionBlocks_LegacyAskParity(t *testing.T) {
	finding := mcp.A2AScanResult{Clean: false, Action: config.ActionWarn, Reason: "blocked url"}
	for _, tc := range []struct {
		action string
		want   bool
	}{
		{action: config.ActionBlock, want: true},
		{action: config.ActionAsk, want: true},
		{action: config.ActionWarn, want: false},
	} {
		cfg := config.Defaults()
		cfg.A2AScanning.Enabled = true
		cfg.A2AScanning.Action = config.ActionWarn
		cfg.ResponseScanning.Enabled = true
		cfg.ResponseScanning.Action = tc.action
		if _, got := a2aResponseDecisionBlocks(cfg, finding); got != tc.want {
			t.Errorf("a2aResponseDecisionBlocks(response_scanning.action=%q) = %t, want %t", tc.action, got, tc.want)
		}
	}
}

func TestProxyA2AResponseLegacyAskAuditMatrix(t *testing.T) {
	cases := []struct {
		name            string
		enforce         bool
		a2aAction       string
		responseEnabled bool
		responseAction  string
		wantBlock       bool
		wantVerdict     string
	}{
		{name: "enforce_true_a2a_warn_resp_ask", enforce: true, a2aAction: config.ActionWarn, responseEnabled: true, responseAction: config.ActionAsk, wantBlock: true, wantVerdict: config.ActionBlock},
		{name: "enforce_true_a2a_warn_resp_block", enforce: true, a2aAction: config.ActionWarn, responseEnabled: true, responseAction: config.ActionBlock, wantBlock: true, wantVerdict: config.ActionBlock},
		{name: "enforce_true_a2a_block_resp_ask", enforce: true, a2aAction: config.ActionBlock, responseEnabled: true, responseAction: config.ActionAsk, wantBlock: true, wantVerdict: config.ActionBlock},
		{name: "enforce_true_a2a_block_resp_block", enforce: true, a2aAction: config.ActionBlock, responseEnabled: true, responseAction: config.ActionBlock, wantBlock: true, wantVerdict: config.ActionBlock},
		{name: "enforce_false_a2a_warn_resp_ask", enforce: false, a2aAction: config.ActionWarn, responseEnabled: true, responseAction: config.ActionAsk, wantBlock: true, wantVerdict: config.ActionBlock},
		{name: "enforce_false_a2a_warn_resp_block", enforce: false, a2aAction: config.ActionWarn, responseEnabled: true, responseAction: config.ActionBlock, wantBlock: true, wantVerdict: config.ActionBlock},
		{name: "enforce_false_a2a_block_resp_ask", enforce: false, a2aAction: config.ActionBlock, responseEnabled: true, responseAction: config.ActionAsk, wantBlock: true, wantVerdict: config.ActionBlock},
		{name: "enforce_false_a2a_block_resp_block", enforce: false, a2aAction: config.ActionBlock, responseEnabled: true, responseAction: config.ActionBlock, wantBlock: true, wantVerdict: config.ActionBlock},
		{name: "enforce_false_a2a_block_resp_disabled", enforce: false, a2aAction: config.ActionBlock, responseEnabled: false, responseAction: config.ActionWarn, wantBlock: false, wantVerdict: config.ActionWarn},
	}

	body := `{"url":"https://blocked.example/message"}`
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "pipelock.yaml")
			raw := fmt.Sprintf(
				"version: 1\nenforce: %t\ninternal: null\nflight_recorder: {enabled: false}\nrequest_body_scanning: {enabled: false}\na2a_scanning:\n  enabled: true\n  action: %s\nresponse_scanning:\n  enabled: %t\n  action: %s\nfetch_proxy:\n  monitoring:\n    blocklist:\n      - blocked.example\n",
				tc.enforce, tc.a2aAction, tc.responseEnabled, tc.responseAction,
			)
			if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(cfgPath)
			if err != nil {
				t.Fatalf("config.Load: %v", err)
			}
			cfg.Internal = nil // synthetic peer.example host in local intercept fixture

			finding := mcp.A2AScanResult{Clean: false, Action: tc.a2aAction, Reason: "blocked url"}
			gotVerdict, gotBlock := a2aResponseDecisionBlocks(cfg, finding)
			if gotBlock != tc.wantBlock || gotVerdict != tc.wantVerdict {
				t.Fatalf("a2aResponseDecisionBlocks = (%q, %t), want (%q, %t)", gotVerdict, gotBlock, tc.wantVerdict, tc.wantBlock)
			}

			for _, transport := range []string{"forward", "intercept"} {
				t.Run(transport, func(t *testing.T) {
					w, hits, _ := driveProxyA2AHardening(t, transport, `{"text":"hello"}`, body, "application/a2a+json", cfg)
					if hits != 1 {
						t.Fatalf("upstream hits = %d, want 1", hits)
					}
					if tc.wantBlock {
						if w.Code != http.StatusForbidden {
							t.Fatalf("status = %d, want 403; body=%.300s", w.Code, w.Body.String())
						}
					} else {
						if w.Code != http.StatusOK || w.Body.String() != body {
							t.Fatalf("status = %d body=%.300s, want 200 with original body", w.Code, w.Body.String())
						}
					}
				})
			}
		})
	}
}

// A2A stream scanning replaces the generic event-stream scanner, which blocks
// by default. The stream is cut on any finding, so the record must say block.
func TestProxyA2AStreamFollowsEventStreamAction(t *testing.T) {
	for _, transport := range []string{"forward", "intercept"} {
		t.Run(transport, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.A2AScanning.Enabled = true
			cfg.RequestBodyScanning.Enabled = false
			cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.example"}
			if cfg.A2AScanning.Action != config.ActionWarn || cfg.ResponseScanning.Action != config.ActionWarn || cfg.ResponseScanning.SSEStreaming.Action != config.ActionBlock {
				t.Fatal("fixture assumes default actions")
			}
			stream := "data: " + `{"url":"https://blocked.example/message"}` + "\n\n"
			w, _, met := driveProxyA2AHardening(t, transport, `{"text":"hello"}`, stream, "text/event-stream", cfg)
			if w.Body.Len() != 0 {
				t.Fatalf("event with a finding must be withheld: %.300s", w.Body.String())
			}
			families, err := met.Registry().Gather()
			if err != nil {
				t.Fatal(err)
			}
			metricName := "pipelock_scanner_hits_total"
			if transport == "intercept" {
				metricName = "pipelock_tls_response_blocked_total"
			}
			var blocks float64
			for _, family := range families {
				if family.GetName() == metricName {
					for _, metric := range family.GetMetric() {
						blocks += metric.GetCounter().GetValue()
					}
				}
			}
			if blocks != 1 {
				t.Fatalf("withheld stream must be recorded as blocked: blocks=%g", blocks)
			}
		})
	}
}

// The holdback follows the same effective action as the block record, so a
// stricter response action must also keep the first part of a split value back.
func TestProxyA2AStreamHoldbackFollowsStricterAction(t *testing.T) {
	const first = "first part "
	key := "AKIA" + "IOSFODNN7EXAMPLE"
	stream := "data: " + `{"text":"` + first + key[:10] + `"}` + "\n\n" + "data: " + `{"text":"` + key[10:] + `"}` + "\n\n"
	for _, transport := range []string{"forward", "intercept"} {
		for _, tc := range []struct {
			name                string
			a2a, response, sse  string
			responseOff, sseOff bool
			held                bool
		}{
			{name: "defaults", a2a: config.ActionWarn, response: config.ActionWarn, sse: config.ActionBlock, held: true},
			{name: "response action", a2a: config.ActionWarn, response: config.ActionBlock, sse: config.ActionWarn, held: true},
			{name: "a2a action", a2a: config.ActionBlock, response: config.ActionWarn, sse: config.ActionWarn, held: true},
			{name: "all warn", a2a: config.ActionWarn, response: config.ActionWarn, sse: config.ActionWarn},
			{name: "stricter sections disabled", a2a: config.ActionWarn, response: config.ActionBlock, sse: config.ActionBlock, responseOff: true, sseOff: true},
		} {
			t.Run(transport+"/"+tc.name, func(t *testing.T) {
				cfg := config.Defaults()
				cfg.Internal = nil
				cfg.RequestBodyScanning.Enabled = false
				cfg.A2AScanning.Enabled = true
				cfg.A2AScanning.Action = tc.a2a
				cfg.ResponseScanning.Enabled = !tc.responseOff
				cfg.ResponseScanning.Action = tc.response
				cfg.ResponseScanning.SSEStreaming.Enabled = !tc.sseOff
				cfg.ResponseScanning.SSEStreaming.Action = tc.sse
				w, hits, _ := driveProxyA2AHardening(t, transport, `{"text":"hello"}`, stream, "text/event-stream", cfg)
				got := w.Body.String()
				if hits != 1 || strings.Contains(got, key[10:]) {
					t.Fatalf("hits=%d body=%q, want the completing event stopped", hits, got)
				}
				if strings.Contains(got, first) == tc.held {
					t.Fatalf("held=%v but body=%q", tc.held, got)
				}
			})
		}
	}
}

func TestProxyA2AStreamYAMLAction(t *testing.T) {
	const base = "version: 1\na2a_scanning: {enabled: true}\n"
	const first = "data: {\"text\":\"catalogue\"}\n\n"
	const stream = first + "data: {\"url\":\"https://blocked.example/message\"}\n\n"
	for _, tc := range []struct {
		name, section string
		block         bool
	}{
		{"omitted", "", true},
		{"enabled only", "{enabled: true}", true},
		{"null", "{action: null}", true},
		{"empty", "{action: ''}", true},
		{"block", "{action: block}", true},
		{"warn", "{action: warn}", false},
		{"disabled", "{enabled: false}", false},
	} {
		for _, transport := range []string{"forward", "intercept"} {
			t.Run(transport+"/"+tc.name, func(t *testing.T) {
				raw := base
				if tc.section != "" {
					raw += "response_scanning:\n  sse_streaming: " + tc.section + "\n"
				}
				cfg, err := config.LoadBytes([]byte(raw))
				if err != nil {
					t.Fatal(err)
				}
				cfg.Internal = nil
				cfg.RequestBodyScanning.Enabled = false
				cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.example"}
				w, hits, met := driveProxyA2AHardening(t, transport, `{"text":"hello"}`, stream, "text/event-stream", cfg)
				wantBody, wantBlocks := first, 0.0
				if tc.block {
					wantBody, wantBlocks = "", 1
				}
				if hits != 1 || w.Code != http.StatusOK || w.Body.String() != wantBody {
					t.Errorf("hits=%d status=%d body=%q, want one upstream call, 200 and %q", hits, w.Code, w.Body.String(), wantBody)
				}
				metric, label, layer := "pipelock_scanner_hits_total", "scanner", LayerA2AStream
				if transport == "intercept" {
					metric, label, layer = "pipelock_tls_response_blocked_total", "reason", scannerLabelA2A
				}
				if blocks := attackCounter(t, met, metric, label, layer); blocks != wantBlocks {
					t.Errorf("stream blocks=%g, want %g", blocks, wantBlocks)
				}
			})
		}
	}
}

func TestProxyA2ADepthIndependentOfNodeBudget(t *testing.T) {
	for _, transport := range []string{"forward", "intercept"} {
		for _, direction := range []string{"request", "response", "stream"} {
			t.Run(transport+"/"+direction, func(t *testing.T) {
				cfg := config.Defaults()
				cfg.Internal = nil
				cfg.A2AScanning.Enabled = true
				cfg.A2AScanning.Action = config.ActionWarn
				cfg.RequestBodyScanning.Enabled = false
				cfg.ResponseScanning.Enabled = false
				deep := `"hello"`
				for range extract.MaxExtractDepth {
					deep = `{"payload":` + deep + `}`
				}
				wide := `{"a":[` + strings.Repeat("0,", 10000) + `0],"z":` + deep + `}`
				if !json.Valid([]byte(wide)) {
					t.Fatal("fixture must be valid JSON")
				}
				request, response, contentType := `{"text":"hello"}`, wide, "application/a2a+json"
				switch direction {
				case "request":
					request, response = wide, `{"text":"hello"}`
				case "stream":
					contentType = "text/event-stream"
					response = "data: " + wide + "\n\n"
				}
				w, hits, _ := driveProxyA2AHardening(t, transport, request, response, contentType, cfg)
				if direction == "stream" {
					if w.Body.Len() != 0 {
						t.Fatalf("uninspectable event must be withheld: %.300s", w.Body.String())
					}
				} else if w.Code != http.StatusForbidden {
					t.Fatalf("depth bound must block independently of node budget: status=%d body=%.300s", w.Code, w.Body.String())
				}
				if direction == "request" && hits != 0 || direction != "request" && hits != 1 {
					t.Fatalf("unexpected upstream calls: %d", hits)
				}
			})
		}
	}
}

func driveProxyA2AHardening(t *testing.T, transport, request, response, contentType string, cfg *config.Config) (*httptest.ResponseRecorder, int32, *metrics.Metrics) {
	t.Helper()
	var hits atomic.Int32
	var met *metrics.Metrics
	w := httptest.NewRecorder()
	if transport == "forward" {
		upstream := newForwardA2ATestBackend(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", contentType)
			_, _ = io.WriteString(w, response)
		}))
		t.Cleanup(upstream.Close)
		_, p, cleanup := setupForwardProxyWithInstance(t, func(c *config.Config) {
			c.Internal = nil
			c.A2AScanning = cfg.A2AScanning
			c.RequestBodyScanning = cfg.RequestBodyScanning
			c.ResponseScanning = cfg.ResponseScanning
			c.Enforce = cfg.Enforce
			c.FetchProxy.Monitoring.Blocklist = cfg.FetchProxy.Monitoring.Blocklist
		})
		t.Cleanup(cleanup)
		met = p.metrics
		p.handleForwardHTTP(w, newA2AForwardBodyRequest(t, upstream.URL+"/message:send", request))
	} else {
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		met = metrics.New()
		handler := newInterceptHandler(&InterceptContext{
			TargetHost: "peer.example", TargetPort: "443", Config: cfg, Scanner: sc,
			Logger: audit.NewNop(), Metrics: met, ClientIP: testLoopbackIP,
			RequestID: "a2a-policy", Agent: agentAnonymous,
		}, roundTripperFunc(func(_ *http.Request) (*http.Response, error) {
			hits.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{contentType}},
				Body: io.NopCloser(strings.NewReader(response)), ContentLength: int64(len(response)),
			}, nil
		}))
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://peer.example/message:send", strings.NewReader(request))
		req.Header.Set("Content-Type", "application/a2a+json")
		handler.ServeHTTP(w, req)
	}
	return w, hits.Load(), met
}
