// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestMCPListenerForwardedHeaderCoreDLP(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		for _, name := range []string{"Authorization", "Mcp-Session-Id", "Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name", "Mcp-Param-Value", "A2A-Extensions", "A2A-Version", listenerLastEventID} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				cfg := config.Defaults()
				cfg.ApplyDefaults()
				cfg.RequestBodyScanning.HeaderMode = mode
				cfg.RequestBodyScanning.IgnoreHeaders = []string{name}
				cfg.RequestBodyScanning.SensitiveHeaders = []string{"X-Other"}
				sc := scanner.MustNew(cfg)
				defer sc.Close()
				h := http.Header{}
				h.Set(name, "AKIA"+"IOSFODNN7EXAMPLE")
				got := scanMCPListenerHeadersForDLP(t.Context(), h, sc, &cfg.RequestBodyScanning)
				if got == nil || len(got.matches) == 0 {
					t.Fatalf("missing core finding: %+v", got)
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				h.Set(name, "ordinary")
				got = scanMCPListenerHeadersForDLP(ctx, h, sc, &cfg.RequestBodyScanning)
				if got == nil || got.reason != blockreason.ParseError {
					t.Fatalf("unfinished scan must fail closed: %+v", got)
				}
			})
		}
	}
}

func TestMCPListenerForwardedHeaderNonCoreSelection(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		cfg := config.Defaults()
		cfg.ApplyDefaults()
		cfg.RequestBodyScanning.HeaderMode = mode
		cfg.RequestBodyScanning.SensitiveHeaders = []string{"X-Other"}
		cfg.RequestBodyScanning.IgnoreHeaders = []string{listenerMCPName}
		sc := scanner.MustNew(cfg)
		h := http.Header{}
		h.Set(listenerMCPName, "sk-ant-"+"api03-test123456789abcdef")
		if got := scanMCPListenerHeadersForDLP(t.Context(), h, sc, &cfg.RequestBodyScanning); got != nil {
			t.Fatalf("%s unselected non-core pattern: %+v", mode, got)
		}
		sc.Close()
	}
}

func TestMCPListenerForwardedHeaderSelectionParity(t *testing.T) {
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.vendor.example/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{listenerAuthorization, "Mcp-Session-Id", listenerProtocolVersion, listenerMCPMethod, listenerMCPName, "Mcp-Param-Value", "A2A-Extensions", "A2A-Version", listenerLastEventID} {
		req.Header.Set(name, "ordinary")
	}
	up, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.vendor.example/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	forwardListenerUpstreamHeaders(up, req, true)
	if len(up.Header) != len(req.Header) {
		t.Fatalf("forwarded headers=%v, want %v", up.Header, req.Header)
	}
	for name := range up.Header {
		if !mcpListenerForwardedHeader(name) {
			t.Errorf("forwarded header %s has no core floor selection", name)
		}
	}
}

func TestMCPHTTPListenerHeaderCoreFloor(t *testing.T) {
	for _, mode := range []string{config.HeaderModeSensitive, config.HeaderModeAll} {
		t.Run(mode, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				t.Error("blocked request reached upstream")
				w.WriteHeader(http.StatusOK)
			}))
			defer upstream.Close()
			cfg := config.Defaults()
			cfg.ApplyDefaults()
			cfg.RequestBodyScanning.HeaderMode = mode
			cfg.RequestBodyScanning.SensitiveHeaders = []string{"X-Other"}
			cfg.RequestBodyScanning.IgnoreHeaders = []string{listenerAuthorization}
			sc := scanner.MustNew(cfg)
			defer sc.Close()
			base, _ := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{Scanner: sc, RequestBodyCfg: &cfg.RequestBodyScanning})
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/", strings.NewReader(jsonToolsList))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(listenerAuthorization, "Bearer "+"AKIA"+"IOSFODNN7EXAMPLE")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(body), "-32001") {
				t.Fatalf("missing header DLP refusal: status=%d body=%s", resp.StatusCode, body)
			}
		})
	}
}

func TestMCPListenerForwardedHeaderCoreEgressCollection(t *testing.T) {
	cfg := config.Defaults()
	cfg.ApplyDefaults()
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeSensitive
	cfg.RequestBodyScanning.SensitiveHeaders = []string{"X-Other"}
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	t.Run("core finding", func(t *testing.T) {
		m := metrics.New()
		h := http.Header{listenerAuthorization: {"Bearer " + "AKIA" + "IOSFODNN7EXAMPLE"}}
		got := scanMCPListenerHeadersForTarget(withEgressMetrics(t.Context(), m), h, sc, &cfg.RequestBodyScanning, "https://api.vendor.example/mcp")
		if got == nil || len(got.matches) == 0 {
			t.Fatalf("expected core finding, got %+v", got)
		}
		assertMCPCollection(t, m, 1, 1, 0)
	})

	t.Run("clean", func(t *testing.T) {
		m := metrics.New()
		h := http.Header{listenerAuthorization: {"Bearer ordinary-session"}}
		got := scanMCPListenerHeadersForTarget(withEgressMetrics(t.Context(), m), h, sc, &cfg.RequestBodyScanning, "https://api.vendor.example/mcp")
		if got != nil {
			t.Fatalf("expected clean result, got %+v", got)
		}
		assertMCPCollection(t, m, 1, 0, 0)
	})

	t.Run("canceled", func(t *testing.T) {
		m := metrics.New()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		h := http.Header{listenerAuthorization: {"Bearer ordinary-session"}}
		got := scanMCPListenerHeadersForTarget(withEgressMetrics(ctx, m), h, sc, &cfg.RequestBodyScanning, "https://api.vendor.example/mcp")
		if got == nil || got.reason != blockreason.ParseError {
			t.Fatalf("expected ParseError on cancel, got %+v", got)
		}
		assertMCPCollection(t, m, 1, 0, 1)
	})

	t.Run("sigv4 scrubbed", func(t *testing.T) {
		m := metrics.New()
		sigv4 := "AWS4-HMAC-SHA256 Credential=" + "AKIA" + "IOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=" + strings.Repeat("a", 64)
		h := http.Header{listenerAuthorization: {sigv4}}
		got := scanMCPListenerHeadersForTarget(withEgressMetrics(t.Context(), m), h, sc, &cfg.RequestBodyScanning, "https://s3.us-east-1.amazonaws.com/bucket")
		if got != nil {
			t.Fatalf("expected clean scrubbed SigV4 result, got %+v", got)
		}
		assertMCPCollection(t, m, 1, 1, 0)
	})
}
