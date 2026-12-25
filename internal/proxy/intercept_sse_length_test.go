// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// A short event stream arrives with a Content-Length. The stream scanner drops
// comment lines, so passing that length on makes the client report a cut-off
// response.
func TestInterceptTunnel_SSE_DropsUpstreamLength(t *testing.T) {
	const body = ": keep-alive\n\nid: 1\nevent: delta\ndata: {\"text\":\"Run the test\"}\n\nevent: done\ndata: {\"finish_reason\":\"stop\"}\n\n"
	for _, scanning := range []bool{true, false} {
		t.Run("response scanning "+strconv.FormatBool(scanning), func(t *testing.T) {
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				_, _ = io.WriteString(w, body)
			}))
			defer upstream.Close()

			cache, pool, cfg, _, logger, m := testInterceptSetup(t)
			cfg.ResponseScanning.Enabled = scanning
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			host, port, err := net.SplitHostPort(upstream.Listener.Addr().String())
			if err != nil {
				t.Fatalf("split address: %v", err)
			}
			clientConn, proxyConn := net.Pipe()
			t.Cleanup(func() { _ = clientConn.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			t.Cleanup(cancel)
			go func() {
				_ = interceptTunnel(ctx, proxyConn, &InterceptContext{
					TargetHost: host, TargetPort: port, Config: cfg, Scanner: sc, CertCache: cache,
					Logger: logger, Metrics: m, ClientIP: "10.0.0.1", RequestID: "test-sse-length",
					UpstreamRT: upstream.Client().Transport,
				})
			}()
			tlsConn := tls.Client(clientConn, &tls.Config{RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS12})
			t.Cleanup(func() { _ = tlsConn.Close() })
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(host, port)+"/events", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			if err := req.Write(tlsConn); err != nil {
				t.Fatalf("write request: %v", err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			defer func() { _ = resp.Body.Close() }()
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v (got %q)", err, got)
			}
			for _, want := range []string{"Run the test", `"finish_reason":"stop"`} {
				if !strings.Contains(string(got), want) {
					t.Errorf("body %q is missing %q", got, want)
				}
			}
		})
	}
}
