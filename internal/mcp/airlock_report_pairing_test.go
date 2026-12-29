// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/report"
)

// One real airlock refusal writes two audit records. The report must count one
// block from the records each MCP transport actually produces.
func TestAirlockRefusalCountsOnceInReport(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"method":"initialize"`) {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"test","version":"1"}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(upstream.Close)

	for _, tc := range []struct {
		name string
		run  func(*testing.T, MCPProxyOpts)
	}{
		{name: "stdio", run: func(t *testing.T, opts MCPProxyOpts) {
			var out, errOut bytes.Buffer
			if err := RunProxy(context.Background(), strings.NewReader(jsonToolsCallEcho+"\n"), &out, &errOut, []string{"cat"}, opts); err != nil {
				t.Fatalf("RunProxy: %v", err)
			}
		}},
		{name: "http upstream", run: func(t *testing.T, opts MCPProxyOpts) {
			var out, errOut bytes.Buffer
			if err := RunHTTPProxy(context.Background(), strings.NewReader(jsonToolsCallEcho+"\n"), &out, &errOut, upstream.URL, nil, opts); err != nil {
				t.Fatalf("RunHTTPProxy: %v", err)
			}
		}},
		{name: "http listener", run: func(t *testing.T, opts MCPProxyOpts) {
			opts.listenerStateTokenRequired = boolPtr(true)
			baseURL, _ := startListenerProxyWithOpts(t, upstream.URL, opts)
			_ = listenerPost(t, baseURL, listenerSetupToken(t, baseURL), jsonToolsCallEcho)
		}},
		{name: "websocket", run: func(t *testing.T, opts MCPProxyOpts) {
			server, _ := wsDrainServer(t)
			t.Cleanup(server.Close)
			var out, errOut bytes.Buffer
			if err := RunWSProxy(context.Background(), strings.NewReader(jsonToolsCallEcho+"\n"), &out, &errOut, wsURL(server), opts); err != nil {
				t.Fatalf("RunWSProxy: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
			logger, err := audit.New("json", "file", auditPath, false, true)
			if err != nil {
				t.Fatal(err)
			}
			airlockCfg := config.Defaults().Airlock
			airlockCfg.Enabled = true
			tc.run(t, MCPProxyOpts{
				Scanner:     testScannerForHTTP(t),
				Store:       &airlockRecorderStore{rec: &airlockTestRecorder{tier: config.AirlockTierHard}},
				AirlockCfg:  &airlockCfg,
				AuditLogger: logger,
			})
			logger.Close()

			data, err := os.ReadFile(filepath.Clean(auditPath))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(data, []byte(`"event":"airlock_deny"`)) || !bytes.Contains(data, []byte(`"scanner":"airlock"`)) {
				t.Fatalf("audit log lacks the record pair: %s", data)
			}
			parsed, err := report.ParseEvents(bytes.NewReader(data), report.ParseOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got := report.Aggregate(parsed.Events, report.Options{}).Summary.Blocks; got != 1 {
				t.Fatalf("Summary.Blocks = %d, want 1; log: %s", got, data)
			}
		})
	}
}
