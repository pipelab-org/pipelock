// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const networkTool = "browser_network_requests"

const networkFixture = "### Result\n1. [GET] https://www.vendor.example/ => [200] OK\n2. [GET] https://www.vendor.example/page.css => [200] OK\n3. [GET] https://0123456789abcdef0123456789abcdef.safeframe.vendor.example/frame.html => [200] OK\n4. [GET] https://www.vendor.example/status => [200] OK"

func TestPartialNetworkResults(t *testing.T) {
	sc := testInputScanner(t)
	for _, tc := range []struct {
		name, tool, listing string
		enabled, partial    bool
	}{
		{"default", networkTool, networkFixture, false, false},
		{"opt in", networkTool, networkFixture, true, true},
		{"two frames", networkTool, networkFixture + "\n" + strings.Replace(strings.Split(networkFixture, "\n")[3], "3. [GET]", "5. [GET]", 1), true, false},
		{"out of order", networkTool, strings.Replace(networkFixture, "4. [GET]", "2. [GET]", 1), true, false},
		{"other tool", "browser_tabs", networkFixture, true, false},
		{"unknown format", networkTool, networkFixture + "\nadditional note", true, false},
		{"nothing left", networkTool, "### Result\n" + strings.Split(networkFixture, "\n")[3], true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := networkTestOpts(sc)
			opts.PartialNetworkResults = tc.enabled
			tracker := NewRequestTracker()
			req := makeRequest(5, "tools/call", map[string]any{"name": tc.tool, "arguments": map[string]bool{"static": true}})
			var in, out, logs bytes.Buffer
			ForwardScannedInput(transport.NewStdioReader(strings.NewReader(req+"\n")), transport.NewStdioWriter(&in), io.Discard, config.ActionBlock, config.ActionBlock, make(chan BlockedRequest, 1), nil, tracker, opts)
			if in.Len() == 0 {
				t.Fatal("fixture request not forwarded")
			}
			msg := makeResponse(5, tc.listing)
			_, err := ForwardScanned(transport.NewStdioReader(strings.NewReader(msg+"\n")), transport.NewStdioWriter(&out), &logs, tracker, opts)
			if err != nil {
				t.Fatal(err)
			}
			var reply struct {
				ID     int
				Result struct{ Content []struct{ Text string } }
				Error  json.RawMessage
			}
			if json.Unmarshal(out.Bytes(), &reply) != nil || reply.ID != 5 || strings.Contains(out.String(), "safeframe") {
				t.Fatalf("unexpected response %s", out.String())
			}
			if !tc.partial {
				if len(reply.Error) == 0 {
					t.Fatal("expected block")
				}
				return
			}
			if len(reply.Result.Content) != 1 {
				t.Fatalf("missing partial result: %s %s", out.String(), logs.String())
			}
			text := reply.Result.Content[0].Text
			if !strings.Contains(text, "incomplete") || !strings.Contains(text, "4. [GET]") || !strings.Contains(text, "1. [GET]") || !strings.Contains(text, "2. [GET]") || !strings.Contains(logs.String(), "action=strip") {
				t.Errorf("partial response or audit missing: %s %s", text, logs.String())
			}
		})
	}
}

func networkTestOpts(sc *scanner.Scanner) MCPProxyOpts {
	return MCPProxyOpts{
		Scanner: sc, Transport: transportMCPStdio, ServerName: "browser", ServerBinding: "fixture",
		PolicyServerName: "browser", ResponseTrustClass: config.ResponseTrustUntrusted,
		ResponseActionOverride: config.ActionBlock, PartialNetworkResults: true,
	}
}

func TestPartialNetworkResultsBinding(t *testing.T) {
	sc := testInputScanner(t)
	opts := networkTestOpts(sc)
	binding := opts.networkListingBinding()
	msg := []byte(makeResponse(5, networkFixture))
	v := ScanResponseOpts(msg, sc, opts.responseScanOptions())
	if opts.partialNetworkResponse(msg, binding, v, sc) == nil {
		t.Fatal("control listing was not rewritten")
	}
	for name, change := range map[string]func(*MCPProxyOpts){
		"revoked":           func(o *MCPProxyOpts) { o.PartialNetworkResults = false },
		"different command": func(o *MCPProxyOpts) { o.ServerBinding = "changed" },
		"other revision":    func(o *MCPProxyOpts) { o.ServerRevision = "changed" },
		"different policy":  func(o *MCPProxyOpts) { o.PolicyHash = "changed" },
		"unbound":           func(o *MCPProxyOpts) { o.PolicyServerName = "" },
		"non stdio":         func(o *MCPProxyOpts) { o.Transport = "http" },
		"changed action":    func(o *MCPProxyOpts) { o.ResponseActionOverride = config.ActionWarn },
		"live trust":        func(o *MCPProxyOpts) { o.ResponseTrustClassFn = func() string { return config.ResponseTrustUntrusted } },
	} {
		t.Run(name, func(t *testing.T) {
			changed := opts
			change(&changed)
			if changed.partialNetworkResponse(msg, binding, v, sc) != nil {
				t.Fatal("unexpected partial response")
			}
		})
	}
	tracker := NewRequestTracker()
	tracker.TrackOutcome(v.ID, TrackedRequestOutcome{networkListing: binding})
	tracker.Track(v.ID)
	got, _ := tracker.Consume(v.ID)
	if opts.partialNetworkResponse(msg, got.networkListing, v, sc) != nil {
		t.Fatal("ambiguous response rewritten")
	}
	for _, other := range []string{
		makeResponse(5, networkFixture, "page"),
		strings.Replace(string(msg), `"content":`, `"extra":true,"content":`, 1),
		makeResponse(6, networkFixture),
	} {
		if opts.partialNetworkResponse([]byte(other), binding, v, sc) != nil {
			t.Fatal("unexpected envelope accepted")
		}
	}
	v.Error = "inspection incomplete"
	if opts.partialNetworkResponse(msg, binding, v, sc) != nil {
		t.Fatal("incomplete verdict accepted")
	}
}

func TestPartialNetworkRescan(t *testing.T) {
	cfg := config.Defaults()
	cfg.ResponseScanning.Action = config.ActionBlock
	cfg.ResponseScanning.Patterns = append(cfg.ResponseScanning.Patterns, config.ResponseScanPattern{Name: "local notice restriction", Regex: "network listing is incomplete"})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	opts := networkTestOpts(sc)
	msg := []byte(makeResponse(5, networkFixture))
	v := ScanResponseOpts(msg, sc, opts.responseScanOptions())
	if v.Clean || len(v.Matches) != 0 || len(v.DLPMatches) == 0 {
		t.Fatal("expected original hostname finding only")
	}
	if opts.partialNetworkResponse(msg, opts.networkListingBinding(), v, sc) != nil {
		t.Fatal("candidate rejected by response policy was released")
	}
}
