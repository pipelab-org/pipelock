// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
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
		{"missing heading", networkTool, strings.TrimPrefix(networkFixture, "### Result\n"), true, false},
		{"unknown format", networkTool, networkFixture + "\nadditional note", true, false},
		{"other flagged row", networkTool, networkFixture + "\n5. [GET] https://0123456789abcdef0123456789abcdef0123.safeframe.vendor.example/frame.html => [200] OK", true, false},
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

func TestPartialNetworkResultsRequireConfirmation(t *testing.T) {
	checked := false
	result, ok := withholdNetworkRow(networkFixture, func(string, string) bool {
		checked = true
		return false
	})
	if !checked || ok || result != "" {
		t.Fatal("expected an unconfirmed frame to prevent partial delivery")
	}
}

func TestPartialNetworkResultsIncompleteResponse(t *testing.T) {
	msg := makeResponse(5, networkFixture)
	if text, ok := networkListingText([]byte(strings.TrimSuffix(strings.TrimSpace(msg), "}")), []byte("5")); ok || text != "" {
		t.Fatal("accepted an incomplete network response")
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
		"reasoning trust":   func(o *MCPProxyOpts) { o.ResponseTrustClass = config.ResponseTrustReasoning },
		"live action":       func(o *MCPProxyOpts) { o.ResponseActionOverrideFn = func() string { return config.ActionBlock } },
		"live identity":     func(o *MCPProxyOpts) { o.ServerIdentityFn = func() ServerIdentity { return ServerIdentity{} } },
		"label only name":   func(o *MCPProxyOpts) { o.ServerName = "other" },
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
		strings.Replace(string(msg), `"jsonrpc":"2.0"`, `"jsonrpc":"2.0","extra":true`, 1),
	} {
		if opts.partialNetworkResponse([]byte(other), binding, v, sc) != nil {
			t.Fatal("unexpected envelope accepted")
		}
	}
	for name, change := range map[string]func(*jsonrpc.ScanVerdict){
		"inspection error":  func(v *jsonrpc.ScanVerdict) { v.Error = "inspection incomplete" },
		"uninspected field": func(v *jsonrpc.ScanVerdict) { v.Unscanned = []string{"result"} },
		"wording finding":   func(v *jsonrpc.ScanVerdict) { v.Matches = []scanner.ResponseMatch{{PatternName: "local"}} },
		"other DLP finding": func(v *jsonrpc.ScanVerdict) {
			v.DLPMatches = append(v.DLPMatches, scanner.TextDLPMatch{PatternName: "local"})
		},
		"tool finding": func(v *jsonrpc.ScanVerdict) { v.ToolFindings = []jsonrpc.ToolFinding{{ToolName: "local"}} },
		"warn verdict": func(v *jsonrpc.ScanVerdict) { v.Action = config.ActionWarn },
	} {
		t.Run("verdict "+name, func(t *testing.T) {
			changed := v
			change(&changed)
			if opts.partialNetworkResponse(msg, binding, changed, sc) != nil {
				t.Fatal("incomplete or mixed verdict accepted")
			}
		})
	}
}

func TestPartialNetworkRescan(t *testing.T) {
	// The candidate is checked as parsed content and as the exact bytes sent. The
	// second pattern matches only the serialized form of the notice.
	for name, regex := range map[string]string{
		"parsed notice":    "network listing is incomplete",
		"serialized bytes": "withheld\\.\\\\n1\\. \\[GET\\] https://www\\.vendor\\.example/ =\\\\u003e",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.ResponseScanning.Action = config.ActionBlock
			cfg.ResponseScanning.Patterns = append(cfg.ResponseScanning.Patterns, config.ResponseScanPattern{Name: "local notice restriction", Regex: regex})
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
		})
	}
}

func TestPartialNetworkResultsRequiredReceiptFailureBlocks(t *testing.T) {
	sc := testInputScanner(t)
	opts := networkTestOpts(sc)
	emitter, rec, dir, _ := newReceiptTestHarness(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts.ReceiptEmitter = emitter
	opts.V2ReceiptEmitter = proxydecision.NewEmitter(proxydecision.EmitterConfig{Recorder: failingMCPV2Recorder{}, Signer: proxydecision.NewKeyedSigner(priv)})
	opts.RequireReceipts = true
	tracker := NewRequestTracker()
	tracker.TrackOutcome(json.RawMessage(`5`), TrackedRequestOutcome{networkListing: opts.networkListingBinding()})
	var out, logs bytes.Buffer
	if _, err := ForwardScanned(transport.NewStdioReader(strings.NewReader(makeResponse(5, networkFixture)+"\n")), transport.NewStdioWriter(&out), &logs, tracker, opts); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "incomplete") || !strings.Contains(out.String(), "receipt emission failed") {
		t.Fatalf("partial listing released without its required receipt: %s", out.String())
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	var blocked bool
	for _, r := range readActionReceipts(t, dir) {
		blocked = blocked || r.ActionRecord.Verdict == config.ActionBlock && r.ActionRecord.Layer == "receipt_emission_failed"
	}
	if !blocked {
		t.Fatal("missing replacement block receipt")
	}
}

func TestPartialNetworkResultsRecordsSessionExposure(t *testing.T) {
	sc := testInputScanner(t)
	cfg := config.Defaults()
	for _, enabled := range []bool{false, true} {
		opts := networkTestOpts(sc)
		opts.PartialNetworkResults = enabled
		rec := &taintRecorder{}
		opts.Rec = rec
		opts.TaintCfg = &cfg.Taint
		opts.TaintExternalSource = true
		tracker := NewRequestTracker()
		tracker.TrackOutcome(json.RawMessage(`5`), TrackedRequestOutcome{networkListing: opts.networkListingBinding()})
		var out bytes.Buffer
		if _, err := ForwardScanned(transport.NewStdioReader(strings.NewReader(makeResponse(5, networkFixture)+"\n")), transport.NewStdioWriter(&out), io.Discard, tracker, opts); err != nil {
			t.Fatal(err)
		}
		// Delivered content is exposure; a withheld whole result is not.
		if got := rec.RiskSnapshot().Contaminated; got != enabled {
			t.Fatalf("enabled=%t contaminated=%t", enabled, got)
		}
	}
}

func TestPartialNetworkResultsRememberedAmbiguousIDIsUnbound(t *testing.T) {
	opts := networkTestOpts(testInputScanner(t))
	id := json.RawMessage(`5`)
	tracker := NewRequestTracker()
	tracker.ambiguousIDs = map[string]struct{}{canonicalID(id): {}}
	tracker.TrackOutcome(id, TrackedRequestOutcome{networkListing: opts.networkListingBinding()})
	if got, _ := tracker.Consume(id); got.networkListing.name != "" {
		t.Fatal("remembered ambiguous request kept its partial delivery binding")
	}
}

func TestPartialNetworkResultsIneligibleOptsBindNothing(t *testing.T) {
	for name, change := range map[string]func(*MCPProxyOpts){
		"opt in missing":    func(o *MCPProxyOpts) { o.PartialNetworkResults = false },
		"no server binding": func(o *MCPProxyOpts) { o.ServerBinding = "" },
		"unproven name":     func(o *MCPProxyOpts) { o.PolicyServerName = "" },
		"label only name":   func(o *MCPProxyOpts) { o.ServerName = "other" },
		"remote transport":  func(o *MCPProxyOpts) { o.Transport = "http" },
		"live identity":     func(o *MCPProxyOpts) { o.ServerIdentityFn = func() ServerIdentity { return ServerIdentity{} } },
		"live action":       func(o *MCPProxyOpts) { o.ResponseActionOverrideFn = func() string { return config.ActionBlock } },
		"live trust":        func(o *MCPProxyOpts) { o.ResponseTrustClassFn = func() string { return config.ResponseTrustUntrusted } },
		"warn action":       func(o *MCPProxyOpts) { o.ResponseActionOverride = config.ActionWarn },
		"reasoning trust":   func(o *MCPProxyOpts) { o.ResponseTrustClass = config.ResponseTrustReasoning },
	} {
		t.Run(name, func(t *testing.T) {
			opts := networkTestOpts(testInputScanner(t))
			change(&opts)
			if opts.networkListingBinding() != (networkListingBinding{}) {
				t.Fatal("ineligible server received a partial delivery binding")
			}
		})
	}
}
