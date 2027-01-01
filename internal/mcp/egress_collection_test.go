// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func assertMCPCollection(t *testing.T, m *metrics.Metrics, checks, findings, incomplete uint64) {
	t.Helper()
	w := httptest.NewRecorder()
	m.StatsHandler()(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
	var stats struct {
		Collection struct {
			Started    uint64 `json:"checks_started"`
			Finished   uint64 `json:"checks_finished"`
			Findings   uint64 `json:"findings"`
			Incomplete uint64 `json:"incomplete"`
		} `json:"egress_collection"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	c := stats.Collection
	if c.Started != checks || c.Finished != checks || c.Findings != findings || c.Incomplete != incomplete {
		t.Fatalf("observations=%+v, want %d completed with %d findings and %d incomplete", c, checks, findings, incomplete)
	}
}

func TestMCPEgressCollection(t *testing.T) {
	t.Parallel()
	sc := auditTestScanner(t, func(cfg *config.Config) {
		cfg.DLP.Patterns = []config.DLPPattern{{Name: "sample", Regex: "MCP_SAMPLE_TEXT", Severity: config.SeverityMedium}}
	})
	cfg := config.Defaults()
	cfg.A2AScanning.Enabled = true
	const sample = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"MCP_SAMPLE_TEXT"}}}`
	const peer = `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":[{"text":"hello peer"}]}}}`
	for _, tc := range []struct {
		name, message                string
		checks, findings, incomplete uint64
	}{
		{"clean", toolsCallReadMsg, 1, 0, 0},
		{"finding", sample, 1, 1, 0},
		{"incomplete", `{}`, 1, 0, 1},
		{"peer", peer, 2, 0, 0},
		{"resource", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"https://api.vendor.example/items"}}`, 2, 0, 0},
		{"resource missing", `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{}}`, 1, 0, 1},
	} {
		for _, stdio := range []bool{false, true} {
			mode := "http"
			if stdio {
				mode = "stdio"
			}
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				m := metrics.New()
				opts := MCPProxyOpts{Scanner: sc, Metrics: m, A2ACfg: &cfg.A2AScanning}
				msg := []byte(tc.message)
				frame := ParseMCPFrame(msg)
				var eval MCPInputEvaluation
				if stdio {
					eval = EvaluateMCPInputGatesStdio(t.Context(), frame, msg, msg, nil, opts, config.ActionWarn, config.ActionBlock)
				} else {
					eval = EvaluateMCPInputGates(t.Context(), frame, msg, "sample", opts, config.ActionWarn, config.ActionBlock, true)
				}
				if tc.findings > 0 && (len(eval.ContentVerdict.Matches) == 0 || eval.ContentVerdict.Action != config.ActionWarn) {
					t.Fatal("sample must reach warning decision")
				}
				assertMCPCollection(t, m, tc.checks, tc.findings, tc.incomplete)
			})
		}
	}
	m := metrics.New()
	_, err := evaluateMCPUpstreamGate(t.Context(), "https://api.vendor.example/submit", MCPProxyOpts{Scanner: sc, Metrics: m})
	if err != nil {
		t.Fatal(err)
	}
	assertMCPCollection(t, m, 1, 0, 0)
}

func TestMCPEgressNestedChecks(t *testing.T) {
	t.Parallel()
	sc := auditTestScanner(t, func(cfg *config.Config) {
		cfg.DLP.Patterns = []config.DLPPattern{{Name: "sample", Regex: "MCP_SAMPLE_TEXT", Severity: config.SeverityMedium}}
	})
	m := metrics.New()
	ctx := withEgressMetrics(t.Context(), m)
	h := http.Header{}
	h.Set("Mcp-Session-Id", "MCP_SAMPLE_TEXT")
	if scanMCPListenerHeadersForTarget(ctx, h, sc, nil, "") == nil {
		t.Fatal("expected a header finding")
	}
	assertMCPCollection(t, m, 1, 1, 0)
	h.Set("A2A-Extensions", "https://api.vendor.example/sample")
	headerCheck := BeginA2AHeaderCheck(m, h)
	result := ScanA2AHeaders(ctx, h, sc, enabledA2ACfg())
	headerCheck.Finish(result.EgressObservation())
	if !result.Clean {
		t.Fatal("unexpected A2A finding")
	}
	assertMCPCollection(t, m, 2, 1, 0)
	malformed := http.Header{"Mcp-Param-Region": {" "}}
	if scanMCPListenerHeadersForTarget(ctx, malformed, sc, nil, "") == nil {
		t.Fatal("expected parameter error")
	}
	// A parameter header has a name check and a value check.
	assertMCPCollection(t, m, 4, 1, 1)
	cee := testMCPCEEFragmentBlock(t)
	_, _, cm, _, release := cee.snapshot()
	release()
	_ = ceeRecordMCP(ceeRecordMCPOptions{sessionKey: "sample", fragmentPayloads: map[string][]byte{"": []byte("MCP_SAMPLE")}, cee: cee, sc: sc, logW: io.Discard})
	assertMCPCollection(t, cm, 1, 0, 0)
	_ = ceeRecordMCP(ceeRecordMCPOptions{sessionKey: "sample", fragmentPayloads: map[string][]byte{"": []byte("_TEXT")}, cee: cee, sc: sc, logW: io.Discard})
	assertMCPCollection(t, cm, 2, 1, 0)
}

func TestMCPEgressIncomplete(t *testing.T) {
	t.Parallel()
	sample := scanner.TextDLPMatch{PatternName: "sample"}
	limit := scanner.TextDLPMatch{PatternName: scanner.UninspectableJSONNumberPattern}
	if got := mcpInputObservation(InputVerdict{Clean: true}, false); got != metrics.EgressUnverified {
		t.Errorf("disabled = %v", got)
	}
	if got := mcpInputObservation(InputVerdict{Matches: []scanner.TextDLPMatch{sample, limit}}, true); got != metrics.EgressFindingIncomplete {
		t.Errorf("mixed = %v", got)
	}
	if got := (A2AScanResult{BudgetExceeded: true, DLPFindings: []scanner.TextDLPMatch{sample}}).EgressObservation(); got != metrics.EgressFindingIncomplete {
		t.Errorf("partial = %v", got)
	}
	if got := egressobserve.Header(scanner.TextDLPResult{Clean: true}, true, false); got != metrics.EgressFinding {
		t.Errorf("authorized = %v", got)
	}
	if got := egressobserve.Header(scanner.TextDLPResult{Matches: []scanner.TextDLPMatch{sample}}, false, true); got != metrics.EgressFindingIncomplete {
		t.Errorf("mixed header = %v", got)
	}
	if got := (A2AScanResult{}).EgressObservation(); got != metrics.EgressUnverified {
		t.Errorf("unknown A2A = %v", got)
	}
	if got := mcpInputObservation(InputVerdict{}, true); got != metrics.EgressUnverified {
		t.Errorf("unknown input = %v", got)
	}
}

func TestMCPEgressAllowedA2AURL(t *testing.T) {
	t.Parallel()
	sc := auditTestScanner(t, func(cfg *config.Config) {
		cfg.DLP.Patterns = []config.DLPPattern{{Name: "sample", Regex: "MCP_SAMPLE_TEXT", Severity: config.SeverityMedium, Action: config.ActionWarn}}
	})
	const uri = "https://api.vendor.example/MCP_SAMPLE_TEXT"
	result := ScanA2AHeaders(t.Context(), http.Header{"A2a-Extensions": {uri}}, sc, enabledA2ACfg())
	if !result.Clean || result.EgressObservation() != metrics.EgressFinding {
		t.Fatal("expected informational URL finding without verdict change")
	}
}

func TestMCPEgressFragments(t *testing.T) {
	cfg := ceeWindowMCPConfig(t, config.ActionBlock, 64)
	m := metrics.New()
	cee := NewCEEDeps(cfg.CrossRequestDetection, m)
	t.Cleanup(cee.Close)
	opts := ceeRecordMCPOptions{cee: cee, sessionKey: "sample", logW: io.Discard, fragmentPayloads: map[string][]byte{"field": nil}}
	ceeRecordMCP(opts)
	assertMCPCollection(t, m, 0, 0, 0)
	opts.fragmentPayloads["field"] = []byte("ordinary")
	ceeRecordMCP(opts)
	assertMCPCollection(t, m, 1, 0, 1)
}

func TestMCPEgressLateCancellation(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	scan := func(ctx context.Context) A2AScanResult {
		return scanA2ABody(ctx, []byte(`{"field":"ordinary"}`), sc, enabledA2ACfg(), nil)
	}
	calls := countA2AContextChecks(func(ctx context.Context) {
		if scan(ctx).EgressObservation() != metrics.EgressClean {
			t.Fatal("expected completed scan")
		}
	})
	if calls < 2 {
		t.Fatal("missing final context check")
	}
	for _, live := range []int{calls - 2, calls - 1} {
		ctx := &expiringA2AContext{Context: t.Context(), live: live}
		if got := scan(ctx).EgressObservation(); got != metrics.EgressUnverified {
			t.Fatalf("late cancellation reported %v", got)
		}
	}
}

func TestMCPEgressInspectionLimits(t *testing.T) {
	t.Parallel()
	sample := scanner.TextDLPMatch{PatternName: "sample"}
	for _, reason := range []string{uninspectableJSONDepthReason, uninspectableSplitSecretFieldsReason, scanner.UninspectableJSONNumberPattern, scanner.UninspectableEncodedContentPattern} {
		limit := scanner.TextDLPMatch{PatternName: reason, Severity: config.SeverityCritical}
		for _, tc := range []struct {
			matches []scanner.TextDLPMatch
			want    metrics.EgressResult
		}{
			{[]scanner.TextDLPMatch{limit}, metrics.EgressUnverified},
			{[]scanner.TextDLPMatch{sample, limit}, metrics.EgressFindingIncomplete},
			{[]scanner.TextDLPMatch{limit, sample}, metrics.EgressFindingIncomplete},
		} {
			if got := mcpInputObservation(InputVerdict{Matches: tc.matches}, true); got != tc.want {
				t.Errorf("input observation = %v, want %v", got, tc.want)
			}
			if got := (A2AScanResult{DLPFindings: tc.matches}).EgressObservation(); got != tc.want {
				t.Errorf("A2A observation = %v, want %v", got, tc.want)
			}
		}
	}
}

func TestMCPEgressParameterResponse(t *testing.T) {
	t.Parallel()
	sc := auditTestScanner(t, func(cfg *config.Config) {
		cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "sample", Regex: "RESPONSE_MARKER"}}
	})
	for _, tc := range []struct {
		value  string
		reason blockreason.Reason
	}{
		{"RESPONSE_MARKER", blockreason.PromptInjection},
		{"ordinary", blockreason.ParseError},
	} {
		t.Run(tc.value, func(t *testing.T) {
			m := metrics.New()
			ctx := t.Context()
			if tc.reason == blockreason.ParseError {
				// Expire after header DLP, at the decoded parameter response scan.
				live := countA2AContextChecks(func(c context.Context) {
					sc.ScanTextForCoreDLP(c, "Mcp-Param-Region")
					sc.ScanTextForDLP(c, tc.value)
				})
				ctx = &expiringA2AContext{Context: ctx, live: live}
			}
			h := http.Header{"Mcp-Param-Region": {tc.value}}
			got := scanMCPListenerHeadersForTarget(withEgressMetrics(ctx, m), h, sc, nil, "")
			if got == nil || got.reason != tc.reason {
				t.Fatalf("header result = %+v, want %v", got, tc.reason)
			}
			// The header's name check completes before its value check.
			assertMCPCollection(t, m, 2, 0, 1)
		})
	}
}

func TestMCPEgressPartialInput(t *testing.T) {
	t.Parallel()
	sc := auditTestScanner(t, func(cfg *config.Config) {
		cfg.DLP.Patterns = []config.DLPPattern{{Name: "sample", Regex: "MCP_SAMPLE_TEXT", Severity: config.SeverityMedium}}
	})
	const request = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"MCP_SAMPLE_TEXT"}}}`
	for _, tc := range []struct{ name, message string }{
		{"request", request},
		{"batch", "[" + request + "]"},
		{"response", `{"jsonrpc":"2.0","id":1,"result":"MCP_SAMPLE_TEXT"}`},
		{"raw", `{"sample":"MCP_SAMPLE_TEXT"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan := func(ctx context.Context) InputVerdict {
				return ScanRequest(ctx, []byte(tc.message), sc, config.ActionWarn, config.ActionForward)
			}
			calls := countA2AContextChecks(func(ctx context.Context) {
				if got := scan(ctx); len(got.Matches) == 0 || got.Error != "" {
					t.Fatalf("expected a completed sample match, got %+v", got)
				}
			})
			v := scan(&expiringA2AContext{Context: t.Context(), live: calls - 1})
			if v.Error == "" || v.Action != config.ActionBlock || v.Clean || len(v.Matches) != 0 {
				t.Fatalf("expected unchanged incomplete verdict, got %+v", v)
			}
			if got := mcpInputObservation(v, true); got != metrics.EgressFindingIncomplete {
				t.Fatalf("partial observation = %v", got)
			}
		})
	}
}

func TestMCPEgressSplitLimit(t *testing.T) {
	sc := auditTestScanner(t, func(cfg *config.Config) {
		cfg.DLP.Patterns = []config.DLPPattern{{Name: "sample", Regex: "MCP_SAMPLE_TEXT", Severity: config.SeverityMedium, Action: config.ActionWarn}}
	})
	args := map[string]string{}
	for i := 0; i <= maxPairwiseSplitFields; i++ {
		args[fmt.Sprintf("field%d", i)] = "plain"
	}
	for _, tc := range []struct {
		value string
		want  metrics.EgressResult
	}{{"plain", metrics.EgressUnverified}, {"MCP_SAMPLE_TEXT", metrics.EgressFindingIncomplete}} {
		args["sample"] = tc.value
		data, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		msg := fmt.Appendf(nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"example","arguments":%s}}`, data)
		for _, input := range [][]byte{msg, fmt.Appendf(nil, `[%s,{"jsonrpc":"2.0","method":"ping","id":2}]`, msg)} {
			v := ScanRequest(t.Context(), input, sc, config.ActionBlock, config.ActionBlock)
			if v.Action != config.ActionBlock || len(v.Matches) != 1 || v.Matches[0].PatternName != uninspectableSplitSecretFieldsReason || mcpInputObservation(v, true) != tc.want {
				t.Fatalf("action=%s matches=%d observation=%v want=%v", v.Action, len(v.Matches), mcpInputObservation(v, true), tc.want)
			}
		}
	}
}
