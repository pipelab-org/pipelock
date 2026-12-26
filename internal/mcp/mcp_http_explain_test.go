// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/deferred"
	"github.com/luckyPipewrench/pipelock/internal/emit"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

func TestHTTPListenerInputExplanation(t *testing.T) {
	logger, events := newListenerEventLogger(t)
	upstream, capture := newWireContractUpstream(t)
	baseURL, log := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{
		AuditLogger: logger,
		Scanner:     testScannerForHTTP(t),
		PolicyCfg: buildPolicyConfig(config.ActionBlock, []config.ToolPolicyRule{{
			Name: "deny-echo", ToolPattern: "^echo$", Action: config.ActionBlock,
		}}),
	})
	_, header, body := postWireContractRequest(t, baseURL, currentWireBody(1, "tools/call", `"name":"echo","arguments":{}`), currentWireHeaders("tools/call", "echo"))
	drainMCPReceiptProducers(t)
	id, _ := requestCorrelation(header)
	if capture.calls.Load() != 0 || !receiptcontent.ValidRequestID(id) {
		t.Fatalf("expected a correlated refusal, got %s", body)
	}
	want := "request_id=" + id + ` original=block adaptive=not_checked baseline=none terminal=mcp_tool_policy inputs=policy:block reason="MCP tool policy blocked"`
	if strings.Count(log.String(), want) != 1 {
		t.Errorf("want one operator explanation %q, got %s", want, log)
	}
	if strings.Contains(body, "original=") || strings.Contains(events.String(), "original=") {
		t.Error("operator explanation escaped into the reply or audit")
	}
}

func pendingInputExplanation(t *testing.T, opts MCPProxyOpts, name, args string) (string, func(io.Writer)) {
	t.Helper()
	var descriptor mcpDenialAudit
	w := newListenerDenialWriter(httptest.NewRecorder(), opts, &descriptor)
	body := currentWireBody(1, "tools/call", `"name":"`+name+`","arguments":`+args)
	decision := scanHTTPInputDecision([]byte(body), io.Discard, "test", "test", w.opts)
	if decision.Blocked == nil {
		t.Fatalf("%s was not refused", name)
	}
	w.inputActions = decision.actions
	w.inputRefusal = decision.Blocked.terminal
	return w.opts.requestID, func(log io.Writer) {
		writeMCPHTTPInputResult(w.opts, *decision.Blocked, w)
		w.explainInputRefusal(log)
	}
}

// Leave the first decision pending, finish a second call with the same
// JSON-RPC ID, then deliver the first under a different session level.
func TestHTTPListenerInputExplanationInterleaved(t *testing.T) {
	var events strings.Builder
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, &events)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	sink := &mcpCorrelationSink{}
	logger.SetEmitter(emit.NewEmitter("fixture", sink))
	rec := &mockRecorder{level: 1}
	cfg := adaptiveCfgEnabled()
	block := config.ActionBlock
	cfg.Levels.Elevated.UpgradeWarn = &block
	opts := MCPProxyOpts{
		Scanner: testScannerForHTTP(t), AuditLogger: logger, Rec: rec,
		AdaptiveCfgFn: func() *config.AdaptiveEnforcement { return cfg },
		PolicyCfg: buildPolicyConfig(config.ActionWarn, []config.ToolPolicyRule{
			{Name: "notice", ToolPattern: "^get_hours$", Action: config.ActionWarn},
			{Name: "reserved", ToolPattern: "^get_reserved$", Action: config.ActionBlock},
		}),
	}
	var log strings.Builder
	first, finishFirst := pendingInputExplanation(t, opts, "get_hours", "{}")
	second, finishSecond := pendingInputExplanation(t, opts, "get_reserved", "{}")
	finishSecond(&log)
	rec.level = 0
	cfg = nil
	finishFirst(&log)
	if first == second || strings.Count(log.String(), "request_id=") != 2 ||
		!strings.Contains(log.String(), "request_id="+first+" original=warn adaptive=warn->block baseline=none terminal=adaptive_enforcement inputs=policy:warn") ||
		!strings.Contains(log.String(), "request_id="+second+" original=block adaptive=unchanged baseline=none terminal=mcp_tool_policy") {
		t.Errorf("wrong explanation for interleaved calls: %s", log.String())
	}
	// Local JSON keeps the empty request ID. The external event omits it.
	if strings.Count(events.String(), `"event":"adaptive_upgrade"`) != 1 || strings.Count(events.String(), `"request_id":""`) != 1 {
		t.Errorf("local upgrade fields changed: %s", events.String())
	}
	var upgrades, blocked int
	for _, e := range sink.snapshot() {
		switch e.Type {
		case string(audit.EventAdaptiveUpgrade):
			upgrades++
			if _, ok := e.Fields["request_id"]; ok {
				t.Error("the external upgrade event acquired a request ID")
			}
		case string(audit.EventBlocked):
			blocked++
			if id := e.Fields["request_id"]; id != first && id != second {
				t.Errorf("unexpected blocked request ID %v", id)
			}
		}
		for _, key := range []string{"original", "adaptive", "baseline", "terminal", "inputs"} {
			if _, ok := e.Fields[key]; ok {
				t.Errorf("diagnostic %s exported on %s", key, e.Type)
			}
		}
	}
	if upgrades != 1 || blocked != 2 {
		t.Errorf("got %d upgrades and %d blocks", upgrades, blocked)
	}
}

func TestHTTPListenerInputExplanationLaterBaseline(t *testing.T) {
	sc := testScannerForHTTP(t)
	for _, tt := range []struct {
		name, policy, baseline, want string
	}{
		{"clean", "", config.ActionBlock, "original=clean adaptive=not_checked baseline=block terminal=session_anomaly"},
		{"clean ask", "", config.ActionAsk, "original=clean adaptive=not_checked baseline=ask terminal=session_anomaly"},
		{"changed", config.ActionWarn, config.ActionBlock, "original=warn adaptive=warn->block baseline=block terminal=session_anomaly"},
		{"ask fallback", config.ActionAsk, "", "original=ask adaptive=unchanged baseline=none terminal=mcp_tool_policy"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logger, _ := newListenerEventLogger(t)
			cfg := adaptiveCfgEnabled()
			block := config.ActionBlock
			cfg.Levels.Elevated.UpgradeWarn = &block
			opts := MCPProxyOpts{Scanner: sc, AuditLogger: logger, Rec: &mockRecorder{level: 1}, AdaptiveCfg: cfg}
			if tt.policy != "" {
				opts.PolicyCfg = buildPolicyConfig(tt.policy, []config.ToolPolicyRule{{
					Name: "hours", ToolPattern: "^get_hours$", Action: tt.policy,
				}})
			}
			if tt.baseline != "" {
				opts.Baseline = auditBaselineCheck{action: tt.baseline}
				opts.BaselineRec = &baselineTestRecorder{}
				opts.AddressProtectionAgent = "team"
			}
			_, finish := pendingInputExplanation(t, opts, "get_hours", "{}")
			var log strings.Builder
			finish(&log)
			if !strings.Contains(log.String(), tt.want) ||
				(tt.baseline != "" && !strings.Contains(log.String(), `reason="baseline_deviation`)) ||
				strings.Contains(log.String(), "ask is unsupported") != (tt.policy == config.ActionAsk || tt.baseline == config.ActionAsk) {
				t.Errorf("want %s, got %s", tt.want, log.String())
			}
		})
	}
}

func TestHTTPListenerInputExplanationTaskHistory(t *testing.T) {
	logger, _ := newListenerEventLogger(t)
	rec := &taintRecorder{level: 1}
	rec.ObserveRisk(session.ClassifyMCPResponseFindings("mcp_response", true, []session.HostileFindingKind{session.FindingInspectionIncomplete}))
	cfg := config.Defaults()
	opts := MCPProxyOpts{
		Scanner: testScannerForHTTP(t), AuditLogger: logger, Rec: rec,
		AdaptiveCfg: adaptiveCfgEnabled(), TaintCfg: &cfg.Taint,
	}
	id, finish := pendingInputExplanation(t, opts, "write_file", `{"path":"/workspace/status.txt","content":"ready"}`)
	var log strings.Builder
	finish(&log)
	if !strings.Contains(log.String(), "request_id="+id+" original=unknown adaptive=unknown baseline=unknown terminal=taint_policy") {
		t.Errorf("attributed an action to an early task refusal: %s", log.String())
	}
}

func TestHTTPListenerInputExplanationUnknown(t *testing.T) {
	logger, _ := newListenerEventLogger(t)
	for _, tc := range []struct {
		name, want string
		actions    mcpInputActions
	}{
		{"unknown action", "original=unknown adaptive=unknown baseline=unknown", mcpInputActions{original: "other\nvalue"}},
		{"missing comparison", "original=warn adaptive=unknown baseline=unknown", mcpInputActions{original: config.ActionWarn, adaptiveChecked: true, baseline: "other\nvalue"}},
		{"clean comparison", "original=clean adaptive=unchanged baseline=none", mcpInputActions{original: cleanInputAction, adaptiveChecked: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := mcpTaintDenialAudit()
			d.pattern = "private detail"
			w := newListenerDenialWriter(httptest.NewRecorder(), MCPProxyOpts{AuditLogger: logger}, &d)
			w.inputActions = tc.actions
			w.WriteHeader(http.StatusForbidden)
			var log strings.Builder
			w.explainInputRefusal(&log)
			got := log.String()
			if !strings.Contains(got, tc.want+" terminal=taint_policy") || strings.Contains(got, d.pattern) || strings.Count(got, "\n") != 1 {
				t.Errorf("want %s without dynamic detail, got %q", tc.want, got)
			}
		})
	}
	d := mcpCleanAdaptiveBlockAudit()
	w := newListenerDenialWriter(httptest.NewRecorder(), MCPProxyOpts{AuditLogger: logger}, &d)
	w.inputActions = mcpInputActions{original: cleanInputAction, adaptiveChecked: true, afterAdaptive: config.ActionBlock}
	w.WriteHeader(http.StatusForbidden)
	w.opts.requestID = receiptcontent.NewRequestID()
	var log strings.Builder
	w.explainInputRefusal(&log)
	if !strings.Contains(log.String(), "request_id=unknown original=unknown adaptive=unknown") || !strings.Contains(log.String(), `reason="unknown"`) {
		t.Errorf("mismatched identity attributed an upgrade: %s", log.String())
	}
}

func TestHTTPListenerInputExplanationScope(t *testing.T) {
	logger, events := newListenerEventLogger(t)
	opts := MCPProxyOpts{AuditLogger: logger}
	var log strings.Builder
	allowed := newListenerDenialWriter(httptest.NewRecorder(), opts, &mcpDenialAudit{})
	allowed.WriteHeader(http.StatusOK)
	allowed.explainInputRefusal(&log)
	response := newListenerDenialWriter(httptest.NewRecorder(), opts, &mcpDenialAudit{})
	response.setResponseDenial("withheld")
	response.WriteHeader(http.StatusForbidden)
	response.explainInputRefusal(&log)
	d := mcpTaintDenialAudit()
	rec := httptest.NewRecorder()
	w := newListenerDenialWriter(rec, opts, &d)
	w.explainInputRefusal(&log)
	if log.Len() != 0 {
		t.Fatalf("explained an allowed, response or unfinished request: %s", log.String())
	}
	w.inputActions = mcpInputActions{
		original: config.ActionBlock, policy: config.ActionBlock, content: config.ActionBlock,
		binding: config.ActionWarn, chain: "private\nvalue",
	}
	if got := w.inputActions.inputs(); got != "content:block,policy:block,binding:warn,chain:unknown" {
		t.Errorf("unsafe or incomplete action inputs: %q", got)
	}
	w.WriteHeader(http.StatusForbidden)
	w.explainInputRefusal(mcpReplyWriteFixture{err: io.ErrClosedPipe})
	if rec.Code != http.StatusForbidden || strings.Count(events.String(), w.opts.requestID) != 1 {
		t.Error("operator log failure changed the refusal or its audit record")
	}
}

// A failed signed refusal still leaves the original blocked audit event.
// The operator needs the matching explanation even when the reply is withheld.
func TestHTTPListenerInputExplanationReceiptFailure(t *testing.T) {
	for _, tt := range []struct {
		name, action, want string
	}{
		{"policy refusal", config.ActionBlock, "original=block adaptive=not_checked baseline=none terminal=mcp_tool_policy"},
		{"send admission", config.ActionWarn, "original=warn adaptive=not_checked baseline=none terminal=receipt_emission"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts, _, _ := localMCPReceiptFixture(t, v3MCPMatrixRow{required: true, scenario: "intent write fail"}, deferred.SurfaceMCPHTTPListener)
			logger, events := newListenerEventLogger(t)
			opts.AuditLogger = logger
			opts.PolicyCfg = buildPolicyConfig(tt.action, []config.ToolPolicyRule{{
				Name: "echo", ToolPattern: "^echo$", Action: tt.action,
			}})
			upstream, capture := newWireContractUpstream(t)
			baseURL, log := startListenerProxyWithOpts(t, upstream.URL, opts)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL, strings.NewReader(jsonToolsCallEcho))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_ = resp.Body.Close()
			}
			drainMCPReceiptProducers(t)
			if capture.calls.Load() != 0 || strings.Count(events.String(), `"event":"blocked"`) != 1 {
				t.Fatalf("expected one audited refusal, got %s", events)
			}
			_, line, found := strings.Cut(log.String(), "MCP input refused request_id=")
			id, _, _ := strings.Cut(line, " ")
			if !found || strings.Count(log.String(), "MCP input refused") != 1 || !receiptcontent.ValidRequestID(id) ||
				!strings.Contains(line, tt.want) || !strings.Contains(events.String(), `"request_id":"`+id+`"`) {
				t.Errorf("want %s for the audited request, log %s events %s", tt.want, log, events)
			}
		})
	}
}

func TestHTTPListenerInputExplanationUsesAuditedDecision(t *testing.T) {
	logger, _ := newListenerEventLogger(t)
	slot := &mcpDeferredTerminal{}
	opts := MCPProxyOpts{AuditLogger: logger, denialTerminal: slot}
	w := newListenerDenialWriter(httptest.NewRecorder(), opts, &mcpDenialAudit{})
	if err := w.opts.writeV3SendDenial(io.Discard, w, ParseMCPFrame([]byte(jsonToolsCallEcho)), nil, io.ErrClosedPipe); err != nil {
		t.Fatal(err)
	}
	if slot.decision == nil || w.inputRefusal != slot.decision {
		t.Fatal("listener did not retain the audited send denial")
	}
}

func TestHTTPListenerInputExplanationObservedRules(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Observation marker", Regex: "observation-marker", Severity: config.SeverityLow})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	adaptive := adaptiveCfgEnabled()
	block := config.ActionBlock
	adaptive.Levels.Elevated.UpgradeWarn = &block
	for _, tt := range []struct {
		tool, args, label, source string
	}{
		{"get_hours", "{}", "mcp_tool_policy", "policy"},
		{"get_note", `{"note":"observation-marker"}`, "mcp_input_dlp", "content"},
	} {
		t.Run(tt.source, func(t *testing.T) {
			logger, events := newListenerEventLogger(t)
			opts := MCPProxyOpts{
				Scanner: sc, AuditLogger: logger, Rec: &mockRecorder{level: 1},
				AdaptiveCfg: adaptive, AuditMode: true, InputCfg: newHTTPInputCfg(config.ActionBlock),
				PolicyCfg: buildPolicyConfig(config.ActionBlock, []config.ToolPolicyRule{{
					Name: "notice", ToolPattern: "^get_hours$", Action: config.ActionBlock,
				}}),
			}
			_, finish := pendingInputExplanation(t, opts, tt.tool, tt.args)
			var log strings.Builder
			finish(&log)
			want := "original=warn adaptive=warn->block baseline=none terminal=" + tt.label + " inputs=" + tt.source + `:warn reason="MCP input action upgraded to block"`
			if !strings.Contains(log.String(), want) || !strings.Contains(events.String(), `"scanner":"`+tt.label+`"`) {
				t.Errorf("want %s with original audit label, got %s events %s", want, log.String(), events.String())
			}
		})
	}
	// The same audit labels without a proven upgrade cannot establish cause.
	observed := mcpInputActions{policy: config.ActionWarn, content: config.ActionWarn}
	for _, kind := range []mcpDenialKind{"policy", "input_dlp", "input_injection", "address"} {
		spec, _ := denialSpec(kind)
		if got := observed.reason(spec); got != unknownInputAction {
			t.Errorf("inferred cause from warning (%s): %q", kind, got)
		}
	}
}

func TestHTTPListenerInputExplanationReplacedAsk(t *testing.T) {
	logger, _ := newListenerEventLogger(t)
	d := mcpListenerCapacityDenialAudit()
	w := newListenerDenialWriter(httptest.NewRecorder(), MCPProxyOpts{AuditLogger: logger}, &d)
	w.inputActions = mcpInputActions{original: config.ActionAsk, askFallback: true}
	w.WriteHeader(http.StatusServiceUnavailable)
	var log strings.Builder
	w.explainInputRefusal(&log)
	if log.Len() == 0 || strings.Contains(log.String(), "ask is unsupported") {
		t.Errorf("an unrelated refusal inherited the earlier ask fallback: %s", log.String())
	}
}

// Exercise the internal ask fallback. MCP tool policy YAML rejects ask.
func TestHTTPListenerInputExplanationUpgradedAsk(t *testing.T) {
	sc := testScannerForHTTP(t)
	cfg := adaptiveCfgEnabled()
	block := config.ActionBlock
	cfg.Levels.High.UpgradeAsk = &block
	for _, tt := range []struct {
		name, adaptive string
		level          int
	}{
		{"normal level", "unchanged", 0},
		{"upgraded level", "ask->block", 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logger, _ := newListenerEventLogger(t)
			opts := MCPProxyOpts{
				Scanner: sc, AuditLogger: logger, Rec: &mockRecorder{level: tt.level}, AdaptiveCfg: cfg,
				PolicyCfg: buildPolicyConfig(config.ActionAsk, []config.ToolPolicyRule{{
					Name: "hours", ToolPattern: "^get_hours$", Action: config.ActionAsk,
				}}),
			}
			_, finish := pendingInputExplanation(t, opts, "get_hours", "{}")
			var log strings.Builder
			finish(&log)
			want := "original=ask adaptive=" + tt.adaptive + ` baseline=none terminal=mcp_tool_policy inputs=policy:ask reason="MCP tool policy blocked`
			if !strings.Contains(log.String(), want) {
				t.Errorf("want %s, got %s", want, log.String())
			}
		})
	}
}

// In audit mode the event keeps the tool policy label. This checker refuses
// without confirming a deviation, with or without an adaptive upgrade.
func TestHTTPListenerInputExplanationObservedRuleBaseline(t *testing.T) {
	sc := testScannerForHTTP(t)
	cfg := adaptiveCfgEnabled()
	block := config.ActionBlock
	cfg.Levels.Elevated.UpgradeWarn = &block
	for _, tt := range []struct {
		name, adaptive, baseline string
		level                    int
	}{
		{"block at normal level", "unchanged", config.ActionBlock, 0},
		{"block after upgrade", "warn->block", config.ActionBlock, 1},
		{"ask at normal level", "unchanged", config.ActionAsk, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logger, _ := newListenerEventLogger(t)
			opts := MCPProxyOpts{
				Scanner: sc, AuditLogger: logger, Rec: &mockRecorder{level: tt.level}, AdaptiveCfg: cfg, AuditMode: true,
				PolicyCfg: buildPolicyConfig(config.ActionBlock, []config.ToolPolicyRule{{
					Name: "hours", ToolPattern: "^get_hours$", Action: config.ActionBlock,
				}}),
				Baseline:               &identityBaselineChecker{t: t, wantAgentKey: "team", blockedAgentKey: "team", blockedAction: tt.baseline},
				BaselineRec:            &baselineTestRecorder{},
				AddressProtectionAgent: "team",
			}
			_, finish := pendingInputExplanation(t, opts, "get_hours", "{}")
			var log strings.Builder
			finish(&log)
			want := "original=warn adaptive=" + tt.adaptive + " baseline=" + tt.baseline + ` terminal=mcp_tool_policy inputs=policy:warn reason="behavioral baseline (cause unknown)`
			if !strings.Contains(log.String(), want) {
				t.Errorf("want %s, got %s", want, log.String())
			}
		})
	}
}

func TestHTTPListenerInputExplanationBaselineEvidence(t *testing.T) {
	for _, tt := range []struct {
		name, reason string
		checker      session.BaselineChecker
	}{
		{"completed", "baseline_deviation", auditBaselineCheck{action: config.ActionBlock}},
		{"failed", "behavioral baseline (cause unknown)", failingMetricsBaselineChecker{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			logger, events := newListenerEventLogger(t)
			upstream, capture := newWireContractUpstream(t)
			baseURL, log := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{
				Scanner: testScannerForHTTP(t), AuditLogger: logger,
				Baseline: tt.checker, AddressProtectionAgent: "team",
			})
			_, header, body := postWireContractRequest(t, baseURL, currentWireBody(1, "tools/call", `"name":"echo","arguments":{}`), currentWireHeaders("tools/call", "echo"))
			drainMCPReceiptProducers(t)
			id, _ := requestCorrelation(header)
			if capture.calls.Load() != 0 || !receiptcontent.ValidRequestID(id) {
				t.Fatalf("expected a correlated refusal, got %s", body)
			}
			want := "request_id=" + id + ` original=clean adaptive=not_checked baseline=block terminal=session_anomaly inputs=none reason="` + tt.reason + `"`
			if strings.Count(log.String(), want) != 1 {
				t.Errorf("want one %q, got %s", want, log)
			}
			if !strings.Contains(events.String(), `"request_id":"`+id+`"`) || !strings.Contains(events.String(), `"reason":"baseline_deviation"`) {
				t.Errorf("changed the original baseline event: %s", events.String())
			}
		})
	}
}
