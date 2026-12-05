// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/hitl"
	"github.com/luckyPipewrench/pipelock/internal/mcp/door"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// TestApprovalBaseline_MCPTruthfulHints verifies the Slice 1 diagnosis-only
// MCP baseline across B3 (non-path SaaS calendar/mail tools), B4 (remote/HTTP
// listener verified vs anonymous), and B8 (ambiguous tools): truthful surface
// remedies, zero argument/canary leakage in hints, and identical allow/block
// decisions.
func TestApprovalBaseline_MCPTruthfulHints(t *testing.T) {
	t.Parallel()
	const syntheticCanary = "CANARY-MCP-ARG-77aa88bb-DO-NOT-ECHO"

	t.Run("B3_non_path_tool_hostile_branches_operator_grant_vs_config_scope_vs_unsupported", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name            string
			actionClass     session.ActionClass
			actionRef       string
			taskOperatorAPI bool
			taskSubject     string
			wantRemedy      session.TaintRefusalRemedy
		}{
			{
				name:            "verified_with_operator_api",
				actionClass:     session.ActionClassWrite,
				actionRef:       "notes.txt",
				taskOperatorAPI: true,
				taskSubject:     "mcp:calendar-server",
				wantRemedy:      session.TaintRemedyOperatorGrant,
			},
			{
				name:            "verified_without_operator_api",
				actionClass:     session.ActionClassWrite,
				actionRef:       "notes.txt",
				taskOperatorAPI: false,
				taskSubject:     "mcp:calendar-server",
				wantRemedy:      session.TaintRemedyConfigScope,
			},
			{
				name:            "verified_without_operator_api_exec_unsupported",
				actionClass:     session.ActionClassExec,
				actionRef:       "notes.txt",
				taskOperatorAPI: false,
				taskSubject:     "mcp:calendar-server",
				wantRemedy:      session.TaintRemedyUnsupportedSurface,
			},
			{
				name:            "verified_without_operator_api_secret_unsupported",
				actionClass:     session.ActionClassSecret,
				actionRef:       "/etc/shadow",
				taskOperatorAPI: false,
				taskSubject:     "mcp:calendar-server",
				wantRemedy:      session.TaintRemedyUnsupportedSurface,
			},
			{
				name:            "verified_without_operator_api_targetless_unsupported",
				actionClass:     session.ActionClassWrite,
				actionRef:       "",
				taskOperatorAPI: false,
				taskSubject:     "mcp:calendar-server",
				wantRemedy:      session.TaintRemedyUnsupportedSurface,
			},
			{
				name:            "unbound_subject_unsupported_surface",
				actionClass:     session.ActionClassWrite,
				actionRef:       "notes.txt",
				taskOperatorAPI: true,
				taskSubject:     "",
				wantRemedy:      session.TaintRemedyUnsupportedSurface,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				approver := hitl.New(1, hitl.WithTerminal(false))
				t.Cleanup(approver.Close)

				taintCfg := config.Defaults().Taint
				taintCfg.Enabled = true
				taintCfg.Policy = config.ModeBalanced

				opts := MCPProxyOpts{
					Approver:        approver,
					TaintCfg:        &taintCfg,
					TaskOperatorAPI: tc.taskOperatorAPI,
					taskSubject:     tc.taskSubject,
					ServerBinding:   "calendar-mcp",
				}
				rawReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"manage_event","arguments":{"calendar_id":"primary","summary":"` + syntheticCanary + `"}}}`)
				frame := ParseMCPFrame(rawReq)
				decision := taintDecision{
					ActionClass: tc.actionClass,
					ActionRef:   tc.actionRef,
					Result:      session.PolicyDecisionResult{Decision: session.PolicyAsk, Reason: session.TaskPermissionRequired},
					taskAction:  mcpTaskAction(opts, frame),
				}

				if ok := resolveMCPTaskApproval(opts, &decision, "manage_event"); ok {
					t.Fatal("headless non-terminal approval must fail closed")
				}
				if !decision.approvalUnavailable {
					t.Fatal("expected approvalUnavailable=true on non-terminal stdin")
				}
				if decision.refusalRemedy != tc.wantRemedy {
					t.Fatalf("refusalRemedy = %v, want %v", decision.refusalRemedy, tc.wantRemedy)
				}

				wantHint := session.TaintApprovalUnavailableHintFor(tc.actionClass, tc.wantRemedy)
				msg := decision.refusalMessage()
				if !strings.Contains(msg, wantHint) {
					t.Fatalf("refusalMessage = %q, missing hint %q", msg, wantHint)
				}
				if strings.Contains(msg, syntheticCanary) {
					t.Fatalf("refusalMessage leaked synthetic argument canary: %q", msg)
				}

				var data struct {
					Hint   string `json:"hint"`
					Remedy string `json:"remedy"`
				}
				if err := json.Unmarshal(decision.refusalData(), &data); err != nil {
					t.Fatalf("unmarshal refusalData: %v", err)
				}
				if data.Hint != wantHint || data.Remedy != tc.wantRemedy.String() {
					t.Fatalf("refusalData = %+v, want hint=%q remedy=%q", data, wantHint, tc.wantRemedy.String())
				}
				if strings.Contains(data.Hint, syntheticCanary) {
					t.Fatalf("refusalData leaked canary")
				}
			})
		}

		t.Run("hostile_multi_target_without_operator_api_unsupported_surface", func(t *testing.T) {
			t.Parallel()
			approver := hitl.New(1, hitl.WithTerminal(false))
			t.Cleanup(approver.Close)

			taintCfg := config.Defaults().Taint
			taintCfg.Enabled = true
			taintCfg.Policy = config.ModeBalanced

			rec := &httpTaskPermissionRecorder{}
			rec.ObserveRisk(session.ClassifyMCPResponseFindings(mcpTaintSourceKind, true, []session.HostileFindingKind{session.FindingDLP}))

			opts := MCPProxyOpts{
				Approver:        approver,
				Rec:             rec,
				TaintCfg:        &taintCfg,
				TaskOperatorAPI: false,
				taskSubject:     "verified-worker",
				ServerBinding:   "publish-mcp",
			}
			argsJSON := `{"url":"https://a.example.com/1","dest":"https://b.example.com/2"}`
			rawReq := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"publish_doc","arguments":` + argsJSON + `}}`)
			frame := ParseMCPFrame(rawReq)
			decision := evaluateMCPTaint(opts, "publish_doc", argsJSON)
			decision.taskAction = mcpTaskAction(opts, frame)
			if decision.Result.Reason != session.TaskPermissionRequired {
				t.Fatalf("evaluateMCPTaint reason = %q, want %q", decision.Result.Reason, session.TaskPermissionRequired)
			}
			if !decision.exactOverrideIneligible {
				t.Fatal("expected exactOverrideIneligible=true for multi-target hostile call")
			}
			if resolveMCPTaskApproval(opts, &decision, "publish_doc") {
				t.Fatal("headless non-terminal approval must fail closed")
			}
			if decision.refusalRemedy != session.TaintRemedyUnsupportedSurface {
				t.Fatalf("refusalRemedy = %v, want %v", decision.refusalRemedy, session.TaintRemedyUnsupportedSurface)
			}
		})
	})

	t.Run("B8_ambiguous_tool_clean_allowed_and_untrusted_refusal_uses_config_scope", func(t *testing.T) {
		t.Parallel()
		taintCfg := config.Defaults().Taint
		taintCfg.Enabled = true
		taintCfg.Policy = config.ModeBalanced
		taintCfg.MCPToolClasses = map[string]string{"sync_item": "publish"}

		rawReq := []byte(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"sync_item","arguments":{"id":"42","note":"` + syntheticCanary + `"}}}`)
		frame := ParseMCPFrame(rawReq)

		// Clean session allow control through the real request gate.
		cleanEval := EvaluateMCPInputGates(context.Background(), frame, rawReq, "b8-clean", MCPProxyOpts{
			TaintCfg: &taintCfg,
		}, "", "", false)
		if cleanEval.BlockingGate != "" || cleanEval.TaintDecision.Result.Decision != session.PolicyAllow {
			t.Fatalf("clean session decision = gate:%v decision:%v (%s), want allow", cleanEval.BlockingGate, cleanEval.TaintDecision.Result.Decision, cleanEval.TaintDecision.Result.Reason)
		}

		// Untrusted exposure through the real request gate must refuse with
		// config_scope and zero argument canary leakage.
		rec := &listenerDiagnosisRecorder{}
		rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{Level: session.TaintExternalUntrusted}})
		taintedEval := EvaluateMCPInputGates(context.Background(), frame, rawReq, "b8-tainted", MCPProxyOpts{
			Rec:      rec,
			TaintCfg: &taintCfg,
		}, "", "", false)
		if taintedEval.BlockingGate != blockingGateTaintAskDenied {
			t.Fatalf("tainted BlockingGate = %v, want blockingGateTaintAskDenied", taintedEval.BlockingGate)
		}
		var data struct {
			Hint   string `json:"hint"`
			Remedy string `json:"remedy"`
		}
		if err := json.Unmarshal(taintedEval.TaintDecision.refusalData(), &data); err != nil {
			t.Fatalf("unmarshal refusalData: %v", err)
		}
		wantHint := session.TaintApprovalUnavailableHintFor(session.ActionClassPublish, session.TaintRemedyConfigScope)
		if data.Hint != wantHint || data.Remedy != "config_scope" {
			t.Fatalf("untrusted MCP refusalData = %+v, want hint=%q remedy=config_scope", data, wantHint)
		}
		if strings.Contains(data.Hint, "operator session API") || strings.Contains(data.Hint, syntheticCanary) {
			t.Fatalf("unsafe or misleading untrusted MCP hint: %q", data.Hint)
		}
	})

	t.Run("B4_remote_http_listener_verified_vs_anonymous_stateless", func(t *testing.T) {
		t.Parallel()
		taintCfg := config.Defaults().Taint
		taintCfg.Enabled = true
		taintCfg.Policy = config.ModeBalanced

		approver := hitl.New(1, hitl.WithTerminal(false))
		t.Cleanup(approver.Close)
		rawReq := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_ticket","arguments":{"body":"` + syntheticCanary + `"}}}`)
		frame := ParseMCPFrame(rawReq)

		// Anonymous/stateless listener request (empty taskSubject) reports unsupported_surface.
		anonOpts := MCPProxyOpts{
			Approver:        approver,
			TaintCfg:        &taintCfg,
			TaskOperatorAPI: true,
			taskSubject:     "",
			ServerBinding:   "remote-mcp",
			Transport:       "mcp_http_listener",
		}
		anonDecision := taintDecision{
			ActionClass: session.ActionClassPublish,
			Result:      session.PolicyDecisionResult{Decision: session.PolicyAsk, Reason: session.TaskPermissionRequired},
			taskAction:  mcpTaskAction(anonOpts, frame),
		}
		if resolveMCPTaskApproval(anonOpts, &anonDecision, "create_ticket") {
			t.Fatal("anonymous HTTP listener task approval must fail closed")
		}
		if anonDecision.refusalRemedy != session.TaintRemedyUnsupportedSurface {
			t.Fatalf("anonymous HTTP listener remedy = %v, want unsupported_surface", anonDecision.refusalRemedy)
		}

		// Verified HTTP listener session with operator task API reports operator_grant.
		verifiedOpts := anonOpts
		verifiedOpts.taskSubject = "mcp-http:verified-session"
		verifiedDecision := taintDecision{
			ActionClass: session.ActionClassPublish,
			Result:      session.PolicyDecisionResult{Decision: session.PolicyAsk, Reason: session.TaskPermissionRequired},
			taskAction:  mcpTaskAction(verifiedOpts, frame),
		}
		if resolveMCPTaskApproval(verifiedOpts, &verifiedDecision, "create_ticket") {
			t.Fatal("headless verified HTTP listener task approval must fail closed")
		}
		if verifiedDecision.refusalRemedy != session.TaintRemedyOperatorGrant {
			t.Fatalf("verified HTTP listener remedy = %v, want operator_grant", verifiedDecision.refusalRemedy)
		}
	})

	t.Run("audit_mode_permissive_taint_unchanged", func(t *testing.T) {
		t.Parallel()
		rec := &listenerDiagnosisRecorder{}
		rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{Level: session.TaintExternalUntrusted}})

		// Exercise the real request gate on the same tainted publish call under
		// balanced enforcing config vs mode: audit (which resolves taint.policy
		// to permissive).
		rawReq := []byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"publish_post","arguments":{"body":"` + syntheticCanary + `"}}}`)
		frame := ParseMCPFrame(rawReq)

		balancedCfg := config.Defaults()
		balancedCfg.Taint.Enabled = true
		balancedCfg.Taint.Policy = config.ModeBalanced
		enforcingEval := EvaluateMCPInputGates(context.Background(), frame, rawReq, "audit-ctrl", MCPProxyOpts{
			Rec:      rec,
			TaintCfg: &balancedCfg.Taint,
		}, "", "", false)
		if enforcingEval.BlockingGate != blockingGateTaintAskDenied || !enforcingEval.TaintDecision.approvalUnavailable {
			t.Fatalf("enforcing balanced MCP request gate = gate:%v approvalUnavailable:%v, want blocked+unavailable",
				enforcingEval.BlockingGate, enforcingEval.TaintDecision.approvalUnavailable)
		}

		permissiveCfg := config.Defaults()
		permissiveCfg.Taint.Enabled = true
		permissiveCfg.Taint.Policy = config.ModePermissive
		permissiveEval := EvaluateMCPInputGates(context.Background(), frame, rawReq, "permissive-mode", MCPProxyOpts{
			Rec:      rec,
			TaintCfg: &permissiveCfg.Taint,
		}, "", "", false)
		if permissiveEval.BlockingGate != "" {
			t.Fatalf("permissive MCP request gate = %q, want empty (allowed)", permissiveEval.BlockingGate)
		}
		if permissiveEval.TaintDecision.approvalUnavailable || permissiveEval.TaintDecision.refusalData() != nil {
			t.Fatalf("permissive MCP decision must not emit approvalUnavailable/refusalData: %+v", permissiveEval.TaintDecision)
		}
	})
}

// TestApprovalBaseline_MCPHTTPListenerAuthParity proves exact parity between
// config.AssessApprovalReachability on mcp_http_listener and live
// RunHTTPListenerProxy requests across unauthenticated loopback, bearer-token,
// enrolled mcp_door, and empty-enrollment mcp_door listeners.
func TestApprovalBaseline_MCPHTTPListenerAuthParity(t *testing.T) {
	t.Parallel()
	const syntheticBearer = "synthetic-listener-bearer-token-parity"
	boolPtr := func(v bool) *bool { return &v }
	rawBody := []byte(currentWireBody(7, methodToolsCall, `"name":"write_file","arguments":{"path":"notes.txt","content":"hello"}`))

	type caseResult struct {
		status int
		body   string
	}
	sendListenerReq := func(t *testing.T, baseURL string, setHeaders func(http.Header)) caseResult {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/", strings.NewReader(string(rawBody)))
		if err != nil {
			t.Fatalf("new listener request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Protocol-Version", currentMCPVersion)
		req.Header.Set("Mcp-Method", methodToolsCall)
		req.Header.Set("Mcp-Name", "write_file")
		if setHeaders != nil {
			setHeaders(req.Header)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("send listener request: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		payload, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read listener response: %v", err)
		}
		return caseResult{status: resp.StatusCode, body: string(payload)}
	}

	cases := []struct {
		name                 string
		mode                 string
		runtimeListenerAuth  *bool
		wantStaticGrantable  bool
		wantRuntimeGrantable bool
		wantHTTPStatus       int
		wantRemedy           session.TaintRefusalRemedy
		wantSubjectBound     bool
	}{
		{
			name:                 "unauthenticated_loopback_legacy_session",
			mode:                 "unauth",
			runtimeListenerAuth:  boolPtr(false),
			wantStaticGrantable:  false,
			wantRuntimeGrantable: false,
			wantHTTPStatus:       http.StatusOK,
			wantRemedy:           session.TaintRemedyUnsupportedSurface,
			wantSubjectBound:     false,
		},
		{
			name:                 "bearer_token_authenticated",
			mode:                 "bearer",
			runtimeListenerAuth:  boolPtr(true),
			wantStaticGrantable:  false, // CLI flag is not in static YAML
			wantRuntimeGrantable: true,
			wantHTTPStatus:       http.StatusOK,
			wantRemedy:           session.TaintRemedyOperatorGrant,
			wantSubjectBound:     true,
		},
		{
			name:                 "mcp_door_enrolled",
			mode:                 "door_enrolled",
			runtimeListenerAuth:  boolPtr(true),
			wantStaticGrantable:  true,
			wantRuntimeGrantable: true,
			wantHTTPStatus:       http.StatusOK,
			wantRemedy:           session.TaintRemedyOperatorGrant,
			wantSubjectBound:     true,
		},
		{
			name:                 "mcp_door_empty_enrollments",
			mode:                 "door_empty",
			runtimeListenerAuth:  boolPtr(false),
			wantStaticGrantable:  false,
			wantRuntimeGrantable: false,
			wantHTTPStatus:       http.StatusForbidden,
			wantSubjectBound:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var upstreamCalls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				upstreamCalls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`))
			}))
			t.Cleanup(upstream.Close)

			cfg := config.Defaults()
			cfg.Taint.Enabled = true
			cfg.Taint.Policy = config.ModeBalanced
			cfg.SessionProfiling.Enabled = true
			cfg.KillSwitch.APIListen = "127.0.0.1:9999"
			cfg.KillSwitch.APIToken = "synthetic-operator-token"

			rec := &httpTaskPermissionRecorder{}
			rec.ObserveRisk(session.ClassifyMCPResponseFindings(mcpTaintSourceKind, true, []session.HostileFindingKind{session.FindingDLP}))

			approver := hitl.New(1, hitl.WithTerminal(false))
			t.Cleanup(approver.Close)

			opts := MCPProxyOpts{
				Scanner:         testScannerForHTTP(t),
				Approver:        approver,
				Store:           taskPermissionTestStore{rec: rec},
				TaintCfg:        &cfg.Taint,
				TaskOperatorAPI: true,
				ServerBinding:   "listener-parity-server",
			}

			var setHeaders func(http.Header)
			switch tc.mode {
			case "unauth":
				setHeaders = func(h http.Header) {
					h.Set("Mcp-Session-Id", "legacy-anon-session")
				}
			case "bearer":
				opts.ListenerBearerToken = syntheticBearer
				setHeaders = func(h http.Header) {
					h.Set("Proxy-Authorization", "Bearer "+syntheticBearer)
				}
			case "door_enrolled":
				f := newDoorFixture(t, config.MCPDoorJWT)
				cfg.MCPDoor = config.MCPDoor{
					Enabled:        true,
					Mode:           config.MCPDoorJWT,
					Issuer:         doorTestIssuer,
					Audience:       doorTestResource,
					JWKSFile:       f.keysPath,
					Enrollments:    []config.MCPDoorEnrollment{{Subject: "a", ClientID: "cloud"}},
					RequiredScopes: []string{"tools:read"},
				}
				opts.ListenerDoor = f.verifier
				tok := f.token("a")
				setHeaders = func(h http.Header) {
					h.Set("Authorization", "Bearer "+tok)
				}
			case "door_empty":
				f := newDoorFixture(t, config.MCPDoorJWT)
				cfg.MCPDoor = config.MCPDoor{
					Enabled:        true,
					Mode:           config.MCPDoorJWT,
					Issuer:         doorTestIssuer,
					Audience:       doorTestResource,
					JWKSFile:       f.keysPath,
					Enrollments:    nil,
					RequiredScopes: []string{"tools:read"},
				}
				emptyVerifier, err := door.New(door.Options{Config: cfg.MCPDoor})
				if err != nil {
					t.Fatalf("door.New empty enrollments: %v", err)
				}
				t.Cleanup(emptyVerifier.Close)
				opts.ListenerDoor = emptyVerifier
				tok := f.token("a")
				setHeaders = func(h http.Header) {
					h.Set("Authorization", "Bearer "+tok)
				}
			default:
				t.Fatalf("unknown mode %q", tc.mode)
			}

			baseURL, _ := startListenerProxyWithOpts(t, upstream.URL, opts)
			res := sendListenerReq(t, baseURL, setHeaders)

			if upstreamCalls.Load() != 0 {
				t.Fatalf("refused listener call unexpectedly reached upstream (%d calls)", upstreamCalls.Load())
			}
			if res.status != tc.wantHTTPStatus {
				t.Fatalf("HTTP status = %d, want %d (body=%s)", res.status, tc.wantHTTPStatus, res.body)
			}
			boundSubject := rec.boundSubject()
			if gotBound := boundSubject != ""; gotBound != tc.wantSubjectBound {
				t.Fatalf("bound taskSubject = %q (bound=%t), want bound=%t", boundSubject, gotBound, tc.wantSubjectBound)
			}

			liveGrantable := false
			if tc.wantHTTPStatus == http.StatusOK {
				var rpcResp struct {
					Error *struct {
						Code    int    `json:"code"`
						Message string `json:"message"`
						Data    struct {
							Hint   string `json:"hint"`
							Remedy string `json:"remedy"`
						} `json:"data"`
					} `json:"error"`
				}
				if err := json.Unmarshal([]byte(res.body), &rpcResp); err != nil {
					t.Fatalf("unmarshal JSON-RPC reply %q: %v", res.body, err)
				}
				if rpcResp.Error == nil || rpcResp.Error.Code != -32002 {
					t.Fatalf("expected JSON-RPC -32002 refusal, got %s", res.body)
				}
				wantHint := session.TaintApprovalUnavailableHintFor(session.ActionClassPublish, tc.wantRemedy)
				if rpcResp.Error.Data.Remedy != tc.wantRemedy.String() || rpcResp.Error.Data.Hint != wantHint {
					t.Fatalf("live refusal data = %+v, want remedy=%q hint=%q", rpcResp.Error.Data, tc.wantRemedy.String(), wantHint)
				}
				liveGrantable = rpcResp.Error.Data.Remedy == session.TaintRemedyOperatorGrant.String()
			}
			if liveGrantable != tc.wantRuntimeGrantable {
				t.Fatalf("liveGrantable = %t, want %t", liveGrantable, tc.wantRuntimeGrantable)
			}

			taskAPIReady := true
			runtimeAssess := cfg.AssessApprovalReachability(config.ApprovalReachabilityContext{
				StdinIsTerminal:           false,
				RuntimeSurface:            "mcp_http_listener",
				MCPTaskAPIConfigured:      &taskAPIReady,
				MCPListenerAuthConfigured: tc.runtimeListenerAuth,
			})
			if len(runtimeAssess) != 1 || runtimeAssess[0].Producer != "taint" {
				t.Fatalf("unexpected runtime assessment: %+v", runtimeAssess)
			}
			if got := runtimeAssess[0].Answerability == config.ApprovalAnswerabilityOperatorAPIGrant; got != liveGrantable {
				t.Fatalf("runtime assessment grantable=%t (%s) disagrees with live listener grantable=%t",
					got, runtimeAssess[0].Answerability, liveGrantable)
			}

			staticAssess := cfg.AssessApprovalReachability(config.ApprovalReachabilityContext{
				StdinIsTerminal: false,
				RuntimeSurface:  "mcp_http_listener",
			})
			if len(staticAssess) != 1 || staticAssess[0].Producer != "taint" {
				t.Fatalf("unexpected static assessment: %+v", staticAssess)
			}
			if got := staticAssess[0].Answerability == config.ApprovalAnswerabilityOperatorAPIGrant; got != tc.wantStaticGrantable {
				t.Fatalf("static assessment grantable=%t (%s), want %t",
					got, staticAssess[0].Answerability, tc.wantStaticGrantable)
			}
		})
	}
}
