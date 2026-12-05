// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDoctorApprovalReachability_HeadlessVsInteractive(t *testing.T) {
	if got := checkDoctorApprovalReachability(nil); got != nil {
		t.Fatalf("nil config checks = %+v, want nil", got)
	}
	orig := doctorStdinIsTerminal
	t.Cleanup(func() { doctorStdinIsTerminal = orig })

	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.TLSInterception.Enabled = true
	cfg.WebSocketProxy.Enabled = true

	// Headless (non-TTY): default taint reports info + unreachable_fail_closed
	// without raising a spurious warning exit on fresh installs; opaque surfaces
	// (CONNECT passthrough, /ws) are explicitly reported as unsupported_opaque.
	doctorStdinIsTerminal = func() bool { return false }
	headless := buildDoctorReport(cfg, "fresh-balanced")
	checkByName := func(r doctorReport, name string) (doctorReportCheck, bool) {
		for _, c := range r.Checks {
			if c.Name == name {
				return c, true
			}
		}
		return doctorReportCheck{}, false
	}

	fwd, ok := checkByName(headless, "approval_reachability_forward_http_taint")
	if !ok {
		t.Fatal("missing approval_reachability_forward_http_taint check")
	}
	if fwd.Status != doctorStatusInfo || fwd.Reachable || !strings.Contains(fwd.Detail, "unreachable_fail_closed") {
		t.Errorf("headless forward_http_taint = %+v", fwd)
	}

	conn, ok := checkByName(headless, "approval_reachability_connect_passthrough_transport")
	if !ok || conn.Reachable || !strings.Contains(conn.Detail, "unsupported_opaque") {
		t.Errorf("headless connect_passthrough = %+v (ok=%v)", conn, ok)
	}

	wsCheck, ok := checkByName(headless, "approval_reachability_websocket_websocket")
	if !ok || wsCheck.Reachable || !strings.Contains(wsCheck.Detail, "unsupported_opaque") {
		t.Errorf("headless websocket = %+v (ok=%v)", wsCheck, ok)
	}

	for _, channelName := range []string{"approval_reachability_native_hooks_channel", "approval_reachability_browser_channel"} {
		ch, ok := checkByName(headless, channelName)
		if !ok || ch.Surface != doctorSurfaceHost || ch.Status != doctorStatusInfo || ch.Reachable || !strings.Contains(ch.Detail, "unsupported_opaque") {
			t.Errorf("headless %s = %+v (ok=%v)", channelName, ch, ok)
		}
	}

	// Interactive TTY: forward_http_taint becomes reachable OK, while MCP stdio
	// remains unreachable_fail_closed because stdin carries JSON-RPC.
	doctorStdinIsTerminal = func() bool { return true }
	ttyReport := buildDoctorReport(cfg, "fresh-balanced")
	fwdTTY, ok := checkByName(ttyReport, "approval_reachability_forward_http_taint")
	if !ok || fwdTTY.Status != doctorStatusOK || !fwdTTY.Reachable || !strings.Contains(fwdTTY.Detail, "interactive_tty") {
		t.Errorf("tty forward_http_taint = %+v (ok=%v)", fwdTTY, ok)
	}
	stdioTTY, ok := checkByName(ttyReport, "approval_reachability_mcp_stdio_taint")
	if !ok || stdioTTY.Reachable || !strings.Contains(stdioTTY.Detail, "unreachable_fail_closed") {
		t.Errorf("tty mcp_stdio_taint = %+v (ok=%v)", stdioTTY, ok)
	}
}

func TestDoctorApprovalReachability_ExplicitAskWarns(t *testing.T) {
	orig := doctorStdinIsTerminal
	t.Cleanup(func() { doctorStdinIsTerminal = orig })
	doctorStdinIsTerminal = func() bool { return false }

	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = config.ActionAsk
	cfg.SessionProfiling.Enabled = true
	cfg.BehavioralBaseline.Enabled = true
	cfg.BehavioralBaseline.DeviationAction = config.ActionAsk
	cfg.Defer.Enabled = true
	cfg.MCPToolPolicy.Enabled = true
	cfg.MCPToolPolicy.Rules = []config.ToolPolicyRule{{Name: "defer-writes", ToolPattern: "^write_", Action: config.ActionDefer}}

	report := buildDoctorReport(cfg, "explicit-ask")
	wantWarn := map[string]bool{
		"approval_reachability_forward_http_response_scanning":          false,
		"approval_reachability_forward_http_behavioral_baseline":        false,
		"approval_reachability_fetch_response_scanning":                 false,
		"approval_reachability_mcp_stdio_defer":                         false,
		"approval_reachability_mcp_ws_response_scanning":                false,
		"approval_reachability_mcp_http_listener_mcp_input_or_baseline": false,
	}
	for _, c := range report.Checks {
		if _, tracked := wantWarn[c.Name]; tracked {
			if c.Status != doctorStatusWarn {
				t.Errorf("%s status = %q, want warn", c.Name, c.Status)
			}
			wantWarn[c.Name] = true
		}
	}
	for name, seen := range wantWarn {
		if !seen {
			t.Errorf("missing expected warn check %s", name)
		}
	}

	// Valid tool_inventory_baseline-only defer rule + unrelated resolver profile
	// must report unreachable info (not ok/reachable) in doctor output.
	cfgInv := config.Defaults()
	cfgInv.Taint.Enabled = false
	cfgInv.Defer.Enabled = true
	cfgInv.MCPToolPolicy.Enabled = true
	cfgInv.MCPToolPolicy.DeferResolverProfiles = map[string]config.DeferResolverProfile{
		"unrelated": {Exec: []string{"/usr/bin/true"}},
	}
	cfgInv.MCPToolPolicy.Rules = []config.ToolPolicyRule{{
		Name:        "inventory-baseline-defer",
		ToolPattern: "^sync_",
		Action:      config.ActionDefer,
		ResolutionPolicy: &config.DeferResolutionPolicy{
			AllowOn: config.DeferAllowOn{ToolInventoryBaseline: true},
		},
	}}
	invReport := buildDoctorReport(cfgInv, "inventory-defer")
	foundInv := false
	for _, c := range invReport.Checks {
		if c.Name == "approval_reachability_mcp_stdio_defer" {
			foundInv = true
			if c.Status != doctorStatusInfo || c.Reachable || !strings.Contains(c.Detail, "tool_inventory_baseline") {
				t.Errorf("inventory-only defer check = %+v, want info/reachable=false", c)
			}
		}
	}
	if !foundInv {
		t.Fatal("missing approval_reachability_mcp_stdio_defer check")
	}

	// Taint-only config with APIListen + APIToken but SessionProfiling disabled
	// must report mcp_stdio_taint unreachable (not ok/reachable).
	cfgNoProf := config.Defaults()
	cfgNoProf.Taint.Enabled = true
	cfgNoProf.SessionProfiling.Enabled = false
	cfgNoProf.KillSwitch.APIListen = "127.0.0.1:9999"
	cfgNoProf.KillSwitch.APIToken = "synthetic-operator-token"
	noProfReport := buildDoctorReport(cfgNoProf, "taint-no-profiling")
	foundNoProf := false
	for _, c := range noProfReport.Checks {
		if c.Name == "approval_reachability_mcp_stdio_taint" {
			foundNoProf = true
			if c.Status != doctorStatusInfo || c.Reachable {
				t.Errorf("taint-only MCP doctor check = %+v, want info/reachable=false", c)
			}
		}
	}
	if !foundNoProf {
		t.Fatal("missing approval_reachability_mcp_stdio_taint check")
	}

	// MCP HTTP listener requires caller auth (mcp_door with enrollments) in
	// static YAML before doctor reports approval_reachability_mcp_http_listener_taint
	// as reachable OK.
	cfgListenerNoDoor := config.Defaults()
	cfgListenerNoDoor.Taint.Enabled = true
	cfgListenerNoDoor.SessionProfiling.Enabled = true
	cfgListenerNoDoor.KillSwitch.APIListen = "127.0.0.1:9999"
	cfgListenerNoDoor.KillSwitch.APIToken = "synthetic-operator-token"
	noDoorReport := buildDoctorReport(cfgListenerNoDoor, "listener-no-door")
	foundListenerNoDoor := false
	for _, c := range noDoorReport.Checks {
		if c.Name == "approval_reachability_mcp_http_listener_taint" {
			foundListenerNoDoor = true
			if c.Status != doctorStatusInfo || c.Reachable || !strings.Contains(c.Detail, "unreachable_fail_closed") {
				t.Errorf("listener without mcp_door = %+v, want info/reachable=false", c)
			}
		}
	}
	if !foundListenerNoDoor {
		t.Fatal("missing approval_reachability_mcp_http_listener_taint check without mcp_door")
	}

	cfgListenerDoor := cfgListenerNoDoor.Clone()
	cfgListenerDoor.MCPDoor.Enabled = true
	cfgListenerDoor.MCPDoor.Enrollments = []config.MCPDoorEnrollment{{Subject: "agent-a", ClientID: "client-a"}}
	doorReport := buildDoctorReport(cfgListenerDoor, "listener-with-door")
	foundListenerDoor := false
	for _, c := range doorReport.Checks {
		if c.Name == "approval_reachability_mcp_http_listener_taint" {
			foundListenerDoor = true
			if c.Status != doctorStatusOK || !c.Reachable || !strings.Contains(c.Detail, "operator_api_grantable") {
				t.Errorf("listener with enrolled mcp_door = %+v, want ok/reachable=true", c)
			}
		}
	}
	if !foundListenerDoor {
		t.Fatal("missing approval_reachability_mcp_http_listener_taint check with mcp_door")
	}
}

func TestDoctorCmd_FreshShippedPresetsJSON(t *testing.T) {
	orig := doctorStdinIsTerminal
	t.Cleanup(func() { doctorStdinIsTerminal = orig })
	doctorStdinIsTerminal = func() bool { return false }

	for _, preset := range []string{"balanced.yaml", "strict.yaml", "audit.yaml"} {
		t.Run(preset, func(t *testing.T) {
			cfgPath := filepath.Join("..", "..", "..", "configs", preset)
			cmd := DoctorCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"--config", cfgPath, "--json"})
			_ = cmd.Execute() // shipped presets may exit 1 for unrelated host checks; JSON must still decode

			var report doctorReport
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatalf("decode doctor JSON for %s: %v\noutput=%s", preset, err, out.String())
			}
			foundApproval := false
			for _, c := range report.Checks {
				if strings.HasPrefix(c.Name, "approval_reachability_") {
					foundApproval = true
					break
				}
			}
			if preset == "audit.yaml" {
				// audit.yaml sets taint.policy: permissive and response_scanning.action: warn -> no active ask checks
				if foundApproval {
					t.Errorf("audit.yaml (permissive taint, warn response scan) unexpectedly emitted approval reachability checks")
				}
			} else if !foundApproval {
				t.Errorf("%s expected approval_reachability_* checks in doctor JSON", preset)
			}
		})
	}
}
