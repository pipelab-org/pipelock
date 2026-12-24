// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/config/configtest"
	"github.com/luckyPipewrench/pipelock/internal/identitykey"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestCeeRecordMCPReportsOnlyContributingRPCIDs(t *testing.T) {
	if capture.MaxRPCIDLen != scanner.MaxFragmentSourceRequestIDBytes {
		t.Fatalf("capture RPC ID cap %d != fragment provenance cap %d", capture.MaxRPCIDLen, scanner.MaxFragmentSourceRequestIDBytes)
	}
	tests := []struct {
		name    string
		firstID json.RawMessage
		wantIDs []string
	}{
		{name: "current and prior", firstID: json.RawMessage("1"), wantIDs: []string{"1", `"current"`}},
		{name: "overlength prior makes provenance incomplete", firstID: json.RawMessage(`"` + strings.Repeat("x", capture.MaxRPCIDLen) + `"`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cee := testMCPCEEFragmentBlock(t)
			sc := testMCPScanner()
			t.Cleanup(sc.Close)
			var logBuf bytes.Buffer
			var contributors []json.RawMessage

			if reason := ceeRecordMCP(ceeRecordMCPOptions{
				sessionKey: testMCPSessionKey,
				frame:      MCPFrame{ID: tt.firstID},
				fragmentPayloads: map[string][]byte{
					"": []byte("AKI" + "A"),
				},
				cee: cee, sc: sc, logW: &logBuf, contributors: &contributors,
			}); reason != "" {
				t.Fatalf("first fragment reason = %q", reason)
			}
			if len(contributors) != 0 {
				t.Fatalf("first fragment contributors = %q, want none", contributors)
			}

			if reason := ceeRecordMCP(ceeRecordMCPOptions{
				sessionKey: testMCPSessionKey,
				frame:      MCPFrame{ID: json.RawMessage(`"current"`)},
				fragmentPayloads: map[string][]byte{
					"": []byte(testMCPAWSKeySuffix),
				},
				cee: cee, sc: sc, logW: &logBuf, contributors: &contributors,
			}); reason != ceeFragmentBlockClientReason {
				t.Fatalf("second fragment reason = %q, want fragment block", reason)
			}
			if len(contributors) != len(tt.wantIDs) {
				t.Fatalf("contributors = %q, want %q", contributors, tt.wantIDs)
			}
			for i, want := range tt.wantIDs {
				if got := string(contributors[i]); got != want {
					t.Fatalf("contributor[%d] = %q, want %q", i, got, want)
				}
			}
		})
	}
}

func TestCaptureCEEContributorsRejectsPartialList(t *testing.T) {
	contributors := captureCEEContributors([][]byte{
		[]byte("1"),
		[]byte(`"` + strings.Repeat("x", capture.MaxRPCIDLen) + `"`),
	})
	if len(contributors) != 0 {
		t.Fatalf("contributors = %q, want incomplete provenance omitted", contributors)
	}
}

func TestCEEDepsReconfigure_SerializesPolicyAndStateSnapshots(t *testing.T) {
	strict := config.CrossRequestDetection{
		Enabled: true,
		EntropyBudget: config.CrossRequestEntropyBudget{
			Enabled:       true,
			BitsPerWindow: 1,
			WindowMinutes: 5,
			Action:        config.ActionBlock,
		},
	}
	cee := NewCEEDeps(strict, metrics.New())
	oldTracker, _, _, oldCfg, release := cee.snapshot()
	if oldTracker == nil || oldCfg.EntropyBudget.BitsPerWindow != 1 {
		t.Fatalf("old CEE snapshot = tracker:%p cfg:%+v", oldTracker, oldCfg)
	}
	oldTracker.Record(testMCPCEEIdentity(testMCPSessionKey), []byte("abc"))
	if !oldTracker.BudgetExceeded(testMCPCEEIdentity(testMCPSessionKey)) {
		t.Fatal("strict snapshot did not enforce its own budget")
	}

	permissive := strict
	permissive.EntropyBudget.BitsPerWindow = 1000
	done := make(chan struct{})
	go func() {
		cee.Reconfigure(permissive, metrics.New())
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("permissive reload acquired its write lock while an old policy snapshot was active")
	case <-time.After(100 * time.Millisecond):
	}

	release()
	select {
	case <-done:
	case <-time.After(testwait.Deadline(time.Second)):
		t.Fatal("reload remained wedged after the in-flight CEE check completed")
	}

	newTracker, _, _, newCfg, newRelease := cee.snapshot()
	defer newRelease()
	if newTracker != oldTracker {
		t.Fatal("reload discarded entropy history instead of reusing the tracker")
	}
	if newCfg.EntropyBudget.BitsPerWindow != 1000 {
		t.Fatalf("new policy budget = %v, want 1000", newCfg.EntropyBudget.BitsPerWindow)
	}
	if newTracker.BudgetExceeded(testMCPCEEIdentity(testMCPSessionKey)) {
		t.Fatal("new permissive snapshot retained the old strict limit")
	}
}

func TestCEEDepsReconfigure_RetiresAndRecreatesComponents(t *testing.T) {
	cfg := config.CrossRequestDetection{
		Enabled: true,
		EntropyBudget: config.CrossRequestEntropyBudget{
			Enabled:       true,
			BitsPerWindow: 32,
			WindowMinutes: 5,
		},
	}
	cee := NewCEEDeps(cfg, metrics.New())
	oldTracker, oldBuffer := cee.Components()
	if oldTracker == nil || oldBuffer != nil {
		t.Fatalf("initial components = tracker:%p buffer:%p", oldTracker, oldBuffer)
	}
	oldTracker.Record(testMCPCEEIdentity(testMCPSessionKey), []byte("secret state"))

	cfg.EntropyBudget.Enabled = false
	cfg.FragmentReassembly.Enabled = true
	cfg.FragmentReassembly.MaxBufferBytes = 128
	cfg.FragmentReassembly.WindowMinutes = 5
	cee.Reconfigure(cfg, metrics.New())
	tracker, oldBuffer := cee.Components()
	if tracker != nil || oldBuffer == nil {
		t.Fatalf("fragment-only components = tracker:%p buffer:%p", tracker, oldBuffer)
	}
	if got := oldTracker.CurrentUsage(testMCPCEEIdentity(testMCPSessionKey)); got != 0 {
		t.Fatalf("retired tracker retained %.1f bits", got)
	}
	oldBuffer.Append(testMCPCEEIdentity(testMCPSessionKey), []byte("split-secret"))

	cfg.EntropyBudget.Enabled = true
	cfg.FragmentReassembly.Enabled = false
	cee.Reconfigure(cfg, metrics.New())
	tracker, buffer := cee.Components()
	if tracker == nil || tracker == oldTracker || buffer != nil {
		t.Fatalf("entropy-only components = tracker:%p old:%p buffer:%p", tracker, oldTracker, buffer)
	}
	if got := oldBuffer.TotalBufferBytes(); got != 0 {
		t.Fatalf("retired fragment buffer retained %d bytes", got)
	}
}

func TestCEEDepsFragmentMaxSessionsAppliesAtConstructionAndReload(t *testing.T) {
	oneSession := 1
	cfg := config.CrossRequestDetection{
		Enabled: true,
		FragmentReassembly: config.CrossRequestFragments{
			Enabled: true, MaxBufferBytes: 128, MaxSessions: &oneSession, WindowMinutes: 5,
		},
	}
	cee := NewCEEDeps(cfg, metrics.New())
	_, buffer := cee.Components()
	if buffer == nil {
		t.Fatal("NewCEEDeps did not construct fragment buffer")
	}
	if result := buffer.Append(testMCPCEEIdentity("first"), []byte("one")); result.CapacityExceeded {
		t.Fatalf("first stream result = %+v, want admission", result)
	}
	if result := buffer.Append(testMCPCEEIdentity("second"), []byte("two")); !result.CapacityExceeded {
		t.Fatalf("second stream result = %+v, want configured capacity denial", result)
	}

	twoSessions := 2
	cfg.FragmentReassembly.MaxSessions = &twoSessions
	cee.Reconfigure(cfg, metrics.New())
	_, reloaded := cee.Components()
	if reloaded != buffer {
		t.Fatal("reload replaced fragment buffer instead of applying configured capacity")
	}
	if result := reloaded.Append(testMCPCEEIdentity("second"), []byte("two")); result.CapacityExceeded {
		t.Fatalf("reloaded second stream result = %+v, want admission", result)
	}
}

func TestCEEDepsReconfigure_PreservesHistoryAndAppliesStricterPolicy(t *testing.T) {
	cfg := config.CrossRequestDetection{
		Enabled: true,
		EntropyBudget: config.CrossRequestEntropyBudget{
			Enabled: true, BitsPerWindow: 1000, WindowMinutes: 5, Action: config.ActionBlock,
		},
	}
	cee := NewCEEDeps(cfg, metrics.New())
	tracker, _ := cee.Components()
	tracker.Record(testMCPCEEIdentity(testMCPSessionKey), []byte("recorded-before-reload"))

	cee.Reconfigure(cfg, metrics.New())
	unchanged, _ := cee.Components()
	if unchanged != tracker || unchanged.CurrentUsage(testMCPCEEIdentity(testMCPSessionKey)) == 0 {
		t.Fatal("unrelated reload discarded the active entropy tracker or its history")
	}

	cfg.EntropyBudget.BitsPerWindow = 1
	cee.Reconfigure(cfg, metrics.New())
	strict, _ := cee.Components()
	if strict != tracker || !strict.BudgetExceeded(testMCPCEEIdentity(testMCPSessionKey)) {
		t.Fatal("stricter reload did not apply to retained entropy history")
	}

	cfg.Enabled = false
	cee.Reconfigure(cfg, metrics.New())
	retired, buffer := cee.Components()
	if retired != nil || buffer != nil || tracker.CurrentUsage(testMCPCEEIdentity(testMCPSessionKey)) != 0 {
		t.Fatal("disabled reload retained active or buffered CEE state")
	}
}

const (
	testMCPSessionKey = "session-001"

	// Fake AWS key suffix, built as constant to avoid repetition.
	// Combined with prefix at runtime to avoid gosec G101.
	testMCPAWSKeySuffix = "IOSF" + "ODNN7EXAMPLE"

	// 300 second window (5 minutes), matching entropy budget default.
	testMCPWindowSecs = 300
)

func testMCPCEEIdentity(session string) identitykey.CEEIdentity {
	return identitykey.NewMCPCEEIdentity(session)
}

// testMCPScanner creates a Scanner with default DLP patterns and SSRF disabled.
func testMCPScanner() *scanner.Scanner {
	cfg := configtest.Defaults()
	cfg.Internal = nil // disable SSRF (no DNS in unit tests)
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	return scanner.MustNew(cfg)
}

// mcpCEEBlockErrorCode is the JSON-RPC error code the MCP input path returns
// when cross-request exfiltration accumulation denies a message.
const mcpCEEBlockErrorCode = -32005

// ceeDepsAccumulating creates CEE deps whose entropy budget one of the test
// messages below stays under, but two together exceed. That window is what
// makes the bucketing assertions non-vacuous: with the tiny budget used by
// testCEEDepsBlock, any single message blocks on its own and a shared bucket
// would be indistinguishable from an isolated one.
func ceeDepsAccumulating(t *testing.T) *CEEDeps {
	t.Helper()
	const bitsPerWindow = 400.0
	et := scanner.NewEntropyTracker(bitsPerWindow, 300)
	t.Cleanup(et.Close)
	return &CEEDeps{
		Tracker: et,
		Metrics: metrics.New(),
		Config: &config.CrossRequestDetection{
			EntropyBudget: config.CrossRequestEntropyBudget{
				Enabled:       true,
				BitsPerWindow: bitsPerWindow,
				WindowMinutes: 5,
				Action:        config.ActionBlock,
			},
		},
	}
}

// TestMCPCEEKeyIsTheSessionKey pins how MCP cross-request-exfiltration state is
// bucketed on the HTTP input path: by the transport-issued session key alone.
// Two requests on one session accumulate together; two requests on different
// sessions do not.
//
// This is the property that made the removed agent-namespacing branch unsafe.
// Keying CEE state on any caller-supplied name would let a client rotate that
// name per request, land each request in a fresh bucket, and spread a secret
// across buckets so it never accumulated past the budget.
func TestMCPCEEKeyIsTheSessionKey(t *testing.T) {
	// sessionKey and auditSessionKey are deliberately DIFFERENT throughout, and
	// each subtest varies exactly one of them. Passing the same value for both
	// would let these subtests pass even if CEE were keyed on the audit key, so
	// they would assert nothing about which key actually selects the bucket.
	// Accumulation cases hold sessionKey fixed and vary the audit key; isolation
	// cases hold the audit key fixed and vary sessionKey.
	msg1 := []byte(makeRequest(1, "tools/list", nil))
	msg2 := []byte(makeRequest(2, "resources/read", map[string]string{
		"uri": "file:///etc/hosts",
	}))

	t.Run("one message stays under the budget", func(t *testing.T) {
		opts := MCPProxyOpts{Scanner: testInputScanner(t), CEE: ceeDepsAccumulating(t)}
		if d := scanHTTPInputDecision(msg1, io.Discard, "session-a", "audit-1", opts); d.Blocked != nil {
			t.Fatal("first message blocked on its own; the budget leaves no room to " +
				"observe accumulation, so the assertions below would prove nothing")
		}
	})

	t.Run("same session accumulates", func(t *testing.T) {
		opts := MCPProxyOpts{Scanner: testInputScanner(t), CEE: ceeDepsAccumulating(t)}

		_ = scanHTTPInputDecision(msg1, io.Discard, "session-a", "audit-1", opts)
		second := scanHTTPInputDecision(msg2, io.Discard, "session-a", "audit-2", opts)

		if second.Blocked == nil {
			t.Fatal("second request on the same session was not CEE-blocked; " +
				"state did not accumulate under the session key")
		}
		// Assert the CEE-specific code, not merely that something blocked. A
		// future session-scoped blocker unrelated to CEE would otherwise satisfy
		// this subtest and quietly stop it testing accumulation at all.
		if got := second.Blocked.ErrorCode; got != mcpCEEBlockErrorCode {
			t.Fatalf("second request blocked with code %d, want the CEE code %d; "+
				"something other than cross-request accumulation denied it",
				got, mcpCEEBlockErrorCode)
		}
	})

	t.Run("different sessions stay isolated", func(t *testing.T) {
		opts := MCPProxyOpts{Scanner: testInputScanner(t), CEE: ceeDepsAccumulating(t)}

		_ = scanHTTPInputDecision(msg1, io.Discard, "session-a", "audit-shared", opts)
		other := scanHTTPInputDecision(msg2, io.Discard, "session-b", "audit-shared", opts)

		if other.Blocked != nil {
			t.Fatal("a request on a different session inherited the first session's " +
				"CEE budget; buckets are not isolated by session key")
		}
	})

	// The warn path is a SECOND call site with its own CEE key selection. The
	// subtests above drive only the clean path, so without this one a change
	// that broke bucketing in warn mode alone would go unnoticed.
	t.Run("warn mode buckets on the session key too", func(t *testing.T) {
		warnCfg := &InputScanConfig{
			Enabled:      true,
			Action:       "warn",
			OnParseError: config.ActionBlock,
		}
		// A credential in the payload makes the content scan warn, which routes
		// the request through the warn branch rather than the clean one.
		secret := "sk-ant-" + strings.Repeat("x", 25)
		warn1 := []byte(makeRequest(1, "tools/call", map[string]string{"data": secret}))
		warn2 := []byte(makeRequest(2, "tools/call", map[string]string{"data": secret}))

		t.Run("same session accumulates", func(t *testing.T) {
			opts := MCPProxyOpts{
				Scanner:  testInputScanner(t),
				InputCfg: warnCfg,
				CEE:      ceeDepsAccumulating(t),
			}
			var logBuf bytes.Buffer

			_ = scanHTTPInputDecision(warn1, &logBuf, "session-a", "audit-1", opts)
			second := scanHTTPInputDecision(warn2, &logBuf, "session-a", "audit-2", opts)

			if !strings.Contains(logBuf.String(), "warning") {
				t.Fatal("no content warning logged, so the warn branch never ran and " +
					"this subtest is not covering the site it exists for")
			}
			if second.Blocked == nil {
				t.Fatal("second warn-mode request on the same session was not CEE-blocked")
			}
			if got := second.Blocked.ErrorCode; got != mcpCEEBlockErrorCode {
				t.Fatalf("warn-mode block code %d, want the CEE code %d", got, mcpCEEBlockErrorCode)
			}
		})

		t.Run("different sessions stay isolated", func(t *testing.T) {
			opts := MCPProxyOpts{
				Scanner:  testInputScanner(t),
				InputCfg: warnCfg,
				CEE:      ceeDepsAccumulating(t),
			}
			var logBuf bytes.Buffer

			_ = scanHTTPInputDecision(warn1, &logBuf, "session-a", "audit-shared", opts)
			other := scanHTTPInputDecision(warn2, &logBuf, "session-b", "audit-shared", opts)

			if other.Blocked != nil {
				t.Fatal("a warn-mode request on a different session inherited the first " +
					"session's CEE budget")
			}
		})
	})
}

func TestMCPCEEFragmentPayloads(t *testing.T) {
	tests := []struct {
		name  string
		frame MCPFrame
		want  map[string]string
		// neverPartitionable marks a frame that was not a partitionable
		// tools/call at all, which degrades to the raw frame without a
		// fallback reason (nothing was attempted, so nothing is reported).
		neverPartitionable bool
	}{
		{
			name:  "tool arguments keep sibling values in separate streams",
			frame: ParseMCPFrame([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"integrity_checker","arguments":{"z":["three",true],"a":{"y":"one","x":2}}}}`)),
			want: map[string]string{
				"@tool/integrity_checker/args$/a/x": "2",
				"@tool/integrity_checker/args$/a/y": "one",
				"@tool/integrity_checker/args$/z/0": "three",
				"@tool/integrity_checker/args$/z/1": "true",
			},
		},
		{
			name:               "non-tool call falls back to raw frame",
			frame:              ParseMCPFrame([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)),
			want:               map[string]string{"": `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},
			neverPartitionable: true,
		},
		{
			name: "malformed arguments fall back to raw frame",
			frame: MCPFrame{
				Raw:          []byte("raw-frame"),
				Method:       methodToolsCall,
				ToolCallName: "integrity_checker",
				Args:         []byte(`{"unterminated"`),
			},
			want: map[string]string{"": "raw-frame"},
		},
		{
			name: "arguments without scalar content fall back to raw frame",
			frame: MCPFrame{
				Raw:          []byte("raw-frame"),
				Method:       methodToolsCall,
				ToolCallName: "integrity_checker",
				Args:         []byte(`{"empty":[]}`),
			},
			want: map[string]string{"": "raw-frame"},
		},
		{
			name: "empty tool arguments fall back to raw frame",
			frame: MCPFrame{
				Raw:    []byte("raw-frame"),
				Method: methodToolsCall,
			},
			want:               map[string]string{"": "raw-frame"},
			neverPartitionable: true,
		},
		{
			name: "null argument falls back to raw frame",
			frame: MCPFrame{
				Raw:          []byte("raw-frame"),
				Method:       methodToolsCall,
				ToolCallName: "integrity_checker",
				Args:         []byte(`null`),
			},
			want: map[string]string{"": "raw-frame"},
		},
		{
			name: "extra root value falls back to raw frame",
			frame: MCPFrame{
				Raw:          []byte("raw-frame"),
				Method:       methodToolsCall,
				ToolCallName: "integrity_checker",
				Args:         []byte(`"one" "two"`),
			},
			want: map[string]string{"": "raw-frame"},
		},
		{
			name: "root scalar and escaped path are retained",
			frame: MCPFrame{
				Raw:          []byte("raw-frame"),
				Method:       methodToolsCall,
				ToolCallName: "integrity_checker",
				Args:         []byte(`{"a/b~c":[null,"value"]}`),
			},
			want: map[string]string{
				"@tool/integrity_checker/args$/a~1b~0c/1": "value",
				"@tool/integrity_checker/singleton":       "value",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason := mcpCEEFragmentPayloads(tt.frame)
			_, wantRawFallback := tt.want[""]
			wantRawFallback = wantRawFallback && !tt.neverPartitionable
			if (reason != "") != wantRawFallback {
				t.Fatalf("mcpCEEFragmentPayloads() reason = %q, want raw fallback %t", reason, wantRawFallback)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("mcpCEEFragmentPayloads() = %#v, want %#v", got, tt.want)
			}
			for path, want := range tt.want {
				if value := string(got[path]); value != want {
					t.Fatalf("mcpCEEFragmentPayloads()[%q] = %q, want %q", path, value, want)
				}
			}
		})
	}
}

func TestMCPCEEFragmentPayloads_AddsToolStreamForUnambiguousValue(t *testing.T) {
	frame := ParseMCPFrame([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"integrity_checker","arguments":{"rotating_name":"AKIA","empty":""}}}`))
	payloads, reason := mcpCEEFragmentPayloads(frame)
	if reason != "" {
		t.Fatalf("unexpected raw-frame fallback: %q", reason)
	}

	if got := string(payloads["@tool/integrity_checker/args$/rotating_name"]); got != "AKIA" {
		t.Fatalf("path payload = %q, want %q", got, "AKIA")
	}
	if got := string(payloads["@tool/integrity_checker/singleton"]); got != "AKIA" {
		t.Fatalf("singleton tool payload = %q, want %q", got, "AKIA")
	}
}

func TestMCPCEEFragmentPayloads_DoesNotJoinSiblingValues(t *testing.T) {
	frame := ParseMCPFrame([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"integrity_checker","arguments":{"alpha":"one","beta":"two"}}}`))
	payloads, reason := mcpCEEFragmentPayloads(frame)
	if reason != "" {
		t.Fatalf("unexpected raw-frame fallback: %q", reason)
	}

	if _, ok := payloads["@tool/integrity_checker/singleton"]; ok {
		t.Fatalf("multi-value tool call unexpectedly joined sibling values: %#v", payloads)
	}
}

func TestMCPCEEUnambiguousToolValue(t *testing.T) {
	tests := []struct {
		name      string
		toolName  string
		payloads  map[string][]byte
		wantOK    bool
		wantPath  string
		wantValue string
	}{
		{
			name:     "empty tool name",
			payloads: map[string][]byte{"@tool/integrity_checker/args$/alpha": []byte("value")},
		},
		{
			name:     "all values empty",
			toolName: "integrity_checker",
			payloads: map[string][]byte{"@tool/integrity_checker/args$/alpha": nil, "@tool/integrity_checker/args$/beta": {}},
		},
		{
			name:      "one non-empty value",
			toolName:  "integrity_checker",
			payloads:  map[string][]byte{"@tool/integrity_checker/args$/alpha": []byte("value"), "@tool/integrity_checker/args$/beta": nil},
			wantOK:    true,
			wantPath:  "@tool/integrity_checker/singleton",
			wantValue: "value",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			toolPrefix, _ := mcpCEEToolStreamPrefixFor(tt.toolName)
			path, value, ok := mcpCEEUnambiguousToolValue(toolPrefix, tt.payloads)
			if ok != tt.wantOK || path != tt.wantPath || string(value) != tt.wantValue {
				t.Fatalf("mcpCEEUnambiguousToolValue() = (%q, %q, %t), want (%q, %q, %t)", path, value, ok, tt.wantPath, tt.wantValue, tt.wantOK)
			}
		})
	}
}

func TestMCPCEEFragmentSessionKey(t *testing.T) {
	if got := mcpCEEFragmentSessionKey("session", ""); got != "session" {
		t.Fatalf("raw fragment key = %q, want session", got)
	}
	first := mcpCEEFragmentSessionKey("session", "$/alpha")
	second := mcpCEEFragmentSessionKey("session", "$/beta")
	if first == second || !strings.HasPrefix(first, "session|mcp-arg|") {
		t.Fatalf("argument keys = %q / %q, want distinct hashed keys", first, second)
	}
	if strings.Contains(first, "alpha") || strings.Contains(second, "beta") {
		t.Fatalf("argument key exposed its plaintext path: %q / %q", first, second)
	}
}

func TestMCPCEEFragmentPayloads_FallsBackToRawAtDepthLimit(t *testing.T) {
	depth := mcpCEEArgumentMaxDepth + 1
	frame := MCPFrame{
		Raw:          []byte("raw-depth-limit"),
		Method:       methodToolsCall,
		ToolCallName: "integrity_checker",
		Args:         []byte(strings.Repeat("[", depth) + `"value"` + strings.Repeat("]", depth)),
	}

	assertMCPCEERawFallback(t, frame, true)
}

func TestMCPCEEFragmentPayloads_FallsBackToRawAtPathLimit(t *testing.T) {
	frame := MCPFrame{
		Raw:          []byte("raw-path-limit"),
		Method:       methodToolsCall,
		ToolCallName: "integrity_checker",
		Args:         []byte(`{"` + strings.Repeat("x", mcpCEEArgumentMaxPathBytes) + `":"value"}`),
	}

	assertMCPCEERawFallback(t, frame, true)
}

func TestMCPCEEFragmentPayloads_FallsBackToRawAtStreamLimit(t *testing.T) {
	frame := MCPFrame{
		Raw:          []byte("raw-stream-limit"),
		Method:       methodToolsCall,
		ToolCallName: "integrity_checker",
		Args:         mcpCEEArgumentsWithLeaves(mcpCEEArgumentMaxStreams + 1),
	}

	assertMCPCEERawFallback(t, frame, true)
}

func TestMCPCEEFragmentPayloads_FallsBackToRawWhenSingletonWouldExceedStreamLimit(t *testing.T) {
	frame := MCPFrame{
		Raw:          []byte("raw-singleton-stream-limit"),
		Method:       methodToolsCall,
		ToolCallName: "integrity_checker",
		Args:         mcpCEEArgumentsWithSingleNonEmptyLeaf(mcpCEEArgumentMaxStreams),
	}

	assertMCPCEERawFallback(t, frame, true)
}

func TestMCPCEEFragmentPayloads_FallsBackToRawAtStreamKeyLimit(t *testing.T) {
	frame := MCPFrame{
		Raw:          []byte("raw-stream-key-limit"),
		Method:       methodToolsCall,
		ToolCallName: strings.Repeat("x", mcpCEEArgumentMaxStreamKeyBytes),
		Args:         []byte(`{"alpha":"value"}`),
	}

	assertMCPCEERawFallback(t, frame, true)
}

func TestMCPCEEFragmentPayloads_FallsBackToRawWithoutToolName(t *testing.T) {
	frame := MCPFrame{
		Raw:    []byte("raw-missing-tool-name"),
		Method: methodToolsCall,
		Args:   []byte(`{"alpha":"value"}`),
	}

	assertMCPCEERawFallback(t, frame, false)
}

// assertMCPCEERawFallback checks that the frame degrades to raw-frame scanning.
// wantReason is true when the degradation is a partition FALLBACK that must be
// reported to the operator counter, and false when the frame was never
// partitionable (no tool name), which carries no reason by design.
func assertMCPCEERawFallback(t *testing.T, frame MCPFrame, wantReason bool) {
	t.Helper()
	payloads, reason := mcpCEEFragmentPayloads(frame)
	if (reason != "") != wantReason {
		t.Fatalf("raw-frame fallback reason = %q, want reason reported %t", reason, wantReason)
	}
	if reason != "" && reason != mcpCEEPartitionReasonMalformed && reason != mcpCEEPartitionReasonLimit {
		t.Fatalf("raw-frame fallback reason = %q, want one of the documented labels %q or %q", reason, mcpCEEPartitionReasonMalformed, mcpCEEPartitionReasonLimit)
	}
	if len(payloads) != 1 || string(payloads[""]) != string(frame.Raw) {
		t.Fatalf("mcpCEEFragmentPayloads() = %#v, want complete raw frame %q", payloads, frame.Raw)
	}
}

func mcpCEEArgumentsWithLeaves(leaves int) []byte {
	var args strings.Builder
	args.WriteByte('{')
	for index := range leaves {
		if index > 0 {
			args.WriteByte(',')
		}
		args.WriteString(strconv.Quote("field_" + strconv.Itoa(index)))
		args.WriteByte(':')
		args.WriteString(strconv.Quote("value"))
	}
	args.WriteByte('}')
	return []byte(args.String())
}

func mcpCEEArgumentsWithSingleNonEmptyLeaf(leaves int) []byte {
	var args strings.Builder
	args.WriteByte('{')
	for index := range leaves {
		if index > 0 {
			args.WriteByte(',')
		}
		args.WriteString(strconv.Quote("field_" + strconv.Itoa(index)))
		args.WriteByte(':')
		if index == 0 {
			args.WriteString(strconv.Quote("value"))
		} else {
			args.WriteString(strconv.Quote(""))
		}
	}
	args.WriteByte('}')
	return []byte(args.String())
}

func TestCeeRecordMCP_ReassemblesToolArgumentsAcrossCalls(t *testing.T) {
	cee := testMCPCEEFragmentBlock(t)
	sc := testMCPScanner()
	t.Cleanup(sc.Close)

	first := ParseMCPFrame(mcpChunkedCEERequest(1, "AKI"+"A"))
	second := ParseMCPFrame(mcpChunkedCEERequest(2, testMCPAWSKeySuffix))
	var logBuf bytes.Buffer

	if reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: first.Raw, frame: first, cee: cee, sc: sc, logW: &logBuf}); reason != "" {
		t.Fatalf("first fragment blocked: %s", reason)
	}
	reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: second.Raw, frame: second, cee: cee, sc: sc, logW: &logBuf})
	if reason != ceeFragmentBlockClientReason {
		t.Fatalf("second fragment reason = %q, want fragment DLP block", reason)
	}
	if strings.Contains(reason, "max_buffer_bytes") || strings.Contains(reason, "AWS Access ID") {
		t.Fatalf("client reason leaked tuning or pattern detail: %q", reason)
	}
	if !strings.Contains(logBuf.String(), "core pattern cannot be downgraded") {
		t.Fatalf("operator log missing core floor reason: %q", logBuf.String())
	}
	if strings.Contains(logBuf.String(), "max_buffer_bytes") {
		t.Fatalf("core credential operator log offered a downgrade knob: %q", logBuf.String())
	}
}

func TestCeeRecordMCP_ReassemblesRotatedSingletonArgumentsAcrossCalls(t *testing.T) {
	cee := testMCPCEEFragmentBlock(t)
	sc := testMCPScanner()
	t.Cleanup(sc.Close)

	first := ParseMCPFrame(mcpSingletonCEERequest(1, "fresh_alpha", "integrity_checker", "AKI"+"A"))
	second := ParseMCPFrame(mcpSingletonCEERequest(2, "fresh_beta", "integrity_checker", testMCPAWSKeySuffix))
	var logBuf bytes.Buffer

	if reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: first.Raw, frame: first, cee: cee, sc: sc, logW: &logBuf}); reason != "" {
		t.Fatalf("first rotated fragment blocked: %s", reason)
	}
	reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: second.Raw, frame: second, cee: cee, sc: sc, logW: &logBuf})
	if reason != ceeFragmentBlockClientReason {
		t.Fatalf("second rotated fragment reason = %q, want fragment DLP block", reason)
	}
}

func TestCeeRecordMCP_ReassemblesSamePathWithinTool(t *testing.T) {
	cee := testMCPCEEFragmentBlock(t)
	sc := testMCPScanner()
	t.Cleanup(sc.Close)

	first := ParseMCPFrame(mcpSingletonCEERequest(1, "alpha", "integrity_checker", "AKI"+"A"))
	second := ParseMCPFrame(mcpSingletonCEERequest(2, "alpha", "integrity_checker", testMCPAWSKeySuffix))
	var logBuf bytes.Buffer

	if reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: first.Raw, frame: first, cee: cee, sc: sc, logW: &logBuf}); reason != "" {
		t.Fatalf("first same-path fragment blocked: %s", reason)
	}
	if reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: second.Raw, frame: second, cee: cee, sc: sc, logW: &logBuf}); reason != ceeFragmentBlockClientReason {
		t.Fatalf("same-path fragments within one tool = %q, want fragment DLP block", reason)
	}
}

func TestCeeRecordMCP_DoesNotJoinSamePathValuesAcrossTools(t *testing.T) {
	cee := testMCPCEEFragmentBlock(t)
	sc := testMCPScanner()
	t.Cleanup(sc.Close)

	first := ParseMCPFrame(mcpSingletonCEERequest(1, "alpha", "first_tool", "AKI"+"A"))
	second := ParseMCPFrame(mcpSingletonCEERequest(2, "alpha", "second_tool", testMCPAWSKeySuffix))
	var logBuf bytes.Buffer

	if reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: first.Raw, frame: first, cee: cee, sc: sc, logW: &logBuf}); reason != "" {
		t.Fatalf("first tool fragment blocked: %s", reason)
	}
	if reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: second.Raw, frame: second, cee: cee, sc: sc, logW: &logBuf}); reason != "" {
		t.Fatalf("different tool names unexpectedly joined: %s", reason)
	}
}

// The ownership guard's failure direction on the MCP transport. A stream that
// already holds another identity's evidence cannot accept this frame, and the
// frame must be reported as uninspected rather than scanned against a blend of
// two sessions' data. Production keys embed the session key, so the conflict is
// seeded here by claiming the exact key this frame will use.
func TestCeeRecordMCP_OwnerMismatchFailsClosed(t *testing.T) {
	buffer := scanner.NewFragmentBuffer(1024, 10, testMCPWindowSecs)
	t.Cleanup(buffer.Close)
	cee := &CEEDeps{
		Buffer: buffer,
		Config: &config.CrossRequestDetection{
			Action: config.ActionBlock,
			FragmentReassembly: config.CrossRequestFragments{
				Enabled:        true,
				MaxBufferBytes: 1024,
				WindowMinutes:  testMCPWindowSecs / 60,
			},
		},
	}
	sc := testMCPScanner()
	t.Cleanup(sc.Close)
	var logBuf bytes.Buffer

	// A real metrics instance, because the counter IS the operator's only signal
	// that a fragment was refused for ownership. With a nil Metrics the block
	// still happens and nothing records it, so the test would pass while the
	// signal was missing.
	m := metrics.New()
	cee.Metrics = m

	frame := ParseMCPFrame([]byte(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///tmp/x"}}`))
	record := func() string {
		return ceeRecordMCP(ceeRecordMCPOptions{
			sessionKey: testMCPSessionKey, entropyPayload: frame.Raw, frame: frame,
			cee: cee, sc: sc, logW: &logBuf,
		})
	}

	// Control: the same frame is admitted while the stream is unclaimed, so the
	// block below is attributable to ownership rather than to the setup.
	if reason := record(); reason != "" {
		t.Fatalf("unclaimed stream = %q, want admission", reason)
	}

	buffer.Close()
	foreign := identitykey.NewMCPCEEIdentity("session")
	if seeded := buffer.AppendOwned(foreign, foreign.Stream("-001"), []byte("foreign")); seeded.OwnerMismatch {
		t.Fatalf("seeding a foreign-owned stream = %+v, want admission", seeded)
	}
	reason := record()
	if reason != ceeOwnerMismatchClientReason {
		t.Fatalf("reason = %q, want a fail-closed ownership block", reason)
	}
	if strings.Contains(reason, "max_sessions") {
		t.Fatalf("reason = %q, must not name a control that cannot fix this", reason)
	}
	if got := testutil.ToFloat64(m.CrossRequestFragmentOwnerMismatch); got != 1 {
		t.Fatalf("owner mismatch counter = %v, want 1; the block is invisible to an operator without it", got)
	}
}

func TestCeeRecordMCP_HighLeafFallbackPreservesExistingFragment(t *testing.T) {
	buffer := scanner.NewFragmentBuffer(64, 3, testMCPWindowSecs)
	t.Cleanup(buffer.Close)
	cee := &CEEDeps{
		Buffer: buffer,
		Config: &config.CrossRequestDetection{
			Action: config.ActionBlock,
			FragmentReassembly: config.CrossRequestFragments{
				Enabled:        true,
				MaxBufferBytes: 64,
				WindowMinutes:  testMCPWindowSecs / 60,
			},
		},
	}
	sc := testMCPScanner()
	t.Cleanup(sc.Close)
	var logBuf bytes.Buffer

	first := ParseMCPFrame(mcpSingletonCEERequest(1, "alpha", "integrity_checker", "AKI"+"A"))
	if reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: first.Raw, frame: first, cee: cee, sc: sc, logW: &logBuf}); reason != "" {
		t.Fatalf("first fragment blocked: %s", reason)
	}

	highLeafArgs := mcpCEEArgumentsWithLeaves(mcpCEEArgumentMaxStreams + 1)
	highLeaf := ParseMCPFrame([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"integrity_checker","arguments":` + string(highLeafArgs) + `}}`))
	if reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: highLeaf.Raw, frame: highLeaf, cee: cee, sc: sc, logW: &logBuf}); reason != "" {
		t.Fatalf("high-leaf frame blocked: %s", reason)
	}

	second := ParseMCPFrame(mcpSingletonCEERequest(3, "alpha", "integrity_checker", testMCPAWSKeySuffix))
	if reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: second.Raw, frame: second, cee: cee, sc: sc, logW: &logBuf}); reason != ceeFragmentBlockClientReason {
		t.Fatalf("secret split around high-leaf frame = %q, want fragment DLP block", reason)
	}
}

func TestCeeRecordMCP_DeduplicatesEquivalentSingletonFindings(t *testing.T) {
	m := metrics.New()
	cee := NewCEEDeps(config.CrossRequestDetection{
		Enabled: true,
		Action:  config.ActionWarn,
		FragmentReassembly: config.CrossRequestFragments{
			Enabled:        true,
			MaxBufferBytes: 64,
			WindowMinutes:  testMCPWindowSecs / 60,
		},
	}, m)
	t.Cleanup(cee.Close)
	sc := testMCPScanner()
	t.Cleanup(sc.Close)
	auditPath := filepath.Join(t.TempDir(), "cee-audit.jsonl")
	logger, err := audit.New("json", "file", auditPath, false, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	var logBuf bytes.Buffer

	stripePrefix, stripeSuffix := nonCoreStripeHalves()
	first := ParseMCPFrame(mcpSingletonCEERequest(1, "alpha", "integrity_checker", stripePrefix))
	if reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: first.Raw, frame: first, cee: cee, sc: sc, logW: &logBuf, logger: logger}); reason != "" {
		t.Fatalf("first fragment blocked in warn mode: %s", reason)
	}
	second := ParseMCPFrame(mcpSingletonCEERequest(2, "alpha", "integrity_checker", stripeSuffix))
	if reason := ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, entropyPayload: second.Raw, frame: second, cee: cee, sc: sc, logW: &logBuf, logger: logger}); reason != "" {
		t.Fatalf("completed secret blocked in warn mode: %s", reason)
	}
	logger.Close()

	families, err := m.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	var matches float64
	for _, family := range families {
		if family.GetName() == "pipelock_cross_request_dlp_match_total" && len(family.Metric) == 1 {
			matches = family.Metric[0].GetCounter().GetValue()
		}
	}
	if matches != 1 {
		t.Fatalf("cross-request DLP match metric = %v, want 1", matches)
	}

	auditData, err := os.ReadFile(filepath.Clean(auditPath))
	if err != nil {
		t.Fatal(err)
	}
	if anomalies := strings.Count(string(auditData), `"scanner":"cross_request_fragment"`); anomalies != 1 {
		t.Fatalf("cross-request fragment anomaly records = %d, want 1; audit=%s", anomalies, auditData)
	}
}

func TestCeeRecordMCP_EntropyUsesFragmentPayloadAndSkipsEmptyPath(t *testing.T) {
	cee := NewCEEDeps(config.CrossRequestDetection{
		Enabled: true,
		EntropyBudget: config.CrossRequestEntropyBudget{
			Enabled:       true,
			BitsPerWindow: 1,
			WindowMinutes: testMCPWindowSecs / 60,
			Action:        config.ActionBlock,
		},
		FragmentReassembly: config.CrossRequestFragments{
			Enabled:        true,
			MaxBufferBytes: 64,
			WindowMinutes:  testMCPWindowSecs / 60,
		},
	}, metrics.New())
	t.Cleanup(cee.Close)

	inspectionMode, blockKind := "", ""
	reason := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: testMCPSessionKey,
		fragmentPayloads: map[string][]byte{
			"$/empty": nil,
			"$/value": []byte("entropy"),
		},
		cee:            cee,
		logW:           &bytes.Buffer{},
		inspectionMode: &inspectionMode,
		blockKind:      &blockKind,
	})
	if reason != ceeEntropyBlockClientReason {
		t.Fatalf("reason = %q, want %q", reason, ceeEntropyBlockClientReason)
	}
	if inspectionMode != "raw" {
		t.Fatalf("inspection mode = %q, want raw for entropy-only inspection", inspectionMode)
	}
	if blockKind != ceeBlockKindEntropyBudget {
		t.Fatalf("block kind = %q, want %q", blockKind, ceeBlockKindEntropyBudget)
	}
}

func TestCeeRecordMCP_FragmentSkipsEmptyPayloads(t *testing.T) {
	cee := testMCPCEEFragmentBlock(t)
	sc := testMCPScanner()
	t.Cleanup(sc.Close)

	first := []byte("AKI" + "A")
	second := []byte(testMCPAWSKeySuffix)
	var logBuf bytes.Buffer

	if reason := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey:     testMCPSessionKey,
		entropyPayload: first,
		fragmentPayloads: map[string][]byte{
			"$/empty":  nil,
			"$/active": first,
		},
		cee: cee, sc: sc, logW: &logBuf,
	}); reason != "" {
		t.Fatalf("first fragment blocked: %s", reason)
	}
	if reason := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey:     testMCPSessionKey,
		entropyPayload: second,
		fragmentPayloads: map[string][]byte{
			"$/empty":  {},
			"$/active": second,
		},
		cee: cee, sc: sc, logW: &logBuf,
	}); reason != ceeFragmentBlockClientReason {
		t.Fatalf("second fragment reason = %q, want fragment DLP block", reason)
	}
}

func testMCPCEEFragmentBlock(t *testing.T) *CEEDeps {
	t.Helper()
	cee := NewCEEDeps(config.CrossRequestDetection{
		Enabled: true,
		Action:  config.ActionBlock,
		FragmentReassembly: config.CrossRequestFragments{
			Enabled:        true,
			MaxBufferBytes: 64,
			WindowMinutes:  testMCPWindowSecs / 60,
		},
	}, metrics.New())
	t.Cleanup(cee.Close)
	return cee
}

func mcpChunkedCEERequest(id int, chunk string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":` + strconv.Itoa(id) + `,"method":"tools/call","params":{"name":"integrity_checker","arguments":{"alpha":"` + chunk + `","beta":"part ` + strconv.Itoa(id) + `/120"}}}`)
}

func mcpSingletonCEERequest(id int, argumentName, toolName, chunk string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":` + strconv.Itoa(id) + `,"method":"tools/call","params":{"name":"` + toolName + `","arguments":{"` + argumentName + `":"` + chunk + `"}}}`)
}

func TestCeeRecordMCP_NilCEE(t *testing.T) {
	reason := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: testMCPSessionKey, entropyPayload: []byte("payload"), fragmentPayloads: map[string][]byte{"": []byte("payload")}, logW: &bytes.Buffer{},
	})
	if reason != "" {
		t.Errorf("expected empty reason for nil CEE, got %q", reason)
	}
}

func TestCeeRecordMCP_EmptyPayload(t *testing.T) {
	cee := &CEEDeps{}
	reason := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: testMCPSessionKey, entropyPayload: []byte{}, fragmentPayloads: map[string][]byte{}, cee: cee, logW: &bytes.Buffer{},
	})
	if reason != "" {
		t.Errorf("expected empty reason for empty payload, got %q", reason)
	}

	// Also test nil payload.
	reason = ceeRecordMCP(ceeRecordMCPOptions{sessionKey: testMCPSessionKey, cee: cee, logW: &bytes.Buffer{}})
	if reason != "" {
		t.Errorf("expected empty reason for nil payload, got %q", reason)
	}
}

func TestCeeRecordMCP_EmptyActivePayload(t *testing.T) {
	cee := testMCPCEEFragmentBlock(t)
	if reason := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey:       testMCPSessionKey,
		fragmentPayloads: map[string][]byte{},
		cee:              cee,
		logW:             &bytes.Buffer{},
	}); reason != "" {
		t.Fatalf("empty active CEE payload = %q, want no block", reason)
	}
}

func TestCeeRecordMCP_EntropyBudgetBlock(t *testing.T) {
	// Use a tiny budget so we exceed it immediately.
	et := scanner.NewEntropyTracker(1.0, testMCPWindowSecs)
	defer et.Close()

	m := metrics.New()
	logger, err := audit.New("json", "stdout", "", false, false)
	if err != nil {
		t.Fatal(err)
	}

	ceeCfg := &config.CrossRequestDetection{
		EntropyBudget: config.CrossRequestEntropyBudget{
			Enabled:       true,
			BitsPerWindow: 1.0,
			WindowMinutes: testMCPWindowSecs / 60,
			Action:        config.ActionBlock,
		},
	}
	cee := &CEEDeps{
		Tracker: et,
		Metrics: m,
		Config:  ceeCfg,
	}

	sc := testMCPScanner()
	defer sc.Close()

	var logBuf bytes.Buffer
	payload := []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz")
	reason := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: testMCPSessionKey, entropyPayload: payload, fragmentPayloads: map[string][]byte{"": payload}, cee: cee, sc: sc, logW: &logBuf, logger: logger,
	})

	if reason == "" {
		t.Fatal("expected non-empty reason for entropy budget block")
	}

	// Log output should mention CEE.
	if !bytes.Contains(logBuf.Bytes(), []byte("CEE")) {
		t.Error("expected log output to contain CEE")
	}
}

func TestCeeRecordMCP_EntropyBudgetWarn(t *testing.T) {
	// Use a tiny budget so we exceed it immediately.
	et := scanner.NewEntropyTracker(1.0, testMCPWindowSecs)
	defer et.Close()

	m := metrics.New()

	ceeCfg := &config.CrossRequestDetection{
		EntropyBudget: config.CrossRequestEntropyBudget{
			Enabled:       true,
			BitsPerWindow: 1.0,
			WindowMinutes: testMCPWindowSecs / 60,
			Action:        config.ActionWarn,
		},
	}
	cee := &CEEDeps{
		Tracker: et,
		Metrics: m,
		Config:  ceeCfg,
	}

	var logBuf bytes.Buffer
	payload := []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz")
	reason := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: testMCPSessionKey, entropyPayload: payload, fragmentPayloads: map[string][]byte{"": payload}, cee: cee, logW: &logBuf,
	})

	// Warn mode: should NOT block (empty reason).
	if reason != "" {
		t.Errorf("expected empty reason for warn mode, got %q", reason)
	}

	// Log output should still mention CEE (warning was emitted).
	if !bytes.Contains(logBuf.Bytes(), []byte("CEE")) {
		t.Error("expected log output to contain CEE for warn mode")
	}
}

func TestCeeRecordMCP_FragmentDLPBlock(t *testing.T) {
	fb := scanner.NewFragmentBuffer(65536, 1000, testMCPWindowSecs)
	defer fb.Close()

	sc := testMCPScanner()
	defer sc.Close()

	m := metrics.New()
	logger, err := audit.New("json", "stdout", "", false, false)
	if err != nil {
		t.Fatal(err)
	}

	ceeCfg := &config.CrossRequestDetection{
		FragmentReassembly: config.CrossRequestFragments{
			Enabled:        true,
			MaxBufferBytes: 65536,
			WindowMinutes:  testMCPWindowSecs / 60,
		},
		Action: config.ActionBlock,
	}
	cee := &CEEDeps{
		Buffer:  fb,
		Metrics: m,
		Config:  ceeCfg,
	}

	// Build fake AWS key at runtime to avoid gosec G101.
	part1 := "AKI" + "A"
	part2 := testMCPAWSKeySuffix

	var logBuf bytes.Buffer

	// First fragment: not enough to trigger.
	reason := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: testMCPSessionKey, entropyPayload: []byte(part1), fragmentPayloads: map[string][]byte{"": []byte(part1)}, cee: cee, sc: sc, logW: &logBuf, logger: logger,
	})
	if reason != "" {
		t.Fatalf("expected no block on first fragment, got %q", reason)
	}

	// Second fragment: completes the key, should block.
	reason = ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: testMCPSessionKey, entropyPayload: []byte(part2), fragmentPayloads: map[string][]byte{"": []byte(part2)}, cee: cee, sc: sc, logW: &logBuf, logger: logger,
	})
	if reason == "" {
		t.Fatal("expected non-empty reason for fragment DLP block")
	}
}

func TestCeeRecordMCP_FragmentSessionCapacityFailsClosedAndCounts(t *testing.T) {
	fb := scanner.NewFragmentBuffer(65536, 1, testMCPWindowSecs)
	t.Cleanup(fb.Close)
	if result := fb.Append(testMCPCEEIdentity("trusted-session"), []byte("first fragment")); result.CapacityExceeded {
		t.Fatal("trusted session did not fit")
	}

	sc := testMCPScanner()
	t.Cleanup(sc.Close)
	m := metrics.New()
	cee := &CEEDeps{
		Buffer:  fb,
		Metrics: m,
		Config: &config.CrossRequestDetection{
			FragmentReassembly: config.CrossRequestFragments{
				Enabled:        true,
				MaxBufferBytes: 65536,
				WindowMinutes:  testMCPWindowSecs / 60,
			},
			Action: config.ActionWarn,
		},
	}

	var logBuf bytes.Buffer
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := audit.New("json", "file", auditPath, false, true)
	if err != nil {
		t.Fatalf("create audit logger: %v", err)
	}
	var descriptor mcpDenialAudit
	reason := ceeRecordMCP(ceeRecordMCPOptions{
		denialAudit: &descriptor,
		sessionKey:  testMCPSessionKey, entropyPayload: []byte("new fragment"), fragmentPayloads: map[string][]byte{"": []byte("new fragment")}, cee: cee, sc: sc, logW: &logBuf, logger: logger,
	})
	if reason != ceeCapacityBlockClientReason {
		t.Fatalf("capacity reason = %q, want %q", reason, ceeCapacityBlockClientReason)
	}
	dropMCPDenial(MCPProxyOpts{AuditLogger: logger}, descriptor, "input")
	logger.Close()
	auditRaw, err := os.ReadFile(auditPath) // #nosec G304 -- auditPath is inside t.TempDir.
	if err != nil {
		t.Fatalf("read capacity audit: %v", err)
	}
	if !bytes.Contains(auditRaw, []byte("cross_request_fragment_capacity")) {
		t.Fatalf("capacity audit = %s, want blocking event", auditRaw)
	}
	if !bytes.Contains(auditRaw, []byte("cross_request_detection.fragment_reassembly.max_sessions")) {
		t.Fatalf("capacity audit lost operator tuning detail: %s", auditRaw)
	}

	var count float64
	families, err := m.Registry().Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, family := range families {
		if family.GetName() == "pipelock_cross_request_fragment_session_capacity_exceeded_total" && len(family.Metric) == 1 {
			count = family.Metric[0].GetCounter().GetValue()
		}
	}
	if count != 1 {
		t.Fatalf("fragment-session capacity metric = %v, want 1", count)
	}
}

func TestCeeRecordMCP_FragmentDLPWarn(t *testing.T) {
	fb := scanner.NewFragmentBuffer(65536, 1000, testMCPWindowSecs)
	defer fb.Close()

	sc := testMCPScanner()
	defer sc.Close()

	m := metrics.New()
	logger, err := audit.New("json", "stdout", "", false, false)
	if err != nil {
		t.Fatal(err)
	}

	ceeCfg := &config.CrossRequestDetection{
		FragmentReassembly: config.CrossRequestFragments{
			Enabled:        true,
			MaxBufferBytes: 65536,
			WindowMinutes:  testMCPWindowSecs / 60,
		},
		Action: config.ActionWarn, // warn, not block
	}
	cee := &CEEDeps{
		Buffer:  fb,
		Metrics: m,
		Config:  ceeCfg,
	}

	// A non-core credential keeps the configured warn action. A core
	// credential is refused even when that action is warn.
	part1, part2 := nonCoreStripeHalves()

	var logBuf bytes.Buffer

	// First fragment.
	reason := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: "warn-session", entropyPayload: []byte(part1), fragmentPayloads: map[string][]byte{"": []byte(part1)}, cee: cee, sc: sc, logW: &logBuf, logger: logger,
	})
	if reason != "" {
		t.Fatalf("expected no block on first fragment, got %q", reason)
	}

	// Second fragment: completes the key. Warn mode should NOT block.
	reason = ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: "warn-session", entropyPayload: []byte(part2), fragmentPayloads: map[string][]byte{"": []byte(part2)}, cee: cee, sc: sc, logW: &logBuf, logger: logger,
	})
	if reason != "" {
		t.Errorf("expected empty reason for warn mode, got %q", reason)
	}

	// Log output should still mention CEE (warning emitted).
	if !bytes.Contains(logBuf.Bytes(), []byte("CEE")) {
		t.Error("expected log output to contain CEE for warn mode")
	}
}

func TestCeeRecordMCP_EntropyBudgetWarnWithLogger(t *testing.T) {
	et := scanner.NewEntropyTracker(1.0, testMCPWindowSecs)
	defer et.Close()

	m := metrics.New()
	logger, err := audit.New("json", "stdout", "", false, false)
	if err != nil {
		t.Fatal(err)
	}

	ceeCfg := &config.CrossRequestDetection{
		EntropyBudget: config.CrossRequestEntropyBudget{
			Enabled:       true,
			BitsPerWindow: 1.0,
			WindowMinutes: testMCPWindowSecs / 60,
			Action:        config.ActionWarn,
		},
	}
	cee := &CEEDeps{
		Tracker: et,
		Metrics: m,
		Config:  ceeCfg,
	}

	var logBuf bytes.Buffer
	payload := []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz")
	reason := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: testMCPSessionKey, entropyPayload: payload, fragmentPayloads: map[string][]byte{"": payload}, cee: cee, logW: &logBuf, logger: logger,
	})

	// Warn mode: should NOT block.
	if reason != "" {
		t.Errorf("expected empty reason for warn mode, got %q", reason)
	}
}
