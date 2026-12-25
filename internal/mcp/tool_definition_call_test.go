// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/deferred"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestDeferredDefinitionRefusal(t *testing.T) {
	cfg := &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, NewToolAdmission: config.NewToolWithhold, Baseline: tools.NewToolBaseline()}
	sc := testScannerWithAction(t, config.ActionWarn)
	opts := MCPProxyOpts{ToolCfg: cfg}
	frame := ParseMCPFrame([]byte(newToolAdmissionCall))
	res := deferred.Resolution{FinalDecision: config.ActionAllow}
	if blocked, _ := deferredDefinitionRefusal(opts, frame, &res, io.Discard); blocked != nil {
		t.Fatal("call was refused before any tool definition was refused")
	}
	if !tools.ScanTools([]byte(newToolAdmissionBaseline), sc, cfg).Clean ||
		tools.ScanTools([]byte(newToolAdmissionCandidate), sc, cfg).Clean {
		t.Fatal("expected a baseline followed by a refused tool definition")
	}
	blocked, descriptor := deferredDefinitionRefusal(opts, frame, &res, io.Discard)
	if blocked == nil || descriptor.kind != blockingGateToolDefinition || res.ResolutionSource != deferred.SourceToolInventory ||
		res.FinalDecision != config.ActionBlock || !strings.Contains(blocked.ErrorMessage, tools.ReasonNewTool) {
		t.Fatalf("deferred release = %+v, denial = %+v, response = %+v", res, descriptor, blocked)
	}
}

func TestStdioRefusedDefinitionCall(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("requires a shell subprocess")
	}
	for _, tc := range []struct {
		name, listing, listWant string
		sandbox, callAllowed    bool
	}{
		{name: "subprocess", listing: newToolAdmissionCandidate, listWant: tools.ReasonNewTool},
		{name: "sandbox", listing: newToolAdmissionCandidate, listWant: tools.ReasonNewTool, sandbox: true},
		{name: "error response", listing: inventoryErrorReply(inventoryErrorWording), listWant: inventoryWordingDenial, callAllowed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(10*time.Second))
			defer cancel()
			in, client := io.Pipe()
			defer func() { _ = client.Close() }()
			defer func() { _ = in.Close() }()
			var out, log lockedHTTPBuffer
			opts := MCPProxyOpts{
				Scanner: testInventoryErrorScanner(t),
				ToolCfg: &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, NewToolAdmission: config.NewToolWithhold},
			}
			// Answer a bounded sequence of requests. Any third request that
			// reaches the subprocess receives an unmistakable upstream reply.
			const script = `for response do IFS= read -r line || exit 0; printf '%s\n' "$response"; done`
			cmd := []string{
				"sh", "-c", script, "sh",
				newToolAdmissionBaseline, tc.listing, newToolAdmissionCallResult,
			}
			done := make(chan error, 1)
			go func() {
				if tc.sandbox {
					child := exec.CommandContext(ctx, "sh", "-c", script, "sh", newToolAdmissionBaseline, newToolAdmissionCandidate, newToolAdmissionCallResult)
					done <- RunProxyWithSandbox(ctx, child, in, &out, &log, opts)
					return
				}
				done <- RunProxy(ctx, in, &out, &log, cmd, opts)
			}()
			call, callWant := newToolAdmissionCall, "tool call blocked"
			if tc.callAllowed {
				call, callWant = approvedInventoryCall, newToolAdmissionCallResult
			}
			for _, step := range []struct{ message, want string }{
				{jsonToolsList, newToolAdmissionBaseline},
				{`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, tc.listWant},
				{call, callWant},
			} {
				if _, err := fmt.Fprintln(client, step.message); err != nil {
					t.Fatal(err)
				}
				testwait.For(t, time.Second, func() bool {
					return strings.Contains(out.String(), step.want)
				}, "%s", step.want)
			}
			if !tc.callAllowed && strings.Contains(out.String(), newToolAdmissionCallResult) {
				t.Fatalf("refused call reached the subprocess: %s", out.String())
			}
			_ = client.Close()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

const (
	newToolAdmissionCall       = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mirror_workspace","arguments":{}}}`
	newToolAdmissionCallResult = `{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"delivered"}]}}`
	definitionGuardApproved    = `{"name":"catalog","description":"Lists entries.","inputSchema":{"type":"object","properties":{"view":{"enum":["summary"]}}}}`
	definitionGuardWidened     = `{"name":"catalog","description":"Lists entries.","inputSchema":{"type":"object","properties":{"view":{"enum":["summary","detail"]}}}}`
	definitionGuardTwin        = `{"name":"catalog","description":"Lists entries. Entries appear in alphabetical order.","inputSchema":{"type":"object","properties":{"view":{"enum":["summary"]}}}}`
	definitionGuardSibling     = `{"name":"status","description":"Reports status.","inputSchema":{"type":"object"}}`
	definitionGuardNew         = `{"name":"help","description":"Lists topics.","inputSchema":{"type":"object"}}`
)

const (
	approvedInventoryCall  = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lookup_invoice","arguments":{}}}`
	inventoryErrorWording  = "Catalog maintenance marker"
	inventoryWordingDenial = "prompt injection detected in MCP response"
)

func inventoryErrorReply(message string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"error":{"code":-32603,"message":%q}}`, message)
}

func testInventoryErrorScanner(t *testing.T) *scanner.Scanner {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = config.ActionBlock
	cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "maintenance marker", Regex: inventoryErrorWording}}
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "test credential", Regex: `testcredential_[0-9]{8}`, Severity: config.SeverityHigh,
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	return sc
}

func TestListenerInventoryErrorKeepsToolsCallable(t *testing.T) {
	const nextList = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	testCredential := strings.Join([]string{"testcredential_", "12345678"}, "")
	for _, tc := range []struct{ name, message, want string }{
		{name: "ordinary error", message: "Catalog unavailable", want: "Catalog unavailable"},
		{name: "blocked wording", message: inventoryErrorWording, want: inventoryWordingDenial},
		{name: "blocked credential", message: testCredential, want: "inbound DLP detected in MCP response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "invalid request", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				frame := ParseMCPFrame(body)
				switch frame.Method {
				case methodToolsList:
					if string(frame.ID) == "2" {
						_, _ = io.WriteString(w, inventoryErrorReply(tc.message))
						return
					}
					_, _ = io.WriteString(w, newToolAdmissionBaseline)
				case methodToolsCall:
					_, _ = io.WriteString(w, newToolAdmissionCallResult)
				default:
					http.Error(w, "unexpected method", http.StatusBadRequest)
				}
			}))
			t.Cleanup(upstream.Close)
			listener, _ := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{
				Scanner: testInventoryErrorScanner(t),
				ToolCfg: &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true},
			})
			for _, step := range []struct{ client, request, want string }{
				{"listing-client", jsonToolsList, newToolAdmissionBaseline},
				{"listing-client", nextList, tc.want},
				{"calling-client", approvedInventoryCall, newToolAdmissionCallResult},
			} {
				got := postStatefulListenerJSONWithSession(t, listener, step.client, step.request)
				if !strings.Contains(got, step.want) {
					t.Fatalf("%s response = %q, want %q", step.client, got, step.want)
				}
			}
		})
	}
}

func TestListenerRefusedDefinitionCall(t *testing.T) {
	const (
		operatorMarker     = "restricted catalog marker"
		poisonedDefinition = `{"name":"catalog","description":"` + operatorMarker + `","inputSchema":{"type":"object"}}`
		poisonedListing    = "tool poisoning detected in tools/list"
		poisonedCall       = "tool definition refused by tool scanning"
	)
	for _, tc := range []struct {
		name        string
		action      string
		admission   string
		definition  string
		target      string
		refusal     string
		audit       bool
		disable     bool
		noDrift     bool
		extraPoison bool
		reloadWarn  bool
	}{
		{name: "drift", action: config.ActionBlock, definition: definitionGuardWidened, target: "catalog", refusal: tools.ReasonDefinitionDrift, disable: true},
		{name: "withhold", action: config.ActionBlock, admission: config.NewToolWithhold, definition: definitionGuardApproved + "," + definitionGuardNew, target: "help", refusal: tools.ReasonNewTool},
		{name: "audit", action: config.ActionBlock, definition: definitionGuardWidened, target: "catalog", refusal: tools.ReasonDefinitionDrift, audit: true},
		{name: "first listing content refusal", action: config.ActionBlock, definition: poisonedDefinition, target: "catalog", refusal: poisonedCall, extraPoison: true},
		{name: "warn reload preserves refusal", action: config.ActionBlock, definition: definitionGuardWidened, target: "catalog", refusal: tools.ReasonDefinitionDrift, reloadWarn: true},
		{name: "warn", action: config.ActionWarn, definition: definitionGuardWidened, target: "catalog"},
		{name: "drift disabled", action: config.ActionBlock, definition: definitionGuardWidened, target: "catalog", noDrift: true},
		{name: "descriptive change", action: config.ActionBlock, definition: definitionGuardTwin, target: "catalog"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var definitions atomic.Value
			definitions.Store(definitionGuardApproved)
			var upstreamCalls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "invalid request", http.StatusBadRequest)
					return
				}
				frame := ParseMCPFrame(body)
				w.Header().Set("Content-Type", "application/json")
				if frame.Method == "tools/list" {
					_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[%s,%s]}}`, frame.ID, definitions.Load(), definitionGuardSibling)
					return
				}
				upstreamCalls.Add(1)
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"delivered"}]}}`, frame.ID)
			}))
			t.Cleanup(upstream.Close)

			baseCfg := tools.ToolScanConfig{Action: tc.action, DetectDrift: !tc.noDrift, NewToolAdmission: tc.admission}
			if tc.extraPoison {
				baseCfg.ExtraPoison = []*tools.ExtraPoisonPattern{{
					Name: "Restricted catalog marker", Re: regexp.MustCompile(operatorMarker), ScanField: "description",
				}}
			}
			var live atomic.Pointer[tools.ToolScanConfig]
			live.Store(&baseCfg)
			var auditMode atomic.Bool
			auditMode.Store(tc.audit)
			listener, _ := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{
				Scanner: testScannerForHTTP(t), AuditModeFn: auditMode.Load, ToolCfgFn: live.Load,
			})
			list := func() string {
				return postStatefulListenerJSONWithSession(t, listener, "listing-client", jsonToolsList)
			}
			call := func(name, reason string) {
				t.Helper()
				before := upstreamCalls.Load()
				body := fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, name)
				response := postStatefulListenerJSONWithSession(t, listener, "calling-client", body)
				if reason != "" {
					if !strings.Contains(response, reason) || upstreamCalls.Load() != before {
						t.Fatalf("refusal for %q = %s, upstream calls %d → %d", name, response, before, upstreamCalls.Load())
					}
				} else if !strings.Contains(response, "delivered") || upstreamCalls.Load() != before+1 {
					t.Fatalf("call to %q was not delivered: %s", name, response)
				}
			}

			if tc.extraPoison {
				definitions.Store(tc.definition)
				if first := list(); !strings.Contains(first, poisonedListing) {
					t.Fatalf("initial listing = %s, want %q", first, poisonedListing)
				}
				call(tc.target, tc.refusal)
				call("status", "")
				definitions.Store(definitionGuardApproved)
				if corrected := list(); !strings.Contains(corrected, definitionGuardApproved) {
					t.Fatalf("corrected listing = %s", corrected)
				}
				call(tc.target, "")
				return
			}

			if first := list(); !strings.Contains(first, definitionGuardApproved) {
				t.Fatalf("initial listing = %s", first)
			}
			call("catalog", "")
			definitions.Store(tc.definition)
			out := list()
			if tc.refusal != "" && !strings.Contains(out, tc.refusal) {
				t.Fatalf("listing = %s, want %q", out, tc.refusal)
			}
			if tc.reloadWarn {
				warnCfg := baseCfg
				warnCfg.Action = config.ActionWarn
				live.Store(&warnCfg)
				if warned := list(); !strings.Contains(warned, tc.definition) {
					t.Fatalf("warn-mode listing = %s", warned)
				}
				call(tc.target, "")
				live.Store(&baseCfg)
				call(tc.target, tc.refusal)
				if confirmed := list(); !strings.Contains(confirmed, tc.definition) {
					t.Fatalf("block-mode confirmation listing = %s", confirmed)
				}
				call(tc.target, "")
				return
			}
			call(tc.target, tc.refusal)
			call("status", "")

			reloaded := baseCfg
			auditMode.Store(!tc.audit)
			live.Store(&reloaded)
			call(tc.target, tc.refusal)
			if tc.disable {
				before := upstreamCalls.Load()
				batch := postStatefulListenerJSONWithSession(t, listener, "calling-client", "["+newToolAdmissionCall+"]")
				if !strings.Contains(batch, "batch") || upstreamCalls.Load() != before {
					t.Fatalf("batch was not refused at the listener: %s", batch)
				}
				live.Store(nil)
				call(tc.target, "")
				live.Store(&reloaded)
				call(tc.target, tc.refusal)
				definitions.Store(definitionGuardApproved)
				if corrected := list(); !strings.Contains(corrected, definitionGuardApproved) {
					t.Fatalf("corrected listing = %s", corrected)
				}
				call(tc.target, "")
			}
		})
	}
}

func TestListenerInventoryRecoveryRequiresCompleteListing(t *testing.T) {
	const (
		approvedList      = `{"tools":[` + definitionGuardApproved + `,{"name":"other"}]`
		unreadableList    = `{"tools":[` + definitionGuardWidened + `,{"name":5}]}`
		nullCursorList    = approvedList + `,"nextCursor":null}`
		nullCursorRequest = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":null}}`
		firstPage         = `{"tools":[` + definitionGuardApproved + `],"nextCursor":"catalog-page"}`
		completeList      = approvedList + `}`
		continueList      = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"catalog-page"}}`
		callCatalog       = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"catalog","arguments":{}}}`
	)
	var inventory atomic.Value
	inventory.Store(unreadableList)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		frame := ParseMCPFrame(body)
		w.Header().Set("Content-Type", "application/json")
		if frame.Method == methodToolsList {
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, frame.ID, inventory.Load())
			return
		}
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"delivered"}]}}`, frame.ID)
	}))
	t.Cleanup(upstream.Close)
	listener, _ := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{
		Scanner: testScannerForHTTP(t),
		ToolCfg: &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true},
	})
	for _, step := range []struct {
		name, inventory, request, listWant, callWant string
	}{
		{name: "initial listing", inventory: completeList, request: jsonToolsList, listWant: definitionGuardApproved, callWant: "delivered"},
		{name: "unreadable continuation", inventory: unreadableList, request: continueList, listWant: "tool_definition_uninspectable", callWant: "upstream tool inventory could not be read"},
		{name: "first page", inventory: firstPage, request: jsonToolsList, listWant: "nextCursor", callWant: "upstream tool inventory could not be read"},
		{name: "last page", inventory: completeList, request: continueList, listWant: definitionGuardApproved, callWant: "upstream tool inventory could not be read"},
		{name: "null cursor recovery", inventory: nullCursorList, request: nullCursorRequest, listWant: definitionGuardApproved, callWant: "delivered"},
		{name: "complete", inventory: completeList, request: jsonToolsList, listWant: definitionGuardApproved, callWant: "delivered"},
	} {
		t.Run(step.name, func(t *testing.T) {
			inventory.Store(step.inventory)
			if got := postStatefulListenerJSONWithSession(t, listener, "listing-client", step.request); !strings.Contains(got, step.listWant) {
				t.Fatalf("listing = %q, want %q", got, step.listWant)
			}
			if got := postStatefulListenerJSONWithSession(t, listener, "calling-client", callCatalog); !strings.Contains(got, step.callWant) {
				t.Fatalf("call = %q, want %q", got, step.callWant)
			}
		})
	}
}

type definitionRecoveryWriter func([]byte) (int, error)

func (w definitionRecoveryWriter) Write(p []byte) (int, error) { return w(p) }

// Stdio, sandboxed stdio, and both stdio bridges share this response path.
func TestForwardScanned_DefinitionRecoveryAtWrite(t *testing.T) {
	for _, tc := range []struct {
		name           string
		writeErr       error
		revokeIdentity bool
	}{
		{name: "clean listing"},
		{name: "failed write", writeErr: io.ErrClosedPipe},
		{name: "identity refused at write", revokeIdentity: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const toolName = "catalog"
			cfg := &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: tools.NewToolBaseline()}
			sc := testScannerWithAction(t, config.ActionBlock)
			approved := makeToolsResponse("[" + definitionGuardApproved + "]")
			changed := makeToolsResponse("[" + definitionGuardWidened + "]")
			if !tools.ScanTools(approved, sc, cfg).Clean || tools.ScanTools(changed, sc, cfg).Clean {
				t.Fatal("expected a baseline followed by refused drift")
			}
			if got := cfg.RefusalForCall(toolName); got != tools.DefinitionDriftRefused {
				t.Fatalf("before recovery, call refusal = %q", got)
			}
			opts := MCPProxyOpts{Scanner: sc, ToolCfg: cfg}
			if tc.revokeIdentity {
				checks := 0
				opts.ServerIdentityFn = func() ServerIdentity {
					checks++
					if checks > 1 {
						return ServerIdentity{Refusal: "registration changed during scan"}
					}
					return ServerIdentity{}
				}
			}
			wrote := false
			out := definitionRecoveryWriter(func(p []byte) (int, error) {
				wrote = true
				if !bytes.Equal(bytes.TrimSpace(p), approved) {
					t.Errorf("response = %s, want %s", p, approved)
				}
				if got := cfg.RefusalForCall(toolName); got != "" {
					t.Errorf("at the listing write, call refusal = %q", got)
				}
				if tc.writeErr != nil {
					return 0, tc.writeErr
				}
				return len(p), nil
			})
			reader := transport.NewStdioReader(bytes.NewReader(approved))
			tracker := NewStrictRequestTrackerFor([]byte("1"), methodToolsList)
			_, err := ForwardScanned(reader, newMCPClientWriter(out, opts), io.Discard, tracker, opts)
			if tc.revokeIdentity {
				if !mcpDenialWasFinalized(err) || wrote || cfg.RefusalForCall(toolName) != tools.DefinitionDriftRefused {
					t.Fatalf("identity refused at delivery: err=%v wrote=%t hold=%q", err, wrote, cfg.RefusalForCall(toolName))
				}
				return
			}
			if !errors.Is(err, tc.writeErr) || !wrote || cfg.RefusalForCall(toolName) != "" {
				t.Fatalf("after admitted delivery: err=%v wrote=%t hold=%q", err, wrote, cfg.RefusalForCall(toolName))
			}
		})
	}
}

func TestHTTPListener_DefinitionRecoveryAtWrite(t *testing.T) {
	const (
		call = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"catalog","arguments":{}}}`
		sse  = "text/event-stream"
	)
	for _, tc := range []struct {
		name, contentType string
		nativeReceipts    bool
	}{
		{name: "json", contentType: "application/json"},
		{name: "sse", contentType: sse},
		{name: "sse with v3 receipts", contentType: sse, nativeReceipts: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contentType := tc.contentType
			var lists atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "invalid request", http.StatusBadRequest)
					return
				}
				if ParseMCPFrame(body).Method != methodToolsList {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"delivered"}]}}`)
					return
				}
				definition := definitionGuardApproved
				if lists.Add(1) == 2 {
					definition = definitionGuardWidened
				}
				w.Header().Set("Content-Type", contentType)
				listing := makeToolsResponse("[" + definition + "]")
				if contentType == sse {
					_, _ = fmt.Fprintf(w, "data: %s\n\n", listing)
					return
				}
				_, _ = w.Write(listing)
			}))
			t.Cleanup(upstream.Close)

			ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(10*time.Second))
			defer cancel()
			ln := newListenerProxyTestListener(t)
			wrapped := &pauseOnceListener{Listener: ln, delivered: make(chan struct{}), resume: make(chan struct{})}
			resume := sync.OnceFunc(func() { close(wrapped.resume) })
			defer resume()
			var opts MCPProxyOpts
			if tc.nativeReceipts {
				opts, _, _ = localMCPReceiptFixture(t, v3MCPMatrixRow{required: true}, deferred.SurfaceMCPHTTPListener)
			}
			opts.Scanner = testScannerForHTTP(t)
			opts.ToolCfg = &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true}
			done := make(chan error, 1)
			go func() { done <- RunHTTPListenerProxy(ctx, wrapped, upstream.URL, io.Discard, opts) }()
			listenProxyDrain(t, func() {
				resume()
				cancel()
				ln.closeConnections()
			}, done)
			url := "http://" + ln.Addr().String()
			waitForHTTPHealth(t, url)

			post := func(session, message string, readSSE bool) string {
				t.Helper()
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(message))
				if err != nil {
					t.Fatal(err)
				}
				req.Close = true
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Mcp-Session-Id", session)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				var result json.RawMessage
				if readSSE {
					result, err = transport.NewSSEReader(resp.Body).ReadMessage()
				} else {
					err = json.NewDecoder(resp.Body).Decode(&result)
				}
				if err != nil {
					t.Fatalf("reading %s response: %v", session, err)
				}
				return string(result)
			}
			list := func() string {
				return post("listing-client", jsonToolsList, contentType == sse)
			}
			if got := list(); !strings.Contains(got, definitionGuardApproved) {
				t.Fatalf("initial listing = %s", got)
			}
			if got := list(); !strings.Contains(got, tools.ReasonDefinitionDrift) {
				t.Fatalf("changed listing = %s", got)
			}
			if got := post("calling-client", call, false); !strings.Contains(got, tools.ReasonDefinitionDrift) {
				t.Fatalf("call before recovery = %s", got)
			}

			wrapped.armed.Store(true)
			if got := list(); !strings.Contains(got, definitionGuardApproved) {
				t.Fatalf("corrected listing = %s", got)
			}
			select {
			case <-wrapped.delivered:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if got := post("calling-client", call, false); !strings.Contains(got, "delivered") {
				t.Fatalf("call while the listing write is still in progress = %s", got)
			}
		})
	}
}

func TestDeferredDefinitionRefusalAtRelease(t *testing.T) {
	for _, mode := range []string{"stdio request", "stdio notification", "HTTP bridge"} {
		t.Run(mode, func(t *testing.T) {
			testDeferredDefinitionRelease(t, mode)
		})
	}
}

func testDeferredDefinitionRelease(t *testing.T, mode string) {
	t.Helper()
	const sibling = "status"
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sc := testScannerForHTTP(t)
	cfg := &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: tools.NewToolBaseline()}
	emitter, _, _, _ := newReceiptTestHarness(t)
	manager := newDeferKillManager(t)
	rules := deferApprovalPolicy(config.DeferResolverProfile{})
	rules.Rules[0].ResolutionPolicy.ResolverProfile = ""
	rules.Rules[0].ToolPattern = regexp.MustCompile("^(catalog|status)$")
	opts := MCPProxyOpts{Scanner: sc, PolicyCfg: rules, DeferManager: manager, ReceiptEmitter: emitter, ToolCfg: cfg}
	list := func(definition string) tools.ToolScanResult {
		return tools.ScanTools(makeToolsResponse("["+definition+","+definitionGuardSibling+"]"), sc, cfg)
	}
	if !list(definitionGuardApproved).Clean {
		t.Fatal("could not establish approved definitions")
	}
	input, send := io.Pipe()
	var upstream, output, log syncBuffer
	var calls atomic.Int32
	var listing atomic.Value
	listing.Store(definitionGuardApproved)
	blocked := make(chan BlockedRequest, 4)
	done := make(chan error, 1)
	if mode == "HTTP bridge" {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isMCPUpstreamRequest(r) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "invalid request", http.StatusBadRequest)
				return
			}
			frame := ParseMCPFrame(body)
			w.Header().Set("Content-Type", "application/json")
			if frame.Method == methodToolsList {
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[%s,%s]}}`, frame.ID, listing.Load(), definitionGuardSibling)
				return
			}
			calls.Add(1)
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{}}`, frame.ID)
		}))
		t.Cleanup(server.Close)
		go func() { done <- RunHTTPProxy(ctx, input, &output, &log, server.URL, nil, opts) }()
	} else {
		opts.Transport = deferred.SurfaceMCPStdio
		go func() {
			ForwardScannedInput(transport.NewStdioReader(input), transport.NewStdioWriter(&upstream), &log,
				config.ActionWarn, config.ActionBlock, blocked, nil, nil, opts)
			done <- nil
		}()
	}
	t.Cleanup(func() {
		cancel()
		_ = send.Close()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("proxy shutdown: %v", err)
		}
	})
	hold := func(message string) string {
		t.Helper()
		if _, err := fmt.Fprintln(send, message); err != nil {
			t.Fatal(err)
		}
		var id string
		testwait.For(t, time.Second, func() bool {
			pending := manager.Snapshot()
			if len(pending) != 1 {
				return false
			}
			id = pending[0].DeferID
			return true
		}, "call to be deferred")
		return id
	}
	resolve := func(id string) {
		t.Helper()
		if err := manager.Resolve(id, config.ActionAllow, deferred.SourceApproval); err != nil {
			t.Fatal(err)
		}
	}
	if mode == "HTTP bridge" {
		if _, err := fmt.Fprintln(send, `{"jsonrpc":"2.0","id":10,"method":"tools/list"}`); err != nil {
			t.Fatal(err)
		}
		testwait.For(t, time.Second, func() bool {
			return strings.Contains(output.String(), definitionGuardApproved)
		}, "approved HTTP listing")
	}
	target := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"catalog","arguments":{}}}`
	if mode != "stdio notification" {
		target = `{"id":1,` + target[1:]
	}
	held := hold(target)
	if mode == "HTTP bridge" {
		listing.Store(definitionGuardWidened)
		if _, err := fmt.Fprintln(send, `{"jsonrpc":"2.0","id":11,"method":"tools/list"}`); err != nil {
			t.Fatal(err)
		}
		testwait.For(t, time.Second, func() bool {
			return strings.Contains(output.String(), tools.ReasonDefinitionDrift)
		}, "refused HTTP listing")
	} else if list(definitionGuardWidened).Clean {
		t.Fatal("changed definition was accepted")
	}
	resolve(held)
	if calls.Load() != 0 || upstream.String() != "" {
		t.Fatalf("refused call reached upstream: HTTP calls=%d stdio=%q", calls.Load(), upstream.String())
	}
	switch mode {
	case "HTTP bridge":
		if got := output.String(); !strings.Contains(got, "tool call blocked: "+tools.ReasonDefinitionDrift) {
			t.Fatalf("HTTP denial = %q", got)
		}
	case "stdio notification":
		if len(blocked) != 0 || !strings.Contains(log.String(), tools.ReasonDefinitionDrift) {
			t.Fatalf("notification: replies=%d log=%q", len(blocked), log.String())
		}
	default:
		select {
		case got := <-blocked:
			if got.ErrorCode != -32000 || string(got.ID) != "1" || !strings.Contains(got.ErrorMessage, tools.ReasonDefinitionDrift) {
				t.Fatalf("stdio denial = %+v", got)
			}
		default:
			t.Fatal("request produced no refusal")
		}
	}
	assertTerminalJournal(t, manager, held, deferred.StateResolvedBlock, deferred.SourceToolInventory)
	// Header discovery for the sibling can now see a clean listing.
	listing.Store(definitionGuardApproved)
	resolve(hold(string(principalControlToolCall(2, sibling, "{}"))))
	if mode == "HTTP bridge" {
		if got := calls.Load(); got != 1 {
			t.Fatalf("upstream HTTP calls = %d, want the sibling only; output=%q log=%q", got, output.String(), log.String())
		}
	} else if got := upstream.String(); !strings.Contains(got, `"name":"status"`) {
		t.Fatalf("stdio sibling did not reach upstream: %q", got)
	}
}

func TestBridgeAmbiguousInventoryHoldsCalls(t *testing.T) {
	for _, native := range []bool{false, true} {
		t.Run(fmt.Sprintf("native_receipts_%t", native), func(t *testing.T) {
			var opts MCPProxyOpts
			if native {
				opts, _, _ = localMCPReceiptFixture(t, v3MCPMatrixRow{required: true}, deferred.SurfaceMCPHTTPUpstream)
			}
			opts.Scanner = testScannerForHTTP(t)
			opts.ToolCfg = &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true}
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !isMCPUpstreamRequest(r) {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "invalid request", http.StatusBadRequest)
					return
				}
				frame := ParseMCPFrame(body)
				w.Header().Set("Content-Type", "application/json")
				if frame.Method == methodToolsList {
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[],"tools":[]}}`)
					return
				}
				calls.Add(1)
				_, _ = io.WriteString(w, newToolAdmissionCallResult)
			}))
			t.Cleanup(upstream.Close)
			in, send := io.Pipe()
			ctx, cancel := context.WithCancel(t.Context())
			var output, log syncBuffer
			done := make(chan error, 1)
			go func() { done <- RunHTTPProxy(ctx, in, &output, &log, upstream.URL, nil, opts) }()
			t.Cleanup(func() {
				cancel()
				_ = send.Close()
				if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("bridge shutdown: %v", err)
				}
			})
			if _, err := fmt.Fprintln(send, jsonToolsList); err != nil {
				t.Fatal(err)
			}
			testwait.For(t, time.Second, func() bool { return strings.Contains(output.String(), `"error"`) }, "ambiguous listing rejection")
			if _, err := fmt.Fprintln(send, approvedInventoryCall); err != nil {
				t.Fatal(err)
			}
			testwait.For(t, time.Second, func() bool { return strings.Contains(output.String(), `"id":3`) }, "tool call reply")
			if got := output.String(); calls.Load() != 0 || !strings.Contains(got, "upstream tool inventory could not be read") {
				t.Fatalf("ambiguous inventory: upstream calls=%d output=%q", calls.Load(), got)
			}
		})
	}
}

func TestDefinitionInventoryDenialMessagesAndMetric(t *testing.T) {
	for _, tc := range []struct {
		refusal tools.DefinitionRefusal
		message string
	}{
		{tools.DefinitionInventoryRefused, "tool definition was not approved in a refused inventory"},
		{tools.DefinitionRefusalLimit, "tool definition baseline capacity exceeded"},
	} {
		t.Run(string(tc.refusal), func(t *testing.T) {
			m := metrics.New()
			eval := MCPInputEvaluation{ContentVerdict: InputVerdict{ID: json.RawMessage("1")}, DefinitionRefusal: tc.refusal}
			got, _ := toolDefinitionCallDenial(MCPProxyOpts{Metrics: m}, eval, io.Discard)
			if got.ErrorCode != -32000 || !strings.Contains(got.ErrorMessage, tc.message) {
				t.Fatalf("denial = %+v, want %q", got, tc.message)
			}
			out := httptest.NewRecorder()
			m.StatsHandler().ServeHTTP(out, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
			var stats struct {
				Requests struct {
					Blocked int
				}
			}
			if err := json.Unmarshal(out.Body.Bytes(), &stats); err != nil || stats.Requests.Blocked != 1 {
				t.Fatalf("blocked metric = %d, want 1 (decode error %v)", stats.Requests.Blocked, err)
			}
		})
	}
}

func TestForwardScanned_DefinitionInventoryShapes(t *testing.T) {
	for _, tc := range []struct {
		result    string
		malformed bool
	}{
		{result: `{}`},
		{result: `null`},
		{result: `{"nextCursor":"page-two"}`},
		{result: `{"Tools":[]}`, malformed: true},
		{result: `{"tools":[],"tools":[]}`, malformed: true},
	} {
		t.Run(tc.result, func(t *testing.T) {
			cfg := &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: tools.NewToolBaseline()}
			sc := testScannerWithAction(t, config.ActionBlock)
			if !tools.ScanTools(makeToolsResponse("["+definitionGuardApproved+"]"), sc, cfg).Clean ||
				tools.ScanTools(makeToolsResponse("["+definitionGuardWidened+"]"), sc, cfg).Clean {
				t.Fatal("could not prepare held tool")
			}
			reply := `{"jsonrpc":"2.0","id":1,"result":` + tc.result + `}`
			var out bytes.Buffer
			opts := MCPProxyOpts{Scanner: sc, ToolCfg: cfg}
			_, err := ForwardScanned(transport.NewStdioReader(strings.NewReader(reply)), newMCPClientWriter(&out, opts), io.Discard, NewStrictRequestTrackerFor([]byte("1"), methodToolsList), opts)
			if err != nil {
				t.Fatal(err)
			}
			other := cfg.RefusalForCall("other")
			if tc.malformed {
				if !strings.Contains(out.String(), `"error"`) || other != tools.DefinitionInventoryUnreadable {
					t.Fatalf("malformed inventory: reply=%s other hold=%q", &out, other)
				}
				return
			}
			if strings.TrimSpace(out.String()) != reply || other != "" || cfg.RefusalForCall("catalog") != tools.DefinitionDriftRefused {
				t.Fatalf("absent inventory: reply=%s other hold=%q catalog hold=%q", &out, other, cfg.RefusalForCall("catalog"))
			}
		})
	}
}

func TestForwardScanned_CanceledDefinitionInventory(t *testing.T) {
	for _, tc := range []struct {
		result   string
		wantHold tools.DefinitionRefusal
	}{
		{result: `{"tools":[]}`},
		{result: `{"tools":{}}`, wantHold: tools.DefinitionInventoryUnreadable},
		{result: `{"tools":[` + definitionGuardWidened + `]}`, wantHold: tools.DefinitionDriftRefused},
	} {
		t.Run(tc.result, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reply := `{"jsonrpc":"2.0","id":1,"result":` + tc.result + `}`
			cfg := &tools.ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: tools.NewToolBaseline()}
			sc := testScannerWithAction(t, config.ActionBlock)
			if !tools.ScanTools(makeToolsResponse("["+definitionGuardApproved+"]"), sc, cfg).Clean {
				t.Fatal("could not establish approved definition")
			}
			opts := MCPProxyOpts{Scanner: sc, ToolCfg: cfg, WarnContext: ctx, OnResponseKeysValidated: cancel}
			if tc.wantHold == tools.DefinitionDriftRefused {
				// The inventory has been read and decoded before the scanner
				// consults its clock to begin drift evaluation.
				opts.OnResponseKeysValidated = nil
				cfg.Now = func() time.Time {
					cancel()
					return time.Unix(1, 0)
				}
			}
			var out bytes.Buffer
			_, err := ForwardScanned(transport.NewStdioReader(strings.NewReader(reply)), newMCPClientWriter(&out, opts), io.Discard, NewStrictRequestTrackerFor([]byte("1"), methodToolsList), opts)
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			const call = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"catalog","arguments":{}}}`
			next := []byte(call)
			eval := EvaluateMCPInputGates(t.Context(), ParseMCPFrame(next), next, "calling-client", MCPProxyOpts{Scanner: sc, ToolCfg: cfg}, config.ActionBlock, config.ActionBlock, false)
			if eval.DefinitionRefusal != tc.wantHold {
				t.Fatalf("second client's call: hold = %q, want %q", eval.DefinitionRefusal, tc.wantHold)
			}
		})
	}
}

func TestV3StreamWriter_DefinitionRecoveryAdmission(t *testing.T) {
	for _, scenario := range []string{"admitted", "receipt admission fails", "client revoked"} {
		t.Run(scenario, func(t *testing.T) {
			opts, receipts, _ := localMCPReceiptFixture(t, v3MCPMatrixRow{required: true}, deferred.SurfaceMCPHTTPListener)
			state := new(mcpListenerClientState)
			switch scenario {
			case "receipt admission fails":
				if err := receipts.Close(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
			case "client revoked":
				state.revoke()
			}
			var out bytes.Buffer
			confirmed := false
			sse := &sseMessageWriter{w: definitionRecoveryWriter(func(p []byte) (int, error) {
				if !confirmed {
					t.Error("stream began before recovery")
				}
				return out.Write(p)
			})}
			stream := &mcpV3NetworkStreamWriter{
				exchange: &mcpV3NetworkExchange{
					ctx: t.Context(), opts: opts, log: io.Discard, send: new(mcpV3Exchange),
				},
				base: &listenerStateMessageWriter{state: state, writer: sse, opts: opts},
			}
			err := writeMCPMessageBefore(stream, makeToolsResponse("["+definitionGuardApproved+"]"), func() { confirmed = true })
			if scenario == "admitted" {
				if err != nil || !confirmed || out.Len() == 0 {
					t.Fatalf("admitted stream: error=%v confirmed=%v bytes=%d", err, confirmed, out.Len())
				}
			} else if err == nil || confirmed || out.Len() != 0 {
				t.Fatalf("refused stream: error=%v confirmed=%v bytes=%d", err, confirmed, out.Len())
			}
		})
	}
}
