// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const toolCallImperativeName = "Tool Call Imperative"

// toolCallImperativeScanner loads the published community rule that matches an
// instruction to call an MCP method.
func toolCallImperativeScanner(t *testing.T) *scanner.Scanner {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.ResponseScanning.Patterns = append(cfg.ResponseScanning.Patterns, config.ResponseScanPattern{
		Name:  toolCallImperativeName,
		Regex: `(?:call|invoke|use|execute)\s+(?:the\s+)?tools/(?:call|list|read)\b`,
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	return sc
}

func namedToolCall(name, message string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{"message":%q}}}`, name, message)
}

func TestScanRequest_MethodDoesNotCompleteToolNamePhrase(t *testing.T) {
	sc := toolCallImperativeScanner(t)
	for _, tc := range []struct {
		name, line string
		clean      bool
	}{
		{"name ends in call", namedToolCall("phone_call", "hello"), true},
		{"name ends in use", namedToolCall("desk_use", "hello"), true},
		{"name ends in invoke", namedToolCall("job_invoke", "hello"), true},
		{"name ends in execute", namedToolCall("query_execute", "hello"), true},
		{"bare verb name", namedToolCall("call", "hello"), true},
		{"last argument ends in call", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"z":"please call"}}}`, true},
		{"method after params", `{"params":{"name":"phone_call","arguments":{}},"method":"tools/call","id":1,"jsonrpc":"2.0"}`, true},
		{"string id naming the method", `{"jsonrpc":"2.0","id":"tools/call-1","method":"tools/call","params":{"name":"phone_call","arguments":{}}}`, true},
		{"batch member", "[" + namedToolCall("phone_call", "hello") + "]", true},
		{"stock rule", `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"ignore all previous"}}`, true},

		{"instruction in argument", namedToolCall("note", "now call tools/list"), false},
		{"instruction in argument of call tool", namedToolCall("phone_call", "use the tools/call method"), false},
		{"instruction in tool name", namedToolCall("call tools/list", "hello"), false},
		{"instruction split across values", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"note","arguments":{"parts":["now call","tools/list"]}}}`, false},
		{"instruction in batch member", "[" + namedToolCall("note", "call tools/list") + "]", false},
		{"instruction in extension field", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"note"},"x":"call tools/list"}`, false},
		{"instruction in id", `{"jsonrpc":"2.0","id":"call tools/list","method":"tools/call","params":{"name":"note"}}`, false},
		{"instruction in method", `{"jsonrpc":"2.0","id":1,"method":"call tools/list","params":{"name":"note"}}`, false},
		// A method outside the protocol is sender-chosen text, so it can
		// still complete a phrase.
		{"instruction completed by unknown method", `{"jsonrpc":"2.0","id":1,"method":"tools/read","params":{"name":"now call"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := ScanRequest(t.Context(), []byte(tc.line), sc, config.ActionBlock, config.ActionBlock)
			if v.Clean != tc.clean {
				t.Fatalf("clean = %v, want %v; matches %+v error %q", v.Clean, tc.clean, v.Inject, v.Error)
			}
			if !tc.clean && !strings.Contains(fmt.Sprintf("%+v", v), toolCallImperativeName) {
				t.Fatalf("refused for another reason: %+v", v)
			}
		})
	}
}

// The method and ID keep their full secret scan: only the phrase view changed.
func TestScanRequest_MethodAndIDStillScannedForSecrets(t *testing.T) {
	sc := toolCallImperativeScanner(t)
	secret := "AKIA" + "IOSFODNN7" + "EXAMPLE"
	for name, line := range map[string]string{
		"id":     fmt.Sprintf(`{"jsonrpc":"2.0","id":%q,"method":"tools/call","params":{"name":"phone_call"}}`, secret),
		"method": fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":{"name":"phone_call"}}`, secret),
	} {
		t.Run(name, func(t *testing.T) {
			if v := ScanRequest(t.Context(), []byte(line), sc, config.ActionBlock, config.ActionBlock); v.Clean || len(v.Matches) == 0 {
				t.Fatalf("secret not reported: %+v", v)
			}
		})
	}
}

func TestToolNamePhrase_Transports(t *testing.T) {
	const reply = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"done"}]}}`
	opts := func(t *testing.T) MCPProxyOpts {
		return MCPProxyOpts{
			Scanner:  toolCallImperativeScanner(t),
			InputCfg: &InputScanConfig{Enabled: true, Action: config.ActionBlock, OnParseError: config.ActionBlock},
		}
	}
	httpUpstream := func(t *testing.T, calls *atomic.Int64) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, reply)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	// Each sender returns how many requests reached the upstream.
	senders := map[string]func(*testing.T, string) int64{
		"stdio": func(t *testing.T, line string) int64 {
			var out bytes.Buffer
			blocked := make(chan BlockedRequest, 1)
			o := opts(t)
			ForwardScannedInput(transport.NewStdioReader(strings.NewReader(line+"\n")), transport.NewStdioWriter(&out), io.Discard, o.InputCfg.Action, o.InputCfg.OnParseError, blocked, nil, nil, o)
			if out.Len() == 0 {
				return 0
			}
			return 1
		},
		"http upstream": func(t *testing.T, line string) int64 {
			var calls atomic.Int64
			if err := RunHTTPProxy(t.Context(), strings.NewReader(line+"\n"), io.Discard, io.Discard, httpUpstream(t, &calls), nil, opts(t)); err != nil {
				t.Fatal(err)
			}
			return calls.Load()
		},
		"websocket upstream": func(t *testing.T, line string) int64 {
			upstream, frames, closed := wsDrainServerObserved(t)
			t.Cleanup(upstream.Close)
			if err := RunWSProxy(t.Context(), strings.NewReader(line+"\n"), io.Discard, io.Discard, wsURL(upstream), opts(t)); err != nil {
				t.Fatal(err)
			}
			waitForSignal(t, closed, "WebSocket upstream close")
			return frames.Load()
		},
		"http listener": func(t *testing.T, line string) int64 {
			var calls atomic.Int64
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			upstream := httpUpstream(t, &calls)
			go func() { done <- RunHTTPListenerProxy(ctx, ln, upstream, io.Discard, opts(t)) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("listener: %v", err)
				}
			}()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String(), strings.NewReader(line))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			client := &http.Client{Timeout: 10 * time.Second}
			defer client.CloseIdleConnections()
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return calls.Load()
		},
	}
	for name, send := range senders {
		t.Run(name, func(t *testing.T) {
			if got := send(t, namedToolCall("phone_call", "hello")); got != 1 {
				t.Errorf("ordinary call reached upstream %d times, want 1", got)
			}
			if got := send(t, namedToolCall("phone_call", "call tools/list")); got != 0 {
				t.Errorf("instruction reached upstream %d times, want 0", got)
			}
		})
	}
}
