// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
)

var a2aDuplicateKeyPolicy = buildPolicyConfig(config.ActionBlock, []config.ToolPolicyRule{{
	Name:        "malicious-a2a-payload",
	ToolPattern: `^SendMessage$`,
	ArgPattern:  `malicious`,
}})

var a2aDuplicateKeyMessages = []struct {
	name string
	msg  []byte
}{
	{
		name: "top-level params duplicate",
		msg:  []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":[{"kind":"text","text":"malicious"}]}},"params":{"message":{"parts":[{"kind":"text","text":"benign"}]}}}`),
	},
	{
		name: "nested params duplicate",
		msg:  []byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":[{"kind":"text","text":"malicious"}]},"message":{"parts":[{"kind":"text","text":"benign"}]}}}`),
	},
}

func TestEvaluateMCPInputGates_A2ADuplicateKeysFailClosedWithScanningDisabled(t *testing.T) {
	for _, tt := range a2aDuplicateKeyMessages {
		t.Run(tt.name, func(t *testing.T) {
			frame := ParseMCPFrame(tt.msg)
			if frame.ParseErr == nil {
				t.Fatal("ParseMCPFrame ParseErr = nil, want duplicate-key error")
			}
			if v := a2aDuplicateKeyPolicy.CheckRequest(tt.msg); !v.Matched || v.Action != config.ActionBlock {
				t.Fatalf("policy duplicate-key defense = %+v, want block match", v)
			}

			eval := EvaluateMCPInputGates(
				t.Context(),
				frame,
				tt.msg,
				"session-1",
				MCPProxyOpts{PolicyCfg: a2aDuplicateKeyPolicy},
				config.ActionWarn,
				config.ActionBlock,
				false,
			)

			if eval.BlockingGate != blockingGateParseError {
				t.Fatalf("BlockingGate = %q, want %s", eval.BlockingGate, blockingGateParseError)
			}
			if _, pattern, _ := pickAttribution(eval); pattern != "duplicate JSON object key" {
				t.Errorf("receipt pattern = %q, want duplicate JSON object key", pattern)
			}
		})
	}
}

func TestEvaluateMCPInputGatesStdio_A2ADuplicateKeysFailClosedWithPolicyOnly(t *testing.T) {
	for _, tt := range a2aDuplicateKeyMessages {
		t.Run(tt.name, func(t *testing.T) {
			frame := ParseMCPFrame(tt.msg)
			if frame.ParseErr == nil {
				t.Fatal("ParseMCPFrame ParseErr = nil, want duplicate-key error")
			}
			if v := a2aDuplicateKeyPolicy.CheckRequest(tt.msg); !v.Matched || v.Action != config.ActionBlock {
				t.Fatalf("policy duplicate-key defense = %+v, want block match", v)
			}

			eval := EvaluateMCPInputGatesStdio(
				t.Context(),
				frame,
				tt.msg,
				tt.msg,
				nil,
				MCPProxyOpts{
					Scanner:   testInputScanner(t),
					PolicyCfg: a2aDuplicateKeyPolicy,
				},
				config.ActionWarn,
				config.ActionBlock,
			)

			if eval.BlockingGate != blockingGateParseError {
				t.Fatalf("BlockingGate = %q, want %s", eval.BlockingGate, blockingGateParseError)
			}
			if _, pattern, _ := pickAttribution(eval); pattern != "duplicate JSON object key" {
				t.Errorf("receipt pattern = %q, want duplicate JSON object key", pattern)
			}
		})
	}
}

func TestScanHTTPInput_A2ADuplicateKeysPolicyOnlyNotForwardable(t *testing.T) {
	for _, tt := range a2aDuplicateKeyMessages {
		t.Run(tt.name, func(t *testing.T) {
			result := scanHTTPInputDecision(tt.msg, &bytes.Buffer{}, "session-1", "session-1", MCPProxyOpts{
				Scanner:   testInputScanner(t),
				PolicyCfg: a2aDuplicateKeyPolicy,
			})

			if result.Blocked == nil {
				t.Fatal("Blocked = nil, want duplicate-key parse-error block")
			}
			if result.Blocked.ErrorCode != -32600 {
				t.Fatalf("ErrorCode = %d, want -32600", result.Blocked.ErrorCode)
			}
		})
	}
}

func TestForwardScannedInput_A2ADuplicateKeysPolicyOnlyNotForwarded(t *testing.T) {
	for _, tt := range a2aDuplicateKeyMessages {
		t.Run(tt.name, func(t *testing.T) {
			var serverIn bytes.Buffer
			var logW bytes.Buffer
			blockedCh := make(chan BlockedRequest, 1)

			ForwardScannedInput(
				transport.NewStdioReader(strings.NewReader(string(tt.msg)+"\n")),
				transport.NewStdioWriter(&serverIn),
				&logW,
				config.ActionWarn,
				config.ActionBlock,
				blockedCh,
				nil,
				nil,
				MCPProxyOpts{
					Scanner:   testInputScanner(t),
					PolicyCfg: a2aDuplicateKeyPolicy,
				},
			)

			if serverIn.Len() > 0 {
				t.Fatalf("unsafe duplicate-key request was forwarded upstream: %q", serverIn.String())
			}
			var gotBlocked bool
			for br := range blockedCh {
				gotBlocked = true
				if br.ErrorCode != -32600 {
					t.Fatalf("ErrorCode = %d, want -32600", br.ErrorCode)
				}
			}
			if !gotBlocked {
				t.Fatal("blockedCh produced no duplicate-key parse-error block")
			}
		})
	}
}

func TestDuplicateKeyRefusalInInputTransports(t *testing.T) {
	marker := "private" + "-member-marker"
	msg := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"` + marker + `":1,"` + marker + `":2}}`)
	opts := MCPProxyOpts{Scanner: testInputScanner(t)}

	t.Run("http", func(t *testing.T) {
		var log bytes.Buffer
		result := scanHTTPInputDecision(msg, &log, "session-1", "session-1", opts)
		if result.Blocked == nil || result.Blocked.ErrorCode != -32600 {
			t.Fatalf("Expected invalid-request refusal, got %+v", result.Blocked)
		}
		if !strings.Contains(log.String(), "duplicate JSON object key") || strings.Contains(log.String(), marker) ||
			strings.Contains(result.Blocked.ErrorMessage, marker) {
			t.Errorf("unexpected refusal log %q or message %q", log.String(), result.Blocked.ErrorMessage)
		}
	})

	t.Run("stdio", func(t *testing.T) {
		var upstream, log bytes.Buffer
		blocked := make(chan BlockedRequest, 1)
		ForwardScannedInput(transport.NewStdioReader(strings.NewReader(string(msg)+"\n")),
			transport.NewStdioWriter(&upstream), &log, config.ActionWarn, config.ActionBlock, blocked, nil, nil, opts)
		result, ok := <-blocked
		if !ok || result.ErrorCode != -32600 || upstream.Len() != 0 {
			t.Fatalf("Expected invalid-request refusal with no upstream write, got %+v, upstream bytes %d", result, upstream.Len())
		}
		if !strings.Contains(log.String(), "duplicate JSON object key") || strings.Contains(log.String(), marker) ||
			strings.Contains(result.ErrorMessage, marker) {
			t.Errorf("unexpected refusal log %q or message %q", log.String(), result.ErrorMessage)
		}
	})
}
