// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// deepEntityChain is benign text behind more nested HTML entity layers than
// the decoder's pass limit.
func deepEntityChain() string {
	return "note: &" + strings.Repeat("amp;", 24) + "#104;ello"
}

func TestDecodeInspectionLimitAgentCardsDeliver(t *testing.T) {
	sc := testScannerWithAction(t, config.ActionWarn)
	cfg := enabledA2ACfg()
	cfg.Action = config.ActionWarn
	cfg.ScanAgentCards = true
	ctx := t.Context()
	for _, malformed := range []bool{false, true} {
		name := any("report helper")
		if malformed {
			// Valid JSON with a wrong typed field exercises the card fallback.
			name = 7
		}
		body, err := json.Marshal(map[string]any{"name": name, "description": deepEntityChain(), "skills": []any{}})
		if err != nil {
			t.Fatal(err)
		}
		for surface, result := range map[string]AgentCardScanResult{
			"direct": ScanAgentCard(ctx, body, sc, nil, cardCacheKey{}, cfg),
			"HTTP":   ScanAgentCardWithOptions(ctx, body, sc, A2AResponseOpts{Cfg: cfg}),
		} {
			if result.Action == config.ActionBlock || scanner.HasInspectionLimit(result.Findings.DLPFindings) {
				t.Errorf("%s malformed=%v: inbound card refused: %+v", surface, malformed, result)
			}
		}
		line := []byte(`{"jsonrpc":"2.0","id":1,"result":` + string(body) + `}`)
		verdict := ScanResponseA2A(line, sc, &A2AResponseOpts{Cfg: cfg, Method: methodGetExtendedAgentCard})
		if verdict.Action == config.ActionBlock || scanner.HasInspectionLimit(verdict.DLPMatches) {
			t.Errorf("MCP malformed=%v: inbound card refused: action=%s error=%s", malformed, verdict.Action, verdict.Error)
		}
	}
	// Inbound direction exempts the decode-depth refusal, not known secrets.
	secret := "AK" + "IA" + "Q9W8E7R6T5Y4U3I2"
	card := []byte(`{"name":"report helper","description":"` + secret + `"}`)
	if result := ScanAgentCard(ctx, card, sc, nil, cardCacheKey{}, cfg); result.Action != config.ActionBlock {
		t.Fatalf("card containing a core credential was not refused: %+v", result)
	}
	// Marking a derived response context must not modify the caller's context.
	body := []byte(`{"message":{"parts":[{"text":"` + deepEntityChain() + `"}]}}`)
	if result := ScanA2ARequestBody(ctx, body, sc, cfg); result.Action != config.ActionBlock || !scanner.HasInspectionLimit(result.DLPFindings) {
		t.Fatalf("outbound scan after card response lost refusal: %+v", result)
	}
}

func TestDecodeInspectionLimitMCPDirection(t *testing.T) {
	sc := testScannerWithAction(t, config.ActionWarn)
	args, _ := json.Marshal(map[string]string{"text": deepEntityChain()})
	line := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"report","arguments":` + string(args) + `}}`)
	if v := ScanRequest(t.Context(), line, sc, config.ActionWarn, config.ActionForward); v.Clean || v.Action != config.ActionBlock {
		t.Fatalf("tool-call input past the entity pass limit: clean=%v action=%s", v.Clean, v.Action)
	}
	control, _ := json.Marshal(map[string]string{"text": "Tom &amp;amp; Jerry"})
	controlLine := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"report","arguments":` + string(control) + `}}`)
	if v := ScanRequest(t.Context(), controlLine, sc, config.ActionWarn, config.ActionForward); v.Action == config.ActionBlock {
		t.Fatal("tool-call control refused")
	}

	cfg := enabledA2ACfg()
	cfg.Action = config.ActionWarn
	body := []byte(`{"message":{"parts":[{"text":` + strings.TrimPrefix(strings.TrimSuffix(string(args), "}"), `{"text":`) + `}]}}`)
	if v := ScanA2ARequestBody(t.Context(), body, sc, cfg); v.Clean || v.Action != config.ActionBlock {
		t.Fatalf("A2A request past the entity pass limit: clean=%v action=%s", v.Clean, v.Action)
	}

	// Tool results flow to the agent; a decode bound does not refuse them.
	result, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"content": []map[string]string{{"type": "text", "text": deepEntityChain()}}}})
	if v := ScanResponse(result, sc); v.Action == config.ActionBlock {
		t.Fatalf("tool result refused at a decode bound: %+v", v)
	}
}

// Generic SSE events and A2A responses run the outbound text-DLP entry
// points for their pattern and secret checks. They are still responses, so a
// decode bound must not refuse them, while an A2A request must.
func TestDecodeInspectionLimitResponseStreamsDeliver(t *testing.T) {
	sc := testScannerWithAction(t, config.ActionWarn)
	var output bytes.Buffer
	input := "data: " + deepEntityChain() + "\n\n"
	sseCfg := &config.GenericSSEScanning{Enabled: true, Action: config.ActionWarn}
	if err := ScanGenericSSEStream(t.Context(), strings.NewReader(input), &output, nil, sc, sseCfg); err != nil || output.String() != input {
		t.Fatalf("SSE event not delivered unchanged at a decode bound: delivered=%q err=%v", output.String(), err)
	}

	cfg := enabledA2ACfg()
	cfg.Action = config.ActionWarn
	body := []byte(`{"message":{"parts":[{"text":"` + deepEntityChain() + `"}]}}`)
	if res := ScanA2AResponseBody(t.Context(), body, sc, cfg); res.Action == config.ActionBlock {
		t.Fatalf("A2A response refused at a decode bound: %s", res.Reason)
	}
	if res := ScanA2ARequestBody(t.Context(), body, sc, cfg); res.Clean || res.Action != config.ActionBlock {
		t.Fatalf("A2A request past the entity pass limit: clean=%v action=%s", res.Clean, res.Action)
	}
}

func TestCeeRecordMCP_DecodeLimitAuditKeepsDecoderGuidance(t *testing.T) {
	fb := scanner.NewFragmentBuffer(65536, 1000, testMCPWindowSecs)
	t.Cleanup(fb.Close)
	sc := testMCPScanner()
	t.Cleanup(sc.Close)
	cee := &CEEDeps{
		Buffer: fb,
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
	// Neither half reaches the entity pass limit alone; the joined stream does.
	chain := deepEntityChain()
	first, payload := []byte(chain[:len(chain)/2]), []byte(chain[len(chain)/2:])
	if r := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: testMCPSessionKey, entropyPayload: first, fragmentPayloads: map[string][]byte{"": first}, cee: cee, sc: sc, logW: &logBuf, logger: logger,
	}); r != "" {
		t.Fatalf("first half refused: %q", r)
	}
	var descriptor mcpDenialAudit
	reason := ceeRecordMCP(ceeRecordMCPOptions{
		denialAudit: &descriptor,
		sessionKey:  testMCPSessionKey, entropyPayload: payload, fragmentPayloads: map[string][]byte{"": payload}, cee: cee, sc: sc, logW: &logBuf, logger: logger,
	})
	if reason != ceeFragmentBlockClientReason {
		t.Fatalf("decode-limit fragment reason = %q, want %q", reason, ceeFragmentBlockClientReason)
	}
	if descriptor.kind != "cee_fragment_decode_limit" {
		t.Fatalf("denial kind = %q, want cee_fragment_decode_limit", descriptor.kind)
	}
	dropMCPDenial(MCPProxyOpts{AuditLogger: logger}, descriptor, "input")
	logger.Close()
	auditRaw, err := os.ReadFile(auditPath) // #nosec G304 -- auditPath is inside t.TempDir.
	if err != nil {
		t.Fatalf("read decode-limit audit: %v", err)
	}
	if !bytes.Contains(auditRaw, []byte("fewer stacked encoding layers")) {
		t.Fatalf("decode-limit audit lost decoder guidance: %s", auditRaw)
	}
	if bytes.Contains(auditRaw, []byte("typed JSON number")) {
		t.Fatalf("decode-limit audit names JSON number guidance: %s", auditRaw)
	}
}

func TestMCPDecodeLimitCompressionAuditAndDefaultCatalogReason(t *testing.T) {
	fb := scanner.NewFragmentBuffer(65536, 1000, testMCPWindowSecs)
	t.Cleanup(fb.Close)
	sc := testMCPScanner()
	t.Cleanup(sc.Close)
	cee := &CEEDeps{
		Buffer: fb,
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
	// Split a base64-encoded zstd magic payload across two fragments.
	encoded := base64.StdEncoding.EncodeToString([]byte("\x28\xb5\x2f\xfd\x00\x00\x00\x00"))
	first, second := []byte(encoded[:len(encoded)/2]), []byte(encoded[len(encoded)/2:])
	if r := ceeRecordMCP(ceeRecordMCPOptions{
		sessionKey: testMCPSessionKey, entropyPayload: first, fragmentPayloads: map[string][]byte{"": first}, cee: cee, sc: sc, logW: &logBuf, logger: logger,
	}); r != "" {
		t.Fatalf("first half refused: %q", r)
	}
	var descriptor mcpDenialAudit
	reason := ceeRecordMCP(ceeRecordMCPOptions{
		denialAudit: &descriptor,
		sessionKey:  testMCPSessionKey, entropyPayload: second, fragmentPayloads: map[string][]byte{"": second}, cee: cee, sc: sc, logW: &logBuf, logger: logger,
	})
	if !strings.Contains(reason, "compressed content (zstd) cannot be inspected") {
		t.Fatalf("compression fragment reason = %q, want zstd detail", reason)
	}
	if descriptor.kind != "cee_fragment_decode_limit" {
		t.Fatalf("denial kind = %q, want cee_fragment_decode_limit", descriptor.kind)
	}
	dropMCPDenial(MCPProxyOpts{AuditLogger: logger}, descriptor, "input")
	// Calling the catalog descriptor without a pattern keeps its fixed default reason.
	dropMCPDenial(MCPProxyOpts{AuditLogger: logger}, mcpDenialAudit{kind: "cee_fragment_decode_limit"}, "input")
	logger.Close()

	auditRaw, err := os.ReadFile(auditPath) // #nosec G304 -- auditPath is inside t.TempDir.
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(auditRaw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 audit lines, got %d: %s", len(lines), auditRaw)
	}
	if !strings.Contains(lines[0], "Unpack the content") || strings.Contains(lines[0], "cross_request_detection.action") {
		t.Fatalf("compression CEE audit gave wrong remediation: %s", lines[0])
	}
	if !strings.Contains(lines[1], scanner.DecodeFragmentLimitOperatorReason) || !strings.Contains(lines[1], "fewer stacked encoding layers") {
		t.Fatalf("default cee_fragment_decode_limit audit lost catalog reason: %s", lines[1])
	}
}
