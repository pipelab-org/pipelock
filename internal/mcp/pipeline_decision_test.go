// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	contractreceipt "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const mcpTestPolicyHash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// decisionReceiptLogFor reads the evidence-proxy chain log from the dir
// produced by newReceiptTestHarness (proxy_test.go). Using the harness
// directly keeps these tests aligned with the rest of the receipt-emit
// suite and avoids duplicating the signing-key + recorder plumbing.
func decisionReceiptLogFor(t *testing.T, dir string) []receipt.Receipt {
	t.Helper()
	return readActionReceipts(t, dir)
}

type mcpV2Entry struct {
	Type      string          `json:"type"`
	EventKind string          `json:"event_kind"`
	Detail    json.RawMessage `json:"detail"`
}

type mcpDecisionReceiptHarness struct {
	v1  *receipt.Emitter
	v2  *proxydecision.Emitter
	rec *recorder.Recorder
	dir string
	pub ed25519.PublicKey
	kid string
}

// Transport tests exercise settlement even on hosts without preallocation.
// Physical allocation and its failure modes have separate recorder tests.
func allowTestReservation(f *os.File, offset, length int64) error {
	if runtime.GOOS == "linux" {
		return recorder.ReserveFileSpace(f, offset, length)
	}
	return nil
}

func newMCPDecisionReceiptHarness(t *testing.T) *mcpDecisionReceiptHarness {
	t.Helper()
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	rec, err := recorder.New(recorder.Config{
		Enabled: true, Dir: dir, CheckpointInterval: 1000,
	}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New: %v", err)
	}
	rec.SetReserveForTest(allowTestReservation)
	t.Cleanup(func() { _ = rec.Close() })

	signer := proxydecision.NewKeyedSigner(priv)
	return &mcpDecisionReceiptHarness{
		v1: receipt.NewEmitter(receipt.EmitterConfig{
			Recorder: rec, PrivKey: priv, ConfigHash: "test-config-hash",
			Principal: "local", Actor: "pipelock",
		}),
		v2: proxydecision.NewEmitter(proxydecision.EmitterConfig{
			Recorder: rec, Signer: signer, Principal: "local", Actor: "pipelock",
		}),
		rec: rec,
		dir: dir,
		pub: pub,
		kid: signer.KeyID(),
	}
}

// waitForListenerOutcome lets the handler finish recording after delivery has
// made the full HTTP body readable. These fixtures have one tracked exchange
// and write its v1 outcome before the corresponding v2 decision.
func (h *mcpDecisionReceiptHarness) waitForListenerOutcome(t *testing.T) {
	t.Helper()
	path := filepath.Join(h.dir, "evidence-proxy-0.jsonl")
	testwait.For(t, 5*time.Second, func() bool {
		entries, err := recorder.ReadEntries(path)
		if err != nil {
			return false
		}
		var outcome bool
		for _, entry := range entries {
			switch entry.Type {
			case actionReceiptEntryType:
				signed, err := receipt.Unmarshal(entry.RawDetail)
				if err == nil && signed.ActionRecord.DecisionPhase == receipt.DecisionPhaseOutcome {
					outcome = true
				}
			case "evidence_receipt":
				if outcome && entry.EventKind == string(contractreceipt.PayloadProxyDecision) {
					return true
				}
			}
		}
		return false
	}, "listener v1 outcome and v2 decision")
}

func mcpV2Receipts(t *testing.T, h *mcpDecisionReceiptHarness) []contractreceipt.EvidenceReceipt {
	t.Helper()
	if err := h.rec.Close(); err != nil {
		t.Fatalf("recorder.Close: %v", err)
	}
	entries, err := os.ReadDir(filepath.Clean(h.dir))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var out []contractreceipt.EvidenceReceipt
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".jsonl") {
			continue
		}
		data, err := os.ReadFile(filepath.Clean(filepath.Join(h.dir, entry.Name())))
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if line == "" {
				continue
			}
			var e mcpV2Entry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatalf("unmarshal recorder entry: %v", err)
			}
			if e.Type != "evidence_receipt" || e.EventKind != string(contractreceipt.PayloadProxyDecision) {
				continue
			}
			var r contractreceipt.EvidenceReceipt
			if err := json.Unmarshal(e.Detail, &r); err != nil {
				t.Fatalf("unmarshal v2 receipt: %v", err)
			}
			out = append(out, r)
		}
	}
	return out
}

type failingMCPV2Recorder struct{}

func (failingMCPV2Recorder) Record(recorder.Entry) error {
	return errors.New("v2 record failed")
}

func TestEmitMCPDecision_NilEmittersNoOp(t *testing.T) {
	// With nil emitters, the helper must not panic and must return
	// the InboundMsg verbatim.
	msg := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)
	out, err := EmitMCPDecision(nil, nil, nil, MCPDecision{
		Receipt:    receipt.EmitOpts{ActionID: "abc", Verdict: config.ActionAllow},
		Envelope:   &envelope.BuildOpts{ActionID: "abc", Verdict: config.ActionAllow},
		InboundMsg: msg,
	})
	if err != nil {
		t.Errorf("err = %v, want nil", err)
	}
	if !bytes.Equal(out, msg) {
		t.Errorf("outbound = %q, want inbound verbatim %q", string(out), string(msg))
	}
}

func TestEmitMCPDecision_EmptyActionIDSkipsReceipt(t *testing.T) {
	emitter, _, dir, _ := newReceiptTestHarness(t)

	_, err := EmitMCPDecision(emitter, nil, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			Verdict: config.ActionAllow,
			// ActionID intentionally empty: the helper must not emit.
		},
	})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	// The harness-created recorder only writes the evidence file on the
	// first emission. A skipped emit means no file exists. Checking for
	// file absence proves the skip happened without needing to read
	// chain entries (readActionReceipts fatal-errs on missing file).
	if _, statErr := os.Stat(filepath.Join(dir, "evidence-proxy-0.jsonl")); !os.IsNotExist(statErr) {
		t.Errorf("evidence file created despite empty ActionID; stat err = %v", statErr)
	}
}

func TestEmitMCPDecision_RequiredEmptyActionIDFailsClosed(t *testing.T) {
	emitter, _, dir, _ := newReceiptTestHarness(t)

	_, err := EmitMCPDecision(emitter, nil, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			Verdict: config.ActionAllow,
			// ActionID intentionally empty: RequireReceipt must fail closed
			// instead of treating the missing receipt as a silent skip.
		},
		RequireReceipt: true,
	})
	if !errors.Is(err, ErrReceiptRequired) {
		t.Fatalf("err = %v, want ErrReceiptRequired", err)
	}
	var log bytes.Buffer
	logReceiptEmitFailure(&log, err, true, config.ActionAllow)
	if !strings.Contains(log.String(), "event=block_receipt_emit_failed") || !strings.Contains(log.String(), "audit_gap=true") {
		t.Fatalf("missing audit-gap warning for required empty ActionID: %q", log.String())
	}
	if _, statErr := os.Stat(filepath.Join(dir, "evidence-proxy-0.jsonl")); !os.IsNotExist(statErr) {
		t.Errorf("evidence file created despite empty ActionID; stat err = %v", statErr)
	}
}

func TestEmitMCPDecision_RequiredEmptyActionIDDoesNotInjectEnvelope(t *testing.T) {
	emitter, _, _, _ := newReceiptTestHarness(t)
	envEmitter := envelope.NewEmitter(envelope.EmitterConfig{ConfigHash: "policy-h"})
	inbound := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch","arguments":{}}}`)

	out, err := EmitMCPDecision(emitter, nil, envEmitter, MCPDecision{
		Receipt: receipt.EmitOpts{
			Verdict: config.ActionAllow,
		},
		Envelope: &envelope.BuildOpts{
			ActionID: "must-not-leak",
			Action:   "tool_call",
			Verdict:  config.ActionAllow,
		},
		InboundMsg:     inbound,
		RequireReceipt: true,
	})
	if !errors.Is(err, ErrReceiptRequired) {
		t.Fatalf("err = %v, want ErrReceiptRequired", err)
	}
	if !bytes.Equal(out, inbound) {
		t.Fatalf("outbound was rewritten despite required receipt failure: %s", out)
	}
	if strings.Contains(string(out), "must-not-leak") || strings.Contains(string(out), "com.pipelock/mediation") {
		t.Fatalf("outbound leaked mediation envelope after required receipt failure: %s", out)
	}
}

func TestEmitMCPDecision_ReceiptOnly(t *testing.T) {
	emitter, _, dir, _ := newReceiptTestHarness(t)

	_, err := EmitMCPDecision(emitter, nil, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:  "receipt-only-1",
			Verdict:   config.ActionBlock,
			Transport: "mcp_stdio",
			Target:    "fetch_url",
			MCPMethod: methodToolsCall,
			ToolName:  "fetch_url",
			Layer:     "mcp_input_scan",
			Pattern:   "dlp.match",
		},
	})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	receipts := decisionReceiptLogFor(t, dir)
	if len(receipts) != 1 {
		t.Fatalf("expected 1 receipt, got %d", len(receipts))
	}
	if receipts[0].ActionRecord.ActionID != "receipt-only-1" {
		t.Errorf("action_id = %q, want receipt-only-1", receipts[0].ActionRecord.ActionID)
	}
	if receipts[0].ActionRecord.Verdict != config.ActionBlock {
		t.Errorf("verdict = %q, want block", receipts[0].ActionRecord.Verdict)
	}
}

func TestEmitMCPDecision_EnvelopeInjection(t *testing.T) {
	envEmitter := envelope.NewEmitter(envelope.EmitterConfig{
		ConfigHash: "test-policy-hash",
	})

	inbound := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"x":1}}}`)
	out, err := EmitMCPDecision(nil, nil, envEmitter, MCPDecision{
		InboundMsg: inbound,
		Envelope: &envelope.BuildOpts{
			ActionID: "env-test-1",
			Action:   "tool_call",
			Verdict:  config.ActionAllow,
		},
	})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	// The envelope-injected message must differ from the input and
	// must contain the com.pipelock/mediation key.
	if bytes.Equal(out, inbound) {
		t.Fatal("envelope injection did not rewrite the message")
	}
	if !strings.Contains(string(out), `com.pipelock/mediation`) {
		t.Errorf("outbound missing mediation key: %s", string(out))
	}
	// Verify the rewritten message is still valid JSON.
	var rewritten map[string]any
	if err := json.Unmarshal(out, &rewritten); err != nil {
		t.Fatalf("envelope-rewritten output is invalid JSON: %v", err)
	}
}

func TestEmitMCPDecision_NilInboundSkipsEnvelope(t *testing.T) {
	// Block / strip / redirect decisions don't have an InboundMsg to
	// decorate. Passing nil InboundMsg must not crash and must return
	// nil outbound.
	envEmitter := envelope.NewEmitter(envelope.EmitterConfig{ConfigHash: "h"})

	out, err := EmitMCPDecision(nil, nil, envEmitter, MCPDecision{
		Envelope: &envelope.BuildOpts{ActionID: "x", Verdict: config.ActionAllow},
		// InboundMsg intentionally nil
	})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if out != nil {
		t.Errorf("outbound = %q, want nil when InboundMsg is nil", string(out))
	}
}

func TestEmitMCPDecision_ReceiptAndEnvelope(t *testing.T) {
	recEmitter, _, dir, _ := newReceiptTestHarness(t)
	envEmitter := envelope.NewEmitter(envelope.EmitterConfig{ConfigHash: "policy-h"})

	inbound := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{}}}`)
	out, err := EmitMCPDecision(recEmitter, nil, envEmitter, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:  "dual-1",
			Verdict:   config.ActionAllow,
			Transport: "mcp_http_listener",
			Target:    "fetch",
			MCPMethod: methodToolsCall,
			ToolName:  "fetch",
		},
		Envelope: &envelope.BuildOpts{
			ActionID: "dual-1",
			Action:   "tool_call",
			Verdict:  config.ActionAllow,
		},
		InboundMsg: inbound,
	})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if bytes.Equal(out, inbound) {
		t.Error("envelope injection did not rewrite the message")
	}
	receipts := decisionReceiptLogFor(t, dir)
	if len(receipts) != 1 {
		t.Fatalf("expected 1 receipt, got %d", len(receipts))
	}
	if receipts[0].ActionRecord.ActionID != "dual-1" {
		t.Errorf("action_id = %q, want dual-1", receipts[0].ActionRecord.ActionID)
	}
	if !strings.Contains(string(out), "com.pipelock/mediation") {
		t.Errorf("envelope missing from outbound: %s", string(out))
	}
}

func TestEmitMCPDecision_RequiredAllowEmitsDurableIntentBeforeEnvelope(t *testing.T) {
	recEmitter, _, dir, _ := newReceiptTestHarness(t)
	envEmitter := envelope.NewEmitter(envelope.EmitterConfig{ConfigHash: "policy-h"})

	inbound := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{}}}`)
	out, err := EmitMCPDecision(recEmitter, nil, envEmitter, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:  "required-allow-1",
			Verdict:   config.ActionAllow,
			Transport: transportMCPStdio,
			Target:    "fetch",
			MCPMethod: methodToolsCall,
			ToolName:  "fetch",
		},
		Envelope: &envelope.BuildOpts{
			ActionID: "required-allow-1",
			Action:   "tool_call",
			Verdict:  config.ActionAllow,
		},
		InboundMsg:     inbound,
		RequireReceipt: true,
	})
	if err != nil {
		t.Fatalf("EmitMCPDecision: %v", err)
	}
	if bytes.Equal(out, inbound) {
		t.Fatal("envelope injection did not rewrite the message")
	}

	receipts := decisionReceiptLogFor(t, dir)
	if len(receipts) != 1 {
		t.Fatalf("expected 1 receipt, got %d", len(receipts))
	}
	record := receipts[0].ActionRecord
	if record.ActionID != "required-allow-1" {
		t.Fatalf("action_id = %q, want required-allow-1", record.ActionID)
	}
	if record.DecisionPhase != receipt.DecisionPhaseIntent {
		t.Fatalf("decision_phase = %q, want %q", record.DecisionPhase, receipt.DecisionPhaseIntent)
	}
}

func TestEmitMCPDecision_RequiredAllowSyncFailureBlocksBeforeEnvelope(t *testing.T) {
	recEmitter, rec, _, _ := newReceiptTestHarness(t)
	envEmitter := envelope.NewEmitter(envelope.EmitterConfig{ConfigHash: "policy-h"})
	syncErr := errors.New("injected durable sync failure")
	rec.SetSyncForTest(func(*os.File) error {
		return syncErr
	})

	inbound := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{}}}`)
	out, err := EmitMCPDecision(recEmitter, nil, envEmitter, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:  "required-allow-sync-fail",
			Verdict:   config.ActionAllow,
			Transport: transportMCPStdio,
			Target:    "fetch",
			MCPMethod: methodToolsCall,
			ToolName:  "fetch",
		},
		Envelope: &envelope.BuildOpts{
			ActionID: "required-allow-sync-fail",
			Action:   "tool_call",
			Verdict:  config.ActionAllow,
		},
		InboundMsg:     inbound,
		RequireReceipt: true,
	})
	if !errors.Is(err, ErrReceiptRequired) {
		t.Fatalf("err = %v, want ErrReceiptRequired", err)
	}
	if !errors.Is(err, recorder.ErrDurability) {
		t.Fatalf("err = %v, want recorder.ErrDurability", err)
	}
	if !bytes.Equal(out, inbound) {
		t.Fatalf("outbound was rewritten despite durable intent failure: %s", out)
	}
	if strings.Contains(string(out), "com.pipelock/mediation") {
		t.Fatalf("outbound leaked mediation envelope after durable intent failure: %s", out)
	}
}

func TestEmitMCPDecision_ReceiptErrorDoesNotBlockEnvelope(t *testing.T) {
	// A nil receipt emitter is the closest to a "fails/skips" signal
	// we can induce without a bespoke error-injecting fake. The helper
	// must still inject the envelope. Covers the documented contract
	// that the two stages are independent.
	envEmitter := envelope.NewEmitter(envelope.EmitterConfig{ConfigHash: "h"})
	inbound := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}`)

	out, err := EmitMCPDecision(nil, nil, envEmitter, MCPDecision{
		Receipt:    receipt.EmitOpts{ActionID: "would-emit-but-no-emitter", Verdict: config.ActionAllow},
		Envelope:   &envelope.BuildOpts{ActionID: "would-emit-but-no-emitter", Verdict: config.ActionAllow},
		InboundMsg: inbound,
	})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if bytes.Equal(out, inbound) {
		t.Error("envelope injection should run even when receipt is skipped")
	}
}

func TestEmitMCPDecision_DualEmitsV2WithPolicyHash(t *testing.T) {
	h := newMCPDecisionReceiptHarness(t)

	_, err := EmitMCPDecision(h.v1, h.v2, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:   "mcp-v2-1",
			Verdict:    config.ActionBlock,
			Transport:  transportMCPStdio,
			Target:     "response:1",
			RequestID:  "1",
			Layer:      "mcp_response_scan",
			Pattern:    "Prompt Injection",
			PolicyHash: mcpTestPolicyHash,
		},
	})
	if err != nil {
		t.Fatalf("EmitMCPDecision: %v", err)
	}

	v2s := mcpV2Receipts(t, h)
	if len(v2s) != 1 {
		t.Fatalf("got %d v2 receipts, want 1", len(v2s))
	}
	if err := contractreceipt.VerifyWithKey(v2s[0], h.pub, h.kid); err != nil {
		t.Fatalf("v2 receipt verify: %v", err)
	}
	if v2s[0].PolicyHash != mcpTestPolicyHash {
		t.Fatalf("policy_hash = %q, want %q", v2s[0].PolicyHash, mcpTestPolicyHash)
	}
	var payload struct {
		ActionType string `json:"action_type"`
		Transport  string `json:"transport"`
	}
	if err := json.Unmarshal(v2s[0].Payload, &payload); err != nil {
		t.Fatalf("unmarshal v2 payload: %v", err)
	}
	if payload.ActionType != "mcp_tool_call" {
		t.Fatalf("action_type = %q, want mcp_tool_call", payload.ActionType)
	}
	if payload.Transport != transportMCPStdio {
		t.Fatalf("transport = %q, want %q", payload.Transport, transportMCPStdio)
	}
}

func TestEmitMCPDecision_V2EmitErrorSurfacesAfterV1(t *testing.T) {
	h := newMCPDecisionReceiptHarness(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	v2 := proxydecision.NewEmitter(proxydecision.EmitterConfig{
		Recorder: failingMCPV2Recorder{},
		Signer:   proxydecision.NewKeyedSigner(priv),
	})
	if v2 == nil {
		t.Fatal("expected v2 emitter")
	}

	_, err = EmitMCPDecision(h.v1, v2, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:   "mcp-v2-error",
			Verdict:    config.ActionBlock,
			Transport:  transportMCPStdio,
			Target:     "response:2",
			PolicyHash: mcpTestPolicyHash,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "v2 record failed") {
		t.Fatalf("EmitMCPDecision error = %v, want v2 record failure", err)
	}
	receipts := decisionReceiptLogFor(t, h.dir)
	if len(receipts) != 1 {
		t.Fatalf("got %d v1 receipts, want 1", len(receipts))
	}
	if receipts[0].ActionRecord.ActionID != "mcp-v2-error" {
		t.Fatalf("v1 action_id = %q, want mcp-v2-error", receipts[0].ActionRecord.ActionID)
	}
}

// A v1 receipt cannot satisfy the required durable v2 receipt for an egressing
// decision. Both writers share the real recorder; only the second sync fails.
func TestEmitMCPDecision_RequiredV2SyncFailureBlocksAfterV1Success(t *testing.T) {
	h := newMCPDecisionReceiptHarness(t)
	var syncCalls int
	h.rec.SetSyncForTest(func(*os.File) error {
		syncCalls++
		if syncCalls == 2 {
			return errors.New("v2 sync failure")
		}
		return nil
	})
	inbound := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{}}}`)
	envEmitter := envelope.NewEmitter(envelope.EmitterConfig{ConfigHash: "policy-h"})
	out, err := EmitMCPDecision(h.v1, h.v2, envEmitter, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:   "mcp-v2-required-error",
			Verdict:    config.ActionAllow,
			Transport:  transportMCPStdio,
			Target:     "fetch",
			MCPMethod:  methodToolsCall,
			ToolName:   "fetch",
			PolicyHash: mcpTestPolicyHash,
		},
		Envelope:       &envelope.BuildOpts{ActionID: "mcp-v2-required-error", Action: "tool_call", Verdict: config.ActionAllow},
		InboundMsg:     inbound,
		RequireReceipt: true,
	})
	if !errors.Is(err, ErrReceiptRequired) || !errors.Is(err, recorder.ErrDurability) {
		t.Fatalf("EmitMCPDecision error = %v, want required v2 durability error", err)
	}
	if !bytes.Equal(out, inbound) {
		t.Fatalf("outbound mutated despite failed v2 sync: %s", out)
	}
	if syncCalls != 2 {
		t.Fatalf("sync calls = %d, want v1 and v2", syncCalls)
	}
	receipts := decisionReceiptLogFor(t, h.dir)
	if len(receipts) != 1 {
		t.Fatalf("got %d v1 receipts, want 1", len(receipts))
	}
	if receipts[0].ActionRecord.DecisionPhase != receipt.DecisionPhaseIntent {
		t.Fatalf("decision_phase = %q, want %q", receipts[0].ActionRecord.DecisionPhase, receipt.DecisionPhaseIntent)
	}
}

// A required decision is not satisfied by the v2 family alone when v1 is
// configured and failed: v2 carries no action ID, phase or native AEL activity,
// so the intent would be forwarded with no v1 record to pair it with.
func TestEmitMCPDecision_RequiredV1FailureNotSatisfiedByV2(t *testing.T) {
	h := newMCPDecisionReceiptHarness(t)
	h.v1.MarkUnhealthy(errors.New("v1 unavailable"))
	inbound := []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fetch","arguments":{}}}`)

	out, err := EmitMCPDecision(h.v1, h.v2, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:   "mcp-v1-required-error",
			Verdict:    config.ActionAllow,
			Transport:  transportMCPStdio,
			Target:     "fetch",
			MCPMethod:  methodToolsCall,
			ToolName:   "fetch",
			PolicyHash: mcpTestPolicyHash,
		},
		InboundMsg:     inbound,
		RequireReceipt: true,
	})
	if !errors.Is(err, ErrReceiptRequired) {
		t.Fatalf("EmitMCPDecision error = %v, want ErrReceiptRequired", err)
	}
	if !bytes.Equal(out, inbound) {
		t.Fatalf("outbound mutated despite failed v1 receipt: %s", out)
	}
	if receipts := decisionReceiptLogFor(t, h.dir); len(receipts) != 0 {
		t.Fatalf("v1 receipts = %d, want 0 from the unhealthy emitter", len(receipts))
	}
}

// Block-path receipts stay best-effort under required mode (the action is
// already denied, see docs/configuration.md require_receipts): one recorded
// family is enough, so a failed v2 record on a block does not raise an error.
func TestEmitMCPDecision_RequiredBlockPathStaysBestEffort(t *testing.T) {
	h := newMCPDecisionReceiptHarness(t)
	if _, _, err := h.v2.Retire(); err != nil {
		t.Fatalf("Retire v2: %v", err)
	}

	_, err := EmitMCPDecision(h.v1, h.v2, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:   "mcp-v2-required-block-error",
			Verdict:    config.ActionBlock,
			Transport:  transportMCPStdio,
			Target:     "response:3",
			PolicyHash: mcpTestPolicyHash,
		},
		RequireReceipt: true,
	})
	if err != nil {
		t.Fatalf("EmitMCPDecision error = %v, want nil for a best-effort block receipt", err)
	}
	if receipts := decisionReceiptLogFor(t, h.dir); len(receipts) != 1 {
		t.Fatalf("v1 receipts = %d, want 1", len(receipts))
	}
}

// Configured required mode reaches the same rule through MCPProxyOpts.
func TestMCPProxyOpts_RequiredModeDoesNotForwardWithoutV1Receipt(t *testing.T) {
	h := newMCPDecisionReceiptHarness(t)
	h.v1.MarkUnhealthy(errors.New("v1 unavailable"))
	opts := MCPProxyOpts{ReceiptEmitter: h.v1, V2ReceiptEmitter: h.v2, RequireReceipts: true}
	_, err := opts.emitReceiptDecision(MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:   receipt.NewActionID(),
			Verdict:    config.ActionAllow,
			Transport:  transportMCPStdio,
			Target:     "fetch",
			MCPMethod:  methodToolsCall,
			ToolName:   "fetch",
			PolicyHash: mcpTestPolicyHash,
		},
		InboundMsg:     []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`),
		RequireReceipt: true,
		RequiredMode:   true,
	})
	if !errors.Is(err, ErrReceiptRequired) {
		t.Fatalf("emitReceiptDecision error = %v, want ErrReceiptRequired", err)
	}
}

func TestEmitMCPDecision_RequiredV2MustSyncBeforeEgress(t *testing.T) {
	h := newMCPDecisionReceiptHarness(t)
	h.rec.SetSyncForTest(func(*os.File) error { return errors.New("injected sync failure") })
	_, err := EmitMCPDecision(h.v1, h.v2, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID: "mcp-v2-sync-failure", Verdict: config.ActionAllow,
			Transport: transportMCPStdio, Target: "fetch", MCPMethod: methodToolsCall,
			ToolName: "fetch", PolicyHash: mcpTestPolicyHash,
		},
		RequireReceipt: true,
	})
	if !errors.Is(err, ErrReceiptRequired) {
		t.Fatalf("err = %v, want ErrReceiptRequired", err)
	}
}

func TestEmitMCPDecision_RequiredV2OnlyAllowSucceeds(t *testing.T) {
	// Exercise the v2-only path with a nil v1 emitter (the receiptEmitter == nil
	// branch): a required allow with only the v2 emitter present must succeed and
	// record exactly one v2 receipt. The v2 receipt carries no decision phase, so
	// only emission is asserted.
	h := newMCPDecisionReceiptHarness(t)

	_, err := EmitMCPDecision(nil, h.v2, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:   "mcp-v2-only-allow",
			Verdict:    config.ActionAllow,
			Transport:  transportMCPStdio,
			Target:     "fetch",
			MCPMethod:  methodToolsCall,
			ToolName:   "fetch",
			PolicyHash: mcpTestPolicyHash,
		},
		RequireReceipt: true,
	})
	if err != nil {
		t.Fatalf("EmitMCPDecision error = %v, want nil (v2-only allow)", err)
	}
	if receipts := mcpV2Receipts(t, h); len(receipts) != 1 {
		t.Fatalf("v2 receipts = %d, want 1", len(receipts))
	}
}

func TestEmitMCPDecision_RequiredNeitherEmitterEmitsFailsClosed(t *testing.T) {
	_, err := EmitMCPDecision(nil, nil, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:  "mcp-required-no-emitter",
			Verdict:   config.ActionBlock,
			Transport: transportMCPStdio,
			Target:    "response:2",
		},
		RequireReceipt: true,
	})
	if !errors.Is(err, ErrReceiptRequired) {
		t.Fatalf("EmitMCPDecision error = %v, want ErrReceiptRequired", err)
	}
	if !strings.Contains(err.Error(), "emitter unavailable") {
		t.Fatalf("EmitMCPDecision error = %v, want emitter unavailable detail", err)
	}
}

func TestEmitMCPGroupDecision_RequiresBothShardWrites(t *testing.T) {
	for _, test := range []struct {
		name   string
		broken string
	}{
		{name: "paired success"},
		{name: "v1 failure", broken: "v1"},
		{name: "v2 failure", broken: "v2"},
		{name: "v1 durability failure", broken: "v1 durability"},
		{name: "v2 durability failure", broken: "v2 durability"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := recorder.New(recorder.Config{Enabled: true, Dir: t.TempDir(), SignCheckpoints: true}, nil, key)
			if err != nil {
				t.Fatal(err)
			}
			rec.SetReserveForTest(allowTestReservation)
			t.Cleanup(func() { _ = rec.Close() })
			shards, err := receipt.OpenInitialReceiptShardSet(receipt.EmitterConfig{
				Recorder: rec, PrivKey: key, ConfigHash: mcpTestPolicyHash,
				Principal: "local", Actor: "pipelock",
			}, "proxy", 2, 0)
			if err != nil {
				t.Fatal(err)
			}
			opening, _ := shards.Opening()
			group := MCPReceiptGroup{Shards: shards, V2: make([]*proxydecision.Emitter, 2)}
			var cancelCalls int
			group.OnRequiredFailure = func(error) { cancelCalls++ }
			for i, shard := range opening.Shards {
				writer := proxydecision.Recorder(rec)
				if i == 1 && test.broken == "v2" {
					writer = failingMCPV2Recorder{}
				}
				group.V2[i] = proxydecision.NewEmitter(proxydecision.EmitterConfig{
					Recorder: writer, Signer: proxydecision.NewKeyedSigner(key),
					Principal: "local", Actor: "pipelock", Session: shard.SessionID,
				})
			}
			if test.broken == "v1" {
				shards.Emitters()[1].MarkUnhealthy(errors.New("v1 unavailable"))
			}
			if test.broken == "v1 durability" || test.broken == "v2 durability" {
				var syncCalls int
				rec.SetSyncForTest(func(*os.File) error {
					syncCalls++
					if (test.broken == "v1 durability" && syncCalls == 1) || (test.broken == "v2 durability" && syncCalls == 2) {
						return errors.New("shard sync failure")
					}
					return nil
				})
			}
			opts := receipt.EmitOpts{
				ActionID: "group-decision", Verdict: config.ActionAllow,
				Transport: transportMCPStdio, Target: "fetch", MCPMethod: methodToolsCall,
				ToolName: "fetch", PolicyHash: mcpTestPolicyHash,
				ShardIndex: 1, ShardSelected: true,
			}
			inbound := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch","arguments":{}}}`)
			out, err := EmitMCPGroupDecision(group, envelope.NewEmitter(envelope.EmitterConfig{ConfigHash: "h"}), MCPDecision{
				Receipt: opts, RequireReceipt: true, RequiredMode: true, InboundMsg: inbound,
				Envelope: &envelope.BuildOpts{ActionID: opts.ActionID, Verdict: config.ActionAllow},
			})
			if test.broken == "" {
				if err != nil || bytes.Equal(out, inbound) {
					t.Fatalf("paired emit err=%v, envelope unchanged=%t", err, bytes.Equal(out, inbound))
				}
				emitMCPOutcomeReceipt(nil, nil, &group, nil, opts, "ok", 12, "complete", true)
				if err := rec.Close(); err != nil {
					t.Fatal(err)
				}
				for i, shard := range opening.Shards {
					paths, globErr := filepath.Glob(filepath.Join(rec.Dir(), "evidence-"+shard.SessionID+"-*.jsonl"))
					if globErr != nil || len(paths) != 1 {
						t.Fatalf("shard %d evidence files=%v err=%v", i, paths, globErr)
					}
					entries, readErr := recorder.ReadEntries(paths[0])
					if readErr != nil {
						t.Fatal(readErr)
					}
					var decisions int
					for _, entry := range entries {
						if (entry.Type == "action_receipt" || entry.Type == "evidence_receipt") && bytes.Contains(entry.RawDetail, []byte("group-decision")) {
							decisions++
						}
					}
					if want := 0; i == 1 {
						want = 2 // v1 decision and outcome; v2 does not carry action ID.
						if decisions != want {
							t.Fatalf("shard %d decision records=%d, want %d", i, decisions, want)
						}
					} else if decisions != want {
						t.Fatalf("shard %d decision records=%d, want %d", i, decisions, want)
					}
				}
			} else if !errors.Is(err, ErrReceiptRequired) || !bytes.Equal(out, inbound) {
				t.Fatalf("broken %s pair err=%v, outbound=%s", test.broken, err, out)
			}
			if test.broken == "v1 durability" || test.broken == "v2 durability" {
				if cancelCalls != 1 || shards.Emitters()[0].HealthError() == nil {
					t.Fatalf("durability failure cancel calls=%d, other shard health=%v", cancelCalls, shards.Emitters()[0].HealthError())
				}
			} else if test.broken == "v1" {
				if cancelCalls != 1 {
					t.Fatalf("sticky v1 failure cancellation calls=%d", cancelCalls)
				}
			} else if cancelCalls != 0 {
				t.Fatalf("unexpected group cancellation after %s: %d", test.broken, cancelCalls)
			}
		})
	}
}

func TestEmitMCPV2Decision_RequiredDerivationFailureFailsClosed(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	v2 := proxydecision.NewEmitter(proxydecision.EmitterConfig{
		Recorder: failingMCPV2Recorder{},
		Signer:   proxydecision.NewKeyedSigner(priv),
	})
	if v2 == nil {
		t.Fatal("expected v2 emitter")
	}

	err = emitMCPV2Decision(v2, receipt.EmitOpts{
		ActionID:  "mcp-required-missing-target",
		Verdict:   config.ActionAllow,
		Transport: transportMCPStdio,
		// Target intentionally empty: v1 currently rejects this too, but the
		// required v2 helper must not silently skip configured v2 emission.
	}, true, true, nil)
	if !errors.Is(err, errMCPV2ReceiptEmit) {
		t.Fatalf("emitMCPV2Decision error = %v, want errMCPV2ReceiptEmit", err)
	}
	if !strings.Contains(err.Error(), "could not derive v2 decision") {
		t.Fatalf("emitMCPV2Decision error = %v, want derivation failure detail", err)
	}
}

func TestEmitMCPDecision_OptionalV2EmitErrorStillInjectsEnvelope(t *testing.T) {
	h := newMCPDecisionReceiptHarness(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	v2 := proxydecision.NewEmitter(proxydecision.EmitterConfig{
		Recorder: failingMCPV2Recorder{},
		Signer:   proxydecision.NewKeyedSigner(priv),
	})
	envEmitter := envelope.NewEmitter(envelope.EmitterConfig{ConfigHash: "policy-h"})
	inbound := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch","arguments":{}}}`)

	out, err := EmitMCPDecision(h.v1, v2, envEmitter, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:   "mcp-v2-optional-error",
			Verdict:    config.ActionAllow,
			Transport:  transportMCPStdio,
			Target:     "fetch",
			MCPMethod:  methodToolsCall,
			ToolName:   "fetch",
			PolicyHash: mcpTestPolicyHash,
		},
		Envelope: &envelope.BuildOpts{
			ActionID: "mcp-v2-optional-error",
			Action:   "tool_call",
			Verdict:  config.ActionAllow,
		},
		InboundMsg: inbound,
	})
	if err == nil || !strings.Contains(err.Error(), "v2 record failed") {
		t.Fatalf("EmitMCPDecision error = %v, want surfaced v2 record failure", err)
	}
	if errors.Is(err, ErrReceiptRequired) {
		t.Fatalf("optional v2 error = %v, must not be ErrReceiptRequired", err)
	}
	if bytes.Equal(out, inbound) || !strings.Contains(string(out), "com.pipelock/mediation") {
		t.Fatalf("optional v2 failure did not preserve envelope injection: %s", out)
	}
}

// TestMCPV2DecisionFromReceipt_SkipsEmptyTarget proves the helper refuses to
// build a v2 payload without a target, mirroring the forward proxy's
// v2DecisionFromOpts. The v2 emitter's validator requires a non-empty target,
// so a Decision built from a target-less EmitOpts could only ever be rejected.
// Today the v1 emitter also rejects an empty target and gates v2 off before
// this helper runs, but the guard keeps the v2 path self-defending if that
// coupling ever changes.
func TestMCPV2DecisionFromReceipt_SkipsEmptyTarget(t *testing.T) {
	if _, ok := mcpV2DecisionFromReceipt(receipt.EmitOpts{
		Verdict: config.ActionBlock,
		// Target intentionally empty.
	}); ok {
		t.Fatal("expected ok=false for empty target")
	}
	d, ok := mcpV2DecisionFromReceipt(receipt.EmitOpts{
		Target:  "fetch_url",
		Verdict: config.ActionBlock,
	})
	if !ok {
		t.Fatal("expected ok=true for non-empty target")
	}
	if d.Target != "fetch_url" {
		t.Fatalf("target = %q, want fetch_url", d.Target)
	}
}

func TestMCPV2DecisionFromReceipt_ProvenanceBranches(t *testing.T) {
	kill, ok := mcpV2DecisionFromReceipt(receipt.EmitOpts{
		Target:  "tool",
		Verdict: config.ActionBlock,
		Layer:   "kill_switch",
		Pattern: "kill",
	})
	if !ok {
		t.Fatal("expected kill-switch decision")
	}
	if kill.WinningSource != proxydecision.SourceKillSwitch {
		t.Fatalf("kill winning_source = %q, want kill_switch", kill.WinningSource)
	}
	if strings.Join(kill.PolicySources, ",") != proxydecision.SourceKillSwitch {
		t.Fatalf("kill policy_sources = %v, want kill_switch", kill.PolicySources)
	}
	if kill.RuleID != "kill" {
		t.Fatalf("kill RuleID = %q, want kill", kill.RuleID)
	}

	contractDecision, ok := mcpV2DecisionFromReceipt(receipt.EmitOpts{
		Target:                "tool",
		Verdict:               config.ActionBlock,
		ContractLiveVerdict:   config.ActionAllow,
		ContractPolicySources: []string{"manifest"},
		ContractRuleID:        "rule-1",
		ActiveManifestHash:    "manifest-hash",
		ContractHash:          "contract-hash",
		ContractSelectorID:    "selector",
		ContractGeneration:    7,
	})
	if !ok {
		t.Fatal("expected contract decision")
	}
	if contractDecision.WinningSource != proxydecision.SourceContract {
		t.Fatalf("contract winning_source = %q, want contract", contractDecision.WinningSource)
	}
	if !stringSliceContains(contractDecision.PolicySources, "manifest") ||
		!stringSliceContains(contractDecision.PolicySources, proxydecision.SourceContract) {
		t.Fatalf("contract policy_sources = %v, want manifest and contract", contractDecision.PolicySources)
	}
	if contractDecision.RuleID != "rule-1" || contractDecision.LiveVerdict != config.ActionAllow {
		t.Fatalf("contract rule/live = %q/%q, want rule-1/allow", contractDecision.RuleID, contractDecision.LiveVerdict)
	}
	if contractDecision.ActiveManifestHash != "manifest-hash" ||
		contractDecision.ContractHash != "contract-hash" ||
		contractDecision.SelectorID != "selector" ||
		contractDecision.ContractGeneration != 7 {
		t.Fatalf("contract envelope not preserved: %+v", contractDecision)
	}

	withContractSource, ok := mcpV2DecisionFromReceipt(receipt.EmitOpts{
		Target:                "tool",
		Verdict:               config.ActionBlock,
		ContractWinningSource: proxydecision.SourceContract,
		ContractPolicySources: []string{proxydecision.SourceContract},
	})
	if !ok {
		t.Fatal("expected contract-source decision")
	}
	if len(withContractSource.PolicySources) != 1 {
		t.Fatalf("contract source duplicated: %v", withContractSource.PolicySources)
	}
}

// The durable pre-egress guarantee must cover every forwardable verdict, not
// just allow: warn/forward send upstream, strip returns bytes, and redirect
// executes a handler, so their required
// decision receipt must be fsync-confirmed before the bytes leave. Only the
// durable (RecordDurable) path calls File.Sync, so an injected Sync failure
// makes a required forwardable verdict fail closed with recorder.ErrDurability
// while a non-forwardable verdict (no Sync call) is unaffected.
func TestEmitMCPDecision_ForwardableVerdictsEmitDurable(t *testing.T) {
	for _, verdict := range []string{config.ActionWarn, config.ActionForward, config.ActionStrip, config.ActionRedirect} {
		t.Run(verdict, func(t *testing.T) {
			recEmitter, rec, _, _ := newReceiptTestHarness(t)
			syncErr := errors.New("injected durable sync failure")
			rec.SetSyncForTest(func(*os.File) error { return syncErr })

			_, err := EmitMCPDecision(recEmitter, nil, nil, MCPDecision{
				Receipt: receipt.EmitOpts{
					ActionID:  "required-" + verdict,
					Verdict:   verdict,
					Transport: transportMCPStdio,
					Target:    "fetch",
					MCPMethod: methodToolsCall,
					ToolName:  "fetch",
				},
				RequireReceipt: true,
			})
			if !errors.Is(err, ErrReceiptRequired) {
				t.Fatalf("err = %v, want ErrReceiptRequired (forwardable %q must be durable)", err, verdict)
			}
			if !errors.Is(err, recorder.ErrDurability) {
				t.Fatalf("err = %v, want recorder.ErrDurability (forwardable %q took the non-durable path)", err, verdict)
			}
		})
	}
}

// A required block receipt does not egress upstream, so it stays on the
// non-durable Emit path: an injected Sync failure must NOT block it (no
// RecordDurable call means no Sync call). This proves broadening durability to
// the forwardable set did not accidentally make every verdict durable.
func TestEmitMCPDecision_NonForwardableVerdictStaysNonDurable(t *testing.T) {
	recEmitter, rec, _, _ := newReceiptTestHarness(t)
	rec.SetSyncForTest(func(*os.File) error {
		return errors.New("Sync must not be called for a non-durable verdict")
	})

	_, err := EmitMCPDecision(recEmitter, nil, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:  "required-block",
			Verdict:   config.ActionBlock,
			Transport: transportMCPStdio,
			Target:    "fetch",
			MCPMethod: methodToolsCall,
			ToolName:  "fetch",
		},
		RequireReceipt: true,
	})
	if err != nil {
		t.Fatalf("err = %v, want nil (non-forwardable block must not take the durable/Sync path)", err)
	}
}

// Only allow carries DecisionPhaseIntent (paired with a downstream outcome);
// warn/forward/strip/redirect must stay single-phase so the completeness verifier counts
// them as neither an intent nor an outcome (no unmatched-intent).
func TestEmitMCPDecision_ForwardableVerdictsStaySinglePhase(t *testing.T) {
	for _, verdict := range []string{config.ActionWarn, config.ActionForward, config.ActionStrip, config.ActionRedirect} {
		t.Run(verdict, func(t *testing.T) {
			recEmitter, _, dir, _ := newReceiptTestHarness(t)
			_, err := EmitMCPDecision(recEmitter, nil, nil, MCPDecision{
				Receipt: receipt.EmitOpts{
					ActionID:  "single-phase-" + verdict,
					Verdict:   verdict,
					Transport: transportMCPStdio,
					Target:    "fetch",
					MCPMethod: methodToolsCall,
					ToolName:  "fetch",
				},
				RequireReceipt: true,
			})
			if err != nil {
				t.Fatalf("EmitMCPDecision(%s): %v", verdict, err)
			}
			receipts := decisionReceiptLogFor(t, dir)
			if len(receipts) != 1 {
				t.Fatalf("expected 1 receipt, got %d", len(receipts))
			}
			if phase := receipts[0].ActionRecord.DecisionPhase; phase == receipt.DecisionPhaseIntent {
				t.Fatalf("forwardable %q was marked DecisionPhaseIntent; want single-phase", verdict)
			}
		})
	}
}

// A deferred-resolution receipt carries DecisionPhaseResolution with a final
// allow verdict and a fresh ActionID (no paired outcome). It must keep its
// resolution phase, not be overwritten to intent — otherwise the completeness
// verifier would miscount it as an unmatched intent. Guards the phase-overwrite.
func TestEmitMCPDecision_RequiredResolutionAllowKeepsResolutionPhase(t *testing.T) {
	recEmitter, _, dir, _ := newReceiptTestHarness(t)
	_, err := EmitMCPDecision(recEmitter, nil, nil, MCPDecision{
		Receipt: receipt.EmitOpts{
			ActionID:      "resolution-allow-1",
			Verdict:       config.ActionAllow,
			Transport:     transportMCPStdio,
			Target:        "fetch",
			MCPMethod:     methodToolsCall,
			ToolName:      "fetch",
			DecisionPhase: receipt.DecisionPhaseResolution,
		},
		RequireReceipt: true,
	})
	if err != nil {
		t.Fatalf("EmitMCPDecision: %v", err)
	}
	receipts := decisionReceiptLogFor(t, dir)
	if len(receipts) != 1 {
		t.Fatalf("expected 1 receipt, got %d", len(receipts))
	}
	if phase := receipts[0].ActionRecord.DecisionPhase; phase != receipt.DecisionPhaseResolution {
		t.Fatalf("decision_phase = %q, want %q (resolution phase overwritten to intent)", phase, receipt.DecisionPhaseResolution)
	}
}

// Required mode can be turned off while its last reservation is still held.
// A best-effort call must still pass when its own receipt finds no space.
func TestEmitMCPDecision_BestEffortSurvivesReservationFailure(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires physical allocation")
	}
	h := newMCPDecisionReceiptHarness(t)
	decision := func(required bool) error {
		_, err := EmitMCPDecision(h.v1, nil, nil, MCPDecision{
			Receipt: receipt.EmitOpts{
				ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: transportMCPStdio,
				Target: "fetch", PolicyHash: mcpTestPolicyHash,
			},
			RequireReceipt: required,
		})
		return err
	}
	if err := decision(true); err != nil {
		t.Fatal(err)
	}
	h.rec.SetReserveForTest(func(*os.File, int64, int64) error { return errors.ErrUnsupported })
	if err := decision(true); !errors.Is(err, ErrReceiptRequired) || !errors.Is(err, recorder.ErrReservation) {
		t.Fatalf("required call = %v, want a reservation refusal", err)
	}
	if err := decision(false); errors.Is(err, ErrReceiptRequired) {
		t.Fatalf("best-effort call refused: %v", err)
	}
}

func TestTransportAdmissionReservesResult(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires physical allocation")
	}
	for _, status := range []string{"completed", "error", "cancelled"} {
		t.Run(status, func(t *testing.T) {
			h := newMCPDecisionReceiptHarness(t)
			opts := MCPProxyOpts{
				Scanner: testScannerForHTTP(t), PolicyHash: mcpTestPolicyHash, Transport: transportMCPHTTP,
				ReceiptEmitter: h.v1, V2ReceiptEmitter: h.v2, RequireReceipts: true,
			}
			var log bytes.Buffer
			native, err := opts.admitNativeRequest(&log)
			if err != nil {
				t.Fatal(err)
			}
			defer native.ReleaseNativeAdmission()
			opts.nativeAdmission = native
			admission, err := admitDurableTransport(opts, http.MethodGet, "https://api.vendor.example/events")
			if err != nil {
				t.Fatal(err)
			}
			h.rec.SetReserveForTest(func(*os.File, int64, int64) error { return errors.ErrUnsupported })
			recordTransportAdmissionResult(&log, opts, admission, status, "stream_end")
			v2 := mcpV2Receipts(t, h)
			v1 := decisionReceiptLogFor(t, h.dir)
			if len(v1) != 2 || len(v2) != 2 || log.Len() != 0 {
				t.Fatalf("v1=%d v2=%d log=%s", len(v1), len(v2), log.String())
			}
			for _, r := range v1 {
				if r.ActionRecord.ActionID != admission.ActionID || r.ActionRecord.DecisionPhase != "" {
					t.Fatal("transport result must stay on the same single-phase action")
				}
			}
		})
	}
}

type failingUpstream struct{ onWrite func() }

func (w failingUpstream) WriteMessage([]byte) error {
	w.onWrite()
	return io.ErrClosedPipe
}

// The initialized notification has no reply, but a failed send still owes a
// terminal record on the action that was admitted.
func TestForwardedNotificationReservesResult(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires physical allocation")
	}
	const frame = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	for _, tc := range []struct {
		name string
		send func(io.Writer, MCPProxyOpts, func())
	}{
		{"stdio", func(log io.Writer, opts MCPProxyOpts, full func()) {
			ForwardScannedInput(transport.NewStdioReader(strings.NewReader(frame+"\n")), failingUpstream{full}, log,
				config.ActionBlock, config.ActionBlock, make(chan BlockedRequest, 1), nil, NewRequestTracker(), opts)
		}},
		{"http", func(log io.Writer, opts MCPProxyOpts, full func()) {
			decision := scanHTTPInputDecision([]byte(frame), log, "s", "s", opts)
			full()
			warnTransportAdmission(log, opts, decision.admission, "upstream_error")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMCPDecisionReceiptHarness(t)
			opts := MCPProxyOpts{
				Scanner: testScannerForHTTP(t), PolicyHash: mcpTestPolicyHash, Transport: transportMCPStdio,
				ReceiptEmitter: h.v1, V2ReceiptEmitter: h.v2, RequireReceipts: true,
			}
			var log bytes.Buffer
			sent := false
			tc.send(&log, opts, func() {
				sent = true
				h.rec.SetReserveForTest(func(*os.File, int64, int64) error { return errors.ErrUnsupported })
			})
			v2 := mcpV2Receipts(t, h)
			v1 := decisionReceiptLogFor(t, h.dir)
			if !sent || len(v1) != 2 || len(v2) != 2 {
				t.Fatalf("sent=%t v1=%d v2=%d log=%s", sent, len(v1), len(v2), log.String())
			}
			opening, result := v1[0].ActionRecord, v1[1].ActionRecord
			if opening.Verdict != config.ActionForward || result.Verdict != config.ActionWarn || result.ActionID != opening.ActionID {
				t.Fatalf("opening=%s result=%s", opening.Verdict, result.Verdict)
			}
		})
	}
}
