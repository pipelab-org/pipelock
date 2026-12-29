// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidenceview

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
)

func TestExplainReceipt_RequestIDAndSafeLookupCommand(t *testing.T) {
	reqID := receiptcontent.NewRequestID()
	fixedTime := time.Date(2026, 7, 8, 12, 30, 0, 0, time.UTC)

	tests := []struct {
		name           string
		ar             receipt.ActionRecord
		wantRequestID  string
		wantExplainCmd string
	}{
		{
			name: "decision with valid request_id prefers request_id",
			ar: receipt.ActionRecord{
				Version:   1,
				ActionID:  "act_019d1234",
				RequestID: reqID,
				Verdict:   "block",
				Timestamp: fixedTime,
			},
			wantRequestID:  reqID,
			wantExplainCmd: "pipelock explain event " + reqID,
		},
		{
			name: "decision without request_id falls back to safe action_id",
			ar: receipt.ActionRecord{
				Version:   1,
				ActionID:  "act_019d1234-5678",
				Verdict:   "block",
				Timestamp: fixedTime,
			},
			wantRequestID:  "",
			wantExplainCmd: "pipelock explain event act_019d1234-5678",
		},
		{
			name: "decision with shell-metacharacter action_id omits lookup command",
			ar: receipt.ActionRecord{
				Version:   1,
				ActionID:  "act-1; rm -rf /",
				RequestID: "not-a-valid-req-id; whoami",
				Verdict:   "block",
				Timestamp: fixedTime,
			},
			wantRequestID:  "not-a-valid-req-id; whoami",
			wantExplainCmd: "",
		},
		{
			name: "decision with flag-shaped action_id omits lookup command",
			ar: receipt.ActionRecord{
				Version:   1,
				ActionID:  "--config=/etc/passwd",
				Verdict:   "block",
				Timestamp: fixedTime,
			},
			wantRequestID:  "",
			wantExplainCmd: "",
		},
		{
			name: "lifecycle receipt omits request_id and lookup command",
			ar: receipt.ActionRecord{
				Version:   1,
				ActionID:  "act_open",
				RequestID: reqID,
				Verdict:   "allow",
				Timestamp: fixedTime,
				SessionControl: &receipt.SessionControl{
					Kind: receipt.SessionControlOpen,
				},
			},
			wantRequestID:  "",
			wantExplainCmd: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exp := ExplainReceipt(receipt.Receipt{Version: 1, ActionRecord: tt.ar})
			if exp.RequestID != tt.wantRequestID {
				t.Errorf("RequestID = %q, want %q", exp.RequestID, tt.wantRequestID)
			}
			if exp.ExplainCommand != tt.wantExplainCmd {
				t.Errorf("ExplainCommand = %q, want %q", exp.ExplainCommand, tt.wantExplainCmd)
			}
		})
	}
}

func TestRenderSingleAgentHTML_RendersRequestIDLookupAndTimes(t *testing.T) {
	reqID := receiptcontent.NewRequestID()
	fixedTime := time.Date(2026, 7, 8, 12, 30, 45, 0, time.UTC)

	_, priv := generateTestKey(t)
	ar := receipt.ActionRecord{
		Version:         1,
		ActionID:        "act_019d9999",
		RequestID:       reqID,
		ActionType:      receipt.ActionRead,
		Timestamp:       fixedTime,
		Target:          "https://api.vendor.example/blocked",
		Verdict:         "block",
		Transport:       "forward",
		Method:          "POST",
		Layer:           "core_dlp",
		Pattern:         "aws-key",
		PolicyHash:      "test-policy",
		SideEffectClass: receipt.SideEffectNone,
		Reversibility:   receipt.ReversibilityFull,
		ChainSeq:        0,
		ChainPrevHash:   receipt.GenesisHash,
	}
	r, err := receipt.Sign(ar, priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	ev := SessionEvidenceOf("sess-lookup", []receipt.Receipt{r}, nil, false, 5000, 500)
	var buf bytes.Buffer
	if err := RenderSingleAgentHTML(&buf, ev, ev.TimelineExplanations(), RenderOptions{GeneratedAt: fixedTime}); err != nil {
		t.Fatalf("RenderSingleAgentHTML: %v", err)
	}
	html := buf.String()
	for _, want := range []string{
		"12:30:45 UTC",
		`<span class="label">Request ID:</span> <code>` + reqID + `</code>`,
		`<span class="label">Lookup:</span> <code>pipelock explain event ` + reqID + `</code>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
}
