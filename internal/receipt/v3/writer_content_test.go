// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

func decisionContentFixture(t testing.TB) []byte {
	t.Helper()
	return decisionContentFixtureWithPolicy(t, Digest(nil))
}

func decisionContentFixtureWithPolicy(t testing.TB, policyHash string) []byte {
	t.Helper()
	action := Action{
		ActionID: receipt.NewActionID(), Phase: phaseDecision, Verdict: config.ActionBlock,
		Actor: "pipelock", Principal: "workspace-reader", ActionType: string(receipt.ActionRead),
		Caller: Caller{
			Authn: "mcp_door_verified", ClientID: "test-reader",
			Issuer: "https://identity.example", Resource: "https://tools.example",
			Subject: "workspace-reader",
		},
		Data:           Data{SideEffectClass: string(receipt.SideEffectNone), Reversibility: string(receipt.ReversibilityUnknown)},
		EffectBoundary: "upstream_send", EffectRelation: relationNotAttempted,
		Layer: "mcp_tool_policy", Pattern: "deny_sample_reader", Severity: config.SeverityHigh,
		Method: "tools/call", RequestID: "1", Target: "read_sample",
		Session:   &Session{ID: "sample-workspace", TaskLabel: "read-sample"},
		Transport: "mcp_http_listener", Policy: CapturePolicy(policyHash).ActionPolicy(),
	}
	detail, err := encodeWriterJSON(action)
	if err != nil {
		t.Fatal(err)
	}
	return detail
}

func TestDecisionContentScanPreservesCancellation(t *testing.T) {
	detail := decisionContentFixture(t)
	for _, tc := range []struct {
		name string
		load func(testing.TB, *config.Config)
	}{
		{name: "default"},
		{name: "healthcare-phi-pii", load: testrules.MergeHealthcare},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			if tc.load != nil {
				tc.load(t, cfg)
			}
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			t.Run("canceled", func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if err := scanWriterRecord(ctx, sc.ScanTextForReceiptDLP, kindAction, detail); !errors.Is(err, scanner.ErrTextDLPIncomplete) {
					t.Fatalf("scan error = %v, want %v", err, scanner.ErrTextDLPIncomplete)
				}
			})
			t.Run("expired", func(t *testing.T) {
				ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				defer cancel()
				if err := scanWriterRecord(ctx, sc.ScanTextForReceiptDLP, kindAction, detail); !errors.Is(err, scanner.ErrTextDLPIncomplete) {
					t.Fatalf("scan error = %v, want %v", err, scanner.ErrTextDLPIncomplete)
				}
			})
		})
	}
}
