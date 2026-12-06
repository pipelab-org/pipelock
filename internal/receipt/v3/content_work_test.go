//go:build !race

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"runtime"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/testrules/receiptwork"
)

func TestDecisionReceiptContentWorkBudget(t *testing.T) {
	// Per-profile ceilings roughly 10% above measured calls and 15% above the
	// higher Go 1.26/1.27 allocation count. Lower ceilings when cold scan work
	// falls.
	budget := receiptwork.ReceiptWorkBudget{
		Default:    receiptwork.ReceiptWorkLimit{MaxCalls: 9_000, MaxAllocs: 3_800_000},
		Healthcare: receiptwork.ReceiptWorkLimit{MaxCalls: 9_000, MaxAllocs: 3_900_000},
	}
	receiptwork.ReceiptWork(t, budget, prepareDecisionReceiptWork)
}

func prepareDecisionReceiptWork(t *testing.T, cfg *config.Config, detect receiptcontent.Detector) func() {
	t.Helper()
	// Keep the Config alive with its registered policy digest for the scan.
	detail := decisionContentFixtureWithPolicy(t, "sha256:"+cfg.CanonicalPolicyHash())
	return func() {
		if err := scanWriterRecord(t.Context(), detect, kindAction, detail); err != nil {
			t.Fatal(err)
		}
		runtime.KeepAlive(cfg)
	}
}
