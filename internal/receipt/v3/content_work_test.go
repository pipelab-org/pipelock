//go:build !race

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"runtime"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

func TestDecisionReceiptContentWorkBudget(t *testing.T) {
	// Allow roughly 10% more calls and 15% more allocations than the
	// more expensive profile. Lower the ceilings when cold scan work falls.
	const maxCalls, maxAllocs = 9_000, 4_350_000
	testrules.ReceiptWork(t, maxCalls, maxAllocs, prepareDecisionReceiptWork)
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
