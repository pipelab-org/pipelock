// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package testrules

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// ReceiptWork runs the same cold scan with the default and healthcare rules.
func ReceiptWork(t *testing.T, maxCalls, maxAllocs int, prepare func(*testing.T, *config.Config, receiptcontent.Detector) func()) {
	t.Helper()
	const fixtureValue = "receipt-budget-known-value.fixture.example"
	secrets := filepath.Join(t.TempDir(), "receipt-test-values")
	if err := os.WriteFile(secrets, []byte(fixtureValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, rules := range []struct {
		name  string
		merge func(testing.TB, *config.Config)
	}{
		{name: "default"},
		{name: "healthcare-phi-pii", merge: MergeHealthcare},
	} {
		t.Run(rules.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.DLP.ScanEnv = false
			cfg.DLP.SecretsFile = secrets
			if rules.merge != nil {
				rules.merge(t, cfg)
			}
			sc, err := scanner.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(sc.Close)
			if result := sc.ScanTextForReceiptDLP(t.Context(), fixtureValue); result.Clean || len(result.Matches) == 0 {
				t.Fatal("receipt work fixture secrets_file did not load")
			}

			var calls int
			detect := func(ctx context.Context, text string) scanner.TextDLPResult {
				calls++
				return sc.ScanTextForReceiptDLP(ctx, text)
			}
			run := prepare(t, cfg, detect)
			var peakCalls int
			allocs := testing.AllocsPerRun(1, func() {
				calls = 0
				run()
				if calls == 0 {
					t.Fatal("receipt work fixture never reached the detector")
				}
				peakCalls = max(peakCalls, calls)
			})
			t.Logf("detector calls %d (limit %d), allocations %.0f (limit %d)", peakCalls, maxCalls, allocs, maxAllocs)
			if peakCalls > maxCalls || allocs > float64(maxAllocs) {
				t.Error("receipt scan exceeds its work budget. Measure base and head with this fixture and explain any intentional coverage cost before changing the budget.")
			}
		})
	}
}
