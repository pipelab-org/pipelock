// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

// Package receiptwork holds receipt content scan work budget helpers. It is a
// separate package from testrules because it imports receiptcontent, whose
// own tests import testrules.
package receiptwork

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

// ReceiptWorkLimit bounds one rule profile's synchronous detector calls and
// Go heap allocations during a cold receipt content scan.
type ReceiptWorkLimit struct {
	MaxCalls  int
	MaxAllocs int
}

// ReceiptWorkBudget bounds the default and healthcare-phi-pii rule profiles.
type ReceiptWorkBudget struct {
	Default    ReceiptWorkLimit
	Healthcare ReceiptWorkLimit
}

// ReceiptWork runs the same cold scan with the default and healthcare rules.
func ReceiptWork(t *testing.T, budget ReceiptWorkBudget, prepare func(*testing.T, *config.Config, receiptcontent.Detector) func()) {
	t.Helper()
	if prepare == nil {
		t.Fatal("receipt work fixture requires a prepare callback")
	}
	caller, pkg := receiptWorkCaller()
	const fixtureValue = "receipt-budget-known-value.fixture.example"
	secrets := filepath.Join(t.TempDir(), "receipt-test-values")
	if err := os.WriteFile(secrets, []byte(fixtureValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []struct {
		name  string
		limit ReceiptWorkLimit
		merge func(testing.TB, *config.Config)
	}{
		{name: "default", limit: budget.Default},
		{name: "healthcare-phi-pii", limit: budget.Healthcare, merge: testrules.MergeHealthcare},
	} {
		t.Run(profile.name, func(t *testing.T) {
			if err := validateReceiptWorkLimit(profile.limit); err != nil {
				t.Fatal(err)
			}
			cfg := config.Defaults()
			cfg.DLP.ScanEnv = false
			cfg.DLP.SecretsFile = secrets
			if profile.merge != nil {
				profile.merge(t, cfg)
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
			if run == nil {
				t.Fatal("receipt work prepare returned nil run function")
			}
			var runs, warmupCalls, measuredCalls int
			allocs := testing.AllocsPerRun(1, func() {
				calls = 0
				run()
				if calls == 0 {
					t.Fatal("receipt work fixture never reached the detector")
				}
				runs++
				if runs == 1 {
					warmupCalls = calls
				} else {
					measuredCalls = calls
				}
			})
			if err := checkReceiptWorkRepeatability(runs, warmupCalls, measuredCalls); err != nil {
				t.Fatal(err)
			}
			t.Logf("detector calls %d (limit %d), allocations %.0f (limit %d)", measuredCalls, profile.limit.MaxCalls, allocs, profile.limit.MaxAllocs)
			if msg := evaluateReceiptWorkBudget(t.Name(), caller, pkg, measuredCalls, allocs, profile.limit); msg != "" {
				t.Error(msg)
			}
		})
	}
}

// receiptWorkCaller returns the calling test's file:line and the package path
// to pass to go test from the repository root.
func receiptWorkCaller() (location, pkg string) {
	_, file, line, ok := runtime.Caller(2)
	if !ok {
		return "calling test", "./..."
	}
	dir := filepath.ToSlash(filepath.Dir(file))
	return fmt.Sprintf("%s/%s:%d", filepath.Base(dir), filepath.Base(file), line), receiptWorkPackage(dir)
}

// receiptWorkPackage turns a source directory into a repository-relative
// package path. A directory outside internal/ falls back to every package.
func receiptWorkPackage(dir string) string {
	if i := strings.LastIndex(dir, "/internal/"); i >= 0 {
		return "." + dir[i:]
	}
	return "./..."
}

func validateReceiptWorkLimit(limit ReceiptWorkLimit) error {
	if limit.MaxCalls <= 0 || limit.MaxAllocs <= 0 {
		return fmt.Errorf("receipt work budget limits must be positive (got calls=%d, allocs=%d)", limit.MaxCalls, limit.MaxAllocs)
	}
	return nil
}

func checkReceiptWorkRepeatability(runs, warmupCalls, measuredCalls int) error {
	if runs < 2 {
		return fmt.Errorf("receipt work fixture ran %d time(s); expected warmup and measured run", runs)
	}
	if warmupCalls <= 0 || measuredCalls <= 0 {
		return errors.New("receipt work fixture recorded zero detector calls")
	}
	if warmupCalls != measuredCalls {
		return fmt.Errorf(
			"receipt work fixture is not cold-repeatable (warmup=%d calls, measured=%d calls); cross-run state would understate allocations",
			warmupCalls, measuredCalls,
		)
	}
	return nil
}

func evaluateReceiptWorkBudget(testName, caller, pkg string, calls int, allocs float64, limit ReceiptWorkLimit) string {
	var exceeded []string
	if calls > limit.MaxCalls {
		exceeded = append(exceeded, fmt.Sprintf("detector calls %d > limit %d", calls, limit.MaxCalls))
	}
	if allocs > float64(limit.MaxAllocs) {
		exceeded = append(exceeded, fmt.Sprintf("allocations %.0f > limit %d", allocs, limit.MaxAllocs))
	}
	if len(exceeded) == 0 {
		return ""
	}
	rootTest, _, _ := strings.Cut(testName, "/")
	return fmt.Sprintf(
		"%s exceeded receipt work budget (%s). Reproduce with `go test -v -count=1 -run '^%s$' %s` from the repository root on base and head across both rule profiles and supported Go toolchains (and check scripts/receipt-load for end-to-end CPU), then explain any intentional coverage cost in the PR before raising the limit at %s.",
		testName, strings.Join(exceeded, "; "), rootTest, pkg, caller,
	)
}
