// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

func cleanBenchConfig(tb testing.TB, load func(testing.TB, *config.Config)) *config.Config {
	tb.Helper()
	cfg := config.Defaults()
	// Mirror receipt-load's scrubbed child environment (no host env secrets).
	cfg.DLP.ScanEnv = false
	if load != nil {
		load(tb, cfg)
	}
	return cfg
}

func TestWriterRejectsDetectorAndUnrelatedCleanCache(t *testing.T) {
	cache, err := receiptcontent.NewCachedDetector(func(context.Context, string) scanner.TextDLPResult {
		return scanner.TextDLPResult{Clean: true}
	}, receiptcontent.DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}
	opts := writerTestOptions(t.TempDir())
	opts.Coverage.ContentScan = true
	opts.Detector = func(context.Context, string) scanner.TextDLPResult {
		return scanner.TextDLPResult{Clean: false}
	}
	opts.CleanCache = cache
	w, err := openStreamWriter(t.Context(), opts, localWriterStorage())
	if err == nil {
		_ = w.Close(context.Background(), nil)
		t.Fatal("accepted conflicting detector and cache")
	}
}

func TestColdHealthcareDenialReceiptDeadline(t *testing.T) {
	cfg := cleanBenchConfig(t, testrules.MergeHealthcare)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	cache, err := receiptcontent.NewCachedDetector(sc.ScanTextForReceiptDLP, receiptcontent.DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}
	opts := writerTestOptions(t.TempDir())
	opts.Coverage.ContentScan = true
	opts.CleanCache = cache
	w := requireWriter(t, opts, localWriterStorage())
	var action Action
	if err := json.Unmarshal(decisionContentFixture(t), &action); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	err = w.WriteAction(ctx, action, CapturePolicy(opts.PolicyHash))
	t.Logf("cold denial receipt: %v, error: %v", time.Since(start), err)
	if err != nil && (!raceEnabled || !errors.Is(err, scanner.ErrTextDLPIncomplete)) {
		t.Fatal(err)
	}
}

func TestReceipt100kWorkloadShape(t *testing.T) {
	// Mirror scripts/receipt-load (--destinations per-request, forward proxy, 19/20 allow, 1/20 block).
	// Measure v3 Action projection atom counts & steady-state misses for both allow and block.
	sc := scanner.MustNew(cleanBenchConfig(t, nil))
	t.Cleanup(sc.Close)

	for _, tc := range []struct {
		name   string
		action func(i int) Action
	}{
		{
			name: "forward-allow-per-request-dest",
			action: func(i int) Action {
				return Action{
					ActionID: receipt.NewActionID(), Phase: phaseIntent, Verdict: config.ActionAllow,
					Actor: "anonymous", ActionType: string(receipt.ActionRead),
					Data:           Data{SideEffectClass: string(receipt.SideEffectExternalRead), Reversibility: string(receipt.ReversibilityFull)},
					EffectBoundary: "upstream_send", EffectRelation: relationBefore,
					Method: "GET", RequestID: receiptcontent.NewRequestID(),
					Target:    fmt.Sprintf("http://r%06d.load.example:%d", i/318, 40000+i%318),
					Transport: "forward", Policy: CapturePolicy(Digest(nil)).ActionPolicy(),
				}
			},
		},
		{
			name: "forward-block-per-request-dest",
			action: func(i int) Action {
				return Action{
					ActionID: receipt.NewActionID(), Phase: phaseDecision, Verdict: config.ActionBlock,
					Actor: "anonymous", ActionType: string(receipt.ActionRead),
					Data:           Data{SideEffectClass: string(receipt.SideEffectExternalRead), Reversibility: string(receipt.ReversibilityFull)},
					EffectBoundary: "upstream_send", EffectRelation: relationNotAttempted,
					Layer: "dlp", Pattern: "GitHub Token", Severity: config.SeverityCritical,
					Method: "GET", RequestID: receiptcontent.NewRequestID(),
					Target:    fmt.Sprintf("http://r%06d.load.example:%d", i/318, 40000+i%318),
					Transport: "forward", Policy: CapturePolicy(Digest(nil)).ActionPolicy(),
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var missCalls, missHasTarget int
			var curTarget string
			cached, err := receiptcontent.NewCachedDetector(func(ctx context.Context, text string) scanner.TextDLPResult {
				missCalls++
				if curTarget != "" && strings.Contains(text, curTarget) {
					missHasTarget++
				}
				return sc.ScanTextForReceiptDLP(ctx, text)
			}, receiptcontent.DefaultCleanCacheEntries)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 5 {
				a := tc.action(i)
				curTarget = a.Target
				detail, err := encodeWriterJSON(a)
				if err != nil {
					t.Fatal(err)
				}
				proj, err := actionProjection.Project(detail)
				if err != nil {
					t.Fatal(err)
				}
				missCalls, missHasTarget = 0, 0
				t0 := time.Now()
				ctx, release := scanner.WithSharedDecodes(t.Context())
				rep, err := cached.Scan(ctx, proj)
				release()
				dur := time.Since(t0)
				if err != nil || !rep.Clean() {
					t.Fatalf("iter %d: rep=%+v err=%v", i, rep, err)
				}
				if i == 0 || i == 4 {
					t.Logf("iter %d: atoms=%d missCalls=%d (hasTarget=%d) dur=%v",
						i, len(proj.Atoms()), missCalls, missHasTarget, dur)
				}
			}
		})
	}
}

// The DR-482 decision differential is split into one top-level test per rule
// set and per check so each stays well inside the race-build per-test ceiling.
func TestDR482DecisionDifferentialDefault(t *testing.T) {
	runDR482DecisionDifferential(t, nil)
}

func TestDR482DecisionDifferentialHealthcare(t *testing.T) {
	runDR482DecisionDifferential(t, testrules.MergeHealthcare)
}

func TestDR482DecisionMidScanCancelDefault(t *testing.T) {
	runDR482DecisionMidScanCancel(t, "default", nil)
}

func TestDR482DecisionMidScanCancelHealthcare(t *testing.T) {
	runDR482DecisionMidScanCancel(t, "healthcare-phi-pii", testrules.MergeHealthcare)
}

func dr482DecisionSetup(t *testing.T, load func(testing.TB, *config.Config)) (Action, *scanner.Scanner) {
	t.Helper()
	var baseAction Action
	if err := json.Unmarshal(decisionContentFixture(t), &baseAction); err != nil {
		t.Fatal(err)
	}
	cfg := cleanBenchConfig(t, load)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	return baseAction, sc
}

func runDR482DecisionDifferential(t *testing.T, load func(testing.TB, *config.Config)) {
	baseAction, sc := dr482DecisionSetup(t, load)
	phone := "(212) 867-5309"
	b64Phone := base64.StdEncoding.EncodeToString([]byte(" " + phone + " "))
	dea := "AB1234567"
	ghp := "ghp_" + strings.Repeat("c", 36)

	cached, err := receiptcontent.NewCachedDetector(sc.ScanTextForReceiptDLP, receiptcontent.DefaultCleanCacheEntries)
	if err != nil {
		t.Fatal(err)
	}

	actions := []struct {
		name   string
		mutate func(a *Action)
	}{
		{name: "clean-warm-1", mutate: func(a *Action) { a.RequestID = "1001" }},
		{name: "clean-warm-2", mutate: func(a *Action) { a.RequestID = "1002" }},
		{name: "split-ghp-reqid", mutate: func(a *Action) {
			a.RequestID = ghp[:12]
			a.Target = ghp[12:26]
			a.Pattern = ghp[26:]
		}},
		{name: "split-b64-phone-reqid", mutate: func(a *Action) {
			a.RequestID = b64Phone[:len(b64Phone)/2]
			a.Target = b64Phone[len(b64Phone)/2:]
		}},
		{name: "split-dea-reqid", mutate: func(a *Action) {
			a.RequestID = " " + dea[:4]
			a.Target = dea[4:] + " "
		}},
		{name: "clean-after-dirty", mutate: func(a *Action) { a.RequestID = "1003" }},
	}

	for _, ac := range actions {
		t.Run(ac.name, func(t *testing.T) {
			a := baseAction
			a.ActionID = receipt.NewActionID()
			ac.mutate(&a)
			detail, err := encodeWriterJSON(a)
			if err != nil {
				t.Fatal(err)
			}
			proj, err := actionProjection.Project(detail)
			if err != nil {
				t.Fatal(err)
			}
			wantRep, wantErr := receiptcontent.Scan(t.Context(), sc.ScanTextForReceiptDLP, proj)

			ctx, release := scanner.WithSharedDecodes(t.Context())
			gotRep, gotErr := cached.Scan(ctx, proj)
			release()

			if (gotErr != nil) != (wantErr != nil) {
				t.Fatalf("err mismatch: got %v, want %v", gotErr, wantErr)
			}
			if !reflect.DeepEqual(gotRep, wantRep) {
				t.Fatalf("report mismatch:\ngot  = %+v\nwant = %+v", gotRep, wantRep)
			}
		})
	}
}

func runDR482DecisionMidScanCancel(t *testing.T, name string, load func(testing.TB, *config.Config)) {
	baseAction, sc := dr482DecisionSetup(t, load)

	// Warm end-to-end WriteAction + mid-scan cancellation check.
	t.Run("mid-scan-cancel-stays-incomplete", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var armed bool
		var calls int
		localCached, err := receiptcontent.NewCachedDetector(func(c context.Context, text string) scanner.TextDLPResult {
			if armed {
				calls++
				if calls == 25 {
					cancel()
				}
			}
			return sc.ScanTextForReceiptDLP(c, text)
		}, receiptcontent.DefaultCleanCacheEntries)
		if err != nil {
			t.Fatal(err)
		}
		opts := writerTestOptions(t.TempDir())
		opts.Coverage.ContentScan = true
		opts.CleanCache = localCached
		writer, err := openStreamWriter(t.Context(), opts, localWriterStorage())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = writer.Close(context.Background(), nil) })
		policy := CapturePolicy(opts.PolicyHash)

		// Warm one clean receipt first.
		w := baseAction
		w.ActionID = receipt.NewActionID()
		w.RequestID = "warm-c0"
		t0 := time.Now()
		if err := writer.WriteAction(t.Context(), w, policy); err != nil {
			t.Fatalf("warm WriteAction failed: %v", err)
		}
		// Measure one warm clean receipt too (reports race-mode steady latency).
		w2 := baseAction
		w2.ActionID = receipt.NewActionID()
		w2.RequestID = "warm-c1"
		t1 := time.Now()
		if err := writer.WriteAction(t.Context(), w2, policy); err != nil {
			t.Fatalf("second warm WriteAction failed: %v", err)
		}
		t.Logf("[%s] cold WriteAction=%v, warm WriteAction=%v", name, t1.Sub(t0), time.Since(t1))

		// Arm mid-scan cancellation on the 25th miss.
		calls = 0
		armed = true
		w3 := baseAction
		w3.ActionID = receipt.NewActionID()
		w3.RequestID = "cancel-c2"
		err = writer.WriteAction(ctx, w3, policy)
		if !errors.Is(err, scanner.ErrTextDLPIncomplete) {
			t.Fatalf("canceled WriteAction err = %v, want ErrTextDLPIncomplete", err)
		}
	})
}

func BenchmarkWarmSteadyStateContentScan(b *testing.B) {
	for _, tc := range []struct {
		name string
		load func(testing.TB, *config.Config)
	}{
		{name: "default"},
		{name: "healthcare-phi-pii", load: testrules.MergeHealthcare},
	} {
		b.Run(tc.name, func(b *testing.B) {
			cfg := cleanBenchConfig(b, tc.load)
			sc := scanner.MustNew(cfg)
			b.Cleanup(sc.Close)

			var missCalls int
			var missTime time.Duration
			cached, err := receiptcontent.NewCachedDetector(func(ctx context.Context, text string) scanner.TextDLPResult {
				missCalls++
				t0 := time.Now()
				res := sc.ScanTextForReceiptDLP(ctx, text)
				missTime += time.Since(t0)
				return res
			}, receiptcontent.DefaultCleanCacheEntries)
			if err != nil {
				b.Fatal(err)
			}

			var action Action
			if err := json.Unmarshal(decisionContentFixture(b), &action); err != nil {
				b.Fatal(err)
			}

			for w := range 3 {
				action.ActionID = receipt.NewActionID()
				action.RequestID = "warm-" + strconv.Itoa(w+1)
				detail, err := encodeWriterJSON(action)
				if err != nil {
					b.Fatal(err)
				}
				proj, err := actionProjection.Project(detail)
				if err != nil {
					b.Fatal(err)
				}
				ctx, release := scanner.WithSharedDecodes(b.Context())
				rep, err := cached.Scan(ctx, proj)
				release()
				if err != nil || !rep.Clean() {
					b.Fatalf("warmup: %+v %v", rep, err)
				}
			}

			missCalls = 0
			missTime = 0
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				action.ActionID = receipt.NewActionID()
				action.RequestID = strconv.Itoa(i + 1000)
				detail, err := encodeWriterJSON(action)
				if err != nil {
					b.Fatal(err)
				}
				proj, err := actionProjection.Project(detail)
				if err != nil {
					b.Fatal(err)
				}
				ctx, release := scanner.WithSharedDecodes(b.Context())
				rep, err := cached.Scan(ctx, proj)
				release()
				if err != nil || !rep.Clean() {
					b.Fatalf("steady: %+v %v", rep, err)
				}
			}
			b.ReportMetric(float64(missCalls)/float64(b.N), "miss-calls/op")
			b.ReportMetric(float64(missTime.Nanoseconds())/float64(b.N), "miss-detector-ns/op")
		})
	}
}

func BenchmarkWarmSteadyStateEndToEnd(b *testing.B) {
	for _, tc := range []struct {
		name string
		load func(testing.TB, *config.Config)
	}{
		{name: "default"},
		{name: "healthcare-phi-pii", load: testrules.MergeHealthcare},
	} {
		b.Run(tc.name, func(b *testing.B) {
			cfg := cleanBenchConfig(b, tc.load)
			sc := scanner.MustNew(cfg)
			b.Cleanup(sc.Close)

			var missCalls int
			var missTime time.Duration
			cached, err := receiptcontent.NewCachedDetector(func(ctx context.Context, text string) scanner.TextDLPResult {
				missCalls++
				t0 := time.Now()
				res := sc.ScanTextForReceiptDLP(ctx, text)
				missTime += time.Since(t0)
				return res
			}, receiptcontent.DefaultCleanCacheEntries)
			if err != nil {
				b.Fatal(err)
			}

			opts := writerTestOptions(b.TempDir())
			opts.Coverage.ContentScan = true
			opts.Detector = nil
			opts.CleanCache = cached
			writer, err := openStreamWriter(b.Context(), opts, localWriterStorage())
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				if err := writer.Close(context.Background(), nil); err != nil {
					b.Error(err)
				}
			})

			var action Action
			if err := json.Unmarshal(decisionContentFixture(b), &action); err != nil {
				b.Fatal(err)
			}
			policy := CapturePolicy(opts.PolicyHash)

			for w := range 3 {
				action.ActionID = receipt.NewActionID()
				action.RequestID = "warm-" + strconv.Itoa(w+1)
				if err := writer.WriteAction(b.Context(), action, policy); err != nil {
					b.Fatal(err)
				}
			}

			missCalls = 0
			missTime = 0
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				action.ActionID = receipt.NewActionID()
				action.RequestID = strconv.Itoa(i + 1000)
				if err := writer.WriteAction(b.Context(), action, policy); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(missCalls)/float64(b.N), "miss-calls/op")
			b.ReportMetric(float64(missTime.Nanoseconds())/float64(b.N), "miss-detector-ns/op")
		})
	}
}
