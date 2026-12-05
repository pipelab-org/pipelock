// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receiptwork

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
)

func TestValidateReceiptWorkLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		limit   ReceiptWorkLimit
		wantErr bool
	}{
		{name: "positive", limit: ReceiptWorkLimit{MaxCalls: 10, MaxAllocs: 100}},
		{name: "zero calls", limit: ReceiptWorkLimit{MaxCalls: 0, MaxAllocs: 100}, wantErr: true},
		{name: "negative calls", limit: ReceiptWorkLimit{MaxCalls: -1, MaxAllocs: 100}, wantErr: true},
		{name: "zero allocs", limit: ReceiptWorkLimit{MaxCalls: 10, MaxAllocs: 0}, wantErr: true},
		{name: "negative allocs", limit: ReceiptWorkLimit{MaxCalls: 10, MaxAllocs: -5}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateReceiptWorkLimit(tc.limit)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateReceiptWorkLimit(%+v) err = %v, wantErr %v", tc.limit, err, tc.wantErr)
			}
		})
	}
}

func TestCheckReceiptWorkRepeatability(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		runs, warmup, measured     int
		wantErr                    bool
		wantSubstringInErrorReason string
	}{
		{name: "repeatable cold run", runs: 2, warmup: 42, measured: 42},
		{name: "too few runs", runs: 1, warmup: 42, measured: 0, wantErr: true, wantSubstringInErrorReason: "expected warmup and measured run"},
		{name: "zero calls", runs: 2, warmup: 0, measured: 0, wantErr: true, wantSubstringInErrorReason: "zero detector calls"},
		{name: "cross-run cache leak", runs: 2, warmup: 42, measured: 5, wantErr: true, wantSubstringInErrorReason: "not cold-repeatable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkReceiptWorkRepeatability(tc.runs, tc.warmup, tc.measured)
			if (err != nil) != tc.wantErr {
				t.Fatalf("checkReceiptWorkRepeatability(%d, %d, %d) err = %v, wantErr %v", tc.runs, tc.warmup, tc.measured, err, tc.wantErr)
			}
			if tc.wantSubstringInErrorReason != "" && (err == nil || !strings.Contains(err.Error(), tc.wantSubstringInErrorReason)) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantSubstringInErrorReason)
			}
		})
	}
}

func TestEvaluateReceiptWorkBudget(t *testing.T) {
	limit := ReceiptWorkLimit{MaxCalls: 100, MaxAllocs: 1000}
	for _, tc := range []struct {
		name      string
		calls     int
		allocs    float64
		wantEmpty bool
		wantParts []string
	}{
		{name: "within budget", calls: 100, allocs: 1000, wantEmpty: true},
		{
			name:   "calls exceeded",
			calls:  101,
			allocs: 900,
			wantParts: []string{
				"TestSample/default",
				"detector calls 101 > limit 100",
				"go test -v -count=1 -run '^TestSample$' ./internal/receipt`",
				"receipt/content_work_test.go:29",
			},
		},
		{
			name:   "allocs exceeded",
			calls:  90,
			allocs: 1001,
			wantParts: []string{
				"allocations 1001 > limit 1000",
				"scripts/receipt-load",
				"receipt/content_work_test.go:29",
			},
		},
		{
			name:   "both exceeded",
			calls:  150,
			allocs: 2000,
			wantParts: []string{
				"detector calls 150 > limit 100; allocations 2000 > limit 1000",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateReceiptWorkBudget("TestSample/default", "receipt/content_work_test.go:29", "./internal/receipt", tc.calls, tc.allocs, limit)
			if tc.wantEmpty {
				if got != "" {
					t.Fatalf("got unexpected failure message: %s", got)
				}
				return
			}
			for _, part := range tc.wantParts {
				if !strings.Contains(got, part) {
					t.Errorf("failure message %q missing %q", got, part)
				}
			}
		})
	}
}

func TestReceiptWorkSmoke(t *testing.T) {
	budget := ReceiptWorkBudget{
		Default:    ReceiptWorkLimit{MaxCalls: 2, MaxAllocs: 50_000},
		Healthcare: ReceiptWorkLimit{MaxCalls: 2, MaxAllocs: 50_000},
	}
	ReceiptWork(t, budget, func(profileT *testing.T, _ *config.Config, detect receiptcontent.Detector) func() {
		return func() {
			res := detect(profileT.Context(), "benign synthetic text")
			if !res.Clean {
				profileT.Fatalf("unexpected match: %+v", res)
			}
		}
	})
}

func TestReceiptWorkPackage(t *testing.T) {
	for _, tc := range []struct {
		dir  string
		want string
	}{
		{dir: "/home/runner/work/pipelock/pipelock/internal/receipt", want: "./internal/receipt"},
		{dir: "/src/pipelock/internal/receipt/v3", want: "./internal/receipt/v3"},
		{dir: "/src/elsewhere/pkg", want: "./..."},
	} {
		t.Run(tc.want, func(t *testing.T) {
			if got := receiptWorkPackage(tc.dir); got != tc.want {
				t.Fatalf("receiptWorkPackage(%q) = %q, want %q", tc.dir, got, tc.want)
			}
		})
	}
}
