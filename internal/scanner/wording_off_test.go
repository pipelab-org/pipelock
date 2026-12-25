// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// wordingOffScanner has wording detection turned off.
func wordingOffScanner(t *testing.T) *Scanner {
	t.Helper()
	off := false
	cfg := testConfig()
	cfg.PromptInjectionDetection = &config.PromptInjectionDetection{Enabled: &off}
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	return s
}

func TestRecoveryAssessmentDoesNotNeedWordingRules(t *testing.T) {
	s := wordingOffScanner(t)
	ctx, canceled := context.Background(), func() context.Context {
		c, cancel := context.WithCancel(context.Background())
		cancel()
		return c
	}()
	tests := []struct {
		name   string
		result ResponseScanResult
		want   bool
	}{
		{"text", s.ScanResponse(ctx, "an ordinary sentence"), true},
		{"body", s.ScanResponseBodyWithSuppress(ctx, []byte("an ordinary sentence"), "", nil), true},
		{"blank text", s.ScanResponse(ctx, " \n\u200b"), true},
		{"blank body", s.ScanResponseBodyWithSuppress(ctx, nil, "", nil), true},
		{"canceled", s.ScanResponse(canceled, "an ordinary sentence"), false},
		{"hidden marks", s.ScanResponse(ctx, strings.Repeat("a\u0301\u0302\u0303\u0304\u0305\u0306", 40)), false},
		{"no scan", ResponseScanResult{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.result.RecoveryAssessment()
			if got.InspectionCompleted() != tt.want {
				t.Errorf("InspectionCompleted() = %v for %+v, want %v", !tt.want, got, tt.want)
			}
			if got.IsBenign() {
				t.Error("text no wording rule read was reported benign")
			}
		})
	}
}

func TestInspectionCompletedMerge(t *testing.T) {
	status := func(s AssessmentStatus) InjectionAssessment {
		return InjectionAssessment{Checker: InjectionCheckerBasic, Status: s}
	}
	for _, good := range []AssessmentStatus{AssessmentOff, AssessmentPartial, AssessmentBenign} {
		if !status(good).InspectionCompleted() {
			t.Errorf("%s: want completed", good)
		}
		for _, bad := range []AssessmentStatus{AssessmentNotAssessed, AssessmentIncomplete, AssessmentFinding, "", "future"} {
			if status(good).Merge(status(bad)).InspectionCompleted() || status(bad).Merge(status(good)).InspectionCompleted() {
				t.Errorf("%s merged with %s counts as completed", good, bad)
			}
		}
	}
	if (InjectionAssessment{Status: AssessmentOff}).InspectionCompleted() || (InjectionAssessment{Checker: InjectionCheckerBasic, Status: "future"}).InspectionCompleted() {
		t.Error("an unknown assessment counts as completed")
	}
}
