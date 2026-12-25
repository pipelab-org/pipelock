// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"image"
	"image/png"
	"strings"
	"testing"
	"unicode/utf16"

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

func pngBody(t *testing.T) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := png.Encode(&out, image.NewGray(image.Rect(0, 0, 8, 8))); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func utf16Body(text string) []byte {
	body := []byte{0xff, 0xfe}
	for _, unit := range utf16.Encode([]rune(text)) {
		body = binary.LittleEndian.AppendUint16(body, unit)
	}
	return body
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
		{"blank text", s.ScanResponse(ctx, " \n\u200b"), false},
		{"blank body", s.ScanResponseBodyWithSuppress(ctx, nil, "", nil), false},
		{"wide text body", s.ScanResponseBodyWithSuppress(ctx, utf16Body("an ordinary sentence"), "", nil), true},
		{"image without text", s.ScanResponseBodyWithSuppress(ctx, pngBody(t), "", nil), false},
		{"opaque bytes", s.ScanResponseBodyWithSuppress(ctx, []byte("\x00\x01\xff\xfe\x80\x00\x9c\x01\x00\x02\xc3\x28"), "", nil), false},
		{"inline image only", s.ScanResponse(ctx, "data:image/png;base64,"+base64.StdEncoding.EncodeToString(pngBody(t))), false},
		{"blank wide body", s.ScanResponseBodyWithSuppress(ctx, utf16Body(strings.Repeat(" \n", 40)), "", nil), false},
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

// A remembered clean field must answer the same as the first scan of it.
func TestRememberedBlankFieldStaysUnassessed(t *testing.T) {
	s := wordingOffScanner(t)
	ctx := WithCleanScanScope(context.Background(), "agent")
	for call := range 2 {
		if s.ScanRequestFieldForInjection(ctx, " \n\u200b").RecoveryAssessment().InspectionCompleted() {
			t.Errorf("call %d: a blank field counts as inspected", call)
		}
	}
}

// Blank hidden markup is skipped with or without wording rules, so it can't
// cost a page its clean-request recovery.
func TestBlankViewAddsNoCoverageWithoutWordingRules(t *testing.T) {
	for _, s := range []*Scanner{wordingOffScanner(t), MustNew(testConfig())} {
		t.Cleanup(s.Close)
		for _, view := range []string{" ", " \n\u200b"} {
			if !BlankViewAddsNoCoverage(view, s.ScanResponse(context.Background(), view)) {
				t.Errorf("mode %s: blank view %q counts as missing coverage", s.PromptInjectionMode(), view)
			}
		}
	}
}
