// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	contractreceipt "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

var liveSpanProfile, _ = normalize.LookupSpanProfile(normalize.LiveSpanProfile)

func recheckSample(t *testing.T, profile, source, view, sample string) (recheckResult, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "source.txt")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	offset, length := 0, len([]rune(sample))
	span := recheckSourceSpanFixture()
	span.TransformProfile = profile
	span.NormalizedView = view
	span.RedactedSample = sample
	span.CharOffset = &offset
	span.CharLength = &length
	return recheckEvidenceReceiptSpan(recheckReceiptFixture(t, span), path, 0)
}

// Each receipt must be rechecked with the normalization its profile names, not
// with whatever the verifier's own build scans with.
func TestRecheckUsesTheNamedProfile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, source, view, v1, v2 string
	}{
		{"matching", "a\u0457z", contractreceipt.NormalizedViewForMatching, "a\u0456z", "aiz"},
		{"dlp", "\u0401", contractreceipt.NormalizedViewDLPNormalized, "\u0415", "E"},
		{"format character", "a\u061Cz", contractreceipt.NormalizedViewForMatching, "a\u061Cz", "az"},
		{"spaced format character", "a\u061Cz", contractreceipt.NormalizedViewInvisibleSpaced, "a\u061Cz", "a z"},
		{"vowel fold", "\u0457z", contractreceipt.NormalizedViewVowelFold, "\u0456z", "az"},
		{"leetspeak", "\u0457z", contractreceipt.NormalizedViewLeetspeak, "\u0456z", "iz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for profile, sample := range map[string]string{normalize.SpanProfileV1: tc.v1, normalize.SpanProfileV2: tc.v2} {
				if got, err := recheckSample(t, profile, tc.source, tc.view, sample); err != nil || got.Location != recheckLocationExact {
					t.Errorf("%s recheck = %+v, %v", profile, got, err)
				}
			}
			for profile, sample := range map[string]string{normalize.SpanProfileV1: tc.v2, normalize.SpanProfileV2: tc.v1} {
				if got, err := recheckSample(t, profile, tc.source, tc.view, sample); err == nil {
					t.Errorf("%s accepted the other profile's view: %+v", profile, got)
				}
			}
		})
	}
}

// A receipt built today must name the live profile, whatever the caller put in
// the span, and recheck against the text live scanning read.
func TestNewSpannedReceiptRechecks(t *testing.T) {
	t.Parallel()
	const source = "a\u0457z\u061Cq"
	sample := normalize.ForMatching(source)
	span := recheckSourceSpanFixture()
	span.TransformProfile = normalize.SpanProfileV1
	span.NormalizedView = contractreceipt.NormalizedViewForMatching
	span.RedactedSample = sample
	span.CharOffset, span.CharLength = nil, nil
	receipt, err := contractruntime.BuildProxyDecisionWithSpansReceipt(contractruntime.ProxyDecisionInput{
		Decision:   contractruntime.Decision{Verdict: "block", PolicySources: []string{"scanner"}, WinningSource: "scanner"},
		ActionType: "http_request",
		Target:     "https://api.vendor.example/",
		Transport:  "forward",
		PolicyHash: span.PolicyHash,
		EventID:    "event-1",
		Timestamp:  time.Unix(0, 0).UTC(),
	}, []byte("0123456789abcdef0123456789abcdef"), []contractruntime.SourceSpanEvidence{{Span: span, MatchValue: sample}})
	if err != nil {
		t.Fatal(err)
	}
	var payload contractreceipt.PayloadProxyDecisionWithSpansStruct
	if err := json.Unmarshal(receipt.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if got := payload.SourceSpans[0].TransformProfile; got != normalize.LiveSpanProfile {
		t.Fatalf("new receipt names %q, want %q", got, normalize.LiveSpanProfile)
	}
	path := filepath.Join(t.TempDir(), "source.txt")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := recheckEvidenceReceiptSpan(receipt, path, 0); err != nil || got.Location != recheckLocationOccurrence {
		t.Fatalf("recheck = %+v, %v", got, err)
	}
}
