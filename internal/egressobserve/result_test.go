// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egressobserve

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestText(t *testing.T) {
	hit := scanner.TextDLPMatch{PatternName: "sample"}
	limit := scanner.TextDLPMatch{PatternName: scanner.UninspectableJSONNumberPattern}
	for _, tc := range []struct {
		result scanner.TextDLPResult
		want   metrics.EgressResult
	}{
		{scanner.TextDLPResult{Clean: true}, metrics.EgressClean},
		{scanner.TextDLPResult{}, metrics.EgressUnverified},
		{scanner.TextDLPResult{Clean: true, InformationalMatches: []scanner.TextDLPMatch{hit}}, metrics.EgressFinding},
		{scanner.TextDLPResult{Matches: []scanner.TextDLPMatch{limit}}, metrics.EgressUnverified},
		{scanner.TextDLPResult{Matches: []scanner.TextDLPMatch{hit, limit}}, metrics.EgressFindingIncomplete},
		{scanner.TextDLPResult{Matches: []scanner.TextDLPMatch{hit}, Incomplete: true}, metrics.EgressFindingIncomplete},
	} {
		if got := Text(tc.result); got != tc.want {
			t.Errorf("Text(%+v) = %v, want %v", tc.result, got, tc.want)
		}
	}
}

func TestURL(t *testing.T) {
	for _, tc := range []struct {
		result scanner.Result
		want   metrics.EgressResult
	}{
		{scanner.Result{}, metrics.EgressUnverified},
		{scanner.Result{Allowed: true}, metrics.EgressUnverified},
		{scanner.Result{Scanner: scanner.ScannerDLP}, metrics.EgressFinding},
		{scanner.Result{Scanner: scanner.ScannerCoreDLP}, metrics.EgressFinding},
		{scanner.Result{Scanner: scanner.ScannerContext, WarnMatches: []scanner.WarnMatch{{PatternName: "sample"}}}, metrics.EgressFindingIncomplete},
	} {
		if got := URL(tc.result); got != tc.want {
			t.Errorf("URL(%+v) = %v, want %v", tc.result, got, tc.want)
		}
	}
}

func TestURLRefusalAfterDLP(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	r := sc.Scan(t.Context(), "https://api.vendor.example/sample")
	if URL(r) != metrics.EgressClean {
		t.Fatal("clean URL scan missing")
	}
	exempt := r
	exempt.Class = scanner.ClassStructuralExemption
	if URL(exempt) != metrics.EgressFinding {
		t.Fatal("exemption missing")
	}
	r.Allowed = false
	r.Scanner = scanner.ScannerRateLimit
	if URL(r) != metrics.EgressUnverified {
		t.Fatal("refused URL reported clean")
	}
	r.WarnMatches = []scanner.WarnMatch{{PatternName: "example"}}
	if URL(r) != metrics.EgressFindingIncomplete {
		t.Fatal("lost warning on refusal")
	}
}

func TestFragments(t *testing.T) {
	limit := scanner.DLPMatch{PatternName: scanner.UninspectableJSONNumberPattern}
	hit := scanner.DLPMatch{PatternName: "sample"}
	for _, tc := range []struct {
		matches []scanner.DLPMatch
		want    metrics.EgressResult
	}{
		{nil, metrics.EgressClean},
		{[]scanner.DLPMatch{limit}, metrics.EgressUnverified},
		{[]scanner.DLPMatch{hit}, metrics.EgressFinding},
		{[]scanner.DLPMatch{hit, limit}, metrics.EgressFindingIncomplete},
	} {
		if got := Fragments(scanner.FragmentAppendResult{}, [][]scanner.DLPMatch{tc.matches}, 1, false); got != tc.want {
			t.Fatalf("Fragments = %v, want %v", got, tc.want)
		}
	}
	if Fragments(scanner.FragmentAppendResult{}, [][]scanner.DLPMatch{{hit}}, 2, false) != metrics.EgressFindingIncomplete {
		t.Fatal("missing stream incorrectly verified")
	}
}
