// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egressobserve

import (
	"net/url"
	"strings"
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

	// A SigV4-exempted URL refused by a later non-DLP stage (e.g., rate limit)
	// must retain its structural-exemption finding evidence rather than
	// collapsing to EgressUnverified.
	rlCfg := config.Defaults()
	rlCfg.Internal = nil
	rlCfg.DLP.ScanEnv = false
	rlCfg.FetchProxy.Monitoring.MaxReqPerMinute = 1
	rlSc := scanner.MustNew(rlCfg)
	t.Cleanup(rlSc.Close)
	q := url.Values{}
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-Date", "20260512T120000Z")
	q.Set("X-Amz-SignedHeaders", "host")
	q.Set("X-Amz-Signature", strings.Repeat("a", 64))
	q.Set("X-Amz-Credential", "AKIA"+strings.Repeat("B", 16)+"/20260512/us-east-1/s3/aws4_request")
	q.Set("X-Amz-Expires", "3600")
	sigV4URL := "https://examplebucket.s3.amazonaws.com/object/key.bin?" + q.Encode()
	if first := rlSc.Scan(t.Context(), sigV4URL); !first.Allowed || !first.HasStructuralExemption() {
		t.Fatalf("first SigV4 scan = allowed:%v exempt:%v scanner:%s reason:%s", first.Allowed, first.HasStructuralExemption(), first.Scanner, first.Reason)
	}
	second := rlSc.Scan(t.Context(), sigV4URL)
	if second.Allowed || second.Scanner != scanner.ScannerRateLimit {
		t.Fatalf("second SigV4 scan = allowed:%v scanner:%s, want rate-limit refusal", second.Allowed, second.Scanner)
	}
	if !second.HasStructuralExemption() || second.IsStructuralExemption() {
		t.Fatalf("refused SigV4 exemption flags: has=%v is=%v class=%v", second.HasStructuralExemption(), second.IsStructuralExemption(), second.Class)
	}
	if got := URL(second); got != metrics.EgressFindingIncomplete {
		t.Fatalf("URL(refused SigV4) = %v, want %v", got, metrics.EgressFindingIncomplete)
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

func TestFragmentsAdmission(t *testing.T) {
	for _, refused := range []scanner.FragmentAppendResult{
		{CapacityExceeded: true}, {PathDepthExceeded: true}, {OwnerMismatch: true},
	} {
		if got := Fragments(refused, [][]scanner.DLPMatch{nil}, 1, false); got != metrics.EgressUnverified {
			t.Fatalf("refused %+v = %v", refused, got)
		}
		if got := Fragments(refused, [][]scanner.DLPMatch{{{PatternName: "sample"}}}, 1, false); got != metrics.EgressFindingIncomplete {
			t.Fatalf("refused %+v with finding = %v", refused, got)
		}
	}
	info := scanner.FragmentAppendResult{Informational: true}
	if got := Fragments(info, [][]scanner.DLPMatch{nil}, 1, false); got != metrics.EgressFinding {
		t.Fatalf("informational = %v", got)
	}
	if got := Fragments(info, [][]scanner.DLPMatch{nil}, 1, true); got != metrics.EgressFindingIncomplete {
		t.Fatalf("interrupted informational = %v", got)
	}
}

func TestFragmentsAttribution(t *testing.T) {
	joined := scanner.FragmentAppendResult{JoinedFinding: true}
	streams := [][]scanner.DLPMatch{nil}
	joined.Incomplete = true
	if got := Fragments(joined, streams, 1, false); got != metrics.EgressFindingIncomplete {
		t.Fatalf("lost finding on interruption: %v", got)
	}
	joined.Incomplete = false
	if got := Fragments(joined, streams, 1, false); got != metrics.EgressClean {
		t.Fatalf("completed attribution ignored: %v", got)
	}
	if got := Fragments(scanner.FragmentAppendResult{}, streams, 1, true); got != metrics.EgressUnverified {
		t.Fatalf("unexpected finding: %v", got)
	}
}
