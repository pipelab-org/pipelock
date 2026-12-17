// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package egressobserve reduces scanner outcomes to label-free observations.
// The result never participates in policy decisions.
package egressobserve

import (
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// Result keeps known findings when inspection also stopped early.
func Result(finding, incomplete bool) metrics.EgressResult {
	switch {
	case finding && incomplete:
		return metrics.EgressFindingIncomplete
	case incomplete:
		return metrics.EgressUnverified
	case finding:
		return metrics.EgressFinding
	default:
		return metrics.EgressClean
	}
}

// Matches distinguishes refusals at an inspection limit from real findings.
func Matches(matches []scanner.TextDLPMatch) (finding, incomplete bool) {
	for _, m := range matches {
		if m.IsInspectionLimit() {
			incomplete = true
		} else {
			finding = true
		}
	}
	return finding, incomplete
}

// Text includes informational findings even when the text was allowed.
func Text(r scanner.TextDLPResult) metrics.EgressResult {
	found, limited := Matches(r.Matches)
	info, partial := Matches(r.InformationalMatches)
	return Result(found || info, limited || partial || r.Incomplete || (!r.Clean && !found))
}

// Header retains structural exemptions and partial inspection results.
func Header(result scanner.TextDLPResult, exempt, partial bool) metrics.EgressResult {
	status := Text(result)
	found := exempt || status == metrics.EgressFinding || status == metrics.EgressFindingIncomplete
	incomplete := partial || status == metrics.EgressUnverified || status == metrics.EgressFindingIncomplete
	return Result(found, incomplete)
}

// URL uses the executed check trace. A refusal before DLP ran is not a clean scan.
func URL(r scanner.Result) metrics.EgressResult {
	limited := scanner.IsURLInspectionLimitResult(r)
	blocked := !r.Allowed && !limited && (r.Scanner == scanner.ScannerDLP || r.Scanner == scanner.ScannerCoreDLP)
	checked := blocked
	found := blocked || r.HasStructuralExemption() || len(r.WarnMatches) > 0 || len(r.CredentialAudienceAllows) > 0 || len(r.CredentialAudienceMismatches) > 0
	r.Decisions.Range(func(check, _ string, decision scanner.Decision) {
		if check == scanner.ScannerDLP && decision != scanner.DecisionNotEvaluated {
			checked = true
			found = found || (!limited && decision&scanner.DecisionFired != 0)
		}
	})
	return Result(found, !checked || limited || (!r.Allowed && !blocked))
}

// Fragments checks admission and stream completeness independently of matches.
func Fragments(admission scanner.FragmentAppendResult, streams [][]scanner.DLPMatch, expected int, interrupted bool) metrics.EgressResult {
	incomplete := interrupted || admission.Incomplete || admission.Refused() || len(streams) != expected || expected <= 0
	found := admission.Informational || (admission.Incomplete && admission.JoinedFinding)
	for _, stream := range streams {
		for _, match := range stream {
			if match.IsInspectionLimit() {
				incomplete = true
			} else {
				found = true
			}
		}
	}
	return Result(found, incomplete)
}
