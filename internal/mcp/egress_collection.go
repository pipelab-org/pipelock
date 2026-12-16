// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"net/http"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// Carry the local recorder into nested URL and header checks. Observing
// only the final verdict would lose informational and allowed findings.
type egressMetricsKey struct{}

func withEgressMetrics(ctx context.Context, m *metrics.Metrics) context.Context {
	if ctx == nil || m == nil || egressMetrics(ctx) == m {
		return ctx
	}
	return context.WithValue(ctx, egressMetricsKey{}, m)
}

func egressMetrics(ctx context.Context) *metrics.Metrics {
	if ctx == nil {
		return nil
	}
	m, _ := ctx.Value(egressMetricsKey{}).(*metrics.Metrics)
	return m
}

// MCP also represents local inspection limits as synthetic matches. Preserve
// real findings alongside them without counting the limits as findings.
func mcpEgressMatches(matches []scanner.TextDLPMatch) (finding, incomplete bool) {
	for _, m := range matches {
		if m.IsInspectionLimit() || m.PatternName == uninspectableJSONDepthReason || m.PatternName == uninspectableSplitSecretFieldsReason {
			incomplete = true
		} else {
			finding = true
		}
	}
	return finding, incomplete
}

func mcpInputObservation(v InputVerdict, enabled bool) metrics.EgressResult {
	incomplete := !enabled || v.Error != ""
	// Malformed resource requests can fail before there is a URL to scan.
	for _, u := range v.URLFindings {
		if u.Scanner == scanner.ScannerParser {
			incomplete = true
		}
	}
	finding, limited := mcpEgressMatches(v.Matches)
	unexplained := !v.Clean && !finding && len(v.Inject) == 0 && len(v.AddressFindings) == 0 && len(v.URLFindings) == 0
	return egressobserve.Result(finding || v.partialDLP, incomplete || limited || unexplained)
}

func (r *A2AScanResult) observeAllowedURL(u scanner.Result) {
	if !u.Allowed {
		return
	}
	status := egressobserve.URL(u)
	r.allowedURLFinding = r.allowedURLFinding || status == metrics.EgressFinding || status == metrics.EgressFindingIncomplete
	r.dlpIncomplete = r.dlpIncomplete || status == metrics.EgressUnverified || status == metrics.EgressFindingIncomplete
}

// EgressObservation reports secret findings separately from other A2A policy decisions.
func (r A2AScanResult) EgressObservation() metrics.EgressResult {
	found, limited := mcpEgressMatches(r.DLPFindings)
	for _, u := range r.URLFindings {
		status := egressobserve.URL(u)
		found = found || status == metrics.EgressFinding || status == metrics.EgressFindingIncomplete
		limited = limited || status == metrics.EgressUnverified || status == metrics.EgressFindingIncomplete
	}
	unexplained := !r.Clean && !found && len(r.URLFindings) == 0 && len(r.InjectFindings) == 0 && r.EntropyFinding == nil
	incomplete := limited || r.dlpIncomplete || r.ScanError != "" || r.InspectionIncomplete || r.BudgetExceeded || unexplained
	return egressobserve.Result(found || r.allowedURLFinding, incomplete)
}

// BeginA2AHeaderCheck opens a check only for a nonempty extension URI.
func BeginA2AHeaderCheck(m *metrics.Metrics, h http.Header) metrics.EgressCheck {
	for _, line := range h.Values("A2A-Extensions") {
		if strings.Trim(line, ", \r\n\t") != "" {
			return m.BeginEgressCheck()
		}
	}
	return metrics.EgressCheck{}
}
