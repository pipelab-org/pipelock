// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
)

func TestGuidanceForRequestMethodDLP(t *testing.T) {
	got, ok := GuidanceForResult(ScannerDLP, RequestMethodDLPPrefix+"Sample Marker")
	if !ok || !strings.Contains(got.OperatorKnob, "HTTP request method") || got.AgentReason != secretAgentReason {
		t.Fatalf("guidance = %+v, %t", got, ok)
	}
	url, ok := GuidanceForResult(ScannerDLP, "DLP match: Sample Marker")
	if !ok || strings.Contains(url.OperatorKnob, "HTTP request method") {
		t.Fatalf("URL DLP guidance changed: %+v", url)
	}
}
