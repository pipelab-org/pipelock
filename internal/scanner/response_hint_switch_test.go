// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
)

// The operator hint for a response wording block names the one switch that
// controls wording checks. A stream stopped by secret detection gets its own
// hint, which says the wording switch does not govern it.
func TestResponseScanHintNamesTheDecidingControl(t *testing.T) {
	wording := OperatorHintForPatterns(AuditResponseScan, []string{"Prompt Injection"})
	if !strings.Contains(wording, "prompt_injection_detection") {
		t.Fatalf("wording hint does not name the switch: %q", wording)
	}
	for _, reason := range []string{
		"sse_stream: sse stream finding: dlp: AWS Access Key",
		"sse_stream: sse stream finding: cross-event dlp: AWS Access Key",
	} {
		hint := OperatorHintForPatterns(AuditResponseScan, []string{reason})
		if !strings.Contains(hint, "secret") || !strings.Contains(hint, "prompt_injection_detection") || strings.Contains(hint, "suppress:") {
			t.Fatalf("SSE secret-detection hint wrong for %q: %q", reason, hint)
		}
	}

	sseWording := OperatorHintForResult(AuditSSEStream, "sse stream finding: injection: Prompt Injection")
	if !strings.Contains(sseWording, "prompt_injection_detection") {
		t.Fatalf("sse_stream wording hint does not name the switch: %q", sseWording)
	}
	for _, reason := range []string{
		"sse stream finding: dlp: AWS Access Key",
		"sse stream finding: cross-event dlp: AWS Access Key",
	} {
		hint := OperatorHintForResult(AuditSSEStream, reason)
		if !strings.Contains(hint, "secret") || !strings.Contains(hint, "prompt_injection_detection") || strings.Contains(hint, "suppress:") {
			t.Fatalf("sse_stream DLP hint wrong for %q: %q", reason, hint)
		}
	}
}
