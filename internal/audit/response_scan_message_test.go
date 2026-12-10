// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A response_scan event is a heuristic match or a non-wording stop. Only a real
// wording match may talk about prompt-injection wording; a stream stopped by
// secret detection, or by an integrity failure with no pattern match, must not
// be reported as prompt injection.
func TestLogResponseScanMessageNamesTheRealReason(t *testing.T) {
	for _, tc := range []struct {
		name         string
		matchCount   int
		wording      bool
		explicit     bool // state the kind through LogResponseScanFinding
		patterns     []string
		wantContains string
	}{
		{name: "wording match", matchCount: 2, wording: true, patterns: []string{"Prompt Injection", "Jailbreak Attempt"}, wantContains: "prompt-injection wording"},
		{name: "sse secret detection", patterns: []string{"sse_stream: sse stream finding: dlp: AWS Access Key"}, wantContains: "response scan finding"},
		{name: "integrity stop", patterns: []string{"compressed_response"}, wantContains: "response scan finding"},
		// An MCP response lists its credential pattern names beside any wording
		// matches, so a positive count is not evidence of wording.
		{name: "credential finding only, positive count", matchCount: 1, explicit: true, patterns: []string{"AWS Access ID"}, wantContains: "response scan finding"},
		{name: "credential finding beside wording", matchCount: 2, wording: true, explicit: true, patterns: []string{"Prompt Injection", "AWS Access ID"}, wantContains: "prompt-injection wording"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "test.log")
			logger, err := New("json", "file", path, true, true)
			if err != nil {
				t.Fatal(err)
			}
			lctx := LogContext{url: "https://example.com/page", clientIP: testClientIP, requestID: "req-msg"}
			if tc.explicit {
				logger.LogResponseScanFinding(lctx, "block", tc.matchCount, tc.wording, tc.patterns, nil)
			} else {
				logger.LogResponseScan(lctx, "block", tc.matchCount, tc.patterns, nil)
			}
			logger.Close()
			data, err := os.ReadFile(filepath.Clean(path))
			if err != nil {
				t.Fatal(err)
			}
			var entry map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(data), &entry); err != nil {
				t.Fatal(err)
			}
			message, _ := entry["message"].(string)
			if !strings.Contains(message, tc.wantContains) {
				t.Fatalf("message %q does not contain %q", message, tc.wantContains)
			}
			if !tc.wording && strings.Contains(strings.ToLower(message), "prompt injection") {
				t.Fatalf("non-wording stop reported as prompt injection: %q", message)
			}
			if got, _ := entry["match_count"].(float64); int(got) != tc.matchCount {
				t.Fatalf("match_count = %v, want %d: the reported pattern count must not change", got, tc.matchCount)
			}
		})
	}
}
