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
		patterns     []string
		wantContains string
	}{
		{"wording match", 2, []string{"Prompt Injection", "Jailbreak Attempt"}, "prompt-injection wording"},
		{"sse secret detection", 0, []string{"sse_stream: sse stream finding: dlp: AWS Access Key"}, "response scan finding"},
		{"integrity stop", 0, []string{"compressed_response"}, "response scan finding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "test.log")
			logger, err := New("json", "file", path, true, true)
			if err != nil {
				t.Fatal(err)
			}
			logger.LogResponseScan(LogContext{url: "https://example.com/page", clientIP: testClientIP, requestID: "req-msg"}, "block", tc.matchCount, tc.patterns, nil)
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
			if tc.matchCount == 0 && strings.Contains(strings.ToLower(message), "prompt injection") {
				t.Fatalf("non-wording stop reported as prompt injection: %q", message)
			}
		})
	}
}
