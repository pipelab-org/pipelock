// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"net/http"
	"strings"
	"testing"
)

// The Files API starts an upload with POST /upload/v1beta/files and the key in
// X-Goog-Api-Key: https://ai.google.dev/gemini-api/docs/files
func TestGoogleFileUploadBoundary(t *testing.T) {
	cfg := credentialAudienceEntropyConfig()
	cfg.DLP.ScanEnv = false
	s := MustNew(cfg)
	defer s.Close()
	key := "AI" + "za" + strings.Repeat("a", 35)
	const route = "https://generativelanguage.googleapis.com/upload/v1beta/files"
	swap := func(from, to string) string { return strings.Replace(route, from, to, 1) }

	for _, tc := range []struct {
		name, method, target, header, value string
		allow                               bool
	}{
		{"start upload", http.MethodPost, route, "X-Goog-Api-Key", key, true},
		{"resumed upload", http.MethodPost, route + "?upload_id=abc&upload_protocol=resumable", "X-Goog-Api-Key", key, true},
		{"file metadata", http.MethodGet, swap("/upload", ""), "X-Goog-Api-Key", key, true},

		{"no method", "", route, "X-Goog-Api-Key", key, false},
		{"get", http.MethodGet, route, "X-Goog-Api-Key", key, false},
		{"put", http.MethodPut, route, "X-Goog-Api-Key", key, false},
		{"route parent", http.MethodPost, swap("/files", ""), "X-Goog-Api-Key", key, false},
		{"child route", http.MethodPost, route + "/x", "X-Goog-Api-Key", key, false},
		{"sibling route", http.MethodPost, swap("/files", "/models"), "X-Goog-Api-Key", key, false},
		{"other version", http.MethodPost, swap("v1beta", "v9"), "X-Goog-Api-Key", key, false},
		{"encoded route", http.MethodPost, swap("/upload", "/%75pload"), "X-Goog-Api-Key", key, false},
		{"double slash", http.MethodPost, swap("/upload", "//upload"), "X-Goog-Api-Key", key, false},
		{"traversal", http.MethodPost, swap("/upload", "/x/../upload"), "X-Goog-Api-Key", key, false},
		{"other compiled host", http.MethodPost, swap("generativelanguage", "language"), "X-Goog-Api-Key", key, false},
		{"suffix lookalike", http.MethodPost, swap("googleapis.com", "googleapis.com.evil.example"), "X-Goog-Api-Key", key, false},
		{"cleartext", http.MethodPost, swap("https:", "http:"), "X-Goog-Api-Key", key, false},
		{"alternate port", http.MethodPost, swap(".com/", ".com:8443/"), "X-Goog-Api-Key", key, false},
		{"bearer", http.MethodPost, route, "Authorization", "Bearer " + key, false},
		{"other header", http.MethodPost, route, "X-Custom-Header", key, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matches := s.ScanTextForDLP(t.Context(), tc.value).Matches
			if len(matches) == 0 {
				t.Fatal("fixture produced no finding")
			}
			retained, allows := s.FilterHTTPHeaderDLPMatches(matches, tc.target, tc.header, tc.value, tc.method)
			if got := len(retained) == 0 && len(allows) == 1; got != tc.allow || (!tc.allow && len(allows) != 0) {
				t.Fatalf("allowed=%t want %t retained=%d allows=%#v", got, tc.allow, len(retained), allows)
			}
			scrubbed := s.ScrubAuthorizedHTTPHeaderForJoinedScan(tc.header, tc.value, tc.target, tc.method)
			if got := !strings.Contains(scrubbed, key); got != tc.allow {
				t.Fatalf("joined scrub removed credential = %t, want %t", got, tc.allow)
			}
		})
	}
	for _, surface := range []string{"body", "url", "url_query", "websocket_frame"} {
		matches := s.ScanTextForDLP(t.Context(), key).Matches
		target := route
		if surface == "url_query" {
			target += "?key=" + key
		}
		retained, allows := s.FilterTextDLPMatchesForDestination(matches, target, surface)
		if len(retained) != len(matches) || len(allows) != 0 {
			t.Fatalf("%s surface earned the upload route", surface)
		}
	}
	// The query carrier stays off this route even for a scan that knows the method.
	candidate := credentialAudienceCandidate{patternName: "Google API Key", requestMethod: http.MethodPost}
	if audienceAPIEndpointAllowed(candidate, "generativelanguage.googleapis.com", route+"?key="+key, credentialAudienceURLQuerySurface) {
		t.Fatal("key query parameter earned the upload route")
	}
	if got := s.Scan(t.Context(), route+"?key="+key); got.Allowed {
		t.Fatal("key in the upload URL was allowed")
	}
}
