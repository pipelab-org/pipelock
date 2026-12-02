// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// Slack documents a Bearer-token GET for private Slack-hosted file URLs:
// https://docs.slack.dev/messaging/working-with-files/. These cases pin the
// edges of that one read-only route: method, route shape, authority, carrier,
// credential shape and which Slack token family may use it.
func TestSlackHostedFileReadBoundary(t *testing.T) {
	s := MustNew(credentialAudienceEntropyConfig())
	defer s.Close()

	token := "xox" + "b-" + strings.Repeat("1", 16)
	app := "xapp-1-" + strings.Repeat("A", 12) + "-2-" + strings.Repeat("b", 16)
	workflow := "xwfp-" + strings.Repeat("1", 16)
	const route = "https://files.slack.com/files-pri/TTEST-FTEST/download/file.png"

	for _, tc := range []struct {
		name, method, target, header, value string
		allow                               bool
	}{
		{"private read", http.MethodGet, route, "Authorization", "Bearer " + token, true},
		{"explicit https port", http.MethodGet, strings.Replace(route, ".com/", ".com:443/", 1), "Authorization", "Bearer " + token, true},
		{"mixed-case host", http.MethodGet, strings.Replace(route, "files.slack.com", "FILES.Slack.COM", 1), "Authorization", "Bearer " + token, true},
		{"scheme word case", http.MethodGet, route, "Authorization", "bearer " + token, true},

		{"no method", "", route, "Authorization", "Bearer " + token, false},
		{"head", http.MethodHead, route, "Authorization", "Bearer " + token, false},
		{"post", http.MethodPost, route, "Authorization", "Bearer " + token, false},
		{"put", http.MethodPut, route, "Authorization", "Bearer " + token, false},
		{"options", http.MethodOptions, route, "Authorization", "Bearer " + token, false},
		{"lowercase method", "get", route, "Authorization", "Bearer " + token, false},

		{"bare route root", http.MethodGet, "https://files.slack.com/files-pri/", "Authorization", "Bearer " + token, false},
		{"route without slash", http.MethodGet, "https://files.slack.com/files-pri", "Authorization", "Bearer " + token, false},
		{"thumbnail route", http.MethodGet, "https://files.slack.com/files-tmb/TTEST-FTEST/file.png", "Authorization", "Bearer " + token, false},
		{"api route on file host", http.MethodGet, "https://files.slack.com/api/auth.test", "Authorization", "Bearer " + token, false},
		{"upload route", http.MethodGet, "https://files.slack.com/upload/v1/x", "Authorization", "Bearer " + token, false},
		{"route case", http.MethodGet, "https://files.slack.com/FILES-PRI/TTEST-FTEST/f.png", "Authorization", "Bearer " + token, false},
		{"route prefix extension", http.MethodGet, "https://files.slack.com/files-pri-x/TTEST-FTEST/f.png", "Authorization", "Bearer " + token, false},
		{"traversal out", http.MethodGet, "https://files.slack.com/files-pri/../api/auth.test", "Authorization", "Bearer " + token, false},
		{"encoded traversal", http.MethodGet, "https://files.slack.com/files-pri/%2e%2e/api/auth.test", "Authorization", "Bearer " + token, false},
		{"encoded slash", http.MethodGet, "https://files.slack.com/files-pri%2fTTEST-FTEST/f.png", "Authorization", "Bearer " + token, false},
		{"repeated slash", http.MethodGet, "https://files.slack.com//files-pri/TTEST-FTEST/f.png", "Authorization", "Bearer " + token, false},
		{"backslash", http.MethodGet, "https://files.slack.com/files-pri/TTEST-FTEST\\..\\f.png", "Authorization", "Bearer " + token, false},

		{"cleartext", http.MethodGet, strings.Replace(route, "https:", "http:", 1), "Authorization", "Bearer " + token, false},
		{"websocket scheme", http.MethodGet, strings.Replace(route, "https:", "wss:", 1), "Authorization", "Bearer " + token, false},
		{"alternate port", http.MethodGet, strings.Replace(route, ".com/", ".com:8443/", 1), "Authorization", "Bearer " + token, false},
		{"zero-padded port", http.MethodGet, strings.Replace(route, ".com/", ".com:0443/", 1), "Authorization", "Bearer " + token, false},
		{"userinfo", http.MethodGet, strings.Replace(route, "files.slack.com", "files.slack.com@vendor.example", 1), "Authorization", "Bearer " + token, false},
		{"suffix lookalike", http.MethodGet, strings.Replace(route, "files.slack.com", "files.slack.com.vendor.example", 1), "Authorization", "Bearer " + token, false},
		{"prefix lookalike", http.MethodGet, strings.Replace(route, "files.slack.com", "xfiles.slack.com", 1), "Authorization", "Bearer " + token, false},
		{"sibling subdomain", http.MethodGet, strings.Replace(route, "files.slack.com", "other.slack.com", 1), "Authorization", "Bearer " + token, false},
		{"nested subdomain", http.MethodGet, strings.Replace(route, "files.slack.com", "a.files.slack.com", 1), "Authorization", "Bearer " + token, false},

		{"other header", http.MethodGet, route, "X-Token", token, false},
		{"cookie", http.MethodGet, route, "Cookie", "session=" + token, false},
		{"basic scheme", http.MethodGet, route, "Authorization", "Basic " + token, false},
		{"bare token", http.MethodGet, route, "Authorization", token, false},
		{"extra field", http.MethodGet, route, "Authorization", "Bearer " + token + " extra", false},
		{"token prefix", http.MethodGet, route, "Authorization", "Bearer other_" + token, false},
		{"token suffix", http.MethodGet, route, "Authorization", "Bearer " + token + "!tail", false},
		{"token suffix pattern chars", http.MethodGet, route, "Authorization", "Bearer " + token + "-tail", true},

		{"app token", http.MethodGet, route, "Authorization", "Bearer " + app, false},
		{"workflow token", http.MethodGet, route, "Authorization", "Bearer " + workflow, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matches := s.ScanTextForDLP(context.Background(), tc.value).Matches
			if len(matches) == 0 {
				t.Fatal("fixture produced no finding")
			}
			retained, allows := s.FilterHTTPHeaderDLPMatches(matches, tc.target, tc.header, tc.value, tc.method)
			if got := len(retained) == 0 && len(allows) > 0; got != tc.allow {
				t.Fatalf("allowed=%t want %t retained=%d allows=%#v", got, tc.allow, len(retained), allows)
			}
			// The joined-header scrub must agree with the per-header decision.
			scrubbed := s.ScrubAuthorizedHTTPHeaderForJoinedScan(tc.header, tc.value, tc.target, tc.method)
			if got := !strings.Contains(scrubbed, token) && !strings.Contains(scrubbed, app) && !strings.Contains(scrubbed, workflow); got != tc.allow {
				t.Fatalf("joined scrub removed credential = %t, want %t", got, tc.allow)
			}
		})
	}
}

// The grant is route-bound. Every other carrier of the same credential at the
// same authority keeps the finding, with or without a method.
func TestSlackHostedFileReadOtherSurfacesKeepFinding(t *testing.T) {
	s := MustNew(credentialAudienceEntropyConfig())
	defer s.Close()
	token := "xox" + "b-" + strings.Repeat("1", 16)
	matches := s.ScanTextForDLP(context.Background(), token).Matches
	const route = "https://files.slack.com/files-pri/TTEST-FTEST/download/file.png"
	for _, surface := range []string{"body", "header", "url", "url_query", "mcp_input", "websocket_frame"} {
		retained, allows := s.FilterTextDLPMatchesForDestination(matches, route, surface)
		if len(retained) != len(matches) || len(allows) != 0 {
			t.Fatalf("%s surface earned the read grant: retained=%d allows=%#v", surface, len(retained), allows)
		}
	}
	// A methodless Authorization filter (MCP, CONNECT, fetch inbound) stays closed.
	bearer := "Bearer " + token
	bm := s.ScanTextForDLP(context.Background(), bearer).Matches
	retained, allows := s.FilterHeaderDLPMatches(bm, route, "Authorization", bearer)
	if len(retained) == 0 || len(allows) != 0 {
		t.Fatalf("methodless header filter earned the read grant: retained=%d allows=%#v", len(retained), allows)
	}
}
