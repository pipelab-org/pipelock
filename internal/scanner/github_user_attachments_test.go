// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"net/http"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// githubUserAttachmentConfig turns environment-leak detection off so a local
// variable that contains the words of the route cannot decide these cases.
func githubUserAttachmentConfig() *config.Config {
	cfg := credentialAudienceEntropyConfig()
	cfg.DLP.ScanEnv = false
	return cfg
}

// The GitHub CLI publishes one request for issue and pull request attachments:
// POST https://uploads.github.com/user-attachments/assets with the file name,
// content type and repository id in the query and the token in Authorization.
// Source: https://github.com/cli/cli/blob/v2.106.0/internal/attachments/client.go
// These cases pin each edge of that route: method, path, authority and carrier.
func TestGitHubUserAttachmentUploadBoundary(t *testing.T) {
	cfg := githubUserAttachmentConfig()
	cfg.DLP.GitHubEnterpriseHosts = []string{"uploads.tenant.example"}
	s := MustNew(cfg)
	defer s.Close()

	const (
		base  = "https://uploads.github.com/user-attachments/assets"
		query = "?content_type=image%2Fpng&name=shot.png&repository_id=1234"
	)
	route := base + query
	swap := func(from, to string) string { return strings.Replace(route, from, to, 1) }

	for _, credential := range []struct{ pattern, token string }{
		{"GitHub Token", "gh" + "p_" + strings.Repeat("a", 36)},
		{"GitHub Token", "gh" + "o_" + strings.Repeat("a", 36)},
		{"GitHub Fine-Grained PAT", "github" + "_pat_" + strings.Repeat("b", 36)},
	} {
		token := credential.token
		for _, tc := range []struct {
			name, method, target, header, value string
			allow                               bool
		}{
			{"token scheme", http.MethodPost, route, "Authorization", "token " + token, true},
			{"bearer scheme", http.MethodPost, route, "Authorization", "Bearer " + token, true},
			{"no query", http.MethodPost, base, "Authorization", "Bearer " + token, true},
			{"explicit https port", http.MethodPost, swap(".com/", ".com:443/"), "Authorization", "token " + token, true},
			{"mixed-case host", http.MethodPost, swap("uploads.github.com", "Uploads.GitHub.COM"), "Authorization", "token " + token, true},
			{"release asset", http.MethodPost, "https://uploads.github.com/repos/o/r/releases/1/assets?name=a.zip", "Authorization", "token " + token, true},
			{"release asset without method", "", "https://uploads.github.com/repos/o/r/releases/1/assets", "Authorization", "token " + token, true},
			{"declared enterprise upload host", http.MethodPost, swap("uploads.github.com", "uploads.tenant.example"), "Authorization", "token " + token, true},

			{"no method", "", route, "Authorization", "token " + token, false},
			{"get", http.MethodGet, route, "Authorization", "token " + token, false},
			{"head", http.MethodHead, route, "Authorization", "token " + token, false},
			{"put", http.MethodPut, route, "Authorization", "token " + token, false},
			{"patch", http.MethodPatch, route, "Authorization", "token " + token, false},
			{"delete", http.MethodDelete, route, "Authorization", "token " + token, false},
			{"lowercase method", "post", route, "Authorization", "token " + token, false},

			{"route parent", http.MethodPost, "https://uploads.github.com/user-attachments", "Authorization", "token " + token, false},
			{"sibling route", http.MethodPost, swap("/assets", "/other"), "Authorization", "token " + token, false},
			{"child route", http.MethodPost, swap("/assets", "/assets/extra"), "Authorization", "token " + token, false},
			{"trailing slash", http.MethodPost, swap("/assets", "/assets/"), "Authorization", "token " + token, false},
			{"route prefix extension", http.MethodPost, swap("/assets", "/assets-x"), "Authorization", "token " + token, false},
			{"route case", http.MethodPost, swap("/user-attachments", "/User-Attachments"), "Authorization", "token " + token, false},
			{"nested under another route", http.MethodPost, swap("/user-attachments", "/x/user-attachments"), "Authorization", "token " + token, false},
			{"traversal in", http.MethodPost, swap("/user-attachments", "/x/../user-attachments"), "Authorization", "token " + token, false},
			{"traversal out", http.MethodPost, "https://uploads.github.com/user-attachments/../repos", "Authorization", "token " + token, false},
			{"dot segment", http.MethodPost, swap("/assets", "/./assets"), "Authorization", "token " + token, false},
			{"encoded letter", http.MethodPost, swap("/user", "/%75ser"), "Authorization", "token " + token, false},
			{"encoded slash", http.MethodPost, swap("/assets", "%2fassets"), "Authorization", "token " + token, false},
			{"leading double slash", http.MethodPost, swap("/user", "//user"), "Authorization", "token " + token, false},
			{"inner double slash", http.MethodPost, swap("/assets", "//assets"), "Authorization", "token " + token, false},
			{"backslash", http.MethodPost, swap("/assets", "\\assets"), "Authorization", "token " + token, false},
			{"path parameter", http.MethodPost, swap("/assets", "/assets;x"), "Authorization", "token " + token, false},

			{"cleartext", http.MethodPost, swap("https:", "http:"), "Authorization", "token " + token, false},
			{"websocket scheme", http.MethodPost, swap("https:", "wss:"), "Authorization", "token " + token, false},
			{"alternate port", http.MethodPost, swap(".com/", ".com:8443/"), "Authorization", "token " + token, false},
			{"nested subdomain", http.MethodPost, swap("uploads.", "evil.uploads."), "Authorization", "token " + token, false},
			{"suffix lookalike", http.MethodPost, swap("github.com", "github.com.evil.example"), "Authorization", "token " + token, false},
			{"prefix lookalike", http.MethodPost, swap("uploads.", "xuploads."), "Authorization", "token " + token, false},
			{"userinfo authority", http.MethodPost, swap("github.com", "github.com@evil.example"), "Authorization", "token " + token, false},
			{"web host", http.MethodPost, swap("uploads.", ""), "Authorization", "Bearer " + token, false},
			{"undeclared tenant host", http.MethodPost, swap("uploads.github.com", "uploads.other.example"), "Authorization", "token " + token, false},

			{"other header", http.MethodPost, route, "X-Custom-Header", token, false},
			{"api key header", http.MethodPost, route, "X-Api-Key", token, false},
			{"cookie", http.MethodPost, route, "Cookie", "session=" + token, false},
			{"basic scheme", http.MethodPost, route, "Authorization", "Basic " + token, false},
			{"unknown scheme", http.MethodPost, route, "Authorization", "Digest " + token, false},
			{"bare token", http.MethodPost, route, "Authorization", token, false},
			{"extra field", http.MethodPost, route, "Authorization", "token " + token + " extra", false},
		} {
			t.Run(credential.pattern+"/"+token[:4]+"/"+tc.name, func(t *testing.T) {
				matches := s.ScanTextForDLP(t.Context(), tc.value).Matches
				if len(matches) == 0 {
					t.Fatal("fixture produced no finding")
				}
				for _, m := range matches {
					if m.PatternName != credential.pattern {
						t.Fatalf("fixture matched %q, want %q", m.PatternName, credential.pattern)
					}
				}
				retained, allows := s.FilterHTTPHeaderDLPMatches(matches, tc.target, tc.header, tc.value, tc.method)
				if got := len(retained) == 0 && len(allows) == 1; got != tc.allow || (!tc.allow && len(allows) != 0) {
					t.Fatalf("allowed=%t want %t retained=%d allows=%#v", got, tc.allow, len(retained), allows)
				}
				// The joined-header scrub must agree with the per-header decision.
				scrubbed := s.ScrubAuthorizedHTTPHeaderForJoinedScan(tc.header, tc.value, tc.target, tc.method)
				if got := !strings.Contains(scrubbed, token); got != tc.allow {
					t.Fatalf("joined scrub removed credential = %t, want %t", got, tc.allow)
				}
			})
		}
	}
}

// Only GitHub user token classes earn the route, and only in Authorization.
func TestGitHubUserAttachmentUploadKeepsOtherFindings(t *testing.T) {
	s := MustNew(githubUserAttachmentConfig())
	defer s.Close()
	const route = "https://uploads.github.com/user-attachments/assets"
	github := "gh" + "p_" + strings.Repeat("a", 36)

	for name, secret := range map[string]string{
		"cloud access id": "AK" + "IA" + strings.Repeat("B", 16),
		"provider key":    "sk-" + "ant-" + strings.Repeat("a", 40),
		"messaging token": "xox" + "b-" + strings.Repeat("1", 16),
		"gitlab token":    "gl" + "pat-" + strings.Repeat("c", 20),
	} {
		t.Run(name, func(t *testing.T) {
			for _, scheme := range []string{"Bearer ", "token "} {
				value := scheme + secret
				matches := s.ScanTextForDLP(t.Context(), value).Matches
				if len(matches) == 0 {
					t.Fatal("fixture produced no finding")
				}
				retained, allows := s.FilterHTTPHeaderDLPMatches(matches, route, "Authorization", value, http.MethodPost)
				if len(retained) != len(matches) || len(allows) != 0 {
					t.Fatalf("unrelated credential earned the upload route: retained=%d allows=%#v", len(retained), allows)
				}
			}
		})
	}

	matches := s.ScanTextForDLP(t.Context(), github).Matches
	if len(matches) == 0 {
		t.Fatal("fixture produced no finding")
	}
	for _, surface := range []string{"body", "header", "url", "url_query", "mcp_input", "websocket_frame"} {
		retained, allows := s.FilterTextDLPMatchesForDestination(matches, route, surface)
		if len(retained) != len(matches) || len(allows) != 0 {
			t.Fatalf("%s surface earned the upload route: retained=%d allows=%#v", surface, len(retained), allows)
		}
	}
	for _, target := range []string{route + "?name=" + github, route + "/" + github} {
		if got := s.Scan(t.Context(), target); got.Allowed {
			t.Fatal("credential in the upload URL was allowed")
		}
	}
	if got := s.Scan(t.Context(), route+"?content_type=image%2Fpng&name=shot.png&repository_id=1234"); !got.Allowed {
		t.Fatalf("control: documented upload URL blocked by %s", got.Scanner)
	}
}
