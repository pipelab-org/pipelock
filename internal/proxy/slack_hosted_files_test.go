// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// Inert dummy values only: a Slack-shaped file route and a fixture token that
// matches the Slack Token pattern but names no workspace or credential.
const (
	slackFileRealisticPath = "/files-pri/T024BE7LD-F0156KP4SJT/download/screenshot_2026-12-01.png"
	slackFileHost          = "files.slack.com"
)

func slackFileFixtureToken() string { return "xox" + "b-" + strings.Repeat("1", 16) }

func slackFileForwardProxy(t *testing.T, rt http.RoundTripper) *Proxy {
	t.Helper()
	return newForwardBoundaryProxy(t, func(cfg *config.Config) {
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.ScanHeaders = true
		cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
		cfg.RequestBodyScanning.Action = config.ActionBlock
	}, rt)
}

// The forward proxy must still decide each of these by the whole request, not
// by the one header that earns the read grant.
func TestSlackHostedFileForwardRequestShape(t *testing.T) {
	token := slackFileFixtureToken()
	bearer := "Bearer " + token
	for _, tc := range []struct {
		name    string
		url     string
		headers map[string]string
		want    int
	}{
		{"realistic route", "https://" + slackFileHost + slackFileRealisticPath, nil, http.StatusOK},
		{"same credential in a second header", "https://" + slackFileHost + slackFileRealisticPath, map[string]string{"X-Echo": token}, http.StatusForbidden},
		{"same credential in a cookie", "https://" + slackFileHost + slackFileRealisticPath, map[string]string{"Cookie": "s=" + token}, http.StatusForbidden},
		{"cleartext absolute URI", "http://" + slackFileHost + slackFileRealisticPath, nil, http.StatusForbidden},
		{"api route on file host", "https://" + slackFileHost + "/api/auth.test", nil, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := 0
			rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				hits++
				w := httptest.NewRecorder()
				_, _ = w.WriteString("ok")
				resp := w.Result()
				resp.Request = r
				return resp, nil
			})
			p := slackFileForwardProxy(t, rt)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.url, nil)
			req.Header.Set("Authorization", bearer)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, req)
			wantHits := 0
			if tc.want == http.StatusOK {
				wantHits = 1
			}
			if w.Code != tc.want || hits != wantHits {
				t.Fatalf("status=%d hits=%d, want status=%d hits=%d", w.Code, hits, tc.want, wantHits)
			}
		})
	}
}

// A redirect hop is re-scanned with the hop's own method, so the grant follows
// neither a different authority nor a method change.
func TestSlackHostedFileRedirectHopRecheck(t *testing.T) {
	cfg := config.Defaults()
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	headers := http.Header{"Authorization": {"Bearer " + slackFileFixtureToken()}}
	same := "https://" + slackFileHost + slackFileRealisticPath
	for _, tc := range []struct {
		name, method, target string
		allow                bool
	}{
		{"same authority GET hop", http.MethodGet, same, true},
		{"preserved POST hop", http.MethodPost, same, false},
		{"other authority hop", http.MethodGet, "https://files.slack.com.vendor.example" + slackFileRealisticPath, false},
		{"api route hop", http.MethodGet, "https://" + slackFileHost + "/api/auth.test", false},
		{"cleartext hop", http.MethodGet, "http://" + slackFileHost + slackFileRealisticPath, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.WithValue(t.Context(), headerDLPMethodKey{}, tc.method)
			result := scanRequestHeadersForTarget(ctx, headers, cfg, sc, tc.target)
			if allowed := result == nil || result.Clean; allowed != tc.allow {
				t.Fatalf("allowed=%t want %t", allowed, tc.allow)
			}
		})
	}
	// A hop scanned without a method is the fail-closed default.
	if result := scanRequestHeadersForTarget(t.Context(), headers, cfg, sc, same); result == nil || result.Clean {
		t.Fatal("methodless header scan earned the read grant")
	}
}

// End to end: the shared CheckRedirect re-scans every proposed hop with that
// hop's method. A forward proxy returns an admitted hop to the client (the
// client then submits it as its own request), so a same-authority file hop
// passes through as a redirect. The Go client drops Authorization on a
// cross-domain hop, so that hop carries no credential to refuse; the client's
// own resubmission is scanned as a fresh request. A same-authority hop to a
// route outside the grant is refused before the client sees it.
func TestSlackHostedFileRedirectThroughForwardProxy(t *testing.T) {
	bearer := "Bearer " + slackFileFixtureToken()
	first := "https://" + slackFileHost + slackFileRealisticPath
	for _, tc := range []struct {
		name, location string
		want           int
	}{
		{"same authority file hop", "https://" + slackFileHost + "/files-pri/T024BE7LD-F0156KP4SJT/download/other.png", http.StatusFound},
		{"other authority hop drops the credential", "https://files.slack.com.vendor.example/files-pri/T024BE7LD-F0156KP4SJT/download/other.png", http.StatusFound},
		{"api route hop", "https://" + slackFileHost + "/api/auth.test", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := 0
			rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				hits++
				w := httptest.NewRecorder()
				w.Header().Set("Location", tc.location)
				w.WriteHeader(http.StatusFound)
				resp := w.Result()
				resp.Request = r
				return resp, nil
			})
			p := slackFileForwardProxy(t, rt)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, first, nil)
			req.Header.Set("Authorization", bearer)
			w := httptest.NewRecorder()
			p.handleForwardHTTP(w, req)
			if w.Code != tc.want || hits != 1 {
				t.Fatalf("status=%d hits=%d, want status=%d hits=1", w.Code, hits, tc.want)
			}
		})
	}
}
