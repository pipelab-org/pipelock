// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// An attachment upload is judged as a whole request on both HTTP transports
// that relay the client's Authorization header. The token earns its audience
// only on the published request; the URL, other headers and payload are still
// scanned.
// Source: https://github.com/cli/cli/blob/v2.106.0/internal/attachments/client.go
func TestGitHubUserAttachmentUploadHTTPTransports(t *testing.T) {
	const (
		host  = "uploads.github.com"
		base  = "https://" + host + "/user-attachments/assets"
		route = base + "?content_type=image%2Fpng&name=shot.png&repository_id=1234"
		image = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
	)
	gh := fakeGitHubToken()
	pat := "github" + "_pat_" + strings.Repeat("b", 36)
	slack := fakeSlackBotToken()
	aws := "AK" + "IA" + strings.Repeat("B", 16)
	anthropic := "sk-" + "ant-" + strings.Repeat("a", 40)

	const (
		inHeader = "request header contains secret"
		inBody   = "request body contains secret"
	)
	for _, transport := range []string{"forward", "intercept"} {
		for _, tc := range []struct {
			name, method, url, auth, body string
			extra                         map[string]string
			blocked                       string // refusal text; empty means delivered
		}{
			{name: "token scheme", url: route, auth: "token " + gh, body: image},
			{name: "bearer scheme", url: route, auth: "Bearer " + gh, body: image},
			{name: "fine-grained token", url: route, auth: "token " + pat, body: image},
			{name: "release asset", url: "https://" + host + "/repos/o/r/releases/1/assets?name=a.png", auth: "token " + gh, body: image},

			{name: "wrong method", method: http.MethodPut, url: route, auth: "token " + gh, body: image, blocked: inHeader},
			{name: "sibling route", url: "https://" + host + "/user-attachments/other", auth: "token " + gh, body: image, blocked: inHeader},
			{name: "child route", url: base + "/extra", auth: "token " + gh, body: image, blocked: inHeader},
			{name: "encoded route", url: "https://" + host + "/%75ser-attachments/assets", auth: "token " + gh, body: image, blocked: inHeader},
			{name: "double slash", url: "https://" + host + "//user-attachments/assets", auth: "token " + gh, body: image, blocked: inHeader},
			{name: "traversal", url: "https://" + host + "/x/../user-attachments/assets", auth: "token " + gh, body: image, blocked: "path traversal"},
			{name: "basic scheme", url: route, auth: basicAuth("x-access-token", gh), body: image, blocked: inHeader},
			{name: "unrelated provider key", url: route, auth: "Bearer " + anthropic, body: image, blocked: "pattern Anthropic API Key, surface header"},
			{name: "unrelated messaging token", url: route, auth: "Bearer " + slack, body: image, blocked: "pattern Slack Token, surface header"},
			{name: "token copied to another header", url: route, auth: "token " + gh, extra: map[string]string{"X-Custom-Header": gh}, body: image, blocked: inHeader},
			{name: "unrelated secret in another header", url: route, auth: "token " + gh, extra: map[string]string{"X-Custom-Header": aws}, body: image, blocked: inHeader},
			{name: "token in query", url: base + "?name=" + gh, auth: "token " + gh, body: image, blocked: "core DLP match: GitHub Token"},
			{name: "token in payload", url: route, auth: "token " + gh, body: "note " + gh, blocked: inBody + ": GitHub Token"},
			{name: "unrelated secret in payload", url: route, auth: "token " + gh, body: "note " + aws, blocked: inBody + ": AWS Access ID"},
			{name: "unrelated secret after image header", url: route, auth: "token " + gh, body: image + " " + aws + " ", blocked: inBody + ": AWS Access ID"},
		} {
			t.Run(transport+"/"+tc.name, func(t *testing.T) {
				hits := 0
				rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					hits++
					if r.URL.Hostname() != host || r.Header.Get("Authorization") != tc.auth {
						t.Error("upstream received the wrong authority or authorization")
					}
					if got, err := io.ReadAll(r.Body); err != nil || string(got) != tc.body {
						t.Errorf("upstream payload changed: %d bytes, err=%v", len(got), err)
					}
					w := httptest.NewRecorder()
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_, _ = w.WriteString(`{"url":"https://github.com/user-attachments/assets/1"}`)
					resp := w.Result()
					resp.Request = r
					return resp, nil
				})
				p := newForwardBoundaryProxy(t, func(cfg *config.Config) {
					// A local variable containing the route's words must not decide a case.
					cfg.DLP.ScanEnv = false
					cfg.RequestBodyScanning.Enabled = true
					cfg.RequestBodyScanning.ScanHeaders = true
					cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
					cfg.RequestBodyScanning.Action = config.ActionBlock
				}, rt)

				method := tc.method
				if method == "" {
					method = http.MethodPost
				}
				req := httptest.NewRequestWithContext(t.Context(), method, tc.url, strings.NewReader(tc.body))
				req.Header.Set("Authorization", tc.auth)
				req.Header.Set("Content-Type", "application/octet-stream")
				req.Header.Set("Accept", "application/vnd.github+json")
				for k, v := range tc.extra {
					req.Header.Set(k, v)
				}
				w := httptest.NewRecorder()
				if transport == "forward" {
					p.handleForwardHTTP(w, req)
				} else {
					ic := &InterceptContext{
						TargetHost: host, TargetPort: "443", Config: p.cfgPtr.Load(),
						Scanner: p.scannerPtr.Load(), Logger: p.logger, Metrics: p.metrics,
						Proxy: p, RequestID: "attachment-upload-test", ClientIP: "192.0.2.1", Agent: agentAnonymous,
					}
					newInterceptHandler(ic, rt).ServeHTTP(w, req)
				}
				want, wantHits := http.StatusForbidden, 0
				if tc.blocked == "" {
					want, wantHits = http.StatusCreated, 1
				}
				if w.Code != want || hits != wantHits {
					t.Fatalf("status=%d hits=%d, want status=%d hits=%d: %s", w.Code, hits, want, wantHits, w.Body.String())
				}
				if !strings.Contains(w.Body.String(), tc.blocked) {
					t.Fatalf("refused for another reason: %s", w.Body.String())
				}
			})
		}
	}
}
