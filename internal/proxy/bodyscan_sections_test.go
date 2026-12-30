// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func conversationText(r *rand.Rand, size int) string {
	words := strings.Fields(`func return the file error build test value request open string index parse handler a of and to in line path result index.go x := y; if (a > b) { } 42 v1.2.3 /usr/local/bin https://docs.vendor.example/a/b?c=1 "quoted" done`)
	var b strings.Builder
	for b.Len() < size {
		b.WriteString(words[r.Intn(len(words))] + " ")
	}
	return b.String()
}

func scanConversation(t *testing.T, ctx context.Context, sc *scanner.Scanner, messages []string, parts ...string) BodyScanResult {
	t.Helper()
	list := make([]map[string]string, 0, len(messages))
	for _, m := range messages {
		list = append(list, map[string]string{"role": "user", "content": m})
	}
	body, err := json.Marshal(map[string]any{"model": "m", "messages": list, "parts": parts})
	if err != nil {
		t.Fatal(err)
	}
	forward, result := scanRequestBody(ctx, BodyScanRequest{Body: bytes.NewReader(body), ContentType: "application/json", MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionBlock})
	if result.Clean && !bytes.Equal(forward, body) {
		t.Fatal("a clean body changed")
	}
	return result
}

// Two halves of a value that were cleared apart are not clean side by side.
func TestConversationHalvesClearedApart(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	r := rand.New(rand.NewSource(1)) // #nosec G404 -- deterministic synthetic text.
	var history []string
	for range 40 {
		history = append(history, conversationText(r, 5000))
	}
	header := http.Header{"Authorization": {"Bearer client-one"}}
	ctx := requestFieldContext(t.Context(), "", "192.0.2.10", "", "api.vendor.example", header)
	for name, value := range map[string]string{"base64": base64.StdEncoding.EncodeToString([]byte(fakeGitHubToken())), "hex": hex.EncodeToString([]byte(fakeGitHubToken()))} {
		first, second := value[:len(value)/2], value[len(value)/2:]
		filler := conversationText(r, 40<<10)
		for step, tail := range [][]string{{first, filler}, {filler, second}, {filler}} {
			if got := scanConversation(t, ctx, sc, history, tail...); !got.Clean {
				t.Fatalf("%s: step %d refused: %s %v", name, step, got.Reason, dlpMatchNames(got.DLPMatches))
			}
		}
		if got := scanConversation(t, ctx, sc, history, first, second); got.Clean || !strings.Contains(strings.Join(dlpMatchNames(got.DLPMatches), ","), "GitHub") {
			t.Errorf("%s: the halves passed side by side: %v", name, dlpMatchNames(got.DLPMatches))
		}
	}
}

// A requester without a bound identity is known by the credential it presents, and
// shares nothing with another client, credential or destination.
func TestScanReuseScope(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	bearer := func(s string) http.Header { return http.Header{"Authorization": {s}} }
	type requester struct {
		agent, client string
		auth          envelope.ActorAuth
		host          string
		header        http.Header
	}
	one := requester{"", "192.0.2.10", "", "api.vendor.example", bearer("Bearer one")}
	for name, tc := range map[string]struct {
		first, second requester
		shared        bool
	}{
		"same credential":        {one, one, true},
		"host in capitals":       {one, requester{"", "192.0.2.10", "", "API.vendor.example", bearer("Bearer one")}, true},
		"other credential":       {one, requester{"", "192.0.2.10", "", "api.vendor.example", bearer("Bearer two")}, false},
		"other header":           {one, requester{"", "192.0.2.10", "", "api.vendor.example", http.Header{"X-Api-Key": {"Bearer one"}}}, false},
		"other client":           {one, requester{"", "192.0.2.11", "", "api.vendor.example", bearer("Bearer one")}, false},
		"other host":             {one, requester{"", "192.0.2.10", "", "other.vendor.example", bearer("Bearer one")}, false},
		"claimed agent":          {one, requester{"agent", "192.0.2.10", envelope.ActorAuthSelfDeclared, "api.vendor.example", bearer("Bearer one")}, false},
		"no credential":          {requester{"", "192.0.2.10", "", "api.vendor.example", nil}, requester{"", "192.0.2.10", "", "api.vendor.example", nil}, false},
		"empty credential":       {requester{"", "192.0.2.10", "", "api.vendor.example", bearer("")}, requester{"", "192.0.2.10", "", "api.vendor.example", bearer("")}, false},
		"whitespace credential":  {requester{"", "192.0.2.10", "", "api.vendor.example", bearer("   ")}, requester{"", "192.0.2.10", "", "api.vendor.example", bearer("   ")}, false},
		"bound":                  {requester{"agent", "192.0.2.10", envelope.ActorAuthBound, "a.example", nil}, requester{"agent", "192.0.2.10", envelope.ActorAuthBound, "b.example", nil}, true},
		"bound and same name":    {requester{"agent", "192.0.2.10", envelope.ActorAuthBound, "api.vendor.example", nil}, requester{"agent", "192.0.2.10", "", "api.vendor.example", bearer("Bearer one")}, false},
		"no address":             {requester{"", "", "", "api.vendor.example", bearer("Bearer one")}, requester{"", "", "", "api.vendor.example", bearer("Bearer one")}, false},
		"split over two headers": {requester{"", "192.0.2.10", "", "api.vendor.example", http.Header{"Authorization": {"a", "b"}}}, requester{"", "192.0.2.10", "", "api.vendor.example", http.Header{"Authorization": {"ab"}}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			scan := func(r requester) int {
				ctx := requestFieldContext(t.Context(), r.agent, r.client, r.auth, r.host, r.header)
				if got := scanConversation(t, ctx, sc, []string{"an ordinary message", "and another one"}); !got.Clean {
					t.Fatal(got.Reason)
				}
				return sc.CleanRequestFields()
			}
			first, second := scan(tc.first), scan(tc.second)
			if shared := first > 0 && first == second; shared != tc.shared {
				t.Fatalf("%d fields known after one request and %d after two", first, second)
			}
		})
	}
}

// A long conversation passes message by message, and a value is found in it.
func TestLongConversationTurns(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	r := rand.New(rand.NewSource(2)) // #nosec G404 -- deterministic synthetic text.
	dense := `key := "a%20b%2Fc" <b>x</b> &lt;t&gt; caf\u00e9 \\u005cn flags=3D7 `
	var messages []string
	size, count := 600<<10, 12
	if raceEnabled {
		size, count = 160<<10, 4
	}
	for i := range count {
		messages = append(messages, fmt.Sprintf("turn %d ", i)+strings.Repeat(dense, 40)+conversationText(r, size/count))
	}
	ctx := requestFieldContext(t.Context(), "", "192.0.2.10", "", "api.vendor.example", http.Header{"X-Api-Key": {"one"}})
	for n := count - 2; n <= count; n++ {
		if got := scanConversation(t, ctx, sc, messages[:n]); !got.Clean {
			t.Fatalf("%d messages refused: %s %s %v", n, got.Reason, got.ScanError, dlpMatchNames(got.DLPMatches))
		}
	}
	messages[1] += " " + fakeGitHubToken()
	if got := scanConversation(t, ctx, sc, messages); got.Clean || !strings.Contains(strings.Join(dlpMatchNames(got.DLPMatches), ","), "GitHub") {
		t.Fatalf("value not found: %v", dlpMatchNames(got.DLPMatches))
	}
}

// A SigV4-exempted presigned URL on an authorized route must never poison the
// section memo for another path on the same host.
func TestSigV4RouteDoesNotPoisonUnauthorizedPath(t *testing.T) {
	cfg := sigV4CredentialRouteTestConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	r := rand.New(rand.NewSource(9)) // #nosec G404 -- deterministic synthetic text.
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any{"messages": []string{conversationText(r, 140<<10), sigV4CredentialRouteTestURL()}}); err != nil {
		t.Fatal(err)
	}
	body := raw.Bytes()
	ctx := requestFieldContext(t.Context(), "", "192.0.2.10", "", "api.vendor.example", http.Header{"Authorization": {"Bearer same"}})
	_, allowed := scanRequestBody(ctx, BodyScanRequest{
		policy: cfg, Body: bytes.NewReader(body), Method: http.MethodPost, Scheme: "https", Host: "api.vendor.example", Path: "/v1/graphql", EntropyRoutePath: "/v1/graphql",
		ContentType: contentTypeJSON, MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionBlock,
		SigV4CredentialRoutes: cfg.RequestBodyScanning.SigV4CredentialRoutes,
	})
	if !allowed.Clean {
		t.Fatalf("authorized SigV4 route blocked: %s %v", allowed.Reason, dlpMatchNames(allowed.DLPMatches))
	}
	_, unauthorized := scanRequestBody(ctx, BodyScanRequest{
		policy: cfg, Body: bytes.NewReader(body), Method: http.MethodPost, Scheme: "https", Host: "api.vendor.example", Path: "/exfil", EntropyRoutePath: "/exfil",
		ContentType: contentTypeJSON, MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionBlock,
		SigV4CredentialRoutes: cfg.RequestBodyScanning.SigV4CredentialRoutes,
	})
	if unauthorized.Clean || !strings.Contains(strings.Join(dlpMatchNames(unauthorized.DLPMatches), ","), "AWS Access ID") {
		t.Fatalf("unauthorized path bypassed via SigV4 memo: clean=%v matches=%v", unauthorized.Clean, dlpMatchNames(unauthorized.DLPMatches))
	}
}
