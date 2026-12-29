// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"gopkg.in/yaml.v3"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/door"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const (
	doorTestResource = "https://resource.example/mcp"
	doorTestIssuer   = "https://issuer.example"
)

type doorFixture struct {
	verifier *door.Verifier
	token    func(string) string
	keysPath string
	keys     []byte
}

func newDoorFixture(t *testing.T, mode string) doorFixture {
	t.Helper()
	cfg := config.MCPDoor{
		Enabled: true, Mode: mode, Issuer: doorTestIssuer, Audience: doorTestResource,
		Enrollments:    []config.MCPDoorEnrollment{{Subject: "a", ClientID: "cloud"}, {Subject: "b", ClientID: "cloud"}},
		RequiredScopes: []string{"tools:read"},
	}
	claims := func(name string) map[string]any {
		c := map[string]any{
			"active": true, "iss": doorTestIssuer, "aud": doorTestResource, "sub": "a", "client_id": "cloud",
			"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Hour).Unix(), "jti": "fixture", "scope": "tools:read",
		}
		switch name {
		case "b", "selector-fixture-b":
			c["sub"] = "b"
		case "bad":
			c["active"] = false
		case "incomplete":
			delete(c, "sub")
		case "expired":
			c["exp"] = time.Now().Add(-time.Second).Unix()
		case "wrong-audience":
			c["aud"] = "https://other.example"
		case "wrong-issuer":
			c["iss"] = "https://other.example"
		case "unenrolled":
			c["client_id"] = "unknown"
		case "denied":
			c["scope"] = "tools:write"
		}
		return c
	}
	if mode == config.MCPDoorIntrospection {
		cfg.TimeoutSeconds = 1
		cfg.ClientID = "verifier"
		cfg.ClientSecretFile = filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(cfg.ClientSecretFile, []byte("fixture-secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Error(err)
			}
			token := r.Form.Get("token")
			if token == "timeout" {
				select {
				case <-r.Context().Done():
				case <-t.Context().Done():
				}
				return
			}
			if token == "unavailable" {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if token == "bad-response" {
				_, _ = io.WriteString(w, "{")
				return
			}
			_ = json.NewEncoder(w).Encode(claims(token))
		}))
		t.Cleanup(srv.Close)
		cfg.IntrospectionURL = srv.URL
		v, err := door.New(door.Options{Config: cfg, Transport: srv.Client().Transport})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(v.Close)
		return doorFixture{verifier: v, token: func(s string) string { return s }, keysPath: cfg.ClientSecretFile, keys: []byte("fixture-secret")}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "pinned"}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.JWKSFile = filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(cfg.JWKSFile, keys, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := door.New(door.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return doorFixture{verifier: v, keysPath: cfg.JWKSFile, keys: keys, token: func(name string) string {
		if name == "bad" {
			return "invalid.jwt.token"
		}
		if name == "none" {
			return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt"}`)) + ".e30."
		}
		signingKey := key
		if name == "wrong-key" {
			signingKey = other
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: signingKey, KeyID: "pinned"}}, (&jose.SignerOptions{}).WithType("at+jwt"))
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(claims(name))
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signer.Sign(body)
		if err != nil {
			t.Fatal(err)
		}
		token, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}}
}

func doorRPC(t *testing.T, base, method, token string, body []byte, modify func(*http.Request)) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, base+"/", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", currentMCPVersion)
	frame := ParseMCPFrame(body)
	if method == http.MethodPost {
		req.Header.Set("Mcp-Method", frame.Method)
		if frame.RoutingName != "" {
			req.Header.Set("Mcp-Name", frame.RoutingName)
		}
	}
	if modify != nil {
		modify(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestHTTPListener_DoorDenials(t *testing.T) {
	for _, mode := range []string{config.MCPDoorJWT, config.MCPDoorIntrospection} {
		t.Run(mode, func(t *testing.T) {
			f := newDoorFixture(t, mode)
			var dials atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
			defer upstream.Close()
			opts := MCPProxyOpts{
				ListenerDoor: f.verifier, Scanner: testScannerForHTTP(t),
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					dials.Add(1)
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			}
			base, _ := startListenerProxyWithOpts(t, upstream.URL, opts)
			cases := []struct {
				name, token string
				status      int
				modify      func(*http.Request)
			}{
				{"bad", "bad", 401, nil},
				{"incomplete", "incomplete", 401, nil},
				{"expired", "expired", 401, nil},
				{"wrong audience", "wrong-audience", 401, nil},
				{"wrong issuer", "wrong-issuer", 401, nil},
				{"unenrolled", "unenrolled", 403, nil},
				{"denied scope", "denied", 403, nil},
				{"missing", "a", 401, func(r *http.Request) { r.Header.Del("Authorization") }},
				{"malformed", "a", 400, func(r *http.Request) { r.Header.Add("Authorization", "Bearer other") }},
				{"query token", "a", 400, func(r *http.Request) { r.URL.RawQuery = "access_token=other" }},
				{"query only", "a", 400, func(r *http.Request) { r.Header.Del("Authorization"); r.URL.RawQuery = "access_token=other" }},
				{"static proxy bearer", "a", 400, func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Bearer other") }},
			}
			if mode == config.MCPDoorJWT {
				cases = append(cases, struct {
					name, token string
					status      int
					modify      func(*http.Request)
				}{"unsigned", "none", 401, nil},
					struct {
						name, token string
						status      int
						modify      func(*http.Request)
					}{"wrong key", "wrong-key", 401, nil})
			} else {
				cases = append(cases, struct {
					name, token string
					status      int
					modify      func(*http.Request)
				}{"unavailable", "unavailable", 503, nil},
					struct {
						name, token string
						status      int
						modify      func(*http.Request)
					}{"bad response", "bad-response", 503, nil})
			}
			if mode == config.MCPDoorIntrospection {
				cases = append(cases, struct {
					name, token string
					status      int
					modify      func(*http.Request)
				}{"timeout", "timeout", http.StatusServiceUnavailable, nil})
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
						resp := doorRPC(t, base, method, f.token(tc.token), principalControlToolsList(1), tc.modify)
						defer func() { _ = resp.Body.Close() }()
						if resp.StatusCode != tc.status {
							b, _ := io.ReadAll(resp.Body)
							t.Fatalf("%s status %d want %d: %s", method, resp.StatusCode, tc.status, b)
						}
						if tc.status == 401 && !strings.Contains(resp.Header.Get("WWW-Authenticate"), "Bearer resource_metadata=") {
							t.Fatal("missing local challenge")
						}
						if resp.Header.Get("Proxy-Authenticate") != "" {
							t.Fatal("proxy challenge used for OAuth")
						}
						if dials.Load() != 0 {
							t.Fatalf("denial dialed upstream %d times", dials.Load())
						}
					}
				})
			}
			{
				if err := os.Remove(f.keysPath); err != nil {
					t.Fatal(err)
				}
				resp := doorRPC(t, base, http.MethodPost, f.token("a"), principalControlToolsList(1), nil)
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusServiceUnavailable || dials.Load() != 0 {
					t.Fatal("missing verifier material did not fail closed")
				}
				if err := os.WriteFile(f.keysPath, f.keys, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestHTTPListener_DoorPrincipalIsolation(t *testing.T) {
	for _, mode := range []string{config.MCPDoorJWT, config.MCPDoorIntrospection} {
		t.Run(mode, func(t *testing.T) {
			f := newDoorFixture(t, mode)
			upstream, calls := principalStateUpstream(t)
			opts := principalStateOpts(t, "")
			opts.ListenerDoor = f.verifier
			base, _ := startListenerProxyWithOpts(t, upstream.URL, opts)
			request := func(id int, tool, subject string) string {
				body := principalControlToolCall(id, tool, `{"client_id":"forged","subject":"b"}`)
				resp := doorRPC(t, base, http.MethodPost, f.token(subject), body, func(r *http.Request) {
					r.Header.Set("X-Client-ID", "forged")
					r.Header.Set("X-Subject", "b")
					r.Header.Set("Mcp-Session-Id", "shared-client-session")
				})
				defer func() { _ = resp.Body.Close() }()
				b, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status %d: %s", resp.StatusCode, b)
				}
				return string(b)
			}
			if b := request(1, "read_file", "a"); strings.Contains(b, "chain pattern") {
				t.Fatal(b)
			}
			if b := request(2, "bash_exec", "b"); strings.Contains(b, "chain pattern") {
				t.Fatalf("subject b inherited state: %s", b)
			}
			if b := request(3, "bash_exec", "a"); !strings.Contains(b, "chain pattern") {
				t.Fatalf("subject a lost state through forged identifiers: %s", b)
			}
			if calls.Load() != 2 {
				t.Fatalf("calls %d want 2", calls.Load())
			}
		})
	}
}

func TestHTTPListener_DoorReceiptCaller(t *testing.T) {
	fixture := newDoorFixture(t, config.MCPDoorJWT)
	opts, writer, observer := localMCPReceiptFixture(t, v3MCPMatrixRow{required: true}, "mcp_http_listener")
	opts.ListenerDoor = fixture.verifier
	opts.ListenerAllowedOrigins = []string{doorTestOrigin}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
	}))
	defer upstream.Close()
	base, _ := startListenerProxyWithOpts(t, upstream.URL, opts)
	for _, subject := range []string{"a", "b"} {
		resp := doorRPC(t, base, http.MethodPost, fixture.token(subject), principalControlToolsList(1), nil)
		_, err := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("subject %s: response status = %d, read error = %v", subject, resp.StatusCode, err)
		}
	}
	testwait.For(t, time.Second, func() bool {
		actions, err := decodeMCPMatrixActions(observer.dir)
		return err == nil && len(actions) >= 8
	}, "both exchanges settled")
	actions := localMCPReceiptActions(t, writer, observer.dir)
	principals := make(map[string]string)
	counts := make(map[string]int)
	for _, action := range actions {
		caller := action.Caller
		if caller.Authn != "mcp_door_verified" || caller.Issuer != doorTestIssuer ||
			caller.Resource != doorTestResource || caller.ClientID != "cloud" ||
			action.Principal == "local" || action.Principal == "" {
			t.Errorf("incorrect verified caller for %s/%s: %+v", action.EffectBoundary, action.Phase, caller)
		}
		if prior, ok := principals[caller.Subject]; ok && prior != action.Principal {
			t.Errorf("subject %s used inconsistent principals", caller.Subject)
		}
		principals[caller.Subject] = action.Principal
		counts[caller.Subject]++
	}
	if len(actions) != 8 || counts["a"] != 4 || counts["b"] != 4 || principals["a"] == principals["b"] {
		t.Fatalf("expected four receipts per subject and distinct principals, got %v and %v", counts, principals)
	}
}

func TestHTTPListener_DoorReplyDelivery(t *testing.T) {
	fixture := newDoorFixture(t, config.MCPDoorJWT)
	opts, writer, observer := localMCPReceiptFixture(t, v3MCPMatrixRow{required: true}, "mcp_http_listener")
	opts.ListenerDoor = fixture.verifier
	opts.Scanner = noLanguageScanner(t, languageOwnRule)
	const sample = "sample result"
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		id := calls.Add(1)
		text := sample
		if id == 2 {
			text = languageOwnPhrase
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, toolResultLine(int(id), text))
	}))
	defer upstream.Close()
	base, _ := startListenerProxyWithOpts(t, upstream.URL, opts)
	token := fixture.token("a")
	for id := 1; id <= 3; id++ {
		resp := doorRPC(t, base, http.MethodPost, token, principalControlToolCall(id, "read_sample", ""), nil)
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || int(calls.Load()) != id {
			t.Fatalf("request %d: HTTP %d, %d calls, read error %v", id, resp.StatusCode, calls.Load(), err)
		}
		var reply struct {
			ID     int
			Error  json.RawMessage
			Result *struct{ Content []struct{ Text string } }
		}
		if err := json.Unmarshal(body, &reply); err != nil || reply.ID != id {
			t.Fatalf("request %d: invalid reply %s (%v)", id, body, err)
		}
		if id == 2 {
			assertLocalMCPErrors(t, string(body), "2")
			if reply.Result != nil || bytes.Contains(body, []byte(languageOwnPhrase)) {
				t.Fatal("withheld result reached the client")
			}
		} else if reply.Error != nil || reply.Result == nil || len(reply.Result.Content) != 1 || reply.Result.Content[0].Text != sample {
			t.Fatalf("request %d: expected the sample, got %s", id, body)
		}
	}

	// All three deliveries completed. The middle one delivered a denial.
	actions := localMCPReceiptActions(t, writer, observer.dir)
	assertLocalMCPDeliveries(t, actions, "1", "2", "3")
	sends := make(map[string]string)
	var blocks int
	for _, a := range actions {
		caller := a.Caller
		if caller.Authn != "mcp_door_verified" || caller.Subject != "a" || caller.ClientID != "cloud" ||
			caller.Issuer != doorTestIssuer || caller.Resource != doorTestResource {
			t.Fatalf("request %s: wrong caller on %s/%s: %+v", a.RequestID, a.EffectBoundary, a.Phase, caller)
		}
		if a.EffectBoundary == mcpUpstreamSendBoundary && a.Phase == "intent" {
			if sends[a.RequestID] != "" {
				t.Fatalf("duplicate upstream send: %+v", a)
			}
			sends[a.RequestID] = a.ActionID
		}
		if a.Phase == "outcome" && a.OutcomeClass != "completed" {
			t.Fatalf("unexpected outcome: %+v", a)
		}
		if a.Phase == "decision" && a.Verdict == config.ActionBlock {
			blocks++
			if a.RequestID != "2" || a.EffectBoundary != mcpDownstreamDeliveryBoundary ||
				a.ParentActionID == "" || a.ParentActionID != sends["2"] {
				t.Fatalf("block did not identify the second upstream reply: %+v", a)
			}
		}
	}
	if len(sends) != 3 || blocks != 1 {
		t.Fatalf("got %d sends and %d blocks, want 3 sends and 1 block", len(sends), blocks)
	}
}

func TestHTTPListener_DoorCredentialConsumptionAndDiscovery(t *testing.T) {
	for _, mode := range []string{config.MCPDoorJWT, config.MCPDoorIntrospection} {
		t.Run(mode, func(t *testing.T) {
			f := newDoorFixture(t, mode)
			var calls atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" {
					t.Error("door credential forwarded upstream")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
			}))
			defer upstream.Close()
			base, _ := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{ListenerDoor: f.verifier, Scanner: testScannerForHTTP(t), ListenerAllowedOrigins: []string{doorTestOrigin}})
			resp := doorRPC(t, base, http.MethodPost, f.token("a"), principalControlToolsList(1), nil)
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK || calls.Load() != 1 {
				b, _ := io.ReadAll(resp.Body)
				t.Fatalf("valid admission: %d %s", resp.StatusCode, b)
			}
			metadataReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+f.verifier.MetadataPath(), nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err = http.DefaultClient.Do(metadataReq)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), doorTestResource) || calls.Load() != 1 {
				t.Fatalf("metadata: %d %s", resp.StatusCode, b)
			}
			assertDoorCORS(t, base, f)
		})
	}
}

const doorTestOrigin = "https://client.example"

// assertDoorCORS checks that an allowed browser origin can read the public
// metadata and the OAuth challenge, and that other origins are refused.
func assertDoorCORS(t *testing.T, base string, f doorFixture) {
	t.Helper()
	get := func(origin string) *http.Response {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+f.verifier.MetadataPath(), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	allowed := get(doorTestOrigin)
	body, err := io.ReadAll(allowed.Body)
	_ = allowed.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if allowed.StatusCode != http.StatusOK || allowed.Header.Get("Access-Control-Allow-Origin") != doorTestOrigin || !strings.Contains(string(body), doorTestResource) {
		t.Fatalf("allowed-origin metadata: %d acao=%q %s", allowed.StatusCode, allowed.Header.Get("Access-Control-Allow-Origin"), body)
	}
	denied := get("https://other.example")
	_ = denied.Body.Close()
	if denied.StatusCode != http.StatusForbidden || denied.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("disallowed-origin metadata: %d", denied.StatusCode)
	}
	challenge := doorRPC(t, base, http.MethodPost, f.token("expired"), principalControlToolsList(1), func(r *http.Request) {
		r.Header.Set("Origin", doorTestOrigin)
	})
	_ = challenge.Body.Close()
	if challenge.StatusCode != http.StatusUnauthorized || challenge.Header.Get("WWW-Authenticate") == "" ||
		!strings.Contains(challenge.Header.Get("Access-Control-Expose-Headers"), "WWW-Authenticate") {
		t.Fatalf("browser challenge: %d expose=%q", challenge.StatusCode, challenge.Header.Get("Access-Control-Expose-Headers"))
	}
}

// TestHTTPListener_DoorNotificationDenialUnderBlockAll keeps the door's 403
// for a refused notification once adaptive enforcement blocks the session.
func TestHTTPListener_DoorNotificationDenialUnderBlockAll(t *testing.T) {
	f := newDoorFixture(t, config.MCPDoorJWT)
	for _, door := range []bool{false, true} {
		t.Run(fmt.Sprint(door), func(t *testing.T) {
			var dials atomic.Int32
			blockAll := true
			opts := MCPProxyOpts{
				Scanner:  testScannerForHTTP(t),
				InputCfg: newHTTPInputCfg(config.ActionBlock),
				PolicyCfg: &policy.Config{Action: config.ActionBlock, Rules: []*policy.CompiledRule{
					{Name: "restricted-tool", ToolPattern: regexp.MustCompile("^restricted$"), Action: config.ActionBlock},
				}},
				AdaptiveCfg: &config.AdaptiveEnforcement{
					Enabled:             true,
					EscalationThreshold: 1,
					Levels:              config.EscalationLevels{Elevated: config.EscalationActions{BlockAll: &blockAll}},
				},
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					dials.Add(1)
					return nil, errors.New("unexpected upstream dial")
				},
				Store: &principalControlAirlockStore{},
			}
			token := "legacy"
			if door {
				opts.ListenerDoor = f.verifier
				token = f.token("a")
			} else {
				opts.ListenerBearerToken = token
			}
			base, _ := startListenerProxyWithOpts(t, "http://127.0.0.1:1", opts)
			secret := "sk-ant-" + strings.Repeat("x", 25)
			first := doorRPC(t, base, http.MethodPost, token, principalControlToolCall(1, "echo", fmt.Sprintf(`{"value":%q}`, secret)), nil)
			firstBody, _ := io.ReadAll(first.Body)
			_ = first.Body.Close()
			if !strings.Contains(string(firstBody), "session_deny") {
				t.Fatalf("session not escalated to block_all: %d %s", first.StatusCode, firstBody)
			}
			notification := bytes.Replace(principalControlToolCall(2, "restricted", "{}"), []byte(`"id":2,`), nil, 1)
			resp := doorRPC(t, base, http.MethodPost, token, notification, nil)
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			want := http.StatusAccepted
			if door {
				want = http.StatusForbidden
			}
			if resp.StatusCode != want || len(body) != 0 || dials.Load() != 0 {
				t.Fatalf("notification under block_all: %d want %d body=%s dials=%d", resp.StatusCode, want, body, dials.Load())
			}
		})
	}
}

// TestDoorPolicyNotificationKeeps403UnderBlockAll drives the adaptive
// projection directly: an escalated session must not turn the door's 403 for a
// refused notification into the 202 used by bearer listeners.
func TestDoorPolicyNotificationKeeps403UnderBlockAll(t *testing.T) {
	f := newDoorFixture(t, config.MCPDoorJWT)
	for _, door := range []bool{false, true} {
		t.Run(fmt.Sprint(door), func(t *testing.T) {
			cfg := adaptiveCfgEnabled()
			cfg.Levels.Elevated.BlockAll = boolPtr(true)
			opts := MCPProxyOpts{Rec: &mockRecorder{level: 1}, AdaptiveCfg: cfg}
			status := http.StatusAccepted
			if door {
				opts.ListenerDoor = f.verifier
				status = http.StatusForbidden
			}
			response := httptest.NewRecorder()
			descriptor := mcpDenialAudit{kind: "policy"}
			w := &mcpListenerDenialWriter{ResponseWriter: response, opts: opts, descriptor: &descriptor, notification: true}
			w.WriteHeader(status)
			if response.Code != status || response.Header().Get(blockreason.HeaderReason) != string(blockreason.EscalationLevel) {
				t.Fatalf("projected notification: %d reason=%q, want %d with the escalation reason", response.Code, response.Header().Get(blockreason.HeaderReason), status)
			}
		})
	}
}

func TestHTTPListener_DoorNonLoopbackAndFallback(t *testing.T) {
	f := newDoorFixture(t, config.MCPDoorJWT)
	for _, tc := range []struct {
		name   string
		modify func(*MCPProxyOpts)
	}{
		{"static token", func(o *MCPProxyOpts) { o.ListenerBearerToken = "fixture" }},
		{"static refresh", func(o *MCPProxyOpts) { o.ListenerBearerTokenFn = func() (string, error) { return "", nil } }},
		{"anonymous", func(o *MCPProxyOpts) { o.ListenerAllowUnauthenticated = true }},
		{"alternate resolver", func(o *MCPProxyOpts) {
			o.ListenerPrincipalResolver = func(*http.Request) (ListenerPrincipal, error) { return ListenerPrincipal{}, nil }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ln.Close() }()
			opts := MCPProxyOpts{ListenerDoor: f.verifier}
			tc.modify(&opts)
			if err := RunHTTPListenerProxy(t.Context(), ln, "http://127.0.0.1:1", io.Discard, opts); err == nil {
				t.Fatal("door accepted fallback authentication")
			}
		})
	}
	// A real wildcard bind must be admitted solely by the configured door.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- RunHTTPListenerProxy(ctx, ln, "http://127.0.0.1:1", io.Discard, MCPProxyOpts{ListenerDoor: f.verifier})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	base := fmt.Sprintf("http://127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port)
	waitForHTTPHealth(t, base)
	resp := doorRPC(t, base, http.MethodPost, "invalid", principalControlToolsList(1), nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("non-loopback status %d", resp.StatusCode)
	}
}

func TestHTTPListener_DoorOffRegression(t *testing.T) {
	upstream, calls := principalStateUpstream(t)
	base, _ := startListenerProxyWithOpts(t, upstream.URL, MCPProxyOpts{Scanner: testScannerForHTTP(t), ListenerBearerToken: "fixture"})
	resp := doorRPC(t, base, http.MethodPost, "wrong", principalControlToolsList(1), nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusProxyAuthRequired || resp.Header.Get("Proxy-Authenticate") == "" || resp.Header.Get("WWW-Authenticate") != "" || calls.Load() != 0 {
		t.Fatal("door-off static authentication changed")
	}
}

func TestHTTPListener_DoorToolPolicyDenial(t *testing.T) {
	for _, mode := range []string{config.MCPDoorJWT, config.MCPDoorIntrospection} {
		t.Run(mode, func(t *testing.T) {
			f := newDoorFixture(t, mode)
			for _, enabled := range []bool{false, true} {
				t.Run(fmt.Sprint(enabled), func(t *testing.T) {
					var dials atomic.Int32
					opts := MCPProxyOpts{
						Scanner:  testScannerForHTTP(t),
						InputCfg: newHTTPInputCfg(config.ActionBlock),
						PolicyCfg: &policy.Config{Action: config.ActionBlock, Rules: []*policy.CompiledRule{
							{Name: "restricted-tool", ToolPattern: regexp.MustCompile("^restricted$"), Action: config.ActionBlock},
						}},
						DialContext: func(context.Context, string, string) (net.Conn, error) {
							dials.Add(1)
							return nil, errors.New("unexpected upstream dial")
						},
					}
					token := "legacy"
					if enabled {
						opts.ListenerDoor = f.verifier
						token = f.token("a")
					} else {
						opts.ListenerBearerToken = token
					}
					base, _ := startListenerProxyWithOpts(t, "http://127.0.0.1:1", opts)
					resp := doorRPC(t, base, http.MethodPost, token, principalControlToolCall(1, "restricted", "{}"), nil)
					defer func() { _ = resp.Body.Close() }()
					want := http.StatusOK
					if enabled {
						want = http.StatusForbidden
					}
					body, err := io.ReadAll(resp.Body)
					if err != nil {
						t.Fatal(err)
					}
					if resp.StatusCode != want || !strings.Contains(string(body), errPolicyBlocked) || dials.Load() != 0 {
						t.Fatalf("tool denial status=%d want=%d dials=%d body=%s", resp.StatusCode, want, dials.Load(), body)
					}
					notification := bytes.Replace(principalControlToolCall(1, "restricted", "{}"), []byte(`"id":1,`), nil, 1)
					noteResp := doorRPC(t, base, http.MethodPost, token, notification, nil)
					defer func() { _ = noteResp.Body.Close() }()
					noteBody, err := io.ReadAll(noteResp.Body)
					if err != nil {
						t.Fatal(err)
					}
					noteWant := http.StatusAccepted
					if enabled {
						noteWant = http.StatusForbidden
					}
					if noteResp.StatusCode != noteWant || len(noteBody) != 0 || dials.Load() != 0 {
						t.Fatalf("notification denial: %d body=%s dials=%d", noteResp.StatusCode, noteBody, dials.Load())
					}
				})
			}
		})
	}
}

func TestHTTPListener_DoorCallerSelectors(t *testing.T) {
	for _, mode := range []string{config.MCPDoorJWT, config.MCPDoorIntrospection} {
		t.Run(mode, func(t *testing.T) {
			f := newDoorFixture(t, mode)
			for _, tc := range []struct {
				selector, allowed, denied string
			}{
				{"callers", "a", "b"},
				{"except_callers", "b", "a"},
			} {
				t.Run(tc.selector, func(t *testing.T) {
					upstream, calls := principalStateUpstream(t)
					var dials atomic.Int32
					dialer := &net.Dialer{}
					opts, writer, observer := localMCPReceiptFixture(t, v3MCPMatrixRow{required: true}, "mcp_http_listener")
					opts.ListenerDoor = f.verifier
					opts.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
						dials.Add(1)
						return dialer.DialContext(ctx, network, addr)
					}
					const ruleName = "restricted-caller"
					var rule config.ToolPolicyRule
					raw := "name: " + ruleName + "\ntool_pattern: '^restricted$'\n" + tc.selector + ": [{subject: b, client_id: cloud}]\n"
					if err := yaml.Unmarshal([]byte(raw), &rule); err != nil {
						t.Fatal(err)
					}
					opts.PolicyCfg = policy.New(config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: []config.ToolPolicyRule{rule}})
					base, _ := startListenerProxyWithOpts(t, upstream.URL, opts)

					var deniedToken string
					for _, req := range []struct {
						subject, hint string
						status        int
						dialCount     int32
					}{
						{tc.denied, tc.allowed, http.StatusForbidden, 0},
						{tc.allowed, tc.denied, http.StatusOK, 1},
					} {
						token := f.token("selector-fixture-" + req.subject)
						if req.status == http.StatusForbidden {
							deniedToken = token
						}
						hints := fmt.Sprintf(`{"subject":%q,"client_id":"cloud"}`, req.hint)
						body := bytes.Replace(principalControlToolCall(1, "restricted", hints), []byte(`"_meta":{`),
							[]byte(fmt.Sprintf(`"subject":%q,"client_id":"cloud","_meta":{"subject":%q,"client_id":"cloud",`, req.hint, req.hint)), 1)
						resp := doorRPC(t, base, http.MethodPost, token, body, func(r *http.Request) {
							r.Header.Set("X-Subject", req.hint)
							r.Header.Set("X-Client-ID", "cloud")
						})
						response, err := io.ReadAll(resp.Body)
						_ = resp.Body.Close()
						if err != nil || resp.StatusCode != req.status || dials.Load() != req.dialCount || calls.Load() != req.dialCount {
							t.Fatalf("subject %s: status %d, dials %d, calls %d, body %s, read error %v", req.subject, resp.StatusCode, dials.Load(), calls.Load(), response, err)
						}
					}

					denials := 0
					for _, action := range localMCPReceiptActions(t, writer, observer.dir) {
						encoded, err := json.Marshal(action)
						if err != nil {
							t.Fatal(err)
						}
						if bytes.Contains(encoded, []byte(deniedToken)) {
							t.Fatal("receipt included the denied request's bearer token")
						}
						if action.Phase != "decision" || action.Verdict != config.ActionBlock {
							continue
						}
						denials++
						caller := action.Caller
						if action.Layer != mcpReceiptLayerPolicy || action.Pattern != ruleName || caller.Authn != "mcp_door_verified" ||
							caller.Subject != tc.denied || caller.ClientID != "cloud" || caller.Issuer != doorTestIssuer || caller.Resource != doorTestResource {
							t.Fatalf("wrong rule or caller in policy denial: %+v", action)
						}
					}
					if denials != 1 {
						t.Fatalf("signed policy denials = %d, want 1", denials)
					}
				})
			}
		})
	}
}

func TestHTTPListener_DoorMissingPolicyIdentity(t *testing.T) {
	f := newDoorFixture(t, config.MCPDoorIntrospection)
	pair := config.MCPDoorEnrollment{Subject: "a", ClientID: "cloud"}
	msg := principalControlToolCall(1, "restricted", "{}")
	pc := policy.New(config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: []config.ToolPolicyRule{
		{Name: "restricted", ToolPattern: "^restricted$", Callers: []config.MCPDoorEnrollment{pair}},
	}})
	for _, tc := range []struct {
		name      string
		verifier  *door.Verifier
		wantBlock bool
	}{
		{"door expects verified identity", f.verifier, true},
		{"no door", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := MCPProxyOpts{PolicyCfg: pc, ListenerDoor: tc.verifier}
			got := EvaluateMCPInputGates(t.Context(), ParseMCPFrame(msg), msg, "", opts, config.ActionBlock, config.ActionBlock, false)
			if (got.PolicyVerdict.Action == config.ActionBlock) != tc.wantBlock {
				t.Fatalf("policy verdict = %+v, want block = %v", got.PolicyVerdict, tc.wantBlock)
			}
		})
	}
}

func TestHTTPListener_DoorSelectorWarnDoesNotBlock(t *testing.T) {
	f := newDoorFixture(t, config.MCPDoorIntrospection)
	upstream, calls := principalStateUpstream(t)
	opts := MCPProxyOpts{Scanner: testScannerForHTTP(t), ListenerDoor: f.verifier}
	opts.PolicyCfg = policy.New(config.MCPToolPolicy{Enabled: true, Action: config.ActionWarn, Rules: []config.ToolPolicyRule{
		{Name: "warn-caller", ToolPattern: "^restricted$", Callers: []config.MCPDoorEnrollment{{Subject: "a", ClientID: "cloud"}}},
	}})
	base, _ := startListenerProxyWithOpts(t, upstream.URL, opts)
	resp := doorRPC(t, base, http.MethodPost, f.token("a"), principalControlToolCall(1, "restricted", "{}"), nil)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("caller-scoped warn returned %d with %d upstream calls", resp.StatusCode, calls.Load())
	}
}

type doorSyncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *doorSyncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *doorSyncLogBuffer) Take() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.buf.String()
	b.buf.Reset()
	return s
}

func startDoorListenerWithLog(t *testing.T, upstreamURL string, opts MCPProxyOpts) (string, *doorSyncLogBuffer) {
	t.Helper()
	ln := newListenerProxyTestListener(t)
	addr := ln.Addr().String()
	var logBuf doorSyncLogBuffer
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- RunHTTPListenerProxy(ctx, ln, upstreamURL, &logBuf, opts)
	}()
	listenProxyDrain(t, func() {
		cancel()
		ln.closeConnections()
	}, done)
	return "http://" + addr, &logBuf
}

func TestHTTPListener_DoorAuthFailureLogging(t *testing.T) {
	for _, mode := range []string{config.MCPDoorJWT, config.MCPDoorIntrospection} {
		t.Run(mode, func(t *testing.T) {
			f := newDoorFixture(t, mode)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			defer upstream.Close()
			base, logBuf := startDoorListenerWithLog(t, upstream.URL, MCPProxyOpts{
				ListenerDoor: f.verifier,
				Scanner:      testScannerForHTTP(t),
			})
			_ = logBuf.Take()

			secretQueryMarker := "query-" + "fixture-marker"
			secretBearerMarker := "opaque-bearer-" + "fixture-marker"
			cases := []struct {
				name, token, wantLog string
				status               int
				modify               func(*http.Request)
			}{
				{
					name: "missing bearer", token: "a", status: http.StatusUnauthorized,
					wantLog: "pipelock: listener authentication refused (401)",
					modify:  func(r *http.Request) { r.Header.Del("Authorization") },
				},
				{
					name: "invalid token", token: "wrong-audience", status: http.StatusUnauthorized,
					wantLog: "pipelock: listener authentication refused (401 invalid_token)",
				},
				{
					name: "malformed duplicate bearer", token: "a", status: http.StatusBadRequest,
					wantLog: "pipelock: listener authentication refused (400 invalid_request)",
					modify:  func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+secretBearerMarker) },
				},
				{
					name: "malformed query token", token: "a", status: http.StatusBadRequest,
					wantLog: "pipelock: listener authentication refused (400 invalid_request)",
					modify:  func(r *http.Request) { r.URL.RawQuery = "access_token=" + secretQueryMarker },
				},
				{
					name: "unenrolled caller", token: "unenrolled", status: http.StatusForbidden,
					wantLog: "pipelock: listener authentication refused (403)",
				},
				{
					name: "insufficient scope", token: "denied", status: http.StatusForbidden,
					wantLog: "pipelock: listener authentication refused (403 insufficient_scope)",
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tok := f.token(tc.token)
					resp := doorRPC(t, base, http.MethodPost, tok, principalControlToolsList(1), tc.modify)
					defer func() { _ = resp.Body.Close() }()
					if resp.StatusCode != tc.status {
						t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
					}
					logged := logBuf.Take()
					if !strings.Contains(logged, tc.wantLog) {
						t.Fatalf("log = %q, want %q", logged, tc.wantLog)
					}
					if strings.Contains(logged, "listener authentication unavailable") {
						t.Fatalf("expected refusal log, got unavailable: %q", logged)
					}
					if (len(tok) > 12 && strings.Contains(logged, tok)) ||
						strings.Contains(logged, secretQueryMarker) ||
						strings.Contains(logged, secretBearerMarker) {
						t.Fatalf("log leaked token or query credential: %q", logged)
					}
				})
			}

			t.Run("verifier unavailable", func(t *testing.T) {
				tok := f.token("a")
				if mode == config.MCPDoorJWT {
					if err := os.Remove(f.keysPath); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.WriteFile(f.keysPath, f.keys, 0o600) })
				} else {
					tok = f.token("unavailable")
				}
				resp := doorRPC(t, base, http.MethodPost, tok, principalControlToolsList(1), nil)
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusServiceUnavailable {
					t.Fatalf("status = %d, want 503", resp.StatusCode)
				}
				logged := logBuf.Take()
				if !strings.Contains(logged, "pipelock: listener authentication unavailable") {
					t.Fatalf("log = %q, want unavailable", logged)
				}
				if len(tok) > 12 && strings.Contains(logged, tok) {
					t.Fatalf("unavailable log leaked token: %q", logged)
				}
			})
		})
	}

	t.Run("non-door resolver outage keeps unavailable log", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer upstream.Close()
		resolverSecret := "resolver-" + "secret-fixture"
		base, logBuf := startDoorListenerWithLog(t, upstream.URL, MCPProxyOpts{
			Scanner: testScannerForHTTP(t),
			ListenerPrincipalResolver: func(*http.Request) (ListenerPrincipal, error) {
				return ListenerPrincipal{}, errors.New(resolverSecret)
			},
		})
		_ = logBuf.Take()
		resp := doorRPC(t, base, http.MethodPost, "", principalControlToolsList(1), func(r *http.Request) {
			r.Header.Del("Authorization")
		})
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}
		logged := logBuf.Take()
		if !strings.Contains(logged, "pipelock: listener authentication unavailable") {
			t.Fatalf("log = %q, want unavailable", logged)
		}
		if strings.Contains(logged, resolverSecret) {
			t.Fatalf("resolver outage log leaked error text: %q", logged)
		}
	})
}
