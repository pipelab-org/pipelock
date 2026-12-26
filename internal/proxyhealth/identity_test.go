// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxyhealth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testport"

	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
)

func validIdentityJSON(t *testing.T) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"status": "healthy", "identity": Identity{RuntimeSource: "loaded-runtime", Available: true, ActorAuth: envelope.ActorAuthConfigDefault, TrustedForIdentity: true}})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestGetIdentity(t *testing.T) {
	valid := validIdentityJSON(t)
	for _, tt := range []struct {
		name, body string
		status     int
		wantError  bool
	}{
		{"valid", valid, http.StatusOK, false},
		{"missing diagnostic", `{"status":"healthy"}`, http.StatusOK, true},
		{"bad JSON", `secret-sensitive-body`, http.StatusOK, true},
		{"not object", `[]`, http.StatusOK, true},
		{"trailing JSON", valid + `{}`, http.StatusOK, true},
		{"null field", strings.Replace(valid, `"available":true`, `"available":null`, 1), http.StatusOK, true},
		{"missing field", strings.Replace(valid, `"available":true,`, ``, 1), http.StatusOK, true},
		{"bad field", strings.Replace(valid, `"available":true`, `"available":"true"`, 1), http.StatusOK, true},
		{"duplicate field", strings.Replace(valid, `"available":true`, `"available":true,"available":false`, 1), http.StatusOK, true},
		{"unknown grade", strings.Replace(valid, `config-default`, `other-grade`, 1), http.StatusOK, true},
		{"missing source", strings.Replace(valid, `loaded-runtime`, `local-config`, 1), http.StatusOK, true},
		{"unavailable", strings.Replace(valid, `"available":true`, `"available":false`, 1), http.StatusOK, true},
		{"unhealthy", strings.Replace(valid, `healthy`, `unhealthy`, 1), http.StatusOK, true},
		{"trust mismatch", strings.Replace(valid, `config-default`, `self-declared`, 1), http.StatusOK, true},
		{"eligibility mismatch", strings.Replace(valid, `"issuer_id_evidence_eligible":false`, `"issuer_id_evidence_eligible":true`, 1), http.StatusOK, true},
		{"non success", `secret-sensitive-body`, http.StatusForbidden, true},
		{"oversize", strings.Repeat("x", (64<<10)+1), http.StatusOK, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/health" || r.URL.RawQuery != "identity=1" || r.Header.Get(edition.AgentHeader) != "test-caller" {
					t.Error("unexpected identity request")
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			got, err := GetIdentity(t.Context(), srv.Client(), srv.URL, "test-caller")
			if (err != nil) != tt.wantError {
				t.Fatalf("result = %+v, err=%v", got, err)
			}
			if err != nil && strings.Contains(err.Error(), "secret-sensitive-body") {
				t.Fatal("remote body exposed")
			}
		})
	}
}

func TestGetIdentityAttribution(t *testing.T) {
	// The previous runtime reported the grade alone. In particular, "bound"
	// cannot tell a listener apart from a source-address mapping.
	legacy := strings.Replace(validIdentityJSON(t), "config-default", "bound", 1)
	const current = `"selection_method":"source_ip","policy_binding":"named_profile","caller_authentication":"unverified"`
	for _, tt := range []struct {
		name, fields, method, policy, caller string
	}{
		{"legacy", "", "unreported", "unreported", "unreported"},
		{"current", current, "source_ip", "named_profile", "unverified"},
		{"partial", `"selection_method":"source_ip"`, "", "", ""},
		{"null", strings.Replace(current, `"unverified"`, "null", 1), "", "", ""},
		{"repeated", current + `,"caller_authentication":"unverified"`, "", "", ""},
		{"contradictory grade", strings.Replace(current, "source_ip", "header", 1), "", "", ""},
		{"unsupported method", strings.Replace(current, "source_ip", "private-text", 1), "", "", ""},
		{"unsupported policy", strings.Replace(current, "named_profile", "private-text", 1), "", "", ""},
		{"unsupported proof", strings.Replace(current, "unverified", "private-text", 1), "", "", ""},
		{"no child proof on health", strings.Replace(current, "unverified", "child_proxy_credential", 1), "", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := legacy
			if tt.fields != "" {
				body = strings.Replace(body, `"identity":{`, `"identity":{`+tt.fields+",", 1)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			got, err := GetIdentity(t.Context(), srv.Client(), srv.URL, "")
			if tt.method == "" {
				if err == nil || got != nil || strings.Contains(err.Error(), "private-text") {
					t.Fatal("invalid attribution accepted or echoed")
				}
				return
			}
			if err != nil || got.ActorAuth != envelope.ActorAuthBound || !got.TrustedForIdentity {
				t.Fatalf("legacy grade changed: %+v, %v", got, err)
			}
			if got.SelectionMethod != tt.method || got.PolicyBinding != tt.policy || got.CallerAuthentication != tt.caller {
				t.Fatalf("unexpected attribution: %+v", got)
			}
		})
	}
}

func TestIdentityAttributionConsistency(t *testing.T) {
	for _, tt := range []struct {
		name                   string
		grade                  envelope.ActorAuth
		method, policy, caller string
		valid                  bool
	}{
		{"legacy resolver", envelope.ActorAuthBound, "unreported", "unreported", "unreported", true},
		{"unreported with proof", envelope.ActorAuthBound, "unreported", "unreported", "unverified", false},
		{"default listener", envelope.ActorAuthBound, "listener", "fallback", "unverified", true},
		{"expired source", envelope.ActorAuthUnknown, "source_ip", "fallback", "unverified", true},
		{"expired named policy", envelope.ActorAuthUnknown, "source_ip", "named_profile", "unverified", false},
		{"named default", envelope.ActorAuthConfigDefault, "config_default", "named_profile", "unverified", true},
		{"downgraded default", envelope.ActorAuthUnknown, "config_default", "fallback", "unverified", true},
		{"matched header", envelope.ActorAuthMatched, "header", "fallback", "unverified", true},
		{"unknown query", envelope.ActorAuthSelfDeclared, "query", "fallback", "unverified", true},
		{"matched query selecting policy", envelope.ActorAuthMatched, "query", "named_profile", "unverified", false},
		{"empty request", envelope.ActorAuthSelfDeclared, "fallback", "fallback", "unverified", true},
		{"launch on probe", envelope.ActorAuthBound, "launch", "named_profile", "unverified", false},
		{"reverse on probe", envelope.ActorAuthBound, "listener", "reverse", "unverified", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wire := Identity{SelectionMethod: tt.method, PolicyBinding: tt.policy, CallerAuthentication: tt.caller}
			data, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			fields, err := decodeObject(data)
			if err != nil {
				t.Fatal(err)
			}
			got := Identity{ActorAuth: tt.grade}
			if got.readAttribution(fields) != tt.valid || got.ActorAuth != tt.grade {
				t.Fatalf("inconsistent result: %+v", got)
			}
		})
	}
}

func TestGetIdentityRejectsOriginsAndHeaders(t *testing.T) {
	for _, target := range []string{"", "file:///health", "http://user:private@api.vendor.example", "http://api.vendor.example/health", "http://api.vendor.example/?agent=bound", "http://api.vendor.example/#fragment", "%"} {
		t.Run(target, func(t *testing.T) {
			if _, err := GetIdentity(t.Context(), http.DefaultClient, target, ""); err == nil {
				t.Fatal("invalid origin accepted")
			}
		})
	}
	if _, err := GetIdentity(t.Context(), http.DefaultClient, "http://api.vendor.example", "bad\r\nvalue"); err == nil {
		t.Fatal("invalid header accepted")
	}
	srv := testport.NewServer(t, http.NotFoundHandler())
	srv.Close()
	if _, err := GetIdentity(t.Context(), srv.Client(), srv.URL, ""); err == nil || strings.Contains(err.Error(), srv.URL) {
		t.Fatal("network error missing or exposes target")
	}
}
