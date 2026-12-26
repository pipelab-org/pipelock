//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	_ "github.com/luckyPipewrench/pipelock/enterprise/testinit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestIdentityHealthEnterpriseBindings(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	const profile = "bound-profile"
	cfg.Agents = map[string]config.AgentProfile{profile: {SourceCIDRs: []string{"192.0.2.0/24"}}}
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	ed, err := edition.NewEditionFunc(cfg, sc)
	if err != nil {
		t.Fatal(err)
	}
	defer ed.Close()
	p := &Proxy{}
	p.cfgPtr.Store(cfg)
	p.editionPtr.Store(&editionSnapshot{Edition: ed})
	for _, tt := range []struct {
		name, remote, override, header string
		want                           envelope.ActorAuth
		method, policy                 string
	}{
		{"source CIDR", "192.0.2.1:43210", "", "other-caller", envelope.ActorAuthBound, "source_ip", "named_profile"},
		{"second source caller", "192.0.2.2:43211", "", "", envelope.ActorAuthBound, "source_ip", "named_profile"},
		{"matched header", "198.51.100.1:43210", "", profile, envelope.ActorAuthMatched, "header", "fallback"},
		{"unknown header", "198.51.100.1:43210", "", "other-caller", envelope.ActorAuthSelfDeclared, "header", "fallback"},
		{"listener before source", "192.0.2.1:43210", profile, "other-caller", envelope.ActorAuthBound, "listener", "named_profile"},
		{"second listener caller", "198.51.100.1:43210", profile, "", envelope.ActorAuthBound, "listener", "named_profile"},
		{"unknown listener", "198.51.100.1:43210", "missing-profile", profile, envelope.ActorAuthUnknown, "listener", "fallback"},
		{"no claim", "198.51.100.1:43210", "", "", envelope.ActorAuthSelfDeclared, "fallback", "fallback"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/health?identity=1", nil)
			req.RemoteAddr = tt.remote
			req.Header.Set(edition.AgentHeader, tt.header)
			if tt.override != "" {
				req = req.WithContext(edition.WithAgentOverride(req.Context(), tt.override))
			}
			got := p.requestIdentityStatus(req)
			if got.ActorAuth != tt.want || got.TrustedForIdentity != tt.want.TrustedForIdentity() {
				t.Fatalf("wrong runtime grade: %+v", got)
			}
			data, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]any
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			if fields["selection_method"] != tt.method || fields["policy_binding"] != tt.policy || fields["caller_authentication"] != "unverified" {
				t.Fatalf("want %s / %s / unverified, got %v / %v / %v", tt.method, tt.policy, fields["selection_method"], fields["policy_binding"], fields["caller_authentication"])
			}
			for _, private := range []string{profile, "other-caller", "missing-profile", "192.0.2.", "198.51.100."} {
				if strings.Contains(string(data), private) {
					t.Fatal("identity diagnostic disclosed a name or address")
				}
			}
		})
	}
	// Revocation must downgrade the real infrastructure mapping before reporting.
	if receiver, ok := ed.(edition.LicenseRevocationReceiver); ok {
		receiver.SetLicenseRevoked(true)
	} else {
		t.Fatal("missing revocation receiver")
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/health?identity=1", nil)
	req.RemoteAddr = "192.0.2.1:43210"
	got := p.requestIdentityStatus(req)
	if got.ActorAuth != envelope.ActorAuthUnknown || got.TrustedForIdentity {
		t.Fatalf("revoked profile trusted: %+v", got)
	}
	if got.SelectionMethod != "source_ip" || got.PolicyBinding != "fallback" || got.CallerAuthentication != "unverified" {
		t.Fatalf("revoked mapping misreported: %+v", got)
	}
}
