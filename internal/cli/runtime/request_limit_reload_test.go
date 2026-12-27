// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestReloadRelaxedRequestLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(*config.Config)
		refused string
	}{
		{name: "balanced"},
		{name: "receipts required", mutate: func(c *config.Config) { c.FlightRecorder.RequireReceipts = true }},
		{name: "strict", mutate: func(c *config.Config) { c.Mode = config.ModeStrict }, refused: "strict mode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := config.Defaults()
			if tc.mutate != nil {
				tc.mutate(old)
			}
			next := old.Clone()
			next.FetchProxy.Monitoring.MaxReqPerMinute = 600
			warnings := config.ValidateReload(old, next)
			if len(warnings) != 1 {
				t.Fatalf("warnings = %+v, want one", warnings)
			}
			if got := reloadDowngradeRejectReason(old, next, warnings); got != tc.refused {
				t.Fatalf("reject reason = %q, want %q", got, tc.refused)
			}
		})
	}
}

func TestReloadRefusesStrictWithUnlimited(t *testing.T) {
	s, _ := newTestServer(t, nil)
	before := s.proxy.CurrentConfig().Clone()
	before.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit
	if err := s.Reload(before); err != nil {
		t.Fatalf("setup unlimited balanced reload: %v", err)
	}
	next := before.Clone()
	next.Mode = config.ModeStrict
	next.APIAllowlist = []string{"api.vendor.example"}
	if err := s.Reload(next); err == nil || !strings.Contains(err.Error(), "strict mode needs a request limit") {
		t.Fatalf("Reload(strict + unlimited) = %v, want refusal", err)
	}
}

func TestReloadPreservedStrictAgentRefusesBaseUnlimited(t *testing.T) {
	s, _ := newTestServer(t, nil)
	tok, pubHex := realValidAgentsLicense(t)
	oldCfg := s.proxy.CurrentConfig()
	oldCfg.Agents = map[string]config.AgentProfile{
		"worker": {Mode: config.ModeStrict, APIAllowlist: []string{"api.vendor.example"}},
	}
	oldCfg.LicenseKey = tok
	oldCfg.LicensePublicKey = pubHex
	oldCfg.LicenseIssuedAt = time.Now().Add(-time.Hour).Unix()
	oldCfg.LicenseExpiresAt = time.Now().Add(time.Hour).Unix()
	oldCfg.LicenseTier = "pro"

	// Simulate LoadReload when an unverifiable CRL strips named agents during
	// Load, while the edited file also sets base max_requests_per_minute to
	// unlimited. preserveLicenseInputsRestartOnly restores oldCfg.Agents, so
	// reload must refuse rather than running strict "worker" with unlimited.
	next := oldCfg.Clone()
	next.Agents = nil
	next.LicenseCRLFile = filepath.Join(t.TempDir(), "missing.crl.json")
	next.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit

	if err := s.Reload(next); err == nil || !strings.Contains(err.Error(), "strict mode needs a request limit") {
		t.Fatalf("Reload(preserved strict agent + base unlimited) = %v, want refusal", err)
	}
}
