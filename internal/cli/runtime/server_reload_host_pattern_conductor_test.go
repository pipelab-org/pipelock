//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package runtime

import (
	"context"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// TestReload_HostPatternRejectionPrecedesConductorTeardown pins the ORDERING
// that the host-pattern check actually buys.
//
// With the check removed the reload is still refused, because scanner
// construction rejects the pattern further down. What the check adds is that
// the refusal happens BEFORE teardownConductor runs. Without it, a reload
// carrying both a revoked fleet entitlement and a bad host pattern tears the
// follower down and only then rejects, so an operator loses a running
// Conductor to a config that was never applied.
//
// A plain rejection test cannot see this: it has no live Conductor to lose.
func TestReload_HostPatternRejectionPrecedesConductorTeardown(t *testing.T) {
	s, _ := newConductorApplyTestServer(t)
	_, cancel := context.WithCancel(context.Background())
	s.setConductorCancel(cancel)

	// Both conditions at once: the license loses the fleet entitlement (which
	// alone tears the follower down, proven by
	// TestReload_FleetDowngradeTearsDownConductor) AND the config carries an
	// invalid host pattern.
	proTok, proPubHex := agentsOnlyLicenseFixture(t)
	newCfg := s.proxy.CurrentConfig().Clone()
	newCfg.LicenseKey = proTok
	newCfg.LicensePublicKey = proPubHex
	newCfg.TrustedDomains = []string{"*"}

	err := s.Reload(newCfg)
	if err == nil {
		t.Fatal("Reload accepted an invalid host pattern")
	}
	if !strings.Contains(err.Error(), "invalid host pattern") {
		t.Fatalf("Reload error = %q, want the host-pattern rejection to be the reason", err)
	}
	if s.conductorDown.Load() {
		t.Fatal("a rejected reload tore down the Conductor follower; validation must precede teardown, or an operator loses a running fleet to a config that was never applied")
	}
}

// A refused request limit must leave the follower running too, also when only
// the restart-only restore of the old agents makes the candidate invalid.
func TestReload_RequestLimitRejectionPrecedesConductorTeardown(t *testing.T) {
	strict := config.AgentProfile{Mode: config.ModeStrict, APIAllowlist: []string{"api.vendor.example"}}
	for name, mutate := range map[string]func(live, next *config.Config){
		"strict base": func(_, next *config.Config) {
			next.Mode = config.ModeStrict
			next.APIAllowlist = []string{"api.vendor.example"}
		},
		"restored strict agent": func(live, next *config.Config) {
			live.Agents = map[string]config.AgentProfile{"worker": strict}
			next.Agents = map[string]config.AgentProfile{"worker": {Mode: config.ModeBalanced}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newConductorApplyTestServer(t)
			_, cancel := context.WithCancel(context.Background())
			s.setConductorCancel(cancel)
			live := s.proxy.CurrentConfig()
			next := live.Clone()
			next.LicenseKey, next.LicensePublicKey = agentsOnlyLicenseFixture(t)
			next.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit
			mutate(live, next)

			if err := s.Reload(next); err == nil || !strings.Contains(err.Error(), "strict mode needs a request limit") {
				t.Fatalf("Reload = %v, want the request limit refusal", err)
			}
			if s.conductorDown.Load() {
				t.Fatal("a refused reload stopped the Conductor follower")
			}
			if s.proxy.CurrentConfig() != live {
				t.Fatal("a refused reload changed the running policy")
			}
		})
	}
}
