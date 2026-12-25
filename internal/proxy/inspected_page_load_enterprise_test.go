//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package proxy

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// TestInspectedLimitAgentProfile: the profile's mode and limit decide the
// counting inside that agent's tunnels, not the base config's.
func TestInspectedLimitAgentProfile(t *testing.T) {
	const tries = 8
	for _, tc := range []struct {
		name    string
		base    string
		profile config.AgentProfile
		want    int
	}{
		{"strict profile on a balanced base", config.ModeBalanced, config.AgentProfile{Mode: config.ModeStrict}, 3},
		{"balanced profile on a strict base", config.ModeStrict, config.AgentProfile{Mode: config.ModeBalanced}, tries},
		{"profile without a mode inherits strict", config.ModeStrict, config.AgentProfile{}, 3},
		{"profile without a mode inherits balanced", config.ModeBalanced, config.AgentProfile{}, tries},
		{"strict profile with its own limit", config.ModeBalanced, config.AgentProfile{Mode: config.ModeStrict, RateLimit: &config.AgentRateLimit{MaxRequestsPerMinute: 5}}, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.profile.SourceCIDRs = []string{"127.0.0.0/8"}
			e := newInspectedLimitProxy(t, 3, func(cfg *config.Config) {
				cfg.LicenseKey = "same-license"
				cfg.Mode = tc.base
				cfg.Agents = map[string]config.AgentProfile{"client": tc.profile}
			})
			if _, ok := e.p.Edition().LookupProfile("client"); !ok {
				t.Fatal("premise: profile is not active")
			}
			if got := e.tunnel(2).allowedDownloads(tries); got != tc.want {
				t.Fatalf("allowed %d of %d downloads, want %d", got, tries, tc.want)
			}
		})
	}
}
