//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package enterprise

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// AgentLimits reports what the registry installs, so it must agree with the
// merge that builds each agent's policy.
func TestAgentLimitsMatchMergedProfile(t *testing.T) {
	base := config.Defaults()
	base.FetchProxy.Monitoring.MaxDataPerMinute = 4096
	base.Agents = map[string]config.AgentProfile{
		"inherits":  {},
		"replaces":  {RateLimit: &config.AgentRateLimit{MaxRequestsPerMinute: 7, MaxDataPerMinute: 9}},
		"data only": {RateLimit: &config.AgentRateLimit{MaxDataPerMinute: 9}},
	}
	for _, baseLimit := range []config.RequestLimit{60, config.NoRequestLimit} {
		base.FetchProxy.Monitoring.MaxReqPerMinute = baseLimit
		for name, profile := range base.Agents {
			merged, err := MergeAgentProfile(base, &profile)
			if err != nil {
				t.Fatal(err)
			}
			requests, data := base.AgentLimits(name)
			if got := merged.FetchProxy.Monitoring; got.MaxReqPerMinute != requests || got.MaxDataPerMinute != data {
				t.Errorf("base %v, %s: merged %v/%d, reported %v/%d", baseLimit, name, got.MaxReqPerMinute, got.MaxDataPerMinute, requests, data)
			}
		}
	}
}

func TestStrictProfileNeedsItsOwnRequestLimit(t *testing.T) {
	limit := &config.AgentRateLimit{MaxRequestsPerMinute: 30}
	for _, tc := range []struct {
		name    string
		base    config.RequestLimit
		profile config.AgentProfile
		refused bool
	}{
		{name: "strict inherits unlimited", base: config.NoRequestLimit, profile: config.AgentProfile{Mode: config.ModeStrict}, refused: true},
		{name: "strict with its own number", base: config.NoRequestLimit, profile: config.AgentProfile{Mode: config.ModeStrict, RateLimit: limit}},
		{name: "strict inherits a number", base: 60, profile: config.AgentProfile{Mode: config.ModeStrict}},
		{name: "balanced inherits unlimited", base: config.NoRequestLimit, profile: config.AgentProfile{Mode: config.ModeBalanced}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.FetchProxy.Monitoring.MaxReqPerMinute = tc.base
			tc.profile.APIAllowlist = []string{"api.vendor.example"}
			cfg.Agents = map[string]config.AgentProfile{"worker": tc.profile}
			err := ValidateAgents(cfg)
			if tc.refused != (err != nil && strings.Contains(err.Error(), "strict mode needs a request limit")) || (!tc.refused && err != nil) {
				t.Fatalf("error = %v, want refused=%v", err, tc.refused)
			}
		})
	}
}

func TestValidateMergedAgentRefusesStrictWithUnlimited(t *testing.T) {
	base := config.Defaults()
	base.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit
	strictInherit := &config.AgentProfile{
		Mode:         config.ModeStrict,
		APIAllowlist: []string{"api.vendor.example"},
	}
	merged, err := MergeAgentProfile(base, strictInherit)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMergedAgent("worker", merged); err == nil || !strings.Contains(err.Error(), "strict mode needs a request limit") {
		t.Fatalf("ValidateMergedAgent(strict inheriting unlimited) = %v, want refusal", err)
	}

	// Explicit rate_limit block with only data limit replaces both ceilings and
	// remains accepted in strict mode for compatibility.
	dataOnly := &config.AgentProfile{
		Mode:         config.ModeStrict,
		APIAllowlist: []string{"api.vendor.example"},
		RateLimit:    &config.AgentRateLimit{MaxDataPerMinute: 512},
	}
	mergedDataOnly, err := MergeAgentProfile(base, dataOnly)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMergedAgent("worker", mergedDataOnly); err != nil {
		t.Fatalf("ValidateMergedAgent(strict data-only rate_limit) = %v, want nil", err)
	}
}
