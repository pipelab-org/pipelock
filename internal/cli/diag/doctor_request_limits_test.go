// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDoctorRequestLimits(t *testing.T) {
	saved := config.MergeAgentProfileFunc
	t.Cleanup(func() { config.MergeAgentProfileFunc = saved })
	config.MergeAgentProfileFunc = func(base *config.Config, _ *config.AgentProfile) (*config.Config, error) { return base, nil }

	off := false
	for _, tc := range []struct {
		name   string
		mutate func(*config.Config)
		want   []string
		absent []string
	}{
		{name: "default", want: []string{"default: 60 requests a minute per site", "once per connection"}, absent: []string{"agent", "bytes", "logged and let through"}},
		{
			name: "unlimited and inspected",
			mutate: func(c *config.Config) {
				c.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit
				c.TLSInterception.Enabled = true
			},
			want: []string{"default: no request limit", "Each inspected HTTPS request counts"},
		},
		{
			name: "profiles",
			mutate: func(c *config.Config) {
				c.Agents = map[string]config.AgentProfile{
					"b": {RateLimit: &config.AgentRateLimit{MaxDataPerMinute: 512}},
					"a": {RateLimit: &config.AgentRateLimit{MaxRequestsPerMinute: 5}},
					"c": {},
				}
			},
			want:   []string{`agent "a": 5 requests a minute per site; agent "b": no request limit, 512 bytes a minute per site (its rate_limit block sets only the data limit`},
			absent: []string{`agent "c"`},
		},
		{name: "observe only", mutate: func(c *config.Config) { c.Enforce = &off }, want: []string{"logged and let through"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			if tc.mutate != nil {
				tc.mutate(cfg)
			}
			got := checkDoctorRequestLimits(cfg)
			if got.Status != doctorStatusInfo {
				t.Errorf("status = %q, want info", got.Status)
			}
			for _, want := range tc.want {
				if !strings.Contains(got.Detail, want) {
					t.Errorf("detail %q lacks %q", got.Detail, want)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(got.Detail, absent) {
					t.Errorf("detail %q should not contain %q", got.Detail, absent)
				}
			}
		})
	}
	config.MergeAgentProfileFunc = nil
	cfg := config.Defaults()
	cfg.Agents = map[string]config.AgentProfile{"a": {RateLimit: &config.AgentRateLimit{MaxRequestsPerMinute: 5}}}
	if got := checkDoctorRequestLimits(cfg); strings.Contains(got.Detail, `agent "a"`) {
		t.Errorf("a build without profiles must not report one: %q", got.Detail)
	}
}

func TestDoctorRequestLimitsStrictHint(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mode = config.ModeStrict
	next := checkDoctorRequestLimits(cfg).Next
	if strings.Contains(next, "unlimited") || !strings.Contains(next, "fetch_proxy.monitoring.max_requests_per_minute") {
		t.Errorf("strict mode needs a numeric request limit, got advice %q", next)
	}

	// Balanced base with a strict agent profile that inherits the base request
	// limit also refuses `unlimited` on the base setting.
	withStrictAgent := config.Defaults()
	withStrictAgent.Mode = config.ModeBalanced
	withStrictAgent.Agents = map[string]config.AgentProfile{
		"worker": {Mode: config.ModeStrict, APIAllowlist: []string{"api.vendor.example"}},
	}
	if next := checkDoctorRequestLimits(withStrictAgent).Next; strings.Contains(next, "unlimited") {
		t.Errorf("strict inheriting agent refuses base unlimited, got advice %q", next)
	}

	// A strict agent with its own rate_limit block does not inherit base unlimited.
	withOwnLimit := config.Defaults()
	withOwnLimit.Mode = config.ModeBalanced
	withOwnLimit.Agents = map[string]config.AgentProfile{
		"worker": {Mode: config.ModeStrict, APIAllowlist: []string{"api.vendor.example"}, RateLimit: &config.AgentRateLimit{MaxRequestsPerMinute: 30}},
	}
	if next := checkDoctorRequestLimits(withOwnLimit).Next; !strings.Contains(next, "unlimited") {
		t.Errorf("strict agent with its own rate_limit allows base unlimited, got advice %q", next)
	}
}
