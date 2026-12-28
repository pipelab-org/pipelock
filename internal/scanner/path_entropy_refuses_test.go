// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// PathEntropyRefuses must agree with the scan it predicts, under every setting
// that turns the path score off.
func TestPathEntropyRefusesMatchesScan(t *testing.T) {
	const host = "https://shop.vendor.example"
	const random = "/img/Zk93mQ4vR7xT8bN2cL5wP1yH6dF3gJ0sQa7Ue9TnVb4X.avif"
	for _, tc := range []struct {
		name, target string
		set          func(*config.Config)
		want         bool
	}{
		{name: "random name", target: host + random, want: true},
		{name: "ordinary name", target: host + "/img/red-chair.avif"},
		{name: "threshold off", target: host + random, set: func(c *config.Config) { c.FetchProxy.Monitoring.EntropyThreshold = 0 }},
		{name: "host excluded", target: host + random, set: func(c *config.Config) {
			c.FetchProxy.Monitoring.SubdomainEntropyExclusions = []string{"shop.vendor.example"}
		}},
		{name: "path excluded", target: host + random, set: func(c *config.Config) {
			c.FetchProxy.Monitoring.PathEntropyExclusions = []config.PathEntropyExclusion{{Host: "shop.vendor.example", PathPrefix: "/img/"}}
		}},
		{name: "exclusion expired", target: host + random, want: true, set: func(c *config.Config) {
			c.FetchProxy.Monitoring.PathEntropyExclusions = []config.PathEntropyExclusion{{Host: "shop.vendor.example", PathPrefix: "/img/", Expires: time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)}}
		}},
		{name: "exclusion for another path", target: host + random, want: true, set: func(c *config.Config) {
			c.FetchProxy.Monitoring.PathEntropyExclusions = []config.PathEntropyExclusion{{Host: "shop.vendor.example", PathPrefix: "/css/"}}
		}},
		{name: "path governed by a request rule", target: host + random, set: func(c *config.Config) {
			c.RequestPolicy = config.RequestPolicy{Enabled: true, Rules: []config.RequestPolicyRule{{
				Name: "images", Action: config.ActionBlock,
				Route: config.RequestPolicyRoute{Hosts: []string{"shop.vendor.example"}, PathPatterns: []string{`^/img/`}},
			}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			if tc.set != nil {
				tc.set(cfg)
			}
			s := MustNew(cfg)
			t.Cleanup(s.Close)
			target, err := url.Parse(tc.target)
			if err != nil {
				t.Fatal(err)
			}
			if got := s.PathEntropyRefuses(target); got != tc.want {
				t.Errorf("PathEntropyRefuses = %v, want %v", got, tc.want)
			}
			result := s.Scan(t.Context(), tc.target)
			scanned := !result.Allowed && result.Scanner == ScannerEntropy && strings.HasPrefix(result.Reason, "high entropy path segment ")
			if scanned != tc.want {
				t.Errorf("scan refused on path entropy = %v (%s), want %v", scanned, result.Reason, tc.want)
			}
		})
	}
	if (*Scanner)(nil).PathEntropyRefuses(&url.URL{Path: random}) {
		t.Error("a missing scanner refused a path")
	}
}
