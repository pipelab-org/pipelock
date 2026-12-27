// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// A host written with a trailing root dot is the same site, so every spelling
// draws on one request limit and one data limit.
func TestSiteLimitsCountEverySpellingOfAHost(t *testing.T) {
	hosts := []string{"vendor.example", "vendor.example.", "API.vendor.example", "api.vendor.example.", "b.vendor.example."}
	for _, first := range hosts {
		for _, next := range hosts {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.FetchProxy.Monitoring.MaxReqPerMinute = 1
			s := MustNew(cfg)
			if result := s.Scan(t.Context(), "https://"+first+"/a"); !result.Allowed {
				t.Fatalf("first request to %s refused: %s", first, result.Reason)
			}
			if result := s.Scan(t.Context(), "https://"+next+"/a"); result.Allowed || result.Scanner != ScannerRateLimit {
				t.Errorf("%s then %s: allowed=%v by %s, want the request limit", first, next, result.Allowed, result.Scanner)
			}
			s.Close()

			cfg.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit
			cfg.FetchProxy.Monitoring.MaxDataPerMinute = 10
			s = MustNew(cfg)
			s.RecordRequest(first, 11)
			if result := s.Scan(t.Context(), "https://"+next+"/a"); result.Allowed || result.Scanner != ScannerDataBudget {
				t.Errorf("%s then %s: allowed=%v by %s, want the data limit", first, next, result.Allowed, result.Scanner)
			}
			s.Close()
		}
	}
}

func TestSiteLimitsCountInternationalizedAndUppercaseSpellings(t *testing.T) {
	idnHosts := []string{
		"münchen.example",
		"xn--mnchen-3ya.example",
		"a.münchen.example.",
		"b.xn--mnchen-3ya.example",
		"münchen。example",
	}
	for _, first := range idnHosts {
		for _, next := range idnHosts {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.FetchProxy.Monitoring.MaxReqPerMinute = 1
			s := MustNew(cfg)
			if result := s.Scan(t.Context(), "https://"+first+"/a"); !result.Allowed {
				t.Fatalf("first request to %s refused: %s", first, result.Reason)
			}
			if result := s.Scan(t.Context(), "https://"+next+"/a"); result.Allowed || result.Scanner != ScannerRateLimit {
				t.Errorf("IDN rate limit %s then %s: allowed=%v by %s, want %s", first, next, result.Allowed, result.Scanner, ScannerRateLimit)
			}
			s.Close()

			cfg.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit
			cfg.FetchProxy.Monitoring.MaxDataPerMinute = 10
			s = MustNew(cfg)
			s.RecordRequest(first, 11)
			if result := s.Scan(t.Context(), "https://"+next+"/a"); result.Allowed || result.Scanner != ScannerDataBudget {
				t.Errorf("IDN data budget %s then %s: allowed=%v by %s, want %s", first, next, result.Allowed, result.Scanner, ScannerDataBudget)
			}
			s.Close()
		}
	}

	// Uppercase registrable domains and multi-label public suffixes passed to
	// RecordRequest must map to the same site as lowercase Scan URLs.
	for _, tc := range []struct {
		recorded string
		scanned  string
	}{
		{"API.VENDOR.EXAMPLE", "https://api.vendor.example/a"},
		{"API.EXAMPLE.CO.UK", "https://b.example.co.uk/a"},
		{"API.EXAMPLE.CO.UK.", "https://example.co.uk/a"},
	} {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit
		cfg.FetchProxy.Monitoring.MaxDataPerMinute = 10
		s := MustNew(cfg)
		s.RecordRequest(tc.recorded, 11)
		if result := s.Scan(t.Context(), tc.scanned); result.Allowed || result.Scanner != ScannerDataBudget {
			t.Errorf("RecordRequest(%q) then Scan(%q): allowed=%v by %s, want %s", tc.recorded, tc.scanned, result.Allowed, result.Scanner, ScannerDataBudget)
		}
		s.Close()
	}
}

func TestScannerRefusesStrictWithUnlimitedOrNegativeRequestLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  string
		limit config.RequestLimit
	}{
		{name: "strict unlimited", mode: config.ModeStrict, limit: config.NoRequestLimit},
		{name: "negative below sentinel", mode: config.ModeBalanced, limit: -5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.Mode = tc.mode
			cfg.APIAllowlist = []string{"api.vendor.example"}
			cfg.FetchProxy.Monitoring.MaxReqPerMinute = tc.limit
			if s, err := New(cfg); err == nil {
				s.Close()
				t.Fatalf("New(%s) unexpectedly succeeded", tc.name)
			}
		})
	}
}
