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
