// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import "testing"

func TestScanTunnelDownloadSkipsOnlyTheRateGate(t *testing.T) {
	const target = "https://api.vendor.example/page"
	cfg := testConfig()
	cfg.DLP.ScanEnv = false
	cfg.FetchProxy.Monitoring.MaxReqPerMinute = 1
	cfg.FetchProxy.Monitoring.MaxDataPerMinute = 10
	cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.example"}
	s := MustNew(cfg)
	t.Cleanup(s.Close)

	for range 3 {
		if got := s.ScanTunnelDownload(t.Context(), target); !got.Allowed {
			t.Fatalf("download refused: %+v", got)
		}
	}
	if got := s.Scan(t.Context(), target); !got.Allowed {
		t.Fatalf("downloads consumed the slot: %+v", got)
	}
	if got := s.Scan(t.Context(), target); got.Allowed || got.Scanner != ScannerRateLimit {
		t.Fatalf("ordinary scan over the limit: %+v", got)
	}
	if got := s.ScanTunnelDownload(t.Context(), target); !got.Allowed {
		t.Fatalf("full window refused a download: %+v", got)
	}
	if got := s.ScanTunnelDownload(t.Context(), "https://blocked.example/a"); got.Allowed || got.Scanner != ScannerBlocklist {
		t.Fatalf("blocklist: %+v", got)
	}
	if got := s.ScanTunnelDownload(t.Context(), target+"?k="+"AKIA"+"IOSFODNN7"+"EXAMPLE"); got.Allowed {
		t.Fatalf("credential allowed: %+v", got)
	}
	s.RecordRequest("api.vendor.example", 11)
	if got := s.ScanTunnelDownload(t.Context(), target); got.Allowed || got.Scanner != ScannerDataBudget {
		t.Fatalf("data budget: %+v", got)
	}
}
