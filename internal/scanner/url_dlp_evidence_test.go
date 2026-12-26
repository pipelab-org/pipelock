// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestURLDLPEvidence(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.Patterns = append(
		cfg.DLP.Patterns,
		config.DLPPattern{Name: "Exempt Marker", Regex: "BENIGN-MARKER", Severity: config.SeverityMedium, ExemptDomains: []string{"api.vendor.example"}},
		config.DLPPattern{Name: "Blocked Marker", Regex: "BLOCKED-MARKER", Severity: config.SeverityMedium},
	)
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		url  string
		want int
		ok   bool
	}{
		{"clean", t.Context(), "https://api.vendor.example/?q=plain", 0, true},
		{"exempt", t.Context(), "https://api.vendor.example/?q=BENIGN-MARKER", 1, true},
		{"split_exempt", t.Context(), "https://api.vendor.example/?a=BENIGN-&b=MARKER", 1, true},
		{"blocked_beside_exempt", t.Context(), "https://api.vendor.example/?a=BENIGN-MARKER&b=BLOCKED-MARKER", 0, false},
		{"core_floor", t.Context(), "https://api.vendor.example/?a=BENIGN-MARKER&k=" + "AKIA" + "IOSFODNN7EXAMPLE", 0, false},
		{"cancelled", cancelled, "https://api.vendor.example/?q=BENIGN-MARKER", 0, false},
		{"too_long", t.Context(), "https://api.vendor.example/?a=BENIGN-MARKER&b=" + strings.Repeat("a", cfg.FetchProxy.Monitoring.MaxURLLength), 0, false},
		{"unparseable", t.Context(), "https://api.vendor.example/%zz", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := s.URLDLPEvidence(tc.ctx, tc.url)
			if len(got.Exemptions) != tc.want || ok != tc.ok {
				t.Fatalf("exemptions = %+v, ok = %t, want %d and %t", got.Exemptions, ok, tc.want, tc.ok)
			}
		})
	}
}
