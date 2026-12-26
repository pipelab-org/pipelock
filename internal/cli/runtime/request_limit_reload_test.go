// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"testing"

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
