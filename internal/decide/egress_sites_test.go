// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"testing"
	"time"

	ev "github.com/luckyPipewrench/pipelock/internal/egressevidence"
)

func TestHookEgressRegistryIsOnlyEverOutOfScope(t *testing.T) {
	reg, err := HookEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1, 0)
	end := start.Add(time.Second)
	for _, site := range reg.All() {
		query := ev.CoverageQuery{Start: start, End: end, Sites: []ev.SiteID{site.ID}}
		seg := ev.CoverageSegment{SiteID: site.ID, Start: start, End: end, State: ev.CoverageOutOfScope, Reason: ev.CoverageReasonHookPlane}
		got, err := reg.Assess(query, []ev.CoverageSegment{seg})
		if err != nil || got.State != ev.CoverageOutOfScope {
			t.Fatalf("%s: %v %v", site.ID, got.State, err)
		}
		if _, err := reg.Assess(query, []ev.CoverageSegment{{SiteID: site.ID, Start: start, End: end, State: ev.CoverageComplete}}); err == nil {
			t.Fatalf("%s accepted a covered claim", site.ID)
		}
	}
}
