// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDoctorMCPFindingKinds(t *testing.T) {
	for _, tc := range []struct {
		policy string
		want   string
	}{
		{config.ModeBalanced, "DLP, URL and entropy findings in content are recorded as warnings and do not make the session hostile"},
		{config.ModeBalanced, "tool drift, tool provenance, confusable tool-name collisions, incomplete inspection and findings without a recorded cause still make the session hostile"},
		{config.ModeStrict, "DLP, tool drift and confusable tool-name collisions still make the session hostile"},
		{config.ModePermissive, "DLP, tool drift and confusable tool-name collisions still make the session hostile"},
	} {
		t.Run(tc.policy+"/"+tc.want, func(t *testing.T) {
			testDoctorMCPFindingKinds(t, tc.policy, tc.want)
		})
	}
}

func testDoctorMCPFindingKinds(t *testing.T, policy, policyWant string) {
	cfg := config.Defaults()
	cfg.Taint.Policy = policy
	report := buildDoctorReport(cfg, "test")
	var detail string
	for _, check := range report.Checks {
		if check.Name == "taint.mcp_finding_kinds" {
			detail = check.Detail
			if check.Reachable || check.Enforcing {
				t.Fatal("config-only doctor claimed live cause inspection")
			}
		}
	}
	for _, want := range []string{"Wording alone is a warning and does not make the session hostile", policyWant, "cause not recorded (older state or aggregate finding)", "no live session history"} {
		t.Run(want, func(t *testing.T) {
			if !strings.Contains(detail, want) {
				t.Fatalf("doctor omitted %q: %s", want, detail)
			}
		})
	}
}
