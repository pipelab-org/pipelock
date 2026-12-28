//go:build !enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"strings"
	"testing"
)

func TestConductorAuditMetricsAbsent(t *testing.T) {
	families, err := New().Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if strings.HasPrefix(family.GetName(), "pipelock_conductor_audit_") {
			t.Errorf("unexpected follower metric %q", family.GetName())
		}
	}
}
