// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/escrow"
)

func TestServerReloadEscrowKeyRequiresRestart(t *testing.T) {
	s, stderr := newTestServer(t, nil)
	hybrid, _, err := escrow.Generate()
	if err != nil {
		t.Fatal(err)
	}
	live := s.proxy.CurrentConfig()
	live.FlightRecorder.EscrowPublicKey = hybrid

	updated := live.Clone()
	updated.FlightRecorder.EscrowPublicKey = strings.Repeat("ab", 32)
	if err := s.Reload(updated); err != nil {
		t.Fatal(err)
	}
	if s.proxy.CurrentConfig().FlightRecorder.EscrowPublicKey != hybrid {
		t.Fatal("reload changed the live key")
	}
	if !stderr.contains("new files will use legacy X25519 after restart") ||
		!slices.Contains(s.reloadOutcome.RestartRequiredFields, "flight_recorder") {
		t.Fatalf("missing restart and format warning: %s", stderr.String())
	}
	if err := s.Reload(s.proxy.CurrentConfig().Clone()); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(s.reloadOutcome.RestartRequiredFields, "flight_recorder") {
		t.Fatal("unchanged recorder key requires a restart")
	}
}
