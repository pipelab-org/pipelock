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
	if stderr.contains("flight_recorder settings changed") {
		t.Fatalf("a key-only change was reported twice: %s", stderr.String())
	}
	if err := s.Reload(s.proxy.CurrentConfig().Clone()); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(s.reloadOutcome.RestartRequiredFields, "flight_recorder") {
		t.Fatal("unchanged recorder key requires a restart")
	}
}

func TestServerReloadEscrowWarningNotHiddenBySigningKeyChange(t *testing.T) {
	s, stderr := newTestServer(t, nil)
	hybrid, _, err := escrow.Generate()
	if err != nil {
		t.Fatal(err)
	}
	live := s.proxy.CurrentConfig()
	live.FlightRecorder.EscrowPublicKey = hybrid

	updated := live.Clone()
	updated.FlightRecorder.SigningKeyPath = "/tmp/other-signing.key"
	updated.FlightRecorder.EscrowPublicKey = strings.Repeat("ab", 32)
	if err := s.Reload(updated); err != nil {
		t.Fatal(err)
	}
	if s.proxy.CurrentConfig().FlightRecorder.EscrowPublicKey != hybrid {
		t.Fatal("reload changed the live key")
	}
	if !stderr.contains("flight_recorder.signing_key_path") || !stderr.contains("new files will use legacy X25519 after restart") {
		t.Fatalf("expected both signing_key_path and escrow warnings, got:\n%s", stderr.String())
	}
}

func TestServerReloadEscrowKeyDoesNotHideOtherRecorderChanges(t *testing.T) {
	s, stderr := newTestServer(t, nil)
	hybrid, _, err := escrow.Generate()
	if err != nil {
		t.Fatal(err)
	}
	live := s.proxy.CurrentConfig()
	live.FlightRecorder.EscrowPublicKey = hybrid
	originalDir := live.FlightRecorder.Dir

	updated := live.Clone()
	updated.FlightRecorder.EscrowPublicKey = strings.Repeat("ab", 32)
	updated.FlightRecorder.Dir = t.TempDir()
	if err := s.Reload(updated); err != nil {
		t.Fatal(err)
	}
	if got := s.proxy.CurrentConfig().FlightRecorder.Dir; got != originalDir {
		t.Fatalf("reload applied evidence dir %q, live dir was %q", got, originalDir)
	}
	if !stderr.contains("flight_recorder settings changed") || !stderr.contains("new files will use legacy X25519 after restart") {
		t.Fatalf("directory change was hidden by the escrow warning:\n%s", stderr.String())
	}
}

func TestServerReloadWitnessKeyDoesNotHideOtherRecorderChanges(t *testing.T) {
	for _, tc := range []struct {
		name  string
		other bool
	}{{"key only", false}, {"key and directory", true}} {
		t.Run(tc.name, func(t *testing.T) {
			s, stderr := newTestServer(t, nil)
			updated := s.proxy.CurrentConfig().Clone()
			updated.FlightRecorder.WitnessKeyPath = "/different/witness.key"
			if tc.other {
				updated.FlightRecorder.Dir = t.TempDir()
			}
			if err := s.Reload(updated); err != nil {
				t.Fatal(err)
			}
			if !stderr.contains("witness_key_path changed; restart required") || stderr.contains("flight_recorder settings changed") != tc.other {
				t.Fatalf("other change %t, warnings:\n%s", tc.other, stderr.String())
			}
		})
	}
}
