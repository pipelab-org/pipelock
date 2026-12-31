// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/escrow"
)

// A recorder that is off never uses the key, so an upgrade must not refuse it.
func TestLoadIgnoresTheEscrowKeyOfADisabledRecorder(t *testing.T) {
	const data = "mode: balanced\nflight_recorder:\n  enabled: false\n  raw_escrow: true\n  escrow_public_key: set-me-later\n"
	if _, err := LoadBytes([]byte(data)); err != nil {
		t.Fatal(err)
	}
}

func TestLoadFlightRecorderEscrowKey(t *testing.T) {
	public, _, err := escrow.Generate()
	if err != nil {
		t.Fatal(err)
	}
	const keyLine = "  escrow_public_key:"
	for _, tc := range []struct {
		name, line, wantErr string
		enabled             bool
	}{
		{name: "omitted"},
		{name: "blank", line: keyLine},
		{name: "blank with escrow enabled", line: keyLine, enabled: true, wantErr: "is required"},
		{name: "legacy", line: keyLine + " " + strings.Repeat("ab", 32), enabled: true},
		{name: "hybrid", line: keyLine + " " + public, enabled: true},
		{name: "invalid length", line: keyLine + " " + escrow.Prefix + "22", enabled: true, wantErr: "hybrid escrow key must contain"},
		{name: "unknown prefix", line: keyLine + " future:22", enabled: true, wantErr: "unknown escrow key prefix"},
		{name: "unused placeholder", line: keyLine + " set-me-later"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := fmt.Sprintf("mode: balanced\nflight_recorder:\n  dir: %q\n  raw_escrow: %t\n%s\n", t.TempDir(), tc.enabled, tc.line)
			_, err := LoadBytes([]byte(data))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestEscrowKeyReloadMessageAndValidateReload(t *testing.T) {
	hybrid, _, err := escrow.Generate()
	if err != nil {
		t.Fatal(err)
	}
	legacy := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name           string
		prior, next    string
		wantLegacyNote bool
	}{
		{"hybrid to legacy", hybrid, legacy, true},
		{"hybrid to placeholder", hybrid, "set-me-later", false},
		{"hybrid to cleared", hybrid, "", false},
		{"invalid hybrid prefix to legacy", escrow.Prefix + "00", legacy, false},
		{"legacy to hybrid", legacy, hybrid, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EscrowKeyReloadMessage(tc.prior, tc.next)
			hasNote := strings.Contains(got, "legacy X25519")
			if hasNote != tc.wantLegacyNote {
				t.Fatalf("EscrowKeyReloadMessage = %q, wantLegacyNote=%t", got, tc.wantLegacyNote)
			}
			oldCfg := Defaults()
			oldCfg.FlightRecorder.EscrowPublicKey = tc.prior
			newCfg := oldCfg.Clone()
			newCfg.FlightRecorder.EscrowPublicKey = tc.next
			warnings := ValidateReload(oldCfg, newCfg)
			found := false
			for _, w := range warnings {
				if w.Field == "flight_recorder.escrow_public_key" {
					found = true
					if w.Disposition != ReloadWarningDispositionAdvisory {
						t.Fatalf("warning disposition = %q, want advisory", w.Disposition)
					}
					if w.Message != got {
						t.Fatalf("warning message = %q, want %q", w.Message, got)
					}
				}
			}
			if !found {
				t.Fatalf("ValidateReload missing flight_recorder.escrow_public_key warning: %#v", warnings)
			}
		})
	}
}
