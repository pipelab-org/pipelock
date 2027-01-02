// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestWitnessKeyWarnings(t *testing.T) {
	for _, tc := range []struct {
		name, format, field, want string
		sign                      bool
	}{
		{name: "v3 with signed checkpoints", format: ReceiptFormatV3, sign: true},
		{name: "v3 without signed checkpoints", format: ReceiptFormatV3, field: "flight_recorder.sign_checkpoints", want: "operational log gets no witness"},
		{name: "legacy with signed checkpoints", format: ReceiptFormatLegacy, sign: true},
		{name: "legacy without signed checkpoints", format: ReceiptFormatLegacy, field: "flight_recorder.witness_key_path", want: "Automatic receipt witness unavailable: unsigned checkpoints prevent legacy receipt and operational-log witnesses"},
		{name: "omitted format without signed checkpoints", format: "", field: "flight_recorder.witness_key_path", want: "Automatic witness caveat: unsigned checkpoints prevent operational-log witnesses and, when legacy receipts are active, receipt witnesses"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.FlightRecorder.Enabled = true
			cfg.FlightRecorder.Dir = t.TempDir()
			cfg.FlightRecorder.SigningKeyPath = "/keys/receipt.key"
			cfg.FlightRecorder.WitnessKeyPath = "/keys/witness.key"
			cfg.FlightRecorder.ReceiptFormat = tc.format
			cfg.FlightRecorder.SignCheckpoints = tc.sign
			var warnings []Warning
			if err := cfg.validateFlightRecorder(&warnings); err != nil {
				t.Fatal(err)
			}
			var got []Warning
			for _, warning := range warnings {
				if strings.Contains(warning.Message, "witness") {
					got = append(got, warning)
				}
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("warnings = %+v, want none", got)
				}
				return
			}
			if len(got) != 1 || got[0].Field != tc.field || !strings.Contains(got[0].Message, tc.want) {
				t.Fatalf("warnings = %+v, want one on %s naming %q", got, tc.field, tc.want)
			}
		})
	}
}
