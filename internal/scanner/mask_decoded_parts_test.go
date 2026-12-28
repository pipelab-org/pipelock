// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
)

func TestMaskReceivedURLValuesDecodedParts(t *testing.T) {
	sc := maskTestScanner(t, nil)
	tail := strings.Repeat("Ef3", 7)
	for name, eq := range map[string]string{"raw": "=", "percent": "%3D", "entity": "&#61;", "quoted printable": "=3D", "normalized": "\u200b="} {
		t.Run(name, func(t *testing.T) {
			text := "https://t.vendor.example/a/sntr" + "ys_" + strings.Repeat("Ab1", 15) + eq + "_" + strings.Repeat("Cd2", 7) + "/" + tail
			v := sc.ScanTextForDLPInbound(t.Context(), text)
			if v.Clean {
				t.Fatal("control not detected")
			}
			if sc.ScanTextForDLPInbound(t.Context(), strings.TrimPrefix(text, "https://t.vendor.example/a/")).Clean {
				t.Fatal("standalone value must be detected")
			}
			masked, rules := sc.MaskReceivedURLValues(t.Context(), text)
			if len(rules) > 0 && MaskCovers(v.Findings(), rules) && sc.ScanTextForDLPInbound(t.Context(), masked).Clean && strings.Contains(masked, tail) {
				t.Fatal("decoded match tail delivered")
			}
		})
	}
}
