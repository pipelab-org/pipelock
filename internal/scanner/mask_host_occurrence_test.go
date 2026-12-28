// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
)

func TestMaskReceivedURLValuesHostOccurrences(t *testing.T) {
	sc := maskTestScanner(t, nil)
	header := "ey" + "JhbGciOiJIUzI1NiJ9"
	first := header + ".e30." + strings.Repeat("Ab3", 5)
	second := header + ".e30." + strings.Repeat("Cd4", 5)
	for name, host := range map[string]string{
		"single":               second,
		"repeated":             first + "." + second,
		"repeated with domain": first + "." + second + ".example",
	} {
		t.Run(name, func(t *testing.T) {
			if sc.ScanTextForDLPInbound(t.Context(), second).Clean {
				t.Fatal("standalone control not detected")
			}
			text := "https://" + host + "/x"
			original := sc.ScanTextForDLPInbound(t.Context(), text)
			if original.Clean {
				t.Fatal("address control not detected")
			}
			masked, rules := sc.MaskReceivedURLValues(t.Context(), text)
			if len(rules) > 0 && MaskCovers(original.Findings(), rules) && sc.ScanTextForDLPInbound(t.Context(), masked).Clean && strings.Contains(masked, strings.Repeat("Cd4", 5)) {
				t.Fatal("second hostname occurrence tail delivered")
			}
		})
	}
}
