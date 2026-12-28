// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
)

func TestRelativeURLTokensSkipNestedStarts(t *testing.T) {
	first := "/path" + strings.Repeat("(/nested", 32) + strings.Repeat(")", 32)
	text := first + "\n/second"
	spans := relativeURLTokens(text)
	if len(spans) != 2 {
		t.Fatal("nested starts must share the containing token")
	}
	if text[spans[0].start:spans[0].end] != first || text[spans[1].start:spans[1].end] != "/second" {
		t.Fatal("independent relative tokens changed")
	}
}

func TestMaskReceivedURLValuesNestedRelativeStarts(t *testing.T) {
	sc := maskTestScanner(t, nil)
	text := "/cb?password=" + "abcdefgh1234" + strings.Repeat("(/nested", 8) + strings.Repeat(")", 8)
	if sc.ScanTextForDLPInbound(t.Context(), text).Clean {
		t.Fatal("positive control must refuse the original")
	}
	got, rules := sc.MaskReceivedURLValues(t.Context(), text)
	if len(rules) == 0 || got != "/cb?password=[pipelock:masked]" {
		t.Fatal("nested starts changed the complete value replacement")
	}
}
