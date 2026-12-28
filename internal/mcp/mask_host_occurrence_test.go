// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestForwardScanned_MaskHostOccurrences(t *testing.T) {
	header := "ey" + "JhbGciOiJIUzI1NiJ9"
	first := header + ".e30." + strings.Repeat("Ab3", 5)
	second := header + ".e30." + strings.Repeat("Cd4", 5)
	sc := testScannerWithAction(t, config.ActionBlock)
	for _, text := range []string{second, "https://" + first + "." + second + "/x", "https://" + first + "." + second + ".example/x"} {
		line := makeResponse(9, text)
		if ScanResponse([]byte(line), sc).Clean {
			t.Fatal("control not detected")
		}
		var out, log bytes.Buffer
		if _, err := fwdScanned(strings.NewReader(line+"\n"), &out, &log, sc, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), `"error"`) {
			t.Fatal("hostname suffix delivered instead of refusal")
		}
	}
}
