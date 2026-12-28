// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestForwardScanned_MaskDecodedParts(t *testing.T) {
	sc := testScannerWithAction(t, config.ActionBlock)
	tail := strings.Repeat("Ef3", 7)
	for name, eq := range map[string]string{"percent": "%3D", "entity": "&#61;", "normalized": "\u200b="} {
		t.Run(name, func(t *testing.T) {
			text := "https://t.vendor.example/a/sntr" + "ys_" + strings.Repeat("Ab1", 15) + eq + "_" + strings.Repeat("Cd2", 7) + "/" + tail
			line := makeResponse(9, text)
			if ScanResponse([]byte(line), sc).Clean {
				t.Fatal("original must refuse")
			}
			var out, log bytes.Buffer
			if _, err := fwdScanned(strings.NewReader(line+"\n"), &out, &log, sc, nil); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), `"error"`) && !strings.Contains(out.String(), "[pipelock:masked]") {
				t.Fatal("an enforcing result must refuse or transform")
			}
			if !strings.Contains(out.String(), `"error"`) && strings.Contains(out.String(), tail) {
				t.Fatal("detected value tail delivered")
			}
		})
	}
}
