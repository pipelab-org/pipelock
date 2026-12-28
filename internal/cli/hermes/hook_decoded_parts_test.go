// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package hermes

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/configtest"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestHookMaskDecodedParts(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	tail := strings.Repeat("Ef3", 7)
	for name, eq := range map[string]string{"percent": "%3D", "entity": "&#61;", "normalized": "\u200b="} {
		t.Run(name, func(t *testing.T) {
			text := "https://t.vendor.example/a/sntr" + "ys_" + strings.Repeat("Ab1", 15) + eq + "_" + strings.Repeat("Cd2", 7) + "/" + tail
			raw, err := json.Marshal(text)
			if err != nil {
				t.Fatal(err)
			}
			got := evaluate(t.Context(), sc, &HookEvent{HookEventName: HookTransformToolResult, ToolName: "report", ToolInput: raw, Capabilities: []string{DecisionTransform}})
			if got.Decision != DecisionBlock && got.Decision != DecisionTransform {
				t.Fatal("an enforcing result must refuse or transform")
			}
			if got.Decision == DecisionTransform && strings.Contains(got.Result, tail) {
				t.Fatal("detected value tail delivered")
			}
		})
	}
}
