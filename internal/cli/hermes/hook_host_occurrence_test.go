// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package hermes

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestHookMaskHostOccurrences(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	header := "ey" + "JhbGciOiJIUzI1NiJ9"
	first := header + ".e30." + strings.Repeat("Ab3", 5)
	second := header + ".e30." + strings.Repeat("Cd4", 5)
	for _, text := range []string{"https://" + first + "." + second + "/x", "https://" + first + "." + second + ".example/x"} {
		raw, _ := json.Marshal(text)
		result := evaluate(t.Context(), sc, &HookEvent{HookEventName: HookTransformToolResult, ToolName: "report", ToolInput: raw, Capabilities: []string{DecisionTransform}})
		if result.Decision != DecisionBlock {
			t.Fatal("hostname suffix delivered instead of refusal")
		}
	}
}
