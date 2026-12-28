// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package hermes

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestHookMaskHonorsConfiguredAWSDefinitions(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		name := "replacement"
		if duplicate {
			name = "duplicate"
		}
		t.Run(name, func(t *testing.T) {
			cfg := configtest.Defaults()
			cfg.DLP.ScanEnv = false
			for i, p := range cfg.DLP.Patterns {
				if p.Name != "AWS Access ID" {
					continue
				}
				p.Regex = "(" + config.AWSAccessIDRegex + ")_[A-Za-z]+"
				if duplicate {
					cfg.DLP.Patterns = append(cfg.DLP.Patterns, p)
				} else {
					cfg.DLP.Patterns[i] = p
				}
				break
			}
			sc := scanner.MustNew(cfg)
			defer sc.Close()
			text := "AK" + "IA" + strings.Repeat("Z7QX", 4) + "_remainingvalue"
			for _, surface := range []string{"tool-result", "gateway-text", "gateway-sender"} {
				t.Run(surface, func(t *testing.T) {
					raw, err := json.Marshal(text)
					if err != nil {
						t.Fatal(err)
					}
					ev := &HookEvent{HookEventName: HookTransformToolResult, ToolInput: raw}
					if surface != "tool-result" {
						field := "text"
						if surface == "gateway-sender" {
							field = "sender"
						}
						raw, err = json.Marshal(map[string]string{"text": "ordinary message", field: text})
						if err != nil {
							t.Fatal(err)
						}
						ev = &HookEvent{HookEventName: HookPreGatewayDispatch, ToolInput: raw}
					}
					before := evaluate(t.Context(), sc, ev)
					if before.Decision != DecisionBlock {
						t.Fatal("control without transform must refuse")
					}
					ev.Capabilities = []string{DecisionTransform}
					after := evaluate(t.Context(), sc, ev)
					if after.Decision != DecisionBlock {
						t.Fatalf("original enforcing match erased: decision=%s retained_tail=%v", after.Decision, strings.Contains(after.Result, "_remainingvalue"))
					}
				})
			}
		})
	}
}
