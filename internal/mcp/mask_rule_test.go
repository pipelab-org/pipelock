// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestForwardScanned_MaskKeepsWholeMessageCritical(t *testing.T) {
	for _, criticalFirst := range []bool{false, true} {
		name := "high first"
		if criticalFirst {
			name = "critical first"
		}
		t.Run(name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.ResponseScanning.Action = config.ActionBlock
			patterns := []config.DLPPattern{
				{Name: "Protected value", Regex: "review", Severity: config.SeverityHigh},
				{Name: "Protected value", Regex: "reviewvalue", Severity: config.SeverityCritical},
			}
			if criticalFirst {
				patterns[0], patterns[1] = patterns[1], patterns[0]
			}
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, patterns...)
			sc := scanner.MustNew(cfg)
			defer sc.Close()
			line := makeResponse(9, "https://b.example/?x=review\nvalue")
			v := ScanResponse([]byte(line), sc)
			critical := false
			for _, m := range v.DLPMatches {
				critical = critical || m.Severity == config.SeverityCritical
			}
			if v.Clean || !critical {
				t.Fatal("original must retain its critical refusal")
			}
			var out, log bytes.Buffer
			if _, err := fwdScanned(strings.NewReader(line+"\n"), &out, &log, sc, nil); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), `"error"`) {
				t.Fatal("partial protected value was delivered")
			}
		})
	}
}

func TestForwardScanned_MaskRefusesModifiedShippedRule(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		name := "replacement"
		if duplicate {
			name = "duplicate"
		}
		t.Run(name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.ResponseScanning.Action = config.ActionBlock
			for i := range cfg.DLP.Patterns {
				if cfg.DLP.Patterns[i].Name == "JWT Token" {
					if duplicate {
						custom := cfg.DLP.Patterns[i]
						custom.Regex = "reviewvalue"
						cfg.DLP.Patterns = append(cfg.DLP.Patterns, custom)
					} else {
						cfg.DLP.Patterns[i].Regex = "reviewvalue"
					}
					break
				}
			}
			sc := scanner.MustNew(cfg)
			defer sc.Close()
			line := makeResponse(9, "https://b.example/?x=reviewvalue")
			if v := ScanResponse([]byte(line), sc); v.Clean {
				t.Fatal("modified rule must detect the original")
			}
			var out, log bytes.Buffer
			if _, err := fwdScanned(strings.NewReader(line+"\n"), &out, &log, sc, nil); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), `"error"`) {
				t.Fatal("modified shipped rule was masked instead of refusing the whole result")
			}
		})
	}
}
