// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// The limit protects outgoing text whatever the wording setting. An omitted
// section and enabled: false both leave the wording rules off.
func TestInjectionDecodeLimitsMcp(t *testing.T) {
	off := false
	for mode, wording := range map[string]*config.PromptInjectionDetection{
		config.ActionWarn: {Action: config.ActionWarn}, "omitted": nil, "off": {Enabled: &off},
	} {
		t.Run(mode, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.PromptInjectionDetection = wording
			sc := scanner.MustNew(cfg)
			text := "ordinary neutral text"
			for range 6 {
				text = base64.StdEncoding.EncodeToString([]byte(text))
			}
			encoded, err := json.Marshal(text)
			if err != nil {
				t.Fatal(err)
			}
			request := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send","arguments":{"text":` + string(encoded) + `}}}`)
			input := ScanRequest(t.Context(), request, sc, config.ActionWarn, config.ActionWarn)
			if input.Clean || input.Action != config.ActionBlock || !strings.Contains(input.Error, "injection inspection incomplete") {
				t.Errorf("outbound: %+v", input)
			}
			warnings := 0
			sc.SetDLPWarnHook(func(_ context.Context, name, _ string) {
				if name == scanner.PartialEncodedContentPattern {
					warnings++
				}
			})
			response := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":` + string(encoded) + `}]}}`)
			// With no wording rule on, nothing reads inbound text for wording.
			wantStatus := scanner.AssessmentOff
			if mode == config.ActionWarn {
				wantStatus = scanner.AssessmentIncomplete
			}
			warned := mode == config.ActionWarn
			output := ScanResponse(response, sc)
			if !output.Clean || output.Error != "" || output.Assessment.Status != wantStatus || (warnings > 0) != warned {
				t.Errorf("inbound: %+v warnings=%d", output, warnings)
			}
		})
	}
}
