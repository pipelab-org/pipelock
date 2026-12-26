// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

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
func TestInjectionDecodeLimitsProxy(t *testing.T) {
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
			encoded, err := json.Marshal(map[string]string{"text": text})
			if err != nil {
				t.Fatal(err)
			}
			_, r := scanRequestBody(t.Context(), BodyScanRequest{Body: strings.NewReader(string(encoded)), ContentType: "application/json", MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn, Target: "https://api.vendor.example/upload"})
			if r.Clean || r.Action != config.ActionBlock || !strings.Contains(r.ScanError, "injection inspection incomplete") {
				t.Errorf("outbound: %+v", r)
			}
			// The same representation is delivered inbound with explicit warning evidence.
			warnings := 0
			sc.SetDLPWarnHook(func(_ context.Context, name, _ string) {
				if name == scanner.PartialEncodedContentPattern {
					warnings++
				}
			})
			// With no wording rule on, nothing reads inbound text for wording.
			wantStatus := scanner.AssessmentOff
			if mode == config.ActionWarn {
				wantStatus = scanner.AssessmentIncomplete
			}
			warned := mode == config.ActionWarn
			inbound := sc.ScanResponseBodyWithSuppress(t.Context(), []byte(text), "", nil)
			if !inbound.Clean || inbound.Failed() || inbound.Assessment.Status != wantStatus || (warnings > 0) != warned {
				t.Errorf("inbound: %+v warnings=%d", inbound, warnings)
			}
		})
	}
}
