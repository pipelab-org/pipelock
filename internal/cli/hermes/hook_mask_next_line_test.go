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

// Scans join text across line breaks, so the line after a key reads as part of
// it. The raw key is complete by then: ordinary credential files stay readable
// with only the key masked.
func TestHookMasksAWSKeyBeforeAnotherLine(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	key := "AKIA" + "Z7QX3M9KP2WR8TVN"
	for name, text := range map[string]string{
		"credentials file": "[default]\naws_access_key_id = " + key + "\nregion = us-east-1\n",
		"env file":         "AWS_ACCESS_KEY_ID=" + key + "\nAWS_REGION=us-east-1\n",
		"YAML":             "accessKeyId: " + key + "\nregion: us-east-1\n",
		"CRLF":             "id=" + key + "\r\nregion=eu\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(text)
			if err != nil {
				t.Fatal(err)
			}
			got := evaluate(t.Context(), sc, &HookEvent{HookEventName: HookTransformToolResult, ToolName: "report", ToolInput: raw, Capabilities: []string{DecisionTransform}})
			if want := strings.Replace(text, key, inboundMaskPlaceholder, 1); got.Decision != DecisionTransform || got.Result != want {
				t.Fatalf("got %s %q, want %q", got.Decision, got.Result, want)
			}
		})
	}
}
