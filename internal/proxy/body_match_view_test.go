// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/base64"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// randomRun returns seeded base64 with middle placed inside it, so the run
// stays unbroken.
func randomRun(middle string) string {
	raw := make([]byte, 600)
	_, _ = rand.NewChaCha8([32]byte{3}).Read(raw)
	run := base64.RawStdEncoding.EncodeToString(raw)
	return run[:400] + middle + run[400:]
}

func TestBodyRefusalRecordsWhereThePatternMatched(t *testing.T) {
	mixed := "aKiA" + "q9W8e7R6t5Y4u3I2" // chance shape: mixed letter case
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	other := "sk-ant-" + "api03-" + strings.Repeat("Ab3dE6gH", 12)
	field := func(name, value string) string { return `"` + name + `":"` + value + `"` }
	auditMode := func(cfg *config.Config) { off := false; cfg.Enforce = &off }
	for _, tc := range []struct {
		name, body, want string
		tune             func(*config.Config)
	}{
		{"random data", "{" + field("signature", randomRun(mixed)) + "}", "opaque_run", nil},
		{"ordinary text", "{" + field("note", "key "+key+" here") + "}", "text", nil},
		{"random data hides a key in text", "{" + field("a", randomRun(mixed)) + "," + field("z", "key "+key) + "}", "text", nil},
		{"both in one value", "{" + field("note", randomRun(mixed)+" and "+key) + "}", "text", nil},
		{"encoded key", "{" + field("note", base64.StdEncoding.EncodeToString([]byte("the key is "+key+" ok"))) + "}", "base64", nil},
		{"warn-only pattern in text is not the cause", "{" + field("signature", randomRun(mixed)) + "," + field("note", other) + "}", "opaque_run", auditMode},
	} {
		for _, surface := range []string{"forward", "intercept", "websocket"} {
			t.Run(tc.name+"/"+surface, func(t *testing.T) {
				events := blockedBodyEvents(t, surface, tc.body, blockedBodyTestOptions{tune: tc.tune, marker: key})
				if len(events) != 1 {
					t.Fatalf("got %d block events, want 1", len(events))
				}
				if got := events[0]["match_view"]; got != tc.want {
					t.Errorf("match_view = %v, want %q (reason %v)", got, tc.want, events[0]["reason"])
				}
			})
		}
	}
}

func TestBodyRefusalWithoutAPatternHasNoMatchView(t *testing.T) {
	for _, surface := range []string{"forward", "intercept", "reverse", "websocket"} {
		t.Run(surface, func(t *testing.T) {
			events := blockedBodyEvents(t, surface, `[1e10001]`, blockedBodyTestOptions{tune: func(cfg *config.Config) { cfg.RequestBodyScanning.Action = config.ActionBlock }})
			if len(events) != 1 || events[0]["match_view"] != nil {
				t.Errorf("events = %v, want one without match_view", events)
			}
		})
	}
}

func TestBlankOpaqueRuns(t *testing.T) {
	run := randomRun("")
	for name, tc := range map[string]struct{ in, want string }{
		"whole":       {run, " "},
		"inside text": {"see " + run + " now", "see   now"},
		"two runs":    {run + "." + run, " . "},
		"short":       {run[:255], run[:255]},
		"low entropy": {strings.Repeat("ab", 400), strings.Repeat("ab", 400)},
		"prose":       {"nothing to remove here", "nothing to remove here"},
		"empty":       {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := blankOpaqueRuns(tc.in); got != tc.want {
				t.Errorf("got %d bytes, want %d", len(got), len(tc.want))
			}
		})
	}
}
