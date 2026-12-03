// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package selection

import (
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func sendContextChecker(send *bool) config.InjectionCheckerConfig {
	allow := true
	return config.InjectionCheckerConfig{
		Type: config.InjectionCheckerTypeProtocol, Endpoint: "http://127.0.0.1:9/check", AllowLoopbackHTTP: &allow,
		Revision:  &config.InjectionCheckerRevision{Checker: "c/v1", Model: "m/v1", Adapter: "a/v1"},
		TimeoutMS: 1000, MaxRequestBytes: 1 << 16, MaxResponseBytes: 1 << 12, SendContext: send,
	}
}

// send_context is off unless set to true: omitted, YAML null, blank and false
// all send items without context.
func TestSendContextDefaultsOff(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name string
		send *bool
		want bool
	}{{"omitted", nil, false}, {"false", &no, false}, {"true", &yes, true}} {
		t.Run(tc.name, func(t *testing.T) {
			_, p, err := build(sendContextChecker(tc.send), "gen")
			if err != nil {
				t.Fatal(err)
			}
			if p.SendContext != tc.want {
				t.Fatalf("SendContext=%v, want %v", p.SendContext, tc.want)
			}
		})
	}
	for _, doc := range []string{"send_context: null\n", "send_context:\n", "send_context: false\n"} {
		var cc config.InjectionCheckerConfig
		if err := yaml.Unmarshal([]byte(doc), &cc); err != nil {
			t.Fatalf("%q: %v", doc, err)
		}
		if cc.SendContext != nil && *cc.SendContext {
			t.Fatalf("%q parsed as opted in", doc)
		}
	}
}

// Each config snapshot builds its own set, so a reload that flips
// send_context takes effect, and an unrelated reload keeps it.
func TestSendContextFollowsReload(t *testing.T) {
	yes := true
	snapshot := func(send *bool, timeout int) bool {
		t.Helper()
		cc := sendContextChecker(send)
		cc.TimeoutMS = timeout
		cfg := config.Defaults()
		cfg.PromptInjectionDetection = &config.PromptInjectionDetection{
			Surfaces: map[string]config.InjectionSurfaceConfig{config.InjectionSurfaceMCPToolResult: {Checker: "c", Mode: config.InjectionModeWarn}},
			Checkers: map[string]config.InjectionCheckerConfig{"c": cc},
		}
		set, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		b, ok := set.Decider(config.InjectionSurfaceMCPToolResult)
		if !ok {
			t.Fatal("no decider bound")
		}
		return b.Policy.SendContext
	}
	if snapshot(nil, 1000) || !snapshot(&yes, 1000) || !snapshot(&yes, 1500) || snapshot(nil, 1500) {
		t.Fatal("send_context did not follow the config snapshot")
	}
}
