// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func sendContextPolicyConfig(send *bool) *Config {
	allow := true
	cfg := Defaults()
	cfg.PromptInjectionDetection = &PromptInjectionDetection{
		Surfaces: map[string]InjectionSurfaceConfig{InjectionSurfaceMCPToolResult: {Checker: "c", Mode: InjectionModeWarn}},
		Checkers: map[string]InjectionCheckerConfig{"c": {
			Type: InjectionCheckerTypeProtocol, Endpoint: "http://127.0.0.1:9/check", AllowLoopbackHTTP: &allow,
			Revision:  &InjectionCheckerRevision{Checker: "c/v1", Model: "m/v1", Adapter: "a/v1"},
			TimeoutMS: 1000, MaxRequestBytes: 1 << 16, MaxResponseBytes: 1 << 12, SendContext: send,
		}},
	}
	return cfg
}

// Turning send_context on changes the policy digest (the checker's policy
// generation and the reload comparison); omitted and false keep the digest a
// config had before the field existed.
func TestSendContextBindsPolicyDigest(t *testing.T) {
	yes, no := true, false
	omitted := sendContextPolicyConfig(nil).InjectionPolicy().Digest()
	off := sendContextPolicyConfig(&no).InjectionPolicy().Digest()
	on := sendContextPolicyConfig(&yes).InjectionPolicy().Digest()
	if omitted == "" || omitted != off {
		t.Fatalf("omitted %q and false %q must share a digest", omitted, off)
	}
	if on == off {
		t.Fatal("send_context: true does not change the policy digest")
	}
}

// A compiled policy keeps its own copy: changing the source config afterwards
// can't flip a snapshot's send_context.
func TestSendContextSnapshotIsCopied(t *testing.T) {
	yes := true
	cfg := sendContextPolicyConfig(&yes)
	p := cfg.InjectionPolicy()
	yes = false
	cc, ok := p.Checker("c")
	if !ok || cc.SendContext == nil || !*cc.SendContext {
		t.Fatalf("snapshot followed the source pointer: %+v", cc.SendContext)
	}
}

// A jev request has no context field, so send_context: true is refused rather
// than silently ignored; false is accepted.
func TestSendContextRejectedForJev(t *testing.T) {
	yes, no := true, false
	jev := func(send *bool) error {
		cfg := Defaults()
		cfg.PromptInjectionDetection = &PromptInjectionDetection{Checkers: map[string]InjectionCheckerConfig{"j": {
			Type: InjectionCheckerTypeJev, Model: "jev-1.14.0", APIKeyEnv: "SEND_CONTEXT_TEST" + "_KEY", Threshold: func() *float64 { v := 0.5; return &v }(),
			TimeoutMS: 1000, MaxRequestBytes: 1 << 16, MaxResponseBytes: 1 << 12, SendContentOffHost: &yes, SendContext: send,
		}}}
		return cfg.Validate()
	}
	if err := jev(&yes); err == nil || !strings.Contains(err.Error(), "send_context") {
		t.Fatalf("jev with send_context: true validated: %v", err)
	}
	if err := jev(&no); err != nil {
		t.Fatalf("jev with send_context: false rejected: %v", err)
	}
}
