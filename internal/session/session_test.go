// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/session"
)

// scoredSignals lists the signals that add points and participate in enforcement.
var scoredSignals = []session.SignalType{
	session.SignalBlock,
	session.SignalNearMiss,
	session.SignalBlockLowSeverity,
	session.SignalBlockMediumSeverity,
	session.SignalDomainAnomaly,
	session.SignalEntropyBudget,
	session.SignalFragmentDLP,
	session.SignalStrip,
	session.SignalShieldRewrite,
	session.SignalIPDomainAnomaly,
	session.SignalDomainAnomalyCooperative,
	session.SignalIPDomainAnomalyCooperative,
	session.SignalCrossAgentContamination,
}

func TestClassifiedDenialSignal(t *testing.T) {
	t.Parallel()
	want := map[session.SignalType]bool{
		session.SignalBlock:                      true,
		session.SignalBlockLowSeverity:           true,
		session.SignalBlockMediumSeverity:        true,
		session.SignalNearMiss:                   false,
		session.SignalWarning:                    false,
		session.SignalZeroPointEnforcement:       false,
		session.SignalDomainAnomaly:              false,
		session.SignalEntropyBudget:              false,
		session.SignalFragmentDLP:                false,
		session.SignalStrip:                      false,
		session.SignalShieldRewrite:              false,
		session.SignalIPDomainAnomaly:            false,
		session.SignalDomainAnomalyCooperative:   false,
		session.SignalIPDomainAnomalyCooperative: false,
		session.SignalCrossAgentContamination:    false,
	}
	for sig, classified := range want {
		got := session.ClassifiedDenialSignal(sig)
		if got != classified {
			t.Errorf("ClassifiedDenialSignal(%v) = %v, want %v", sig, got, classified)
		}
	}
}

func TestSignalPoints_AllSignalsPresent(t *testing.T) {
	for _, sig := range scoredSignals {
		points, ok := session.SignalPoints[sig]
		if !ok {
			t.Errorf("SignalPoints missing entry for SignalType(%d)", int(sig))
			continue
		}
		if points <= 0 {
			t.Errorf("SignalPoints[SignalType(%d)] = %v, want > 0", int(sig), points)
		}
	}
}

func TestSignalPoints_Values(t *testing.T) {
	tests := []struct {
		sig   session.SignalType
		want  float64
		label string
	}{
		{session.SignalWarning, 0, "SignalWarning"},
		{session.SignalZeroPointEnforcement, 0, "SignalZeroPointEnforcement"},
		{session.SignalBlock, 3.0, "SignalBlock"},
		{session.SignalNearMiss, 1.0, "SignalNearMiss"},
		{session.SignalDomainAnomaly, 2.0, "SignalDomainAnomaly"},
		{session.SignalEntropyBudget, 2.0, "SignalEntropyBudget"},
		{session.SignalFragmentDLP, 3.0, "SignalFragmentDLP"},
		{session.SignalStrip, 2.0, "SignalStrip"},
		{session.SignalShieldRewrite, 0.25, "SignalShieldRewrite"},
		{session.SignalIPDomainAnomaly, 3.0, "SignalIPDomainAnomaly"},
		{session.SignalDomainAnomalyCooperative, 0.4, "SignalDomainAnomalyCooperative"},
		{session.SignalIPDomainAnomalyCooperative, 0.6, "SignalIPDomainAnomalyCooperative"},
	}

	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			got, ok := session.SignalPoints[tt.sig]
			if !ok {
				t.Fatalf("SignalPoints missing %s", tt.label)
			}
			if got != tt.want {
				t.Errorf("SignalPoints[%s] = %v, want %v", tt.label, got, tt.want)
			}
		})
	}
}

func TestEscalationLabel(t *testing.T) {
	tests := []struct {
		level int
		want  string
	}{
		{-1, "normal"}, // below zero clamps to normal
		{0, "normal"},
		{1, "elevated"},
		{2, "high"},
		{3, testSeverityCritical},
		{4, testSeverityCritical}, // beyond slice → last entry
		{99, testSeverityCritical},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("level_%d_expect_%s", tt.level, tt.want), func(t *testing.T) {
			got := session.EscalationLabel(tt.level)
			if got != tt.want {
				t.Errorf("EscalationLabel(%d) = %q, want %q", tt.level, got, tt.want)
			}
		})
	}
}

func TestNextInvocationKey_UniqueAndPrefixed(t *testing.T) {
	const prefix = "mcp-stdio"
	const n = 100

	seen := make(map[string]struct{}, n)
	for i := range n {
		key := session.NextInvocationKey(prefix)
		if !strings.HasPrefix(key, prefix+"-") {
			t.Errorf("key[%d] = %q, want prefix %q-", i, key, prefix)
		}
		if _, dup := seen[key]; dup {
			t.Errorf("duplicate key at iteration %d: %q", i, key)
		}
		seen[key] = struct{}{}
	}
}

func TestNextInvocationKey_DifferentPrefixes(t *testing.T) {
	k1 := session.NextInvocationKey("http")
	k2 := session.NextInvocationKey("stdio")

	if k1 == k2 {
		t.Errorf("keys from different prefixes should not be equal: %q == %q", k1, k2)
	}

	if !strings.HasPrefix(k1, "http-") {
		t.Errorf("k1 = %q, want prefix %q", k1, "http-")
	}
	if !strings.HasPrefix(k2, "stdio-") {
		t.Errorf("k2 = %q, want prefix %q", k2, "stdio-")
	}
}

func TestNextInvocationKey_Monotonic(t *testing.T) {
	// Counter is global and shared across tests, so we just verify each call
	// returns a key with a numeric suffix.
	key := session.NextInvocationKey("test")
	parts := strings.SplitN(key, "-", 2)
	if len(parts) != 2 {
		t.Fatalf("key %q has unexpected format (want prefix-N)", key)
	}
	if parts[1] == "" {
		t.Errorf("numeric suffix is empty in key %q", key)
	}
	for _, ch := range parts[1] {
		if ch < '0' || ch > '9' {
			t.Errorf("suffix of key %q contains non-digit character %q", key, string(ch))
			break
		}
	}
}

type notingRecorder struct {
	seen map[string]struct{}
}

func (r *notingRecorder) NoteClassifiedDenial(scope, scannerName, reason, policyHash string) bool {
	key := scope + "\x1f" + scannerName + "\x1f" + reason + "\x1f" + policyHash
	if _, ok := r.seen[key]; ok {
		return false
	}
	if r.seen == nil {
		r.seen = make(map[string]struct{})
	}
	r.seen[key] = struct{}{}
	return true
}

func (r *notingRecorder) RecordSignal(session.SignalType, float64) (bool, string, string) {
	return false, "", ""
}
func (r *notingRecorder) RecordClean(float64)  {}
func (r *notingRecorder) EscalationLevel() int { return 0 }
func (r *notingRecorder) ThreatScore() float64 { return 0 }

func TestNoteClassifiedDenial_UnknownRecorderStillScores(t *testing.T) {
	t.Parallel()
	if !session.NoteClassifiedDenial(nil, "destination:api.example", "ssrf", "blocked", "hash") {
		t.Fatal("nil recorder must fail closed and still score")
	}
	plain := &notingRecorder{}
	// notingRecorder implements the interface; a recorder without it is the
	// other branch. Use a type that only satisfies Recorder.
	only := struct{ session.Recorder }{plain}
	if !session.NoteClassifiedDenial(only, "destination:api.example", "ssrf", "blocked", "hash") {
		t.Fatal("recorder without ClassifiedDenialNoter must still score")
	}
}

func TestNoteClassifiedDenial_NoterDedupes(t *testing.T) {
	t.Parallel()
	rec := &notingRecorder{}
	if !session.NoteClassifiedDenial(rec, "destination:api.example", "ssrf", "blocked", "hash") {
		t.Fatal("first denial must score")
	}
	if session.NoteClassifiedDenial(rec, "destination:api.example", "ssrf", "blocked", "hash") {
		t.Fatal("duplicate denial must not score")
	}
	if !session.NoteClassifiedDenial(rec, "destination:other.example", "ssrf", "blocked", "hash") {
		t.Fatal("different destination must score")
	}
}
