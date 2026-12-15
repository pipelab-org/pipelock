// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestDeniedDefinitionScanVerdictAdapter(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		blocking, finding, repeat bool
	}{
		{"blocked finding", true, true, true},
		{"clean sibling", true, false, false},
		{"warning", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := NewToolBaseline()
			in := DefinitionEvaluation{Name: "example", BlockNewTools: true, EstablishedBeforeResponse: true}
			for i, hash := range []string{"first", "first", "second", "second"} {
				in.Hash = hash
				var match ToolScanMatch
				eval := match.evaluateDefinition(b, tc.blocking, tc.finding, in)
				want := tc.repeat && i%2 == 1
				if match.RepeatRejection != want || eval.Promoted || !eval.NewTool {
					t.Fatalf("step %d: repeat=%v, want %v, evaluation=%+v", i, match.RepeatRejection, want, eval)
				}
			}
		})
	}
}

func TestDeniedDefinitionFindingChange(t *testing.T) {
	b := NewToolBaseline()
	in := DefinitionEvaluation{Name: "example", Hash: "same"}
	for i, tc := range []struct {
		poison []string
		ack    string
		repeat bool
	}{
		{[]string{"first"}, "", false},
		{[]string{"first"}, "", true},
		{[]string{"first", ConfusableToolNameFinding}, "", false},
		{[]string{"first", ConfusableToolNameFinding}, "refused", false},
		{[]string{"first", ConfusableToolNameFinding}, "refused", true},
	} {
		match := ToolScanMatch{ToolPoison: tc.poison, CredentialAck: tc.ack}
		match.evaluateDefinition(b, true, true, in)
		if match.RepeatRejection != tc.repeat {
			t.Errorf("step %d: repeat=%v", i, match.RepeatRejection)
		}
	}
}

func TestDeniedDefinitionWarnAcknowledgment(t *testing.T) {
	for _, ack := range []string{CredentialAckExpired, CredentialAckAcknowledged, ""} {
		b := NewToolBaseline()
		in := DefinitionEvaluation{Name: "example", Hash: "same", BlockNewTools: true, EstablishedBeforeResponse: true}
		for i := range 2 {
			m := ToolScanMatch{CredentialAck: ack}
			eval := m.evaluateDefinition(b, false, true, in)
			if m.RepeatRejection != (i == 1 && ack == CredentialAckExpired) || eval.Promoted || !eval.NewTool {
				t.Fatalf("ack %q, listing %d: %+v", ack, i, eval)
			}
		}
	}
}

func TestDeniedDefinitionSignalOrder(t *testing.T) {
	// Model the first result returned for two opposite schema traversal orders.
	a := rejectionSignals{Poison: []string{"b", "a"}}
	withoutDecoded := a.digest()
	a.addInjection("first", scanner.ViewBase64Decoded)
	if a.digest() == withoutDecoded {
		t.Fatal("decoded finding was ignored")
	}
	b := rejectionSignals{Poison: []string{"a", "b"}}
	b.addInjection("second", scanner.ViewHexDecoded)
	b.addInjection("third", scanner.ViewHexDecoded)
	if a.digest() != b.digest() || a.Poison[0] != "b" {
		t.Fatal("carrier order changed identity or mutated scan evidence")
	}
	b.addInjection("direct", "")
	if a.digest() == b.digest() {
		t.Fatal("new direct rule hidden by decoded finding")
	}
	a.addInjection("other", "")
	a.addInjection("direct", "")
	b.addInjection("other", "")
	if a.digest() != b.digest() {
		t.Fatal("same direct findings differ")
	}
}
