// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/hex"
	"math/rand/v2"
	"regexp"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// TestLaneScreenOnlyQuietsUnadmittedText compares the word-parallel screen with
// the lane walk it stands in for.
func TestLaneScreenOnlyQuietsUnadmittedText(t *testing.T) {
	rounds := 60000
	if raceEnabled {
		rounds = 3000
	}
	eachSegmentTestScanner(t, false, func(t *testing.T, s *Scanner) {
		plan := s.reassemblyPlan
		for _, set := range []textDLPPatternSet{textDLPAllPatterns, textDLPCardPatterns} {
			screen := plan.assembled.laneScreenFor(set)
			if screen == nil {
				t.Fatal("the patterns do not fit the screen")
			}
			compareLaneScreen(t, plan, set, screen, rounds)
		}
	})
}

// TestLaneScreenDeclinesOtherBytes: runs hold ASCII, so the screen steps aside for a
// rule that needs a run with other characters in it.
func TestLaneScreenDeclinesOtherBytes(t *testing.T) {
	for expr, want := range map[string]bool{`[a-z\t ]{12}`: true, `(?i)[a-z]{12}`: true, `[a-z\x{0429}]{12}`: false, `[a-z\x0b]{12}`: false} {
		plan, err := newReassemblyPlan([]*compiledPattern{{name: "Literal", re: regexp.MustCompile(`qkmark=\d{4}`)}, {name: "Probe", re: regexp.MustCompile(expr)}})
		if err != nil {
			t.Fatal(err)
		}
		if got := newLaneScreen(plan.assembled) != nil; got != want {
			t.Errorf("%s has a screen: %v, want %v", expr, got, want)
		}
	}
}

func compareLaneScreen(t *testing.T, plan *reassemblyPlan, set textDLPPatternSet, screen *laneScreen, rounds int) {
	t.Helper()
	walk := func(text string) bool {
		probe := assembledBudget{admissionOnly: true, patterns: set}
		assembledLayer(plan, text, &probe, 0)
		return probe.admitted
	}
	rng := testrand.New(5, 21)
	quiet, admitted, missed := 0, 0, 0
	for range rounds {
		var text string
		switch rng.IntN(4) {
		case 0:
			text = cleanTextSample(rng)
		case 1:
			text = inertSegmentText(rng)
		case 2: // arbitrary bytes
			raw := make([]byte, rng.IntN(laneScreenMaxBytes+1))
			for i := range raw {
				raw[i] = byte(rng.Uint32() & 0xff)
			}
			text = string(raw)
		default: // a cue or a folded letter behind an arbitrary phase
			cue := plan.assembled.cues[rng.IntN(len(plan.assembled.cues))]
			switch rng.IntN(4) {
			case 0:
				cue = "\u017f\u212a"
			case 1:
				cue = "4532 " + "0151 " + "1283 " + "0366"
			}
			carrier := assembledTestEncode(rng, string(randomBytes(rng, 12))+cue+string(randomBytes(rng, 12)))
			text = "0a2BcQ7"[:rng.IntN(7)] + carrier
		}
		if len(text) > laneScreenMaxBytes {
			text = text[:laneScreenMaxBytes]
		}
		admits := walk(text)
		switch isQuiet := screen.quiet(text); {
		case isQuiet && admits:
			t.Fatalf("screen quieted an admitted text %q", text)
		case isQuiet:
			quiet++
		case admits:
			admitted++
		default:
			missed++
		}
	}
	t.Logf("quiet=%d admitted=%d missed=%d", quiet, admitted, missed)
	if quiet < rounds/4 || admitted < rounds/100 {
		t.Fatalf("vacuous corpus: quiet=%d admitted=%d", quiet, admitted)
	}
}

func randomBytes(rng *rand.Rand, limit int) []byte {
	out := make([]byte, rng.IntN(limit))
	for i := range out {
		out[i] = byte(rng.Uint32() & 0xff)
	}
	return out
}

func assembledTestEncode(rng *rand.Rand, text string) string {
	codec := &reassemblyCodecs[rng.IntN(len(reassemblyCodecs))]
	var out []byte
	var acc uint32
	held := 0
	for i := range len(text) {
		acc = acc<<8 | uint32(text[i])
		held += 8
		for held >= codec.width {
			held -= codec.width
			out = append(out, codec.alphabet[acc>>uint(held)&(1<<uint(codec.width)-1)])
		}
	}
	return string(out)
}

// TestTerminalQuietMatchesInspection runs terminal reassembly on texts whose
// hex digits spell more text, and compares it with the proof.
func TestTerminalQuietMatchesInspection(t *testing.T) {
	rounds := 30000
	if raceEnabled {
		rounds = 2000
	}
	s := inertTestScanner(t, false)
	c := s.inertSegmentsFor("text")
	rng := testrand.New(6, 40)
	nested, found := 0, 0
	for range rounds {
		inner := string(randomBytes(rng, 40))
		switch rng.IntN(4) {
		case 0:
			inner += assembledTestEncode(rng, s.reassemblyPlan.assembled.cues[rng.IntN(len(s.reassemblyPlan.assembled.cues))]+string(randomBytes(rng, 30)))
		case 1:
			inner += assembledTestEncode(rng, "AKIA"+"QZ7RNP4XWM2KTJ8L")
		case 2:
			inner += "&#52;5" + "\\u0033" + "2" + assembledTestEncode(rng, "4532"+"0151"+"1283"+"0366")
		}
		text := "0a2"[:rng.IntN(4)] + hex.EncodeToString([]byte(inner))
		if len(text) > laneScreenMaxBytes {
			continue
		}
		clean := c.cleanTerminal(t.Context(), text)
		if !clean {
			found++
		}
		if s.reassemblyPlan.terminalQuiet(text, textDLPAllPatterns) {
			if assembledOuterAdmits(s.reassemblyPlan, text) {
				nested++
			}
			if !clean {
				t.Fatalf("quiet text %q has a terminal finding", text)
			}
		}
	}
	t.Logf("nested=%d found=%d", nested, found)
	if nested < rounds/20 || found < rounds/20 {
		t.Fatalf("vacuous corpus: nested=%d found=%d", nested, found)
	}
}
