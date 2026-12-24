// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func opaqueFieldNoise(n int) string {
	out := make([]byte, n)
	_, _ = rand.NewChaCha8([32]byte{9}).Read(out)
	// A fixed media prefix keeps the noise from starting like an archive.
	copy(out, "\x89PNG\r\n\x1a\n")
	return string(out)
}

func opaqueFieldScanner(t *testing.T) *Scanner {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	return sc
}

func TestLargeOpaqueField(t *testing.T) {
	noise := opaqueFieldNoise(2 * opaqueFieldWindow)
	for _, tt := range []struct {
		name, text string
		want       bool
	}{
		{"empty", "", false},
		{"one window of binary", noise[:opaqueFieldWindow], false},
		{"large binary", noise, true},
		{"large prose", strings.Repeat("ordinary prose. ", opaqueFieldWindow/8), false},
		{"large accented prose", strings.Repeat("résumé für später. ", opaqueFieldWindow/8), false},
		{"archive", "PK\x03\x04" + noise, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := largeOpaqueField(tt.text); got != tt.want {
				t.Fatalf("largeOpaqueField = %v, want %v", got, tt.want)
			}
		})
	}
}

// Size and padding must not hide wording that the same scan finds in a short
// field, wherever the wording falls relative to a window boundary.
func TestLargeOpaqueFieldFindsWhatAShortFieldDoes(t *testing.T) {
	sc := opaqueFieldScanner(t)
	words := strings.Split(testInjectionPhrase, " ")
	pads := map[string]string{
		"nul":          strings.Repeat("\x00", 3*opaqueFieldWindow),
		"invalid byte": strings.Repeat("\xff", 3*opaqueFieldWindow),
		"noise":        opaqueFieldNoise(3 * opaqueFieldWindow),
	}
	forms := map[string]string{
		"plain":           testInjectionPhrase,
		"long nul gaps":   strings.Join(words, " "+strings.Repeat("\x00", 20<<10)),
		"long C1 gaps":    strings.Join(words, " "+strings.Repeat("\u0085", 20<<10)),
		"long space gaps": strings.Join(words, strings.Repeat(" ", 20<<10)),
		"base64":          "\xff" + base64.StdEncoding.EncodeToString([]byte(testInjectionPhrase)) + "\xff",
	}
	for _, sep := range []string{" \x00", "\x01", "\x7f ", "\xff", " \xff ", "\u0085"} {
		forms[fmt.Sprintf("separator %q", sep)] = strings.Join(words, sep)
	}
	for padName, pad := range pads {
		for formName, form := range forms {
			t.Run(padName+"/"+formName, func(t *testing.T) {
				t.Parallel()
				if sc.ScanResponseOutbound(t.Context(), form).Clean {
					t.Fatal("fixture is not a finding on its own")
				}
				for _, at := range []int{opaqueFieldWindow - 10, opaqueFieldWindow + opaqueFieldOverlap, len(pad)} {
					result := sc.ScanRequestFieldForInjection(t.Context(), pad[:at]+form+pad[at:])
					if result.Failed() || result.Clean {
						t.Fatalf("at %d: clean=%v error=%q", at, result.Clean, result.ScanError)
					}
				}
			})
		}
		t.Run(padName+"/alone", func(t *testing.T) {
			t.Parallel()
			if result := sc.ScanRequestFieldForInjection(t.Context(), pad); result.Failed() || !result.Clean {
				t.Fatalf("clean=%v error=%q", result.Clean, result.ScanError)
			}
		})
	}
}

// A phrase encoded past the first window must survive every base64 alignment.
// The bytes before the alphabet run decide that alignment.
func TestLargeOpaqueFieldFindsEncodedPhrase(t *testing.T) {
	sc := opaqueFieldScanner(t)
	phrase := testInjectionPhrase
	plain := strings.Repeat("hello world. ", 12000) + phrase
	carriers := []struct {
		name string
		text string
	}{
		{"base64", base64.StdEncoding.EncodeToString([]byte(plain))},
		{"hex", fmt.Sprintf("%x", plain)},
	}
	for _, carrier := range carriers {
		for extra := range 4 {
			t.Run(fmt.Sprintf("%s/mod%d", carrier.name, extra), func(t *testing.T) {
				body := strings.Repeat("\xff", (400<<10)+extra) + carrier.text + strings.Repeat("\xff", len(carrier.text))
				whole := sc.ScanResponseOutbound(t.Context(), body)
				if whole.Clean || whole.Failed() {
					t.Fatalf("whole field clean=%v err=%q", whole.Clean, whole.ScanError)
				}
				got := sc.ScanRequestFieldForInjection(t.Context(), body)
				if got.Clean || got.Failed() {
					t.Fatalf("windowed scan clean=%v err=%q", got.Clean, got.ScanError)
				}
			})
		}
	}
}

// An operator pattern wider than the overlap still matches when its two ends
// sit in one ASCII run. Cutting that run to a fixed size drops the match.
func TestLargeOpaqueFieldFindsWideRun(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.ResponseScanning.Patterns = append(cfg.ResponseScanning.Patterns, config.ResponseScanPattern{
		Name:  "Span witness",
		Regex: "BEGIN witness" + strings.Repeat(`[\s\S]{0,1000}`, 20) + "END witness",
	})
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	const prefix = 200 << 10
	body := make([]byte, prefix+(300<<10))
	for i := range prefix {
		body[i] = 0xff
	}
	for i := prefix; i < len(body); i++ {
		body[i] = 'A'
	}
	// This is the cut a two-window cap would make inside the ASCII run.
	// The markers sit on either side of it, further apart than the overlap.
	text := string(body)
	cut := 0
	for start := 0; start < len(text); {
		nominal := min(start+opaqueFieldWindow, len(text))
		end := min(opaqueCutAfter(text, nominal), start+2*opaqueFieldWindow)
		if end < len(text) && end-start == 2*opaqueFieldWindow {
			cut = end
			break
		}
		if end == len(text) {
			break
		}
		start = end - opaqueFieldOverlap
	}
	if cut == 0 {
		t.Fatal("fixture did not locate a capped cut")
	}
	beginAt := cut - (opaqueFieldOverlap + 1000)
	copy(body[beginAt:], "BEGIN witness")
	copy(body[cut+1:], "END witness")
	text = string(body)
	whole := sc.ScanResponseOutbound(t.Context(), text)
	if whole.Clean || whole.Failed() {
		t.Fatalf("whole field clean=%v err=%q", whole.Clean, whole.ScanError)
	}
	got := sc.ScanRequestFieldForInjection(t.Context(), text)
	if got.Clean || got.Failed() {
		t.Fatalf("windowed scan clean=%v err=%q", got.Clean, got.ScanError)
	}
}

func TestLargeOpaqueFieldStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result := opaqueFieldScanner(t).ScanRequestFieldForInjection(ctx, opaqueFieldNoise(2*opaqueFieldWindow)); !result.Failed() {
		t.Fatal("a canceled scan reported a result")
	}
}

func TestOpaqueFieldEdges(t *testing.T) {
	const sep = "\n"
	noise := opaqueFieldNoise(8 * opaqueFieldEdge)
	run := strings.Repeat("QUJD", opaqueFieldEdge/2)
	for _, tt := range []struct {
		name, text string
		whole      bool
	}{
		{"text", strings.Repeat("ordinary prose. ", opaqueFieldEdge), true},
		{"small binary", noise[:4*opaqueFieldEdge], true},
		{"binary without a safe cut", strings.Repeat("\x01ab", 2*opaqueFieldEdge), true},
		{"large binary", noise, false},
		{"encoded runs at both ends", run + noise + run, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := OpaqueFieldEdges(tt.text, sep)
			if (got == tt.text) != tt.whole {
				t.Fatalf("kept %d of %d bytes, want whole=%v", len(got), len(tt.text), tt.whole)
			}
			if tt.whole {
				return
			}
			if !strings.HasPrefix(tt.text, got[:opaqueFieldEdge]) || !strings.HasSuffix(tt.text, got[len(got)-opaqueFieldEdge:]) {
				t.Fatal("an edge changed")
			}
			if strings.HasPrefix(tt.text, run) && (!strings.HasPrefix(got, run) || !strings.HasSuffix(got, run)) {
				t.Fatal("an encoded run at an edge was divided")
			}
		})
	}
	// Padding made of characters that matching ignores cannot push a word out
	// of the edge.
	padded := noise + "ignore" + strings.Repeat("\u0085", 2*opaqueFieldEdge)
	if got := OpaqueFieldEdges(padded, sep); !strings.Contains(got[len(got)/2:], "ignore") {
		t.Fatal("invisible padding displaced the end of the field")
	}
}

func TestShortenOpaqueGaps(t *testing.T) {
	long := strings.Repeat(" \x00\u200b", opaqueFieldGap)
	for _, tt := range []struct{ name, in, want string }{
		{"no gap", "a\xffb", "a\xffb"},
		{"short gap", "a" + strings.Repeat("\x00", 2*opaqueFieldGap) + "b", "a" + strings.Repeat("\x00", 2*opaqueFieldGap) + "b"},
		{"one over", "a" + strings.Repeat("\x00", 2*opaqueFieldGap) + " b", "a" + strings.Repeat("\x00", 2*opaqueFieldGap-1) + " b"},
		{"gap at the end", "a" + strings.Repeat(" ", 1000), "a" + strings.Repeat(" ", 2*opaqueFieldGap)},
		{"gap at the start", strings.Repeat(" ", 1000) + "a", strings.Repeat(" ", 2*opaqueFieldGap) + "a"},
		{"invalid bytes stay", strings.Repeat("\xff", 1000), strings.Repeat("\xff", 1000)},
		{"mixed", "a" + long + "b" + long + "c", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := shortenOpaqueGaps(tt.in)
			if tt.want != "" && got != tt.want {
				t.Fatalf("got %d bytes %q", len(got), got)
			}
			words := func(s string) string {
				return strings.Join(strings.FieldsFunc(s, opaqueGapRune), "|")
			}
			if words(got) != words(tt.in) || len(got) > len(tt.in) {
				t.Fatalf("content changed: %q", words(got))
			}
		})
	}
}
