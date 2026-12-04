// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDR482AssembledPredecodeDifferential(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	// Add healthcare-like finite shape rules (including [^0-9]-prefixed phone shape)
	// and a keyword-gated rule to exercise all branches of runPredecoded.
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{
			Name:     "Synthetic Phone Shape",
			Regex:    `(?:^|[^0-9])(?:\+?1[\s\-\.]?)?(?:\((?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])\)[\s\-\.]?|(?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])[\s\-\.])(?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])[\s\-\.]\d{4}\b`,
			Severity: config.SeverityMedium,
		},
		config.DLPPattern{
			Name:     "Synthetic DEA Shape",
			Regex:    `\b[ABFMPRSX][A-Z9]\d{7}\b`,
			Severity: config.SeverityCritical,
		},
		config.DLPPattern{
			Name:     "Synthetic Keyword Token",
			Regex:    `\bKWTOK-[0-9]{8}\b`,
			Severity: config.SeverityHigh,
			Keywords: []string{"secretkey"},
		},
	)
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	ghp := "ghp_" + strings.Repeat("a", 36)
	phone := " (212) 867-5309 "
	dea := " AB1234567 "
	card := "4532" + "0151" + "1283" + "0366"
	jsonEscapedCard := `{"c":"\u0034\u0035\u0033\u0032\u0030\u0031\u0035\u0031\u0031\u0032\u0038\u0033\u0030\u0033\u0036\u0036"}`
	seed := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	invSeed := strings.ReplaceAll(seed, " ", "\u200b")

	inputs := []string{
		"pipelocktest-reader10000read_sample",
		"https://identity.examplehttps://tools.example10000mcp_http_listener",
		"deny_sample_readersha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85510000",
		ghp,
		base64.StdEncoding.EncodeToString([]byte(ghp)),
		"x" + base64.StdEncoding.EncodeToString([]byte(phone)),
		"xx" + base64.RawURLEncoding.EncodeToString([]byte(phone)),
		"xxx" + base64.StdEncoding.EncodeToString([]byte(dea)),
		base32.StdEncoding.EncodeToString([]byte(phone)),
		hex.EncodeToString([]byte(phone)),
		card,
		"４５３２" + "０１５１" + "１２８３" + "０３６６",
		base64.StdEncoding.EncodeToString([]byte(card)),
		jsonEscapedCard,
		seed,
		strings.ReplaceAll(seed, " ", ","),
		strings.ReplaceAll(seed, " ", "-"),
		strings.ReplaceAll(seed, " ", "_"),
		strings.ReplaceAll(seed, " ", "/"),
		invSeed,
		"https://api.vendor.example/" + base64.RawURLEncoding.EncodeToString([]byte(seed)),
		"prefix secretkey KWTOK-12345678 suffix",
		"prefix KWTOK-12345678 suffix",
		string([]byte{0xff, 0xfe, 0x01, 0x02, '4', '5', '3', '2', 0x80, 'a', 'b', 'c'}),
	}

	// Reference: streaming path without WithSharedDecodes.
	disableAssembledPredecodeForTest = true
	want := make([]TextDLPResult, len(inputs))
	for i, in := range inputs {
		want[i] = sc.ScanTextForReceiptDLP(t.Context(), in)
	}
	disableAssembledPredecodeForTest = false

	// Candidate: predecoded path WITH WithSharedDecodes, twice to exercise cache hits.
	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	for round := range 2 {
		for i, in := range inputs {
			got := sc.ScanTextForReceiptDLP(ctx, in)
			if !reflect.DeepEqual(got, want[i]) {
				t.Fatalf("round %d input[%d] %q:\ngot  = %+v\nwant = %+v", round, i, in, got, want[i])
			}
		}
	}
}

func TestDR482ReceiptScanCancellation(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	// Warm shared decodes on a clean input.
	sample := "pipelocktest-reader10000read_sample"
	if res := sc.ScanTextForReceiptDLP(ctx, sample); !res.Clean || res.Incomplete {
		t.Fatalf("warm scan = %+v, want clean", res)
	}
	// Canceled context must report Incomplete even when decodes are warm.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	res := sc.ScanTextForReceiptDLP(canceled, sample)
	if !res.Incomplete || res.Clean {
		t.Fatalf("canceled scan = %+v, want Incomplete=true Clean=false", res)
	}
}

func TestDR482AssembledPredecodeGrammarWindow(t *testing.T) {
	t.Cleanup(func() { disableAssembledPredecodeForTest = false })
	admittedByLayer := func(p *reassemblyPlan, text string) bool {
		probe := assembledBudget{admissionOnly: true}
		assembledLayer(p, text, &probe, 0)
		return probe.admitted
	}

	t.Run("full_width_and_forward_lookahead", func(t *testing.T) {
		// Each rune in the 32-rune class is 4 UTF-8 bytes (too wide for literal
		// enumeration, so it enters assembled shapes with s.minimum = 100 and
		// s.window = 400). A 100-rune match is 400 bytes, equal to s.window.
		// In base64 the run threshold caps at 128 symbols (96 decoded bytes), so
		// with a 480-byte prefix (5 * 96) cues land at offsets 0, 96, 192, 288 and
		// 384 inside [480, 880). Narrowing window to s.window/2 + utf8.UTFMax (204)
		// leaves only the 8-byte midpoint band [196, 204], which every cue misses;
		// dropping the forward half (hi = lo + window) truncates before byte 880 at
		// every cue <= 864 and starts past byte 480 at cue 960.
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		cfg.DLP.Patterns = []config.DLPPattern{
			{
				Name:     "Synthetic Wide UTF8 Shape",
				Regex:    "[\U00010000-\U0001001F]{100}",
				Severity: config.SeverityHigh,
			},
		}
		sc := MustNew(cfg)
		t.Cleanup(sc.Close)

		if len(sc.reassemblyPlan.assembled.shapes) != 1 || sc.reassemblyPlan.assembled.shapes[0].window != 400 {
			t.Fatalf("unexpected compiled shapes: %+v", sc.reassemblyPlan.assembled.shapes)
		}

		secret := strings.Repeat("\U00010000", 100)
		raw := strings.Repeat("!", 480) + secret + strings.Repeat("!", 21)
		// Leading "A" shifts the base64 payload to phase 1 so the phase-0 token
		// normalizer decodes noise and only assembledLayer can find the match.
		text := "A" + base64.StdEncoding.EncodeToString([]byte(raw))
		if len(text) > maxAssembledPredecodeBytes {
			t.Fatalf("input length %d exceeds maxAssembledPredecodeBytes %d", len(text), maxAssembledPredecodeBytes)
		}

		disableAssembledPredecodeForTest = true
		wantAdmit := admittedByLayer(sc.reassemblyPlan, text)
		wantScan := sc.ScanTextForReceiptDLP(t.Context(), text)
		disableAssembledPredecodeForTest = false

		gotAdmit := admittedByLayer(sc.reassemblyPlan, text)
		gotScan := sc.ScanTextForReceiptDLP(t.Context(), text)

		if !wantAdmit {
			t.Errorf("streaming assembledLayer admission = false, want true")
		}
		if gotAdmit != wantAdmit {
			t.Errorf("predecoded assembledLayer admission = %v, want %v (streaming)", gotAdmit, wantAdmit)
		}
		if wantScan.Clean || len(wantScan.Matches) == 0 {
			t.Errorf("streaming ScanTextForReceiptDLP = %+v, want match", wantScan)
		}
		if !reflect.DeepEqual(gotScan, wantScan) {
			t.Errorf("predecoded ScanTextForReceiptDLP = %+v, want %+v", gotScan, wantScan)
		}
	})

	t.Run("boundary_context_margin", func(t *testing.T) {
		// For \b[0-9]{5}-[0-9]{5}(?:-[0-9]{6})?\b, s.minimum is 11 (base64 cue
		// stride 12 symbols = 9 decoded bytes) and s.window is 72 (8 * 9 bytes).
		// Placing "ooo" (0x6f, whose four base64 symbols are all incompatible with
		// [0-9-]) immediately before an 11-byte candidate followed by 61 '-' bytes
		// fires the eighth cue at count = start + s.window. Streaming keeps
		// window = s.window + utf8.UTFMax so lo includes "ooo" and rejects the lane;
		// dropping + utf8.UTFMax sets lo = start, trimming "ooo" off the slice so
		// the predecoded screen admits a lane the streaming screen rejects.
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		cfg.DLP.Patterns = []config.DLPPattern{
			{
				Name:     "Synthetic Boundary Shape",
				Regex:    `\b[0-9]{5}-[0-9]{5}(?:-[0-9]{6})?\b`,
				Severity: config.SeverityHigh,
			},
		}
		sc := MustNew(cfg)
		t.Cleanup(sc.Close)

		if len(sc.reassemblyPlan.assembled.shapes) != 1 || sc.reassemblyPlan.assembled.shapes[0].window != 72 {
			t.Fatalf("unexpected compiled shapes: %+v", sc.reassemblyPlan.assembled.shapes)
		}

		token := "12345" + "-" + "67890"
		gluedRaw := strings.Repeat("~", 81) + "ooo" + token + strings.Repeat("-", 61) + strings.Repeat("~", 18)
		gluedText := reassemblyBang(base64.StdEncoding.EncodeToString([]byte(gluedRaw)))
		if len(gluedText) > maxAssembledPredecodeBytes {
			t.Fatalf("glued input length %d exceeds maxAssembledPredecodeBytes %d", len(gluedText), maxAssembledPredecodeBytes)
		}

		disableAssembledPredecodeForTest = true
		wantGluedAdmit := admittedByLayer(sc.reassemblyPlan, gluedText)
		wantGluedScan := sc.ScanTextForReceiptDLP(t.Context(), gluedText)
		disableAssembledPredecodeForTest = false

		gotGluedAdmit := admittedByLayer(sc.reassemblyPlan, gluedText)
		gotGluedScan := sc.ScanTextForReceiptDLP(t.Context(), gluedText)

		if wantGluedAdmit {
			t.Fatalf("streaming assembledLayer admission(glued) = true, want false")
		}
		if gotGluedAdmit != wantGluedAdmit {
			t.Fatalf("predecoded assembledLayer admission(glued) = %v, want %v (streaming)", gotGluedAdmit, wantGluedAdmit)
		}
		if !wantGluedScan.Clean || !reflect.DeepEqual(gotGluedScan, wantGluedScan) {
			t.Fatalf("glued scan got = %+v, want clean %+v", gotGluedScan, wantGluedScan)
		}

		// Positive control with the same rule and non-word boundary at base64 phase 1
		// confirms the full scan finds the value via assembledLayer and fails open if
		// forward lookahead is dropped.
		validRaw := strings.Repeat("~", 81) + "~~~" + token + strings.Repeat("~", 18)
		validText := "A" + base64.StdEncoding.EncodeToString([]byte(validRaw))
		if len(validText) > maxAssembledPredecodeBytes {
			t.Fatalf("valid input length %d exceeds maxAssembledPredecodeBytes %d", len(validText), maxAssembledPredecodeBytes)
		}

		disableAssembledPredecodeForTest = true
		wantValidAdmit := admittedByLayer(sc.reassemblyPlan, validText)
		wantValidScan := sc.ScanTextForReceiptDLP(t.Context(), validText)
		disableAssembledPredecodeForTest = false

		gotValidAdmit := admittedByLayer(sc.reassemblyPlan, validText)
		gotValidScan := sc.ScanTextForReceiptDLP(t.Context(), validText)

		if !wantValidAdmit || gotValidAdmit != wantValidAdmit {
			t.Errorf("valid assembledLayer admission got = %v, want = %v", gotValidAdmit, wantValidAdmit)
		}
		if wantValidScan.Clean || len(wantValidScan.Matches) == 0 {
			t.Errorf("streaming ScanTextForReceiptDLP(valid) = %+v, want match", wantValidScan)
		}
		if !reflect.DeepEqual(gotValidScan, wantValidScan) {
			t.Errorf("predecoded ScanTextForReceiptDLP(valid) = %+v, want %+v", gotValidScan, wantValidScan)
		}
	})
}
