// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDerivedRegexpMisses(t *testing.T) {
	pad := strings.Repeat("ordinary prose. ", 1200)
	for _, tc := range []struct{ name, expr, before, after string }{
		{"literal free", `[A-Z]{5}[0-9]{5}`, "MARKS-12345", "MARKS12345"},
		{"adjacent", `(?i)mark[0-9]+`, "maXX12", "maRK12"},
		{"assertion", `\bMARK[0-9]+\b`, "xMARK1234 ", " MARK1234 "},
		{"line", `(?m)^MARK[0-9]+$`, ".MARK1234\n", "\nMARK1234\n"},
		{"fold", `(?i)skate[0-9]+`, "ſXaTE42", "ſKaTE42"},
		{"long run", `MARK[0-9]+END`, "MARK" + strings.Repeat("1", 1800) + "XND", "MARK" + strings.Repeat("1", 1800) + "END"},
		{"hop", `marker\s+result`, "marker" + strings.Repeat(" ", 1800) + "resulx", "marker" + strings.Repeat(" ", 1800) + "result"},
		{"invalid", `\x{FFFD}marker`, "émarker", "\xc3marker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			re := regexp.MustCompile(tc.expr)
			p := compiledPattern{re: re, regexpWindows: analyzeCompiledRegexpMatchRequirements(re).windows}
			p.prepareASCIIFoldedRegexp()
			memo := &decodingMemo{reassemblyDeferred: true, reassemblyInbound: true, shared: &sharedDecodes{}}
			parent, child := pad+tc.before+pad, pad+tc.after+pad
			match := func(text string) bool {
				a, b, ok := p.matchPositionedSpanInPreparedView(text, text, &asciiFoldedInput{}, memo, nil)
				loc := re.FindStringIndex(text)
				if ok != (loc != nil) || ok && (a != loc[0] || b != loc[1]) {
					t.Fatalf("span %d %d %t, want %v", a, b, ok, loc)
				}
				return ok
			}
			if match(parent) || memo.regexpMisses == nil || !memo.regexpMisses.negative[re] {
				t.Fatal("no raw miss recorded")
			}
			if !memo.regexpMisses.excludes(p.regexpWindows, "!"+parent+"!") {
				t.Fatal("sparse edit not reused")
			}
			if !match(child) {
				t.Fatal("lost new match")
			}
			if memo.regexpMisses.excludes(p.regexpWindows, strings.Repeat(".", len(child))) {
				t.Fatal("dense edits must fall back")
			}
			if memo.regexpMisses.excludes(p.regexpWindows, parent+strings.Repeat("!", len(parent)/3)) {
				t.Fatal("work budget must fall back")
			}
			memo.reset()
			if memo.regexpMisses != nil {
				t.Fatal("retained scan text")
			}
		})
	}
}

func TestDerivedRegexpProofIdentity(t *testing.T) {
	text := strings.Repeat("ordinary prose. ", 2300) + "MARK1234"
	memo := &decodingMemo{reassemblyDeferred: true, reassemblyInbound: true, shared: &sharedDecodes{}}
	re := regexp.MustCompile(`MARK[0-9]+`)
	p := compiledPattern{re: re, regexpWindows: analyzeCompiledRegexpMatchRequirements(re).windows, validate: func(string) bool { return false }}
	p.matchPositionedSpanInPreparedView(text, text, &asciiFoldedInput{}, memo, nil)
	if memo.regexpMisses.negative[re] {
		t.Fatal("validator rejection recorded as raw miss")
	}
	p.validate = nil
	if _, _, ok := p.matchPositionedSpanInPreparedView("!"+text, text, &asciiFoldedInput{}, memo, nil); !ok {
		t.Fatal("lost distant match")
	}
	other := regexp.MustCompile("OTHER")
	p.regexpWindows = analyzeCompiledRegexpMatchRequirements(other).windows
	memo.regexpMisses = nil
	p.matchPositionedSpanInPreparedView(text, text, &asciiFoldedInput{}, memo, nil)
	if memo.regexpMisses != nil {
		t.Fatal("stale plan used")
	}
}

func TestDerivedRegexpScanParity(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	expressions := []string{`[A-Z]{4}[0-9]{4}`, `^MARK[0-9]+`, `MARK.*END`, `(?i)mark[0-9]+`, `(?m)^MARK[0-9]+$`}
	for _, prefix := range []string{"", `(?m)^`, `\b`} {
		for _, count := range []string{"+", "{4}", "{5,9}"} {
			expressions = append(expressions, prefix+"[A-Z]"+count+"[0-9]"+count)
		}
	}
	for i, expr := range expressions {
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: fmt.Sprintf("Marker%d", i), Regex: expr, Severity: config.SeverityHigh})
	}
	sc := MustNew(cfg)
	defer sc.Close()
	pad := strings.Repeat("ordinary prose. ", 1200)
	var seeded, literalSeeded bool
	for i, content := range []string{
		"%4DARK1234", "M&#65;RK1234", `MA\u0052K1234`, "MARK%31%32%33%34", "%26%2365%3B", "MARK1234&amp;", "MARK1234%41", "MARK1234&#65;", "MARK1234%2541",
		"&amp;" + pad + "MARK1234", strings.Repeat(`&amp;%20\u0061`, 180), "%" + strings.Repeat("25", maxDecodeRounds+1) + "41", decodeRunCarrier(),
		strings.Repeat("ordinary prose. ", 6600) + "MARK%2531%2532%2533%2534",
	} {
		text := "&amp;" + pad + content + pad + "%20"
		used := 0
		if i%2 == 1 {
			used = maxDecodeTotalBytes - 1
		}
		type outcome struct {
			Result        TextDLPResult
			Used, Decoded int
			Incomplete    bool
		}
		run := func(full bool) outcome {
			allowance := &assembledAllowance{used: used}
			memo := textDecodingMemo(&sharedDecodes{}, true, allowance, true)
			defer memo.releaseTextDecodingMemo()
			if full {
				memo.regexpMisses = &dlpRegexpMisses{}
				memo.literalMisses = &dlpLiteralMisses{}
			}
			result := finishAssembled(sc.scanTextForDLPWithDecodes(t.Context(), text, textDLPOptions{fullDecode: true, scanSecretLeak: false}, memo), memo)
			if !full && memo.regexpMisses != nil && len(memo.regexpMisses.negative) > 0 {
				seeded = true
			}
			if !full && memo.literalMisses != nil {
				literalSeeded = true
			}
			return outcome{result, allowance.used, memo.reassemblyDecodedBytes, memo.inspectionIncomplete()}
		}
		if got, want := run(false), run(true); !reflect.DeepEqual(got, want) {
			t.Fatalf("case %d: got %+v want %+v", i, got, want)
		}
	}
	if !literalSeeded {
		t.Fatal("no scan recorded a literal parent")
	}
	if !seeded {
		t.Fatal("no scan recorded a negative regexp proof")
	}
}

func TestDerivedLiteralMisses(t *testing.T) {
	pad := strings.Repeat("ordinary prose. ", 4500)
	long := strings.Repeat("o", literalDeltaWidth+1)
	pf := &dlpPreFilter{prefixes: []dlpPrefix{
		{text: "marker", indices: []int{0}},
		{text: "distant", indices: []int{1}},
		{text: long, indices: []int{2}},
	}}
	memo := &decodingMemo{reassemblyDeferred: true}
	check := func(text string) {
		t.Helper()
		var summary dlpLoweredBytes
		summary.add(text)
		got, want := pf.candidatesForScan(text, &summary, memo), pf.candidatesWith(text, &summary)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("candidate indices %v, want %v", got, want)
		}
	}
	parent := "distant " + pad + "MAR-KER" + pad
	check(parent)
	proof := memo.literalMisses
	if proof == nil || !proof.absent["marker"] || proof.absent["distant"] || proof.absent[long] {
		t.Fatal("wrong literal proof set")
	}
	for _, text := range []string{"distant " + pad + "MARKER" + pad, pad + "MARKER" + pad, pad + "MARKER" + pad, "MARKER" + parent + "marker", pad + long + pad, strings.Repeat("marker ", 22000)} {
		check(text)
	}
	if _, windows := memo.literalDelta(pad+"MARKER"+pad, strings.ToLower(pad+"MARKER"+pad)); len(windows) == 0 {
		t.Fatal("expected local literal search")
	}
	memo.reset()
	if memo.literalMisses != nil {
		t.Fatal("retained literal proof")
	}
}

func TestDerivedReuseBounds(t *testing.T) {
	re := regexp.MustCompile("MARK")
	p := compiledPattern{re: re, regexpWindows: analyzeCompiledRegexpMatchRequirements(re).windows}
	memo := &decodingMemo{reassemblyDeferred: true}
	for _, n := range []int{(32 << 10) - 1, 64 << 10, (1 << 20) + 1} {
		text := strings.Repeat("a", n)
		if memo.regexpMissesFor(&p, text) != nil {
			t.Fatalf("unexpected standalone regexp proof at %d", n)
		}
		if proof, _ := memo.literalDelta(text, text); proof != nil {
			t.Fatalf("unexpected literal proof at %d", n)
		}
	}
	memo.shared = &sharedDecodes{}
	memo.reassemblyInbound = true
	if memo.regexpMissesFor(&p, strings.Repeat("a", (32<<10)-1)) != nil {
		t.Fatal("small shared view retained")
	}
	memo.reassemblyDeferred = false
	text := strings.Repeat("a", 128<<10)
	if memo.regexpMissesFor(&p, text) != nil {
		t.Fatal("retained terminal regexp input")
	}
	if proof, _ := memo.literalDelta(text, text); proof != nil {
		t.Fatal("retained terminal literal input")
	}
}
