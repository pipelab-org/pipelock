// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/hex"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

func TestReassemblyMandatoryPrefixes(t *testing.T) {
	for _, tc := range []struct{ expr, value string }{
		{`\bMARK[0-9]{4}\b`, "MARK1234"},
		{`\BMARK[0-9]+END`, "MARK1234END"},
		{`(?m)^MARK[0-9]+$`, "MARK1234"},
		{`(?:MARK|OTHER)[0-9]{2,4}END`, "OTHER1234END"},
		{`MARK(?:X)?END`, "MARKXEND"},
		{`MARK(?:X)*END`, "MARKXXXEND"},
		{`MARK(?:X)+END`, "MARKXXXEND"},
		{`MARK(?:X.*Y){2}END`, "MARKXaYXbYEND"},
		{`MARK(?:X){0,2}END`, "MARKXXEND"},
		{`MARK.*END`, "MARK\xffEND"},
		{`MARK[ :]{1,4}[A-Z]{0,3}[0-9]{4,14}END`, "MARK: :AB12345END"},
		{`MARK[ :]{1,4}[A-Z]{0,3}[0-9]{4,14}END`, "MARK 1234END"},
		{`MARK(?:X.*Y){0,2}END`, "MARKEND"},
		{`MARK(?:X[0-9]*){1,2}END`, "MARKX1X23END"},
		{`MARK(?:X?Y{1,3}){0,300}END`, "MARKXYYXYEND"},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			tree, err := syntax.Parse(tc.expr, syntax.Perl)
			if err != nil {
				t.Fatal(err)
			}
			control := tc.value
			if strings.HasPrefix(tc.expr, `\B`) {
				control = "x" + control
			}
			if !regexp.MustCompile(tc.expr).MatchString(control) {
				t.Fatal("full-match control absent")
			}
			for _, bounded := range []bool{false, true} {
				prefix, _ := assembledMandatoryPrefix(tree, bounded)
				if !regexp.MustCompile("^(?:" + prefix.String() + ")").MatchString(tc.value) {
					t.Fatal("mandatory prefix excluded a full match", bounded, prefix, tc.value)
				}
			}
		})
	}
	for _, expr := range []string{`[0-9]{16}`, `MARK(?:A|B).*END`, `MARK` + strings.Repeat(`A{1000}`, 5)} {
		tree, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		if verify, _ := assembledPrefixVerifier(tree, []string{"END"}); verify != nil {
			t.Fatal("non-leading cue gained prefix admission", expr)
		}
	}
}

func TestReassemblyCompleteKeywordCues(t *testing.T) {
	tree, err := syntax.Parse(`(?:api(?:key|_key)|passw(?:ord|d))=[A-Z]{20}`, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	got := reassemblyCueAnchors(tree)
	for _, want := range []string{"apikey=", "api_key=", "password=", "passwd="} {
		if !slices.Contains(got, want) {
			t.Fatal("factored keyword lost complete cue", got, want)
		}
	}
	if slices.Contains(got, "api") || slices.Contains(got, "passw") {
		t.Fatal("keyword fragments admitted a lane", got)
	}
}

func TestReassemblyPrefixRejectsIncompleteCredentials(t *testing.T) {
	full := reassemblyTestPlan(t)
	for _, tc := range []struct{ name, cue string }{{"AWS Access ID", "A3T"}, {"JWT Token", "eyJ"}} {
		id := slices.IndexFunc(full.patterns, func(p *compiledPattern) bool { return p.name == tc.name })
		p, err := newReassemblyPlan([]*compiledPattern{full.patterns[id]})
		if err != nil {
			t.Fatal(err)
		}
		plain := strings.Repeat("\x00", 128) + tc.cue + strings.Repeat("\x00", 128)
		for codec, enc := range reassemblyEncodings(plain) {
			for phase := range enc.quantum {
				body := strings.Repeat(string(reassemblyCodecs[codec].alphabet[0])+"!", phase) + reassemblyBang(enc.text)
				budget := &assembledBudget{}
				result := assembledLayer(p, body, budget, 0)
				if result.incomplete || len(result.findings) != 0 {
					t.Fatal("incomplete credential changed decision", tc.name, codec, phase, result)
				}
				if charges := budget.lookupCharges(body); charges != nil && len(charges.lanes[codec][phase]) != 0 {
					t.Fatal("short prefix materialized a lane", tc.name, codec, phase)
				}
			}
		}
	}
}

func TestReassemblyPrefixKeepsLateValues(t *testing.T) {
	full := reassemblyTestPlan(t)
	plain := strings.Repeat("A3T\x00eyJ\x00", 1024) + inspectionLimitAWSKey()
	result := reassemblyTerminal(full, reassemblyBang(hex.EncodeToString([]byte(plain))), &assembledBudget{})
	if result.incomplete || !slices.Contains(matchNames(result.findings), "AWS Access ID") {
		t.Fatal("incomplete prefixes hid the valid tail", result)
	}
}

func TestReassemblyPrefixVerifierAdmission(t *testing.T) {
	for _, tc := range []struct {
		expr     string
		literals []string
		admitted bool
	}{
		{`MARK[0-9]{4}`, nil, false},
		{`[0-9]{16}`, []string{"MARK"}, false},
		{`(?:MARK|OTHER)[0-9]{4}`, []string{"MARK"}, false},
		{`MARK.*END`, []string{"END"}, false},
		{strings.Repeat("A", maxReassembledTokenLen+1), []string{strings.Repeat("A", maxReassembledTokenLen+1)}, false},
		{`A.*END`, []string{"A"}, false},
		{`MARK[0-9]{4}`, []string{"MARK"}, true},
	} {
		tree, err := syntax.Parse(tc.expr, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		verify, size := assembledPrefixVerifier(tree, tc.literals)
		if (verify != nil) != tc.admitted || tc.admitted && size <= 0 {
			t.Fatal("prefix admission changed", tc.expr, verify, size)
		}
	}
}

// A label of two letters is spelled by chance in any long text, so its verifier
// has to read on through the separators behind it.
func TestReassemblyPrefixReadsBoundedRepeats(t *testing.T) {
	const label = `(?i)\b(part[\s_-]?code|zq)[\s:#=]{1,4}[A-Z]{0,3}\d{4,14}[A-Z]?\b`
	plan, err := newReassemblyPlan([]*compiledPattern{{name: "label", re: regexp.MustCompile(label)}})
	if err != nil {
		t.Fatal(err)
	}
	verify := plan.assembled.verify[0]
	if verify == nil {
		t.Fatal("no verifier")
	}
	for _, text := range []string{"zq:1234", "ZQ \t#=abc12345678901234z", "part code=AB1234", "PARTCODE 1234 and more"} {
		if !regexp.MustCompile(label).MatchString(text) {
			t.Fatal("control does not match", text)
		}
		if loc := verify.FindStringIndex(text); loc == nil || loc[0] != 0 {
			t.Error("verifier refuses the start of a match", text)
		}
		if size := plan.assembled.literalBytes[0]; size < len(text) {
			t.Error("verifier is not given enough bytes", size, text)
		}
	}
	for _, text := range []string{"zq:", "zq:x\x00", "zq:123", "part-code:AB", "zq#ABCD1234"} {
		if verify.MatchString(text) {
			t.Error("verifier accepts junk", text)
		}
	}
	// The parser refuses groups nested a thousand deep, which X{0,1000} would
	// become if it were written out.
	long, err := newReassemblyPlan([]*compiledPattern{{name: "long", re: regexp.MustCompile(`zq[ :=]{1,2}[A-Z]{0,1000}[0-9]{4}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if verify := long.assembled.verify[0]; verify == nil || !verify.MatchString("zq:"+strings.Repeat("A", 1000)+"1234") || verify.MatchString("zq:A") {
		t.Error("long repetition not read", verify)
	}
	for expr, reads := range map[string]bool{
		`SECRETKEY[ :]{1,4}[0-9]{4}`:                 true,
		`MARK[0-9]{4,14}END`:                         true,
		`MARK[0-9]{4}`:                               false, // no rarer
		`MARK[0-9]{4,}END`:                           false, // no upper bound
		`MARK` + strings.Repeat(`[A-Z]{1,1000}:`, 5): false, // longer than what is read
	} {
		tree, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		short, _ := assembledMandatoryPrefix(tree, false)
		if verify, _ := assembledContinuationVerifier(tree); (verify.String() != "^(?:"+short.String()+")") != reads {
			t.Error(expr, "is checked by", verify)
		}
	}
}

// A lane is read for a cue only when the cue's verifier accepts it. Chance hits of
// a two-letter label used to end the proof of every long text.
func TestReassemblyShortLabelKeepsLanesQuiet(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{Name: "short label", Regex: `(?i)\b(zq|qz)[\s:#=]{1,4}[A-Z]{0,3}\d{4,14}[A-Z]?\b`, Severity: "high"},
		config.DLPPattern{Name: "label", Regex: `(?i)\b(zqr|record no)[\s:#=]{1,4}\d{9}\b`, Severity: "high"})
	s := MustNew(cfg)
	defer s.Close()
	c := s.inertSegmentsFor("")
	for _, shape := range []string{"code", "log", "prose", "json"} {
		text := ordinaryText(testrand.New(9, 9), shape, 1<<18)
		if !c.quietTerminal(t.Context(), text, textDLPAllPatterns) {
			t.Error("a chance label ends the proof", shape)
		}
		// One label of three letters by chance does not end the proof either.
		for codec, enc := range reassemblyEncodings("ZqR:#k\xa6\x86") {
			if planted := text[:1<<17] + " " + enc.text + " " + text[1<<17:]; !c.quietTerminal(t.Context(), planted, textDLPAllPatterns) {
				t.Error("a label without its digits ends the proof", shape, codec)
			}
		}
		for _, value := range []string{"zq:123456", "QZ = ab12345", "ZqR:#123456789"} {
			for codec, enc := range reassemblyEncodings(value + "\x00\x00") {
				planted := text[:1<<17] + " " + enc.text + " " + text[1<<17:]
				if c.quietTerminal(t.Context(), planted, textDLPAllPatterns) {
					t.Error("an encoded value counts as quiet", shape, codec, value)
				}
			}
		}
	}
}

// A verifier may be longer than what is read around an undone escape. What it has
// not decided by then counts as found. With one rule the table of its states goes
// further than that.
func TestReassemblyLongCueIsFoundEarly(t *testing.T) {
	plan, err := newReassemblyPlan([]*compiledPattern{{name: "long value", re: regexp.MustCompile(`(?i)ZQMARK[g-z]{300}`)}})
	if err != nil {
		t.Fatal(err)
	}
	lanes := newLaneStream(plan, textDLPAllPatterns)
	if lanes == nil {
		t.Fatal("no lane reader")
	}
	for size, quiet := range map[int]bool{laneCueReach - 1: true, laneCueReach: false, 300: false} {
		value := []byte("ZQMARK" + strings.Repeat("qx", 150))[:size]
		if size < 300 {
			value = append(value, 0) // ends the match
		}
		if got := lanes.quiet(t.Context(), "see "+hex.EncodeToString(append(value, 0))+" end"); got != quiet {
			t.Errorf("%d matching bytes: quiet %v, want %v", size, got, quiet)
		}
	}
}
