// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// awsJoinedTail is a synthetic 16-character key tail, split so no literal key
// sits in the source (gosec G101 and the self-scan).
var awsJoinedTail = "IOSFODNN" + "7EXAMPLE"

func awsJoinedSpaced(s string, n int) string {
	var parts []string
	for len(s) > n {
		parts = append(parts, s[:n])
		s = s[n:]
	}
	return strings.Join(append(parts, s), " ")
}

// TestAWSAccessID_JoinedEnglishIsClean covers the false-positive class where
// the whitespace-joined view fuses English words into a key-shaped run, on the
// configurable pattern layer, the immutable core floor, and the inbound entry.
func TestAWSAccessID_JoinedEnglishIsClean(t *testing.T) {
	t.Parallel()
	s := MustNew(testConfig())
	ctx := context.Background()

	texts := []string{
		"hide_canvas: Add random noise to canvas operations to prevent fingerprinting",
		"Add random noise to canvas operations to prevent fingerprinting across Asian regional markets",
		"Add random noise to canvas operations to prevent fingerprinting Asia Pacific region deployment operations",
		"We call CANVAS OPERATIONS TO PREVENT FINGERPRINTING here",
		"Asia Pacific region deployment operations",
		"Southeast Asia region planning notes by random OCR context",
		"Use Aida operations for the data team every quarter",
		"the technician vacuumed out the water",
		"Manage AGPA-free planning: organize agpas operations for teams",
		"Reload the Alaska routes operations plan for the winter season",
		"Send an ansible playbook: Ansible plays run tasks across all hosts",
		"Prefer Aroa Ropes outdoor operations catalog entries this season",
		"a3t is a lowercase word start: a3trial versions expire quickly for users",
	}
	for _, text := range texts {
		if r := s.ScanTextForDLP(ctx, text); !r.Clean {
			t.Errorf("ScanTextForDLP flagged English %q: %+v", text, r.Matches)
		}
		if r := s.ScanTextForDLPInbound(ctx, text); !r.Clean {
			t.Errorf("ScanTextForDLPInbound flagged English %q: %+v", text, r.Matches)
		}
		if m := s.scanCoreDLP(text); len(m) != 0 {
			t.Errorf("core floor flagged English %q: %+v", text, m)
		}
		if m := coreWhitespaceMatches(s, text); len(m) != 0 {
			t.Errorf("core whitespace view flagged English %q: %+v", text, m)
		}
	}
}

// coreWhitespaceMatches drives the core whitespace view the way scanCoreDLP does.
func coreWhitespaceMatches(s *Scanner, text string) []TextDLPMatch {
	cleaned := normalize.ForDLP(text)
	compacted, offsets := compactTextDLPWhitespaceWithOffsets(cleaned)
	if compacted == cleaned {
		return nil
	}
	return s.matchCoreDLPWhitespaceView(compacted, cleaned, offsets, nil)
}

func TestAWSAccessID_JoinedRealKeysStillBlock(t *testing.T) {
	t.Parallel()
	s := MustNew(testConfig())
	ctx := context.Background()

	prefixes := []string{"AKIA", "A3T", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ASIA"}
	for _, prefix := range prefixes {
		key := prefix + awsJoinedTail
		cases := map[string]string{
			"contiguous":         key,
			"single spaces":      strings.Join(strings.Split(key, ""), " "),
			"groups of four":     awsJoinedSpaced(key, 4),
			"prefix apart":       prefix + " " + awsJoinedTail,
			"newline split":      prefix + "\n" + awsJoinedTail,
			"zero width split":   prefix + "\u200b" + awsJoinedTail[:8] + "\u200d" + awsJoinedTail[8:],
			"quoted spaced":      `"` + awsJoinedSpaced(key, 5) + `"`,
			"assignment spaced":  "aws_access_key_id=" + awsJoinedSpaced(key, 5),
			"leading decoy":      "canvas operations to prevent fingerprinting " + awsJoinedSpaced(key, 5),
			"decoy other case":   "x" + awsJoinedSpaced(key, 5),
			"digit before":       "7" + awsJoinedSpaced(key, 5),
			"trailing prose":     awsJoinedSpaced(key, 5) + " and then more words follow",
			"decoy prefix inner": "canvas " + awsJoinedSpaced(key, 5),
		}
		for name, text := range cases {
			if r := s.ScanTextForDLP(ctx, text); r.Clean {
				t.Errorf("%s/%s: real key not detected: %q", prefix, name, text)
			}
			if m := s.scanCoreDLP(text); len(m) == 0 {
				t.Errorf("%s/%s: core floor missed real key: %q", prefix, name, text)
			}
		}
	}

	// Lowercased keys: contiguous and spaced are detected for the credential
	// prefixes (unchanged behavior).
	for _, prefix := range []string{"AKIA", "ASIA"} {
		key := strings.ToLower(prefix + awsJoinedTail)
		for name, text := range map[string]string{
			"contiguous": key,
			"spaced":     awsJoinedSpaced(key, 4),
			"assignment": "key=" + awsJoinedSpaced(key, 4),
		} {
			if r := s.ScanTextForDLP(ctx, text); r.Clean {
				t.Errorf("lowercase %s/%s not detected: %q", prefix, name, text)
			}
		}
	}
}

// Credential prefixes remain detectable even when a preceding letter is glued
// to a whitespace-split key. Resource-ID prose boundaries must not hide keys.
func TestAWSAccessID_JoinedCredentialWordBoundary(t *testing.T) {
	t.Parallel()
	s := MustNew(testConfig())
	for _, prefix := range []string{"AKIA", "ASIA"} {
		for _, lower := range []bool{false, true} {
			key, leading := prefix+awsJoinedTail, "X"
			if lower {
				key, leading = strings.ToLower(key), "x"
			}
			text := leading + awsJoinedSpaced(key, 4)
			if r := s.ScanTextForDLP(context.Background(), text); r.Clean {
				t.Errorf("%s lower=%v: glued split credential must be detected", prefix, lower)
			}
			if matches := s.scanCoreDLP(text); len(matches) == 0 {
				t.Errorf("%s lower=%v: core floor must detect glued split credential", prefix, lower)
			}
		}
	}
}

// TestAWSAccessID_JoinedKnownResidual pins the class this rule cannot remove
// without dropping real-key evasions: an all-uppercase or all-lowercase run of
// words that STARTS at a word beginning with AKIA or ASIA (or, uppercase only,
// another prefix) and is at least 20 letters long. Such a run is byte-for-byte
// what a whitespace-split key of that case looks like.
func TestAWSAccessID_JoinedKnownResidual(t *testing.T) {
	t.Parallel()
	s := MustNew(testConfig())
	for _, text := range []string{
		"ASIA PACIFIC REGION DEPLOYMENT",
		"asia pacific region deployment",
	} {
		if r := s.ScanTextForDLP(context.Background(), text); r.Clean {
			t.Errorf("residual class changed for %q; update docs and report", text)
		}
	}
}

func TestValidateAWSAccessIDJoined(t *testing.T) {
	t.Parallel()
	key := "AKIA" + awsJoinedTail
	identity := func(n int) []int {
		o := make([]int, n)
		for i := range o {
			o[i] = i
		}
		return o
	}
	if !validateAWSAccessIDJoined(key, -1, 5, key, identity(len(key))) {
		t.Error("invalid range must stay fail-closed")
	}
	if !validateAWSAccessIDJoined(key, 0, len(key), key, identity(2)) {
		t.Error("short offsets must stay fail-closed")
	}
	if !validateAWSAccessIDJoined(key, 0, len(key), key, identity(len(key))) {
		t.Error("contiguous key must validate")
	}
	if validateAWSAccessIDJoined("AKIA!"+awsJoinedTail, 0, 21, "AKIA!"+awsJoinedTail, identity(21)) {
		t.Error("non-alphanumeric window must not validate")
	}
	// Built from pieces so the joined candidate is never a key-shaped literal.
	mixedJoined := "AN" + "VA" + "soperations" + "topreventfingerprinting"
	if validateAWSAccessIDJoined(mixedJoined, 0, len(mixedJoined), "cANVAs operations to prevent fingerprinting", identity(len(mixedJoined))) {
		t.Error("mixed-case window must not validate")
	}
	if builtinDLPJoinedValidatorForRegex(`unrelated`) != nil {
		t.Error("only the AWS regex carries a joined validator")
	}
	if !awsJoinedStartAllowed("abc", 99, 'A') || !awsJoinedStartAllowed("abc", 0, 'A') {
		t.Error("out-of-range and zero offsets are allowed")
	}
	if !config.IsCoreDLPPatternName(patternNameAWSAccessID) {
		t.Error("AWS Access ID must remain in the core floor")
	}
}

// TestJoinedViewNonAWSPatternUnchanged proves patterns without a joined
// validator behave as before in the whitespace view.
func TestJoinedViewNonAWSPatternUnchanged(t *testing.T) {
	t.Parallel()
	s := MustNew(testConfig())
	key := testAnthropicPrefix + strings.Repeat("A", 20)
	if r := s.ScanTextForDLP(context.Background(), awsJoinedSpaced(key, 5)); r.Clean {
		t.Fatal("spaced non-AWS key must still be detected in the joined view")
	}
}

// Normalization and whitespace joining share the same credential boundary rule.
func TestAWSAccessID_JoinedSeparatorBoundaries(t *testing.T) {
	t.Parallel()
	s := MustNew(testConfig())
	key := "AKIA" + awsJoinedTail
	for _, separator := range []string{" ", "\t", "\n", "\u00a0", "\u2060", "\ufeff", "\u0301", "\u200b"} {
		for _, group := range []int{2, 3, 5} {
			text := strings.ReplaceAll(awsJoinedSpaced(key, group), " ", separator)
			if r := s.ScanTextForDLP(context.Background(), text); r.Clean {
				t.Errorf("separator %q group %d: credential must be detected", separator, group)
			}
			if matches := s.scanCoreDLP(text); len(matches) == 0 {
				t.Errorf("separator %q group %d: core floor must detect credential", separator, group)
			}
		}
	}
}

// A key split across stream events reads, once the events' text is joined,
// as an uppercase credential prefix running into other words. An uppercase
// AKIA or ASIA prefix keeps that detectable; mixed-case prose does not.
func TestAWSAccessID_JoinedUppercasePrefixRunsIntoWords(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	s := MustNew(cfg)
	defer s.Close()
	head := "AKIA" + "IOSFOD"
	tail := "NN7" + "EXAMPLE"
	for _, tc := range []struct {
		name  string
		text  string
		clean bool
	}{
		{"akia split by event field names", "text " + head + "status message parts text " + tail, false},
		{"asia split by event field names", "text " + "ASIA" + "IOSFOD" + "status message parts text " + tail, false},
		{"mixed-case Asia prose stays clean", "Asia" + "pacific operations to prevent fingerprinting", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := s.ScanTextForDLP(context.Background(), tc.text)
			if r.Clean != tc.clean {
				t.Fatalf("Clean = %v, want %v (matches %d)", r.Clean, tc.clean, len(r.Matches))
			}
		})
	}
}

func TestAWSAccessIDSingleCaseRegexAndFullDLPDecode(t *testing.T) {
	t.Parallel()
	if builtinDLPJoinedValidatorForRegex(config.AWSAccessIDSingleCaseRegex) == nil {
		t.Fatal("AWSAccessIDSingleCaseRegex must carry the AWS joined validator")
	}
	const singleCaseRule = "AWS Access ID in one letter case"
	cfg := config.SingleCaseAWSKeyScan(singleCaseRule)
	// Without FullDLPDecode, a mixed-case core AWS Access ID match inside URL
	// userinfo (which matches the case-insensitive core floor but NOT
	// AWSAccessIDSingleCaseRegex) closes the segment decode gate and hides a
	// segment-encoded single-case key. With FullDLPDecode, segment decoding
	// stays open and finds both capital and lowercase keys.
	capKey := "AKIA" + awsJoinedTail
	lowKey := strings.ToLower("ASIA" + awsJoinedTail)
	decoy := "https://aKiA" + "1234567890aBcDeF@e.example/?a=1 "
	cases := []struct {
		name string
		text string
	}{
		{"capital", decoy + base64.StdEncoding.EncodeToString([]byte("%41%4B%49%41"+capKey[4:]))},
		{"lowercase", decoy + base64.StdEncoding.EncodeToString([]byte("%61%73%69%61"+lowKey[4:]))},
	}

	withoutFull, err := NewWithOptions(cfg, Options{FullDLPDecode: false})
	if err != nil {
		t.Fatal(err)
	}
	defer withoutFull.Close()
	full, err := NewWithOptions(cfg, Options{FullDLPDecode: true})
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	hasSingleCase := func(res TextDLPResult) bool {
		return slices.ContainsFunc(res.Findings(), func(m TextDLPMatch) bool {
			return m.PatternName == singleCaseRule
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if hasSingleCase(withoutFull.ScanTextForDLP(t.Context(), tc.text)) {
				t.Fatalf("fixture is vacuous: FullDLPDecode=false already matched %s without decoding segment", singleCaseRule)
			}
			if !hasSingleCase(full.ScanTextForDLP(t.Context(), tc.text)) {
				t.Fatalf("FullDLPDecode scanner missed segment-encoded %s key behind mixed-case URL userinfo core match", tc.name)
			}
		})
	}
	// Capital and lowercase prose still obey the joined-word boundary check.
	for _, prose := range []string{
		"THE CANVAS RENDERING CONTEXT IS READY",
		"southeast asia region sales",
		"the technician vacuumed out the water",
		"hide_canvas: add random noise to canvas operations to prevent fingerprinting",
		"a3t is a lowercase word start: a3trial versions expire quickly for users",
	} {
		if hasSingleCase(full.ScanTextForDLP(t.Context(), prose)) {
			t.Errorf("prose %q falsely matched AWSAccessIDSingleCaseRegex", prose)
		}
	}
}

func TestAWSAccessIDSingleCaseViewsAndReassembly(t *testing.T) {
	t.Parallel()
	const singleCaseRule = "AWS Access ID in one letter case"
	cfg := config.SingleCaseAWSKeyScan(singleCaseRule)
	full, err := NewWithOptions(cfg, Options{FullDLPDecode: true})
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()

	// 1. Prefilter anchors match the canonical AWS Access ID anchor set and
	// leave nothing in alwaysRun.
	wantAnchors := []string{"a3t", "agpa", "aida", "aipa", "akia", "anpa", "anva", "aroa", "asia"}
	var gotAnchors []string
	for _, p := range full.dlpPreFilter.prefixes {
		gotAnchors = append(gotAnchors, p.text)
	}
	if !slices.Equal(gotAnchors, wantAnchors) {
		t.Fatalf("prefilter anchors = %v, want %v", gotAnchors, wantAnchors)
	}
	if len(full.dlpPreFilter.alwaysRun) != 0 {
		t.Fatalf("alwaysRun = %v, want empty", full.dlpPreFilter.alwaysRun)
	}

	// 2. Shape gate, regexp window plan, and reassembly admission treat the
	// lowercase akia/asia branch identically to the capital branch.
	cp := full.dlpPatterns[0]
	if cp.asciiFoldedRE != nil {
		t.Fatal("AWSAccessIDSingleCaseRegex must not use ASCII-folded matching")
	}
	if cp.shapeGate == nil {
		t.Fatal("AWSAccessIDSingleCaseRegex lost its shape gate")
	}
	if cp.regexpWindows == nil {
		t.Fatal("AWSAccessIDSingleCaseRegex lost its regexp window plan")
	}
	plan := full.reassemblyPlan.assembled
	if !plan.active[0] || !plan.decoderAllowed[0] {
		t.Fatalf("reassembly plan inactive for single-case pattern: active=%v decoderAllowed=%v", plan.active[0], plan.decoderAllowed[0])
	}
	if slices.Contains(plan.unscreened, 0) {
		t.Fatal("single-case pattern fell into reassembly unscreened list")
	}

	hasSingleCase := func(text string) bool {
		return slices.ContainsFunc(full.ScanTextForDLP(t.Context(), text).Findings(), func(m TextDLPMatch) bool {
			return m.PatternName == singleCaseRule
		})
	}

	lowKeys := []string{
		strings.ToLower("AKIA" + awsJoinedTail),
		strings.ToLower("ASIA" + awsJoinedTail),
		"akia" + "0123456789012345",
		"asia" + "abcdefghijklmnop",
	}
	for _, k := range lowKeys {
		if !cp.shapeGate.admits(k) {
			t.Errorf("shapeGate rejected lowercase key %q", k)
		}
		if plan.verify[0] != nil && !plan.verify[0].MatchString(k) {
			t.Errorf("reassembly verifier rejected lowercase key %q", k)
		}
		// Large text (> regexpWindowMinText and > cleanLarge threshold)
		// exercises regexpWindowPlan and clean_large fast paths.
		large := strings.Repeat("ordinary padding text without secrets; ", 2000) + k + strings.Repeat(" trailing text;", 200)
		if !hasSingleCase(large) {
			t.Errorf("large text missed lowercase key %q", k)
		}
		// Spaced and glued lowercase credentials still match in joined view.
		if !hasSingleCase("x" + awsJoinedSpaced(k, 4)) {
			t.Errorf("joined view missed glued spaced lowercase key %q", k)
		}
	}
	if plan.verify[0] != nil && plan.verify[0].MatchString("aKiA"+"q9W8e7R6t5Y4u3I2") {
		t.Error("reassembly verifier unexpectedly accepted mixed-case chance match")
	}

	// 3. Reassembly across all five RFC 4648 codecs and byte alignments for
	// lowercase akia and asia keys.
	codecs := []struct {
		name   string
		encode func([]byte) string
		phases int
	}{
		{"hex", hex.EncodeToString, 2},
		{"base64", base64.StdEncoding.EncodeToString, 3},
		{"base64url", base64.RawURLEncoding.EncodeToString, 3},
		{"base32", base32.StdEncoding.EncodeToString, 5},
		{"base32hex", base32.HexEncoding.EncodeToString, 5},
	}
	for _, prefix := range []string{"akia", "asia"} {
		k := prefix + strings.ToLower(awsJoinedTail)
		for _, codec := range codecs {
			for pad := range codec.phases {
				payload := strings.Repeat("z", pad) + " " + k + " " + strings.Repeat("q", 24)
				enc := codec.encode([]byte(payload))
				// Split encoded payload with punctuation/whitespace to exercise reassembly lanes.
				split := enc[:len(enc)/2] + "\n" + enc[len(enc)/2:]
				if !hasSingleCase("prefix " + split + " suffix") {
					t.Errorf("reassembly %s pad=%d missed lowercase %s key", codec.name, pad, prefix)
				}
			}
		}
	}
}
