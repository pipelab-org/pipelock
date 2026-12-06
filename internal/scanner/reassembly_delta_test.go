// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
)

// generateMarkedProse builds a deterministic harmless body matching the real
// failure shape: ordinary words interspersed with 40-hex commit-hash-like
// tokens and one instance each of 12 common escape/punctuation tokens.
func generateMarkedProse(targetBytes int, withMarkers bool) string {
	words := []string{
		"agent", "the", "a", "in", "file", "build", "summary", "runs",
		"of", "tests", "then", "and", "writes", "reads", "changed", "what",
	}
	markers := []string{
		"&amp;", `caf\u00e9`, "x+y", "path%2Fto", "wait…", "ＡＢＣ",
		`\101\102`, "&#65;&#66;", "a=3Db", "%252F", "&lt;tag&gt;", "01000001",
	}
	rng := rand.New(rand.NewPCG(20261205, 42)) // #nosec G404 -- deterministic synthetic test prose generator.
	var b strings.Builder
	b.Grow(targetBytes + 256)
	markerStep := max(1, targetBytes/(len(markers)+1))
	nextMarker := markerStep
	markerIdx := 0
	const hexChars = "0123456789abcdef"
	var commit [40]byte
	for b.Len() < targetBytes {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		if withMarkers && markerIdx < len(markers) && b.Len() >= nextMarker {
			b.WriteString(markers[markerIdx])
			markerIdx++
			nextMarker += markerStep
			continue
		}
		if rng.IntN(34) == 0 {
			for i := range commit {
				commit[i] = hexChars[rng.IntN(16)]
			}
			b.Write(commit[:])
		} else {
			b.WriteString(words[rng.IntN(len(words))])
		}
	}
	for withMarkers && markerIdx < len(markers) {
		b.WriteByte(' ')
		b.WriteString(markers[markerIdx])
		markerIdx++
	}
	return b.String()
}

func TestScanTextDLP_LongMarkedContentDoesNotHitInspectionLimit(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	body := generateMarkedProse(300_000, true)
	// Exercise single-view ScanTextForDLP and paired ScanTextForDLPWithCardView
	// (the path scanRequestBody uses for JSON bodies, where both memos share
	// one assembledAllowance). Marshal a valid JSON carrier so markers like
	// `\101\102` are properly escaped, and include a fractional numeric field
	// so the extractor-produced views differ only in numeric syntax while
	// keeping the 300 KB string unchanged in both views.
	res := sc.ScanTextForDLP(t.Context(), body)
	if !res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) || len(res.Matches) != 0 {
		t.Fatalf("harmless 300 KB marked prose refused by ScanTextForDLP: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
	}
	carrierBytes, err := json.Marshal(struct {
		Content string  `json:"content"`
		Ratio   float64 `json:"ratio"`
	}{
		Content: body,
		Ratio:   0.1234567890123456,
	})
	if err != nil {
		t.Fatalf("marshal JSON carrier: %v", err)
	}
	if !json.Valid(carrierBytes) {
		t.Fatal("marshaled carrier is not valid JSON")
	}
	extracted := extract.AllStringsFromJSONResult(json.RawMessage(carrierBytes))
	if extracted.Truncated || len(extracted.Strings) != len(extracted.CardStrings) {
		t.Fatalf("extract JSON carrier: truncated=%v strings=%d cards=%d", extracted.Truncated, len(extracted.Strings), len(extracted.CardStrings))
	}
	joinedText := strings.Join(extracted.Strings, extract.BodyDLPJoinSeparator)
	joinedCard := strings.Join(extracted.CardStrings, extract.BodyDLPJoinSeparator)
	if joinedText == joinedCard || !strings.Contains(joinedText, body) || !strings.Contains(joinedCard, body) {
		t.Fatalf("extractor views must keep 300 KB body unchanged and differ only in numeric syntax (equal=%v)", joinedText == joinedCard)
	}
	paired := sc.ScanTextForDLPWithCardView(t.Context(), joinedText, joinedCard)
	if !paired.Clean || paired.Incomplete || HasInspectionLimit(paired.Matches) || len(paired.Matches) != 0 {
		t.Fatalf("harmless 300 KB marked prose refused by ScanTextForDLPWithCardView (extractor pair): clean=%v incomplete=%v matches=%v", paired.Clean, paired.Incomplete, matchNames(paired.Matches))
	}
	rawJSON := string(carrierBytes)
	rawCard := jsonnumber.CardView(rawJSON, extract.MaxExtractDepth)
	if rawJSON == rawCard {
		t.Fatal("jsonnumber.CardView did not rewrite fractional field in JSON carrier")
	}
	pairedJSON := sc.ScanTextForDLPWithCardView(t.Context(), rawJSON, rawCard)
	if !pairedJSON.Clean || pairedJSON.Incomplete || HasInspectionLimit(pairedJSON.Matches) || len(pairedJSON.Matches) != 0 {
		t.Fatalf("harmless 300 KB JSON carrier refused by ScanTextForDLPWithCardView: clean=%v incomplete=%v matches=%v", pairedJSON.Clean, pairedJSON.Incomplete, matchNames(pairedJSON.Matches))
	}

	outInj := sc.ScanResponseOutbound(WithOutboundInjectionWork(t.Context()), body)
	if !outInj.Clean || outInj.Failed() || outInj.InspectionIncomplete {
		t.Fatalf("harmless 300 KB marked prose failed outbound injection scan: clean=%v incomplete=%v err=%q matches=%d", outInj.Clean, outInj.InspectionIncomplete, outInj.ScanError, len(outInj.Matches))
	}
}

func TestReassemblyDelta_MustDetectTransformedSplitSecrets(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	key := inspectionLimitAWSKey()
	// Outer-hex-encoded inner-hex-encoded key: hits nested-hex reassembly.
	innerHex := hex.EncodeToString([]byte(key))
	outerHex := hex.EncodeToString([]byte(innerHex))

	// Build a large harmless marked base (> assembledDeltaMinBytes) with
	// ordinary escapes so multiple whole-body variants are generated.
	filler := generateMarkedProse(16_000, true)

	t.Run("transformed_secret_near_edit", func(t *testing.T) {
		// Replace the first two hex chars of innerHex with an HTML entity so the
		// key is valid ONLY in the entity-decoded variant, right at the edit.
		splitOuter := reassemblyBang(outerHex[:4]) + fmt.Sprintf("&#%d;", outerHex[4]) + reassemblyBang(outerHex[5:])
		body := filler[:6000] + " " + splitOuter + " " + filler[6000:]
		res := sc.ScanTextForDLP(t.Context(), body)
		if res.Clean || !slices.Contains(matchNames(res.Matches), "AWS Access ID") {
			t.Fatalf("missed transformed split secret near edit: clean=%v matches=%v", res.Clean, matchNames(res.Matches))
		}
	})

	t.Run("transformed_secret_far_from_edit", func(t *testing.T) {
		// Split the inner hex secret across 6 KB of non-hex separators (in raw
		// text) AND 6 KB of hex-encoded spaces ("20") so the two halves sit far
		// apart in byte coordinates, with the second half completed by an edit.
		mid := len(innerHex) / 2
		part1 := hex.EncodeToString([]byte(innerHex[:mid]))
		// 5000 bytes of hex-encoded spaces (0x20 is not in hex alphabet).
		hexSpaces := strings.Repeat("20", 5000)
		part2Raw := hex.EncodeToString([]byte(innerHex[mid:]))
		part2Escaped := fmt.Sprintf("&#%d;", part2Raw[0]) + reassemblyBang(part2Raw[1:])
		body := filler[:2000] + " " + reassemblyBang(part1) + strings.Repeat("!", 6000) + hexSpaces + part2Escaped + " " + filler[2000:]
		res := sc.ScanTextForDLP(t.Context(), body)
		if res.Clean || !slices.Contains(matchNames(res.Matches), "AWS Access ID") {
			t.Fatalf("missed transformed split secret far from edit: clean=%v matches=%v", res.Clean, matchNames(res.Matches))
		}
	})

	t.Run("secret_in_unchanged_region_of_variant", func(t *testing.T) {
		// Place the split hex key far away in the unchanged tail while an
		// earlier edit flips hex parity in a variant.
		body := filler + " " + reassemblyBang(outerHex)
		res := sc.ScanTextForDLP(t.Context(), body)
		if res.Clean || !slices.Contains(matchNames(res.Matches), "AWS Access ID") {
			t.Fatalf("missed secret in unchanged region: clean=%v matches=%v", res.Clean, matchNames(res.Matches))
		}
	})

	t.Run("parity_flip_stitches_secret_across_edit", func(t *testing.T) {
		// Put an odd-nibble escape ("&amp;" -> "&" removes hex nibble 'a')
		// between two halves of outerHex. In the raw view the two halves sit
		// in opposite hex phases; in the HTML-decoded variant they align into
		// the same phase and form the secret.
		mid := len(outerHex) / 2
		if mid%2 != 0 {
			mid++
		}
		stitched := reassemblyBang(outerHex[:mid]) + "&amp;" + reassemblyBang(outerHex[mid:])
		body := filler[:4000] + " " + stitched + " " + filler[4000:]
		res := sc.ScanTextForDLP(t.Context(), body)
		if res.Clean || !slices.Contains(matchNames(res.Matches), "AWS Access ID") {
			t.Fatalf("missed parity-flip stitched secret: clean=%v matches=%v", res.Clean, matchNames(res.Matches))
		}
	})

	t.Run("even_nibble_deletion_seam_stitches_secret", func(t *testing.T) {
		// "=3D" -> "=" deletes two hex nibbles ('3', 'D'), creating a zero-width
		// byte seam in phase 0 that joins the two halves of outerHex.
		mid := len(outerHex) / 2
		if mid%2 != 0 {
			mid++
		}
		seamed := reassemblyBang(outerHex[:mid]) + "=3D" + reassemblyBang(outerHex[mid:])
		body := filler[:4000] + " " + seamed + " " + filler[4000:]
		res := sc.ScanTextForDLP(t.Context(), body)
		if res.Clean || !slices.Contains(matchNames(res.Matches), "AWS Access ID") {
			t.Fatalf("missed even-nibble deletion seam secret: clean=%v matches=%v", res.Clean, matchNames(res.Matches))
		}
	})

	t.Run("nested_hex_escape_in_variant_with_base_escape", func(t *testing.T) {
		// Base already contains a benign HTML entity inside hex-decoded bytes
		// (so base.hasEscape[1] == true), while the variant reveals a second
		// hex-encoded HTML-escaped key near an edit.
		benignHexHTML := hex.EncodeToString([]byte("&lt;ok&gt;"))
		keyHTML := fmt.Sprintf("&#%d;&#%d;&#%d;&#%d;%s", key[0], key[1], key[2], key[3], key[4:])
		keyHexHTML := hex.EncodeToString([]byte(keyHTML))
		// Hide one nibble of keyHexHTML behind an outer HTML entity so it only
		// materializes in the HTML-decoded outer variant.
		variantCarrier := reassemblyBang(keyHexHTML[:4]) + fmt.Sprintf("&#%d;", keyHexHTML[4]) + reassemblyBang(keyHexHTML[5:])
		body := filler[:2000] + " " + benignHexHTML + " " + filler[2000:8000] + " " + variantCarrier + " " + filler[8000:]
		res := sc.ScanTextForDLP(t.Context(), body)
		if res.Clean || !slices.Contains(matchNames(res.Matches), "AWS Access ID") {
			t.Fatalf("missed nested hex+HTML secret when base had escape: clean=%v matches=%v", res.Clean, matchNames(res.Matches))
		}
	})

	t.Run("unbounded_pattern_completed_by_far_edit", func(t *testing.T) {
		customCfg := config.Defaults()
		customCfg.Internal = nil
		customCfg.DLP.ScanEnv = false
		customCfg.DLP.Patterns = []config.DLPPattern{
			{Name: "Unbounded Span Secret", Regex: `UNBDSTART[A-Z0-9_]+UNBDEND`, Severity: config.SeverityCritical},
		}
		customSC := MustNew(customCfg)
		t.Cleanup(customSC.Close)

		// Put UNBDSTART in the unchanged prefix (encoded in outer+inner hex) and
		// complete UNBDEND after 5000 bytes via an outer HTML entity.
		secretPayload := "UNBDSTART" + strings.Repeat("Z", 600) + "UNBDEND"
		inner := hex.EncodeToString([]byte(secretPayload))
		outer := hex.EncodeToString([]byte(inner))
		cut := len(outer) - 6
		// Break the final hex bytes in the raw view; HTML entity decode restores them.
		body := strings.Repeat("z! ", 3000) + reassemblyBang(outer[:cut]) + fmt.Sprintf("&#%d;", outer[cut]) + reassemblyBang(outer[cut+1:]) + strings.Repeat(" z!", 1000)
		res := customSC.ScanTextForDLP(t.Context(), body)
		if res.Clean || !slices.Contains(matchNames(res.Matches), "Unbounded Span Secret") {
			t.Fatalf("missed unbounded pattern completed by far edit: clean=%v matches=%v", res.Clean, matchNames(res.Matches))
		}
	})

	t.Run("keyword_gated_pattern_revealed_by_variant_edit", func(t *testing.T) {
		kwCfg := config.Defaults()
		kwCfg.Internal = nil
		kwCfg.DLP.ScanEnv = false
		kwCfg.DLP.Patterns = []config.DLPPattern{
			{Name: "Keyword Token", Regex: `KWTX[0-9]{8}`, Severity: config.SeverityHigh, Keywords: []string{"vaultkey"}},
		}
		kwSC := MustNew(kwCfg)
		t.Cleanup(kwSC.Close)

		tokHex := reassemblyBang(hex.EncodeToString([]byte("KWTX12345678")))
		// In the raw view the keyword is entity-escaped; only the decoded
		// variant supplies the corroborating keyword next to the token.
		body := strings.Repeat("neutral text ", 600) + "&#118;aultkey " + tokHex + strings.Repeat(" neutral text", 400)
		res := kwSC.ScanTextForDLP(t.Context(), body)
		if res.Clean || !slices.Contains(matchNames(res.Matches), "Keyword Token") {
			t.Fatalf("missed keyword-gated secret revealed in variant: clean=%v matches=%v", res.Clean, matchNames(res.Matches))
		}
	})
}

func TestReassemblyDelta_MustStillRefuseDeepStackedEncodings(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	// Deeply stacked HTML entities past maxHTMLEntityDecodePasses still fail
	// closed even inside a large marked body.
	deep := generateMarkedProse(16_000, true) + " &" + strings.Repeat("amp;", maxHTMLEntityDecodePasses+2) + "#105;"
	res := sc.ScanTextForDLP(t.Context(), deep)
	if res.Clean || !HasInspectionLimit(res.Matches) {
		t.Fatalf("deep stacked HTML entities must still fail closed: clean=%v matches=%v", res.Clean, matchNames(res.Matches))
	}

	// Deeply stacked base64 must still fail closed for outbound injection.
	b64 := "ordinary neutral text"
	for range 6 {
		b64 = base64.StdEncoding.EncodeToString([]byte(b64))
	}
	outInj := sc.ScanResponseOutbound(WithOutboundInjectionWork(t.Context()), b64)
	if outInj.Clean || !outInj.Failed() || !strings.Contains(outInj.ScanError, "injection inspection incomplete") {
		t.Fatalf("deep stacked base64 must still fail closed outbound: %+v", outInj)
	}
}

func TestReassemblyDelta_AdversarialDenseEditsFailClosed(t *testing.T) {
	p := reassemblyMarkerPlan(t)
	// Build a base view and many adversarial variants whose edits exceed
	// assembledDeltaMaxEdits (spread uniformly across the body) so delta
	// alignment refuses them and every variant pays its full decoded-byte cost,
	// hitting maxDecodeTotalBytes and failing closed.
	const unit = "zz0123456789abcdefzz"
	const count = assembledDeltaMaxEdits + 40
	base := strings.Repeat(unit, count)

	budget := &assembledBudget{used: maxDecodeTotalBytes - len(base)*3}
	first := assembledNestedHexAdmitted(p, base, budget)
	if first.incomplete {
		t.Fatalf("base view unexpectedly incomplete: used=%d", budget.used)
	}
	hitIncomplete := false
	for v := range 16 {
		var b strings.Builder
		b.Grow(len(base))
		alt := fmt.Sprintf("zz%02x23456789abcdefzz", (v+1)&0xff)
		for range count {
			b.WriteString(alt)
		}
		r := assembledNestedHexAdmitted(p, b.String(), budget)
		if r.incomplete {
			hitIncomplete = true
			break
		}
	}
	if !hitIncomplete {
		t.Fatalf("adversarial densely-edited variants escaped maxDecodeTotalBytes: used=%d limit=%d", budget.used, maxDecodeTotalBytes)
	}
	if budget.used > maxDecodeTotalBytes {
		t.Fatalf("budget exceeded maxDecodeTotalBytes: used=%d limit=%d", budget.used, maxDecodeTotalBytes)
	}
}

func TestReassemblyDelta_VirtualSegmentsExactParity(t *testing.T) {
	// Differential check: buildAssembledHexSegs must reproduce the exact bytes
	// of assembledHexViews across randomized insertions, deletions (including
	// BOF/EOF and parity flips), and substitutions.
	rng := rand.New(rand.NewPCG(99, 1337)) // #nosec G404 -- deterministic differential test generator.
	const hexAlpha = "0123456789abcdef"
	const letters = "abcdefghijklmnopqrstuvwxyz"

	var basePlain strings.Builder
	for range 600 {
		basePlain.WriteByte(letters[rng.IntN(len(letters))])
	}
	baseNibbles := hex.EncodeToString([]byte(basePlain.String()))
	baseBudget := &assembledBudget{}
	baseViews := assembledHexViews(baseNibbles, baseBudget)
	base := &assembledNestedBase{
		nibbles: baseNibbles,
		views:   baseViews,
	}

	checkParity := func(label, vStr string, mustAlign bool) bool {
		t.Helper()
		edits, _, ok := responseDeltaEditsWithin(base.nibbles, vStr, assembledDeltaMaxEdits)
		if !ok || len(edits) == 0 {
			if mustAlign {
				t.Fatalf("%s: responseDeltaEditsWithin failed to align (ok=%v edits=%d)", label, ok, len(edits))
			}
			return false
		}
		wantViews := assembledHexViews(vStr, &assembledBudget{})
		for ph := range 2 {
			segs := buildAssembledHexSegs(base, vStr, edits, ph)
			gotView := assembledSegsMaterialize(segs)
			if gotView != wantViews[ph] {
				t.Fatalf("%s phase %d: hex seg mismatch (got len %d, want len %d)", label, ph, len(gotView), len(wantViews[ph]))
			}
		}
		return true
	}

	// Deterministic cases that must align and exercise both phases.
	mid := len(baseNibbles) / 2
	subOne := []byte(baseNibbles)
	if subOne[mid] == '0' {
		subOne[mid] = 'f'
	} else {
		subOne[mid] = '0'
	}
	subMulti := []byte(baseNibbles)
	for i := mid; i < mid+4; i++ {
		if subMulti[i] == 'a' {
			subMulti[i] = '5'
		} else {
			subMulti[i] = 'a'
		}
	}
	deterministic := []struct {
		name    string
		variant string
	}{
		{"bof_delete_even", baseNibbles[2:]},
		{"bof_delete_odd_parity_flip", baseNibbles[3:]},
		{"eof_delete_even", baseNibbles[:len(baseNibbles)-2]},
		{"eof_delete_odd", baseNibbles[:len(baseNibbles)-3]},
		{"interior_insert_even", baseNibbles[:mid] + "dead" + baseNibbles[mid:]},
		{"interior_insert_odd_parity_flip", baseNibbles[:mid] + "bee" + baseNibbles[mid:]},
		{"interior_delete_even", baseNibbles[:mid] + baseNibbles[mid+4:]},
		{"interior_delete_odd_parity_flip", baseNibbles[:mid] + baseNibbles[mid+3:]},
		{"substitution_single", string(subOne)},
		{"substitution_multi", string(subMulti)},
		{"combined_ins_del_sub", baseNibbles[1:mid-10] + "cafe1" + baseNibbles[mid-10:mid+20] + baseNibbles[mid+23:len(baseNibbles)-2]},
	}
	for _, tc := range deterministic {
		checkParity(tc.name, tc.variant, true)
	}

	// Randomized supplementary coverage.
	compared := 0
	for trial := range 100 {
		variant := []byte(baseNibbles)
		numEdits := 1 + rng.IntN(6)
		for range numEdits {
			op := rng.IntN(5)
			switch op {
			case 0: // BOF deletion (even or odd)
				del := 1 + rng.IntN(4)
				if del < len(variant) {
					variant = variant[del:]
				}
			case 1: // EOF deletion
				del := 1 + rng.IntN(4)
				if del < len(variant) {
					variant = variant[:len(variant)-del]
				}
			case 2: // interior insertion (odd or even, may flip parity)
				pos := rng.IntN(len(variant))
				insLen := 1 + rng.IntN(5)
				ins := make([]byte, insLen)
				for k := range ins {
					ins[k] = hexAlpha[rng.IntN(16)]
				}
				variant = slices.Concat(variant[:pos], ins, variant[pos:])
			case 3: // interior deletion
				pos := rng.IntN(len(variant))
				del := min(1+rng.IntN(4), len(variant)-pos)
				variant = append(variant[:pos], variant[pos+del:]...)
			case 4: // substitution
				pos := rng.IntN(len(variant))
				variant[pos] = hexAlpha[rng.IntN(16)]
			}
		}
		if checkParity(fmt.Sprintf("trial %d", trial), string(variant), false) {
			compared++
		}
	}
	if compared == 0 {
		t.Fatal("randomized parity trials skipped every comparison")
	}
}

func TestReassemblyDelta_CancellationDoesNotStorePartialBase(t *testing.T) {
	p := reassemblyMarkerPlan(t)
	t.Run("before_projection", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		memo := &decodingMemo{reassemblyPlan: p, scanCtx: ctx, scanStop: true}
		body := generateMarkedProse(responseBodyContextCheckBytes+4096, false)
		budget := &assembledBudget{memo: memo}
		r := assembledNestedHexAdmitted(p, body, budget)
		if !r.stopped || r.incomplete {
			t.Fatalf("canceled nested hex should report stopped without incomplete: %+v", r)
		}
		if budget.delta != nil && len(budget.delta.nestedBases[textDLPAllPatterns]) != 0 {
			t.Fatalf("canceled scan must not retain a partial base")
		}
	})
	t.Run("after_base_construction", func(t *testing.T) {
		body := strings.Repeat("a1b2c3d4", responseBodyContextCheckBytes)
		// Measure how many stride checks occur during projection and hex view
		// construction so cancellation triggers deterministically inside
		// assembledNestedHexFull after base is allocated.
		probeCtx := newDoneCounter(t, 0)
		probeBudget := &assembledBudget{memo: &decodingMemo{reassemblyPlan: p, scanCtx: probeCtx, scanStop: true}}
		nibbles, ok := assembledExtractHexSymbols(body, probeBudget)
		if !ok {
			t.Fatalf("uncanceled projection stopped")
		}
		_ = assembledHexViews(body, probeBudget)
		preBaseHits := probeCtx.hits

		totalCtx := newDoneCounter(t, 0)
		totalBudget := &assembledBudget{memo: &decodingMemo{reassemblyPlan: p, scanCtx: totalCtx, scanStop: true}}
		if full := assembledNestedHexAdmitted(p, body, totalBudget); full.stopped || full.incomplete {
			t.Fatalf("uncanceled nested hex failed: %+v", full)
		}
		if totalCtx.hits <= preBaseHits {
			t.Fatalf("expected stride checks after base construction (pre=%d total=%d)", preBaseHits, totalCtx.hits)
		}
		if len(nibbles) < 2 {
			t.Fatalf("expected hex nibbles")
		}

		stopCtx := newDoneCounter(t, preBaseHits+1)
		budget := &assembledBudget{memo: &decodingMemo{reassemblyPlan: p, scanCtx: stopCtx, scanStop: true}}
		r := assembledNestedHexAdmitted(p, body, budget)
		if !r.stopped || r.incomplete {
			t.Fatalf("canceled nested hex after base construction should report stopped without incomplete: %+v", r)
		}
		if budget.delta != nil && len(budget.delta.nestedBases[textDLPAllPatterns]) != 0 {
			t.Fatalf("canceled scan must not retain a partial base")
		}
	})
}

func TestReassemblyDelta_TopLevelLayerBenignCueDoesNotExhaustBudget(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	// An overlong fw_ token (no trailing word boundary) passes the mandatory
	// prefix verifier and triggers searchLane in top-level assembledLayer on
	// the base view, then fails the full regex's trailing \b. Ensure this
	// stays clean while still catching a real key revealed by an edit.
	benignCueHex := reassemblyBang(hex.EncodeToString([]byte("fw_" + strings.Repeat("A", 30))))
	body := generateMarkedProse(16_000, true) + " " + benignCueHex
	res := sc.ScanTextForDLP(t.Context(), body)
	if !res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) {
		t.Fatalf("benign overlong cue refused: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
	}

	// Now also inject a real test key revealed only after HTML entity decoding;
	// delta reuse on the benign base must still detect the real key.
	realKeyHex := hex.EncodeToString([]byte(inspectionLimitAWSKey()))
	realCarrier := reassemblyBang(realKeyHex[:4]) + fmt.Sprintf("&#%d;", realKeyHex[4]) + reassemblyBang(realKeyHex[5:])
	withReal := body[:6000] + " " + realCarrier + " " + body[6000:]
	res2 := sc.ScanTextForDLP(t.Context(), withReal)
	if res2.Clean || !slices.Contains(matchNames(res2.Matches), "AWS Access ID") {
		t.Fatalf("real key missed when benign cue existed in base: clean=%v matches=%v", res2.Clean, matchNames(res2.Matches))
	}
}

// "&amp;" and "\u005c" decode to their own first byte, so a byte diff from a
// hex view to its decoded form can keep that byte as unchanged and record only
// the rest as deleted. Rebuilding the decoded view from such a diff would leave
// "&amp;" where the true decoded view has "&", and the stray "amp" symbols break
// the inner hex cue of a key that only the decoded variant carries. A base is
// reused only when the rebuilt view equals the true view byte for byte.
func TestReassemblyDelta_SelfPrefixEntityGapDoesNotHideNestedKey(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	p := sc.reassemblyPlan

	keyHex := hex.EncodeToString([]byte(inspectionLimitAWSKey()))
	filler := strings.Repeat("ghijk lmnop qrstu vwxyz ", 120)
	for split := 1; split <= 5; split++ {
		for offset := 36; offset <= 42; offset++ {
			prefix := filler + "&amp;ghij " + filler[:300]
			payload := keyHex[:split] + "&amp;" + keyHex[split:]
			changed := len(prefix) + split + offset
			if changed >= len(prefix)+len(payload) {
				continue
			}
			view := prefix + payload + " " + filler
			broken := []byte(view)
			broken[changed] = 'z'

			// Direct terminal parity: a base inspected first must not hide the
			// key a fresh inspection of the variant finds.
			variant := hex.EncodeToString([]byte(view))
			shared := &assembledBudget{patterns: textDLPAllPatterns, produced: map[assembledIdentity]struct{}{}}
			assembledNestedHexAdmitted(p, hex.EncodeToString(broken), shared)
			got := assembledNestedHexAdmitted(p, variant, shared)
			want := assembledNestedHexAdmitted(p, variant, &assembledBudget{patterns: textDLPAllPatterns, produced: map[assembledIdentity]struct{}{}})
			if reassemblyDecision(want) != "DETECT" || reassemblyDecision(got) != "DETECT" {
				t.Fatalf("split=%d offset=%d: fresh=%s after-base=%s", split, offset, reassemblyDecision(want), reassemblyDecision(got))
			}

			// End to end: only the HTML-decoded whole-body variant restores the
			// outer nibble that completes the key.
			cut := 2*changed + 1
			body := reassemblyBang(variant[:cut]) + fmt.Sprintf("&#%d;", variant[cut]) + reassemblyBang(variant[cut+1:])
			res := sc.ScanTextForDLP(t.Context(), body)
			if !slices.Contains(matchNames(res.Matches), "AWS Access ID") {
				t.Fatalf("split=%d offset=%d: key missed: clean=%v incomplete=%v matches=%v", split, offset, res.Clean, res.Incomplete, matchNames(res.Matches))
			}
		}
	}
}

func freshNestedBudget() *assembledBudget {
	return &assembledBudget{patterns: textDLPAllPatterns, produced: map[assembledIdentity]struct{}{}}
}

func nestedBaseCount(b *assembledBudget) int {
	if b.delta == nil {
		return 0
	}
	return len(b.delta.nestedBases[textDLPAllPatterns])
}

// An unbounded pattern can be completed by an edit far beyond every cue margin:
// the connection-string cue sits at the start of a long password and only the
// closing '@' changes. A base whose lane search met such a pattern must force
// a complete inner inspection of every variant aligned to it.
func TestReassemblyDelta_FarEditCompletesUnboundedPattern(t *testing.T) {
	p := reassemblyTestPlan(t)
	rng := rand.New(rand.NewPCG(9, 9)) // #nosec G404 -- deterministic synthetic password generator.
	const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var pw strings.Builder
	for range 1500 {
		pw.WriteByte(alnum[rng.IntN(len(alnum))])
	}
	encoders := map[string]func([]byte) string{
		"base64": base64.StdEncoding.EncodeToString,
		"base32": base32.StdEncoding.EncodeToString,
		"hex":    hex.EncodeToString,
	}
	for name, encode := range encoders {
		build := func(sep string) string {
			inner := encode([]byte("postgres://u:" + pw.String() + sep + "db/x"))
			plain := strings.Repeat("ghij klmn opqr ", 150) + " " + inner + " " + strings.Repeat("stuv wxyz ", 150)
			return hex.EncodeToString([]byte(plain))
		}
		variant := build("@")
		if got := reassemblyDecision(assembledNestedHexAdmitted(p, variant, freshNestedBudget())); got != "DETECT" {
			t.Fatalf("%s: fresh inspection of the variant = %s, want DETECT", name, got)
		}
		shared := freshNestedBudget()
		if got := reassemblyDecision(assembledNestedHexAdmitted(p, build("#"), shared)); got == "DETECT" {
			t.Fatalf("%s: base without the closing '@' must not match", name)
		}
		got := assembledNestedHexAdmitted(p, variant, shared)
		if nestedBaseCount(shared) != 1 {
			t.Fatalf("%s: variant did not reuse the stored base (bases=%d)", name, nestedBaseCount(shared))
		}
		if reassemblyDecision(got) != "DETECT" {
			t.Fatalf("%s: far edit completing an unbounded pattern was missed after base reuse: %s", name, reassemblyDecision(got))
		}
	}
}

// Reuse depends on the stored base reproducing the variant's unchanged bytes.
// If a stored view ever disagrees with the true view, the variant must take
// the complete path rather than probe windows built from the wrong bytes.
func TestReassemblyDelta_StoredViewMismatchFallsBackToFullInspection(t *testing.T) {
	p := reassemblyTestPlan(t)
	keyHex := hex.EncodeToString([]byte(inspectionLimitAWSKey()))
	filler := strings.Repeat("ghijk lmnop qrstu vwxyz ", 120)
	view := filler + " " + keyHex + " " + filler
	broken := []byte(view)
	broken[len(filler)+1+len(keyHex)-3] = 'z'
	variant := hex.EncodeToString([]byte(view))

	shared := freshNestedBudget()
	assembledNestedHexAdmitted(p, hex.EncodeToString(broken), shared)
	if nestedBaseCount(shared) != 1 {
		t.Fatalf("base not stored (bases=%d)", nestedBaseCount(shared))
	}
	base := shared.delta.nestedBases[textDLPAllPatterns][0]
	for phase := range base.views {
		base.views[phase] = strings.Repeat("!", len(base.views[phase]))
	}
	if got := reassemblyDecision(assembledNestedHexAdmitted(p, variant, shared)); got != "DETECT" {
		t.Fatalf("variant aligned to a mismatched stored view = %s, want DETECT", got)
	}
}

// A localized variant pays for the bytes it decodes anew, and only for those:
// changed bytes are charged, the reused remainder is not.
func TestReassemblyDelta_ChargesOnlyChangedBytes(t *testing.T) {
	p := reassemblyTestPlan(t)
	filler := strings.Repeat("ghijk lmnop qrstu vwxyz ", 400)
	base := hex.EncodeToString([]byte(filler))
	edited := []byte(filler)
	edited[len(edited)/2] = 'q'
	variant := hex.EncodeToString(edited)

	shared := freshNestedBudget()
	assembledNestedHexAdmitted(p, base, shared)
	before := shared.used
	if r := assembledNestedHexAdmitted(p, variant, shared); r.stopped || r.incomplete || len(r.findings) != 0 {
		t.Fatalf("benign variant: %+v", r)
	}
	if nestedBaseCount(shared) != 1 {
		t.Fatalf("variant did not reuse the stored base (bases=%d)", nestedBaseCount(shared))
	}
	charged := shared.used - before
	if charged != 3 {
		t.Fatalf("localized variant charged %d bytes, want 3 (1 in phase 0 + 2 in phase 1)", charged)
	}
}

func TestReassemblyDelta_ProbeCancelsDuringByteWalks(t *testing.T) {
	p := reassemblyMarkerPlan(t)
	// Decoded hex bytes are '!' (0x21) and '?' (0x3f), which are outside every
	// RFC 4648 codec alphabet. The probe walks all raw bytes across walkBackTo,
	// walkFwdFrom and runRange without ever entering assembledLayer.
	stride := responseBodyContextCheckBytes

	t.Run("direct_probe_zero_symbol_view", func(t *testing.T) {
		cases := []struct {
			name             string
			segs             []assembledByteSeg
			cancelBeforeEmit bool
		}{
			{
				name: "backward_walk",
				segs: []assembledByteSeg{
					{data: strings.Repeat("!", 3*stride), viewStart: 0, changed: false},
					{data: "?", viewStart: 3 * stride, changed: true},
					{data: "!", viewStart: 3*stride + 1, changed: false},
				},
				cancelBeforeEmit: true,
			},
			{
				name: "forward_walk",
				segs: []assembledByteSeg{
					{data: "!", viewStart: 0, changed: false},
					{data: "?", viewStart: 1, changed: true},
					{data: strings.Repeat("!", 3*stride), viewStart: 2, changed: false},
				},
				cancelBeforeEmit: true,
			},
			{
				name: "range_projection",
				segs: []assembledByteSeg{
					{data: "!", viewStart: 0, changed: false},
					{data: strings.Repeat("?", 3*stride), viewStart: 1, changed: true},
					{data: "!", viewStart: 1 + 3*stride, changed: false},
				},
				cancelBeforeEmit: false,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if tc.cancelBeforeEmit {
					raw := 0
					next := stride
					check := func() bool {
						if raw >= next {
							return true
						}
						raw++
						return false
					}
					admitted, stopped := assembledProbeCodecWindows(tc.segs, []int{1}, &reassemblyCodecs[0], p.assembled.cueMargin[0], check, func(_, _ assembledSegPos) (bool, bool) {
						t.Fatalf("%s reached emit instead of canceling inside the walk", tc.name)
						return false, false
					})
					if admitted || !stopped {
						t.Fatalf("%s walk-only probe: admitted=%v stopped=%v, want false, true", tc.name, admitted, stopped)
					}
				}
				live := newDoneCounter(t, 0)
				liveBudget := &assembledBudget{
					memo: &decodingMemo{reassemblyPlan: p, scanCtx: live, scanStop: true},
				}
				admitted, stopped := assembledProbeSegsLayer(p, tc.segs, liveBudget)
				if admitted || stopped || liveBudget.incomplete {
					t.Fatalf("uncanceled zero-symbol probe: admitted=%v stopped=%v incomplete=%v", admitted, stopped, liveBudget.incomplete)
				}
				if live.hits == 0 {
					t.Fatalf("probe performed zero stride cancellation checks over %d bytes", assembledSegsLen(tc.segs))
				}
				stopCtx := newDoneCounter(t, 1)
				stopBudget := &assembledBudget{
					memo: &decodingMemo{reassemblyPlan: p, scanCtx: stopCtx, scanStop: true},
				}
				admitted, stopped = assembledProbeSegsLayer(p, tc.segs, stopBudget)
				if admitted || !stopped || stopBudget.incomplete {
					t.Fatalf("canceled zero-symbol probe: admitted=%v stopped=%v incomplete=%v, want false, true, false", admitted, stopped, stopBudget.incomplete)
				}
			})
		}
	})

	t.Run("delta_path_after_projection", func(t *testing.T) {
		plain := strings.Repeat("!", 6*stride)
		baseHex := hex.EncodeToString([]byte(plain))

		shared := freshNestedBudget()
		if r := assembledNestedHexAdmitted(p, baseHex, shared); r.stopped || r.incomplete {
			t.Fatalf("base scan failed: %+v", r)
		}
		if nestedBaseCount(shared) != 1 {
			t.Fatalf("expected stored base, got %d", nestedBaseCount(shared))
		}

		// Backward walk: long left flank, edit at midpoint.
		// Forward walk: short left flank (1 byte), long right flank.
		walkCases := []struct {
			name    string
			editIdx int
		}{
			{name: "backward_walk", editIdx: len(plain) / 2},
			{name: "forward_walk", editIdx: 1},
		}
		for _, tc := range walkCases {
			t.Run(tc.name, func(t *testing.T) {
				edited := []byte(plain)
				edited[tc.editIdx] = '?'
				variantHex := hex.EncodeToString(edited)

				projCtx := newDoneCounter(t, 0)
				projBudget := &assembledBudget{memo: &decodingMemo{reassemblyPlan: p, scanCtx: projCtx, scanStop: true}}
				if _, ok := assembledExtractHexSymbols(variantHex, projBudget); !ok {
					t.Fatalf("uncanceled projection stopped")
				}
				projHits := projCtx.hits

				totalCtx := newDoneCounter(t, 0)
				totalBudget := &assembledBudget{
					memo: &decodingMemo{reassemblyPlan: p, scanCtx: totalCtx, scanStop: true},
				}
				totalBudget.delta = shared.delta
				if r := assembledNestedHexAdmitted(p, variantHex, totalBudget); r.stopped || r.incomplete || HasInspectionLimit(r.findings) {
					t.Fatalf("uncanceled delta scan failed: %+v", r)
				}
				if totalCtx.hits <= projHits {
					t.Fatalf("expected probe stride checks after projection (proj=%d total=%d)", projHits, totalCtx.hits)
				}

				stopCtx := newDoneCounter(t, projHits+1)
				stopBudget := &assembledBudget{
					memo: &decodingMemo{reassemblyPlan: p, scanCtx: stopCtx, scanStop: true},
				}
				stopBudget.delta = shared.delta
				r := assembledNestedHexAdmitted(p, variantHex, stopBudget)
				if !r.stopped || r.incomplete || HasInspectionLimit(r.findings) {
					t.Fatalf("canceled probe should report stopped without inspection-limit result: %+v", r)
				}
			})
		}

		// Range projection: short flanks (1 byte each) around a long changed
		// segment (> 1 stride) so walkBackTo and walkFwdFrom finish before the
		// first stride check and cancellation happens inside runRange.
		t.Run("range_projection", func(t *testing.T) {
			rangeBasePlain := "!" + strings.Repeat("!", 3*stride) + "!"
			rangeBaseHex := hex.EncodeToString([]byte(rangeBasePlain))
			rangeVarPlain := "!" + strings.Repeat("?", 3*stride) + "!"
			rangeVarHex := hex.EncodeToString([]byte(rangeVarPlain))

			rangeShared := freshNestedBudget()
			if r := assembledNestedHexAdmitted(p, rangeBaseHex, rangeShared); r.stopped || r.incomplete {
				t.Fatalf("range base scan failed: %+v", r)
			}
			base := rangeShared.delta.nestedBases[textDLPAllPatterns][0]
			nibbles, ok := assembledExtractHexSymbols(rangeVarHex, freshNestedBudget())
			if !ok {
				t.Fatal("range projection failed")
			}
			edits := []matchingEdit{{sourceStart: 2, sourceEnd: 2 + 6*stride, viewStart: 2, viewEnd: 2 + 6*stride}}
			for phase := range 2 {
				segs := buildAssembledHexSegs(base, nibbles, edits, phase)
				if assembledSegsMaterialize(segs) != assembledNibbleView(nibbles, phase) {
					t.Fatalf("phase %d range segments did not reconstruct exact view", phase)
				}
			}

			liveCtx := newDoneCounter(t, 0)
			liveBudget := &assembledBudget{
				patterns: textDLPAllPatterns,
				produced: map[assembledIdentity]struct{}{},
				memo:     &decodingMemo{reassemblyPlan: p, scanCtx: liveCtx, scanStop: true},
			}
			if r := assembledNestedHexDelta(p, rangeVarHex, nibbles, base, edits, liveBudget); r.stopped || r.incomplete || HasInspectionLimit(r.findings) {
				t.Fatalf("uncanceled range delta failed: %+v", r)
			}
			if liveCtx.hits == 0 {
				t.Fatal("expected range projection stride checks during delta scan")
			}

			stopCtx := newDoneCounter(t, 1)
			stopBudget := &assembledBudget{
				patterns: textDLPAllPatterns,
				produced: map[assembledIdentity]struct{}{},
				memo:     &decodingMemo{reassemblyPlan: p, scanCtx: stopCtx, scanStop: true},
			}
			r := assembledNestedHexDelta(p, rangeVarHex, nibbles, base, edits, stopBudget)
			if !r.stopped || r.incomplete || HasInspectionLimit(r.findings) {
				t.Fatalf("canceled range projection should report stopped without inspection-limit result: %+v", r)
			}
		})
	})
}

func TestReassemblyDelta_ProbeWindowsMonotonicAndParity(t *testing.T) {
	naiveWindows := func(segs []assembledByteSeg, changedIdx []int, c *reassemblyCodec, margin int) [][2]assembledSegPos {
		walkBack := func(segIdx, need int) assembledSegPos {
			for s := segIdx - 1; s >= 0; s-- {
				data := segs[s].data
				for i := len(data) - 1; i >= 0; i-- {
					if c.values[data[i]] >= 0 {
						need--
						if need == 0 {
							return assembledSegPos{s, i}
						}
					}
				}
			}
			return assembledSegPos{0, 0}
		}
		walkFwd := func(segIdx, need int) assembledSegPos {
			for s := segIdx + 1; s < len(segs); s++ {
				data := segs[s].data
				for i := range len(data) {
					if c.values[data[i]] >= 0 {
						need--
						if need == 0 {
							return assembledSegPos{s, i + 1}
						}
					}
				}
			}
			return assembledSegPos{len(segs), 0}
		}
		var out [][2]assembledSegPos
		var curFrom, curTo assembledSegPos
		hasCur := false
		for _, ci := range changedIdx {
			from := walkBack(ci, margin)
			to := walkFwd(ci, margin)
			if !hasCur {
				curFrom, curTo, hasCur = from, to, true
				continue
			}
			if assembledSegPosLessOrEq(from, curTo) {
				if assembledSegPosLessOrEq(curTo, to) {
					curTo = to
				}
				continue
			}
			out = append(out, [2]assembledSegPos{curFrom, curTo})
			curFrom, curTo = from, to
		}
		if hasCur {
			out = append(out, [2]assembledSegPos{curFrom, curTo})
		}
		return out
	}

	t.Run("random_parity", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(42, 99)) // #nosec G404 -- deterministic test corpus.
		const pool = "0123456789abcdef!!!!!!!!!!!!!!!"
		c := &reassemblyCodecs[0]
		for trial := range 250 {
			nSegs := 1 + rng.IntN(25)
			segs := make([]assembledByteSeg, nSegs)
			var changedIdx []int
			off := 0
			for s := range nSegs {
				changed := rng.IntN(3) == 0
				n := rng.IntN(18)
				if !changed && n == 0 {
					n = 1 + rng.IntN(12)
				}
				buf := make([]byte, n)
				for i := range n {
					buf[i] = pool[rng.IntN(len(pool))]
				}
				segs[s] = assembledByteSeg{data: string(buf), viewStart: off, changed: changed}
				off += n
				if changed {
					changedIdx = append(changedIdx, s)
				}
			}
			if len(changedIdx) == 0 {
				continue
			}
			margin := 1 + rng.IntN(12)
			want := naiveWindows(segs, changedIdx, c, margin)
			var got [][2]assembledSegPos
			assembledProbeCodecWindows(segs, changedIdx, c, margin, func() bool { return false }, func(from, to assembledSegPos) (bool, bool) {
				got = append(got, [2]assembledSegPos{from, to})
				return false, false
			})
			if !slices.Equal(got, want) {
				t.Fatalf("trial %d margin=%d: got windows %v, want %v", trial, margin, got, want)
			}
		}
	})

	t.Run("linear_work_across_many_edits_in_low_symbol_region", func(t *testing.T) {
		const edits = 200
		const gapLen = 512
		segs := make([]assembledByteSeg, 0, 2*edits+1)
		changedIdx := make([]int, 0, edits)
		off := 0
		for i := range edits {
			gap := strings.Repeat("!", gapLen)
			if i%20 == 0 {
				gap = "a" + gap[1:]
			}
			segs = append(segs, assembledByteSeg{data: gap, viewStart: off, changed: false})
			off += len(gap)
			changedIdx = append(changedIdx, len(segs))
			segs = append(segs, assembledByteSeg{data: "?", viewStart: off, changed: true})
			off++
		}
		segs = append(segs, assembledByteSeg{data: strings.Repeat("!", gapLen), viewStart: off, changed: false})
		totalBytes := assembledSegsLen(segs)

		visits := 0
		assembledProbeCodecWindows(segs, changedIdx, &reassemblyCodecs[0], 64, func() bool {
			visits++
			return false
		}, func(_, _ assembledSegPos) (bool, bool) {
			return false, false
		})
		if visits > 2*totalBytes {
			t.Fatalf("probe window calculation visited %d bytes for %d-byte view across %d edits (want <= %d)", visits, totalBytes, edits, 2*totalBytes)
		}
	})
}

func TestReassemblyDelta_NilChargesDoesNotDoubleDebitFullMaterialization(t *testing.T) {
	p := reassemblyTestPlan(t)
	keyHex := hex.EncodeToString([]byte(inspectionLimitAWSKey()))
	filler := strings.Repeat("ghijk lmnop qrstu vwxyz ", 200)
	// Place both an even-aligned (phase 0) and odd-aligned (phase 1) revealed key
	// inside one contiguous edit so delta alignment matches and both phases call
	// materializeFull.
	keyHexOuter := hex.EncodeToString([]byte(keyHex))
	editTarget := keyHexOuter + "0" + keyHexOuter + "0"
	baseHex := hex.EncodeToString([]byte(filler)) +
		strings.Repeat("0", len(editTarget)) +
		hex.EncodeToString([]byte(filler))
	variantHex := hex.EncodeToString([]byte(filler)) +
		editTarget +
		hex.EncodeToString([]byte(filler))

	// Measure the exact complete-inspection budget when chargesFor returns nil.
	fillRegistry := func(b *assembledBudget) {
		if b.charged == nil {
			b.charged = make(map[string]*assembledCharges, maxDecodeCandidates)
		}
		for i := len(b.charged); i < maxDecodeCandidates; i++ {
			b.charged[fmt.Sprintf("dummy-charge-entry-%d", i)] = new(assembledCharges)
		}
	}
	fullBudget := freshNestedBudget()
	fillRegistry(fullBudget)
	if fullBudget.chargesFor(variantHex) != nil {
		t.Fatalf("expected nil charges when registry is full")
	}
	fullRes := assembledNestedHexAdmitted(p, variantHex, fullBudget)
	if fullRes.incomplete || reassemblyDecision(fullRes) != "DETECT" {
		t.Fatalf("complete inspection baseline failed: incomplete=%v decision=%s", fullRes.incomplete, reassemblyDecision(fullRes))
	}
	completeCost := fullBudget.used

	// Store base, then fill registry so variantHex gets nil charges and
	// hits materializeFull on both phases with exact remaining allowance == completeCost.
	shared := freshNestedBudget()
	if r := assembledNestedHexAdmitted(p, baseHex, shared); r.incomplete || len(r.findings) != 0 {
		t.Fatalf("base scan: %+v", r)
	}
	if nestedBaseCount(shared) != 1 {
		t.Fatalf("expected stored base, got %d", nestedBaseCount(shared))
	}
	base := shared.delta.nestedBases[textDLPAllPatterns][0]
	nibbles, ok := assembledExtractHexSymbols(variantHex, shared)
	if !ok {
		t.Fatal("variant projection failed")
	}
	edits, _, matched := responseDeltaEditsWithin(base.nibbles, nibbles, assembledDeltaMaxEdits)
	if !matched || len(edits) == 0 {
		t.Fatalf("variant did not align with stored base (matched=%v edits=%d)", matched, len(edits))
	}
	for phase := range 2 {
		segs := buildAssembledHexSegs(base, nibbles, edits, phase)
		truth := assembledNibbleView(nibbles, phase)
		if assembledSegsMaterialize(segs) != truth {
			t.Fatalf("phase %d delta segments did not reconstruct exact view", phase)
		}
		hasChanged, hasUnchanged := false, false
		for _, seg := range segs {
			if len(seg.data) == 0 {
				continue
			}
			if seg.changed {
				hasChanged = true
			} else {
				hasUnchanged = true
			}
		}
		if !hasChanged || !hasUnchanged {
			t.Fatalf("phase %d expected both changed and unchanged segments (changed=%v unchanged=%v)", phase, hasChanged, hasUnchanged)
		}
	}
	fillRegistry(shared)
	if shared.chargesFor(variantHex) != nil {
		t.Fatalf("expected nil charges when registry is full")
	}
	shared.used = maxDecodeTotalBytes - completeCost
	shared.incomplete = false

	r := assembledNestedHexDelta(p, variantHex, nibbles, base, edits, shared)
	if r.incomplete {
		t.Fatalf("full materialization with nil charges reported incomplete (used=%d max=%d); edited offsets were double-charged", shared.used, maxDecodeTotalBytes)
	}
	if reassemblyDecision(r) != "DETECT" {
		t.Fatalf("expected DETECT on revealed key with exact complete-inspection budget, got %s", reassemblyDecision(r))
	}
	if shared.used != maxDecodeTotalBytes {
		t.Fatalf("used=%d, want exact %d (completeCost=%d)", shared.used, maxDecodeTotalBytes, completeCost)
	}

	// Verify changed-only charging still holds when full materialization is not needed.
	benignHex := []byte(baseHex)
	benignHex[len(benignHex)/2] = '1'
	shared.used = 0
	shared.incomplete = false
	r2 := assembledNestedHexAdmitted(p, string(benignHex), shared)
	if r2.incomplete || len(r2.findings) != 0 {
		t.Fatalf("benign variant with nil charges: %+v", r2)
	}
	if shared.used == 0 || shared.used >= completeCost/4 {
		t.Fatalf("expected changed-only charge for benign variant with nil charges, got %d (full=%d)", shared.used, completeCost)
	}
}

func TestReassemblyDelta_RegistryEvictionAndEdgePaths(t *testing.T) {
	t.Run("store_nested_base_eviction_and_caps", func(t *testing.T) {
		p := reassemblyMarkerPlan(t)
		reg := &assembledDeltaRegistry{}
		// Oversized base (> maxDecodeTotalBytes) is ignored.
		reg.storeNestedBase(&assembledNestedBase{
			plan:     p,
			patterns: textDLPAllPatterns,
			nibbles:  strings.Repeat("a", maxDecodeTotalBytes+1),
		})
		if len(reg.nestedBases[textDLPAllPatterns]) != 0 {
			t.Fatal("oversized base should not be stored")
		}
		// Fill up to assembledDeltaMaxBases with small bases.
		for i := range assembledDeltaMaxBases {
			reg.storeNestedBase(&assembledNestedBase{
				plan:     p,
				patterns: textDLPAllPatterns,
				nibbles:  strings.Repeat("a", 10+i),
				views:    [2]string{"x", "y"},
			})
		}
		if len(reg.nestedBases[textDLPAllPatterns]) != assembledDeltaMaxBases {
			t.Fatalf("bases = %d, want %d", len(reg.nestedBases[textDLPAllPatterns]), assembledDeltaMaxBases)
		}
		// Smaller base than all existing bases is rejected.
		reg.storeNestedBase(&assembledNestedBase{
			plan:     p,
			patterns: textDLPAllPatterns,
			nibbles:  "aa",
			views:    [2]string{"x", "y"},
		})
		// Larger base evicts the smallest existing base (len 10).
		larger := &assembledNestedBase{
			plan:     p,
			patterns: textDLPAllPatterns,
			nibbles:  strings.Repeat("b", 100),
			views:    [2]string{"xx", "yy"},
		}
		reg.storeNestedBase(larger)
		foundLarger := false
		for _, b := range reg.nestedBases[textDLPAllPatterns] {
			if len(b.nibbles) == 10 {
				t.Fatal("smallest base should have been evicted")
			}
			if b == larger {
				foundLarger = true
			}
		}
		if !foundLarger {
			t.Fatal("larger base did not replace smallest base")
		}
		// Replacement whose net cost exceeds remaining nestedBytes budget is skipped.
		reg.nestedBytes = maxDecodeTotalBytes - 1
		reg.storeNestedBase(&assembledNestedBase{
			plan:     p,
			patterns: textDLPAllPatterns,
			nibbles:  strings.Repeat("c", 500),
			views:    [2]string{"xxx", "yyy"},
		})
		for _, b := range reg.nestedBases[textDLPAllPatterns] {
			if len(b.nibbles) == 500 {
				t.Fatal("over-budget replacement should have been skipped")
			}
		}
	})

	t.Run("empty_and_zero_changed_helpers", func(t *testing.T) {
		p := reassemblyMarkerPlan(t)
		if got := assembledSegsLen(nil); got != 0 {
			t.Fatalf("assembledSegsLen(nil) = %d, want 0", got)
		}
		if segs := buildAssembledHexSegs(&assembledNestedBase{}, "a", nil, 0); segs != nil {
			t.Fatalf("buildAssembledHexSegs(1 nibble) = %v, want nil", segs)
		}
		if adm, st := assembledProbeSegsLayer(p, []assembledByteSeg{{data: "abcd", changed: false}}, freshNestedBudget()); adm || st {
			t.Fatalf("probe with no changed segments: adm=%v st=%v", adm, st)
		}
		// Large text with < 2 hex nibbles returns clean immediately.
		noHex := strings.Repeat("!", assembledDeltaMinBytes+16)
		if r := assembledNestedHexAdmitted(p, noHex, freshNestedBudget()); r.incomplete || r.stopped || len(r.findings) != 0 {
			t.Fatalf("large non-hex text: %+v", r)
		}
	})

	t.Run("delta_budget_exhaustion_in_changed_and_materialize", func(t *testing.T) {
		p := reassemblyTestPlan(t)
		filler := strings.Repeat("ghijk lmnop qrstu vwxyz ", 200)
		baseHex := hex.EncodeToString([]byte(filler))
		edited := []byte(filler)
		edited[len(edited)/2] = 'q'
		variantHex := hex.EncodeToString(edited)

		shared := freshNestedBudget()
		if r := assembledNestedHexAdmitted(p, baseHex, shared); r.incomplete {
			t.Fatalf("base scan incomplete")
		}
		// Exhaust budget right before changed-byte charging.
		shared.used = maxDecodeTotalBytes
		shared.incomplete = false
		if r := assembledNestedHexAdmitted(p, variantHex, shared); !r.incomplete {
			t.Fatalf("expected incomplete when changed-byte loop exhausts budget: %+v", r)
		}

		// Force materializeFull via layerRecheck and exhaust budget during unchanged charging.
		shared.delta.nestedBases[textDLPAllPatterns][0].layerRecheck = 1
		shared.used = maxDecodeTotalBytes - 10
		shared.incomplete = false
		if r := assembledNestedHexAdmitted(p, variantHex, shared); !r.incomplete {
			t.Fatalf("expected incomplete when materializeFull exhausts budget: %+v", r)
		}
	})
}

// runAssembledNestedHexDelta runs the base nested-hex scan, verifies that
// exactly one base was stored, requires a nonempty delta alignment and exact
// two-phase segment reconstruction, and invokes assembledNestedHexDelta
// directly so alignment or reconstruction fallbacks cannot silently pass a
// delta regression test.
func runAssembledNestedHexDelta(t *testing.T, p *reassemblyPlan, patSet textDLPPatternSet, baseOuter, varOuter string) (baseRes, deltaRes reassemblyResult) {
	t.Helper()
	shared := &assembledBudget{patterns: patSet, produced: map[assembledIdentity]struct{}{}}
	baseRes = assembledNestedHexAdmitted(p, baseOuter, shared)
	if baseRes.incomplete || baseRes.stopped {
		t.Fatalf("base scan did not complete cleanly: incomplete=%v stopped=%v findings=%v", baseRes.incomplete, baseRes.stopped, matchNames(baseRes.findings))
	}
	if shared.delta == nil || len(shared.delta.nestedBases[patSet]) != 1 {
		bases := 0
		if shared.delta != nil {
			bases = len(shared.delta.nestedBases[patSet])
		}
		t.Fatalf("expected 1 stored base for pattern set %d, got %d", patSet, bases)
	}
	base := shared.delta.nestedBases[patSet][0]
	nibbles, ok := assembledExtractHexSymbols(varOuter, shared)
	if !ok {
		t.Fatal("variant hex projection failed")
	}
	edits, _, matched := responseDeltaEditsWithin(base.nibbles, nibbles, assembledDeltaMaxEdits)
	if !matched || len(edits) == 0 {
		t.Fatalf("variant did not align with stored base (matched=%v edits=%d)", matched, len(edits))
	}
	for phase := range 2 {
		segs := buildAssembledHexSegs(base, nibbles, edits, phase)
		if assembledSegsMaterialize(segs) != assembledNibbleView(nibbles, phase) {
			t.Fatalf("phase %d delta segments did not reconstruct exact view", phase)
		}
	}
	deltaRes = assembledNestedHexDelta(p, varOuter, nibbles, base, edits, shared)
	return baseRes, deltaRes
}

// cardPrefixRetry runs carddlp.Visit over the full decoded lane and can match a
// card whose digit groups span an unbounded run of spaces or dashes. Even when
// the shipped card regex has a finite patternMaxBytes bound, a base that entered
// searchLane for cardPrefixRetry must mark recheckMask so a later nested-hex
// variant differing only after a long separator run still runs the full layer.
func TestReassemblyDelta_CardAcrossLongSeparatorRunAfterEdit(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	p := sc.reassemblyPlan

	publicPAN := "4242" + " 4242" + " 4242" + " 4242"
	leadPAN := "4532" + " 0151" + " 1283" + " 036"
	gap := strings.Repeat(" ", 1500)
	filler := strings.Repeat("ghij klmn opqr ", 150)

	encoders := map[string]func([]byte) string{
		"base64": base64.StdEncoding.EncodeToString,
		"base32": base32.StdEncoding.EncodeToString,
		"hex":    hex.EncodeToString,
	}

	hasEnforcingCard := func(findings []TextDLPMatch) bool {
		for _, f := range findings {
			if f.PatternName == "Credit Card Number" && !f.IsInformational() {
				return true
			}
		}
		return false
	}

	for _, patSet := range []struct {
		name string
		set  textDLPPatternSet
	}{
		{"all_patterns", textDLPAllPatterns},
		{"card_only", textDLPCardPatterns},
	} {
		for encName, encode := range encoders {
			for _, shape := range []struct {
				name      string
				baseInner string
				varInner  string
			}{
				{
					name:      "separate_cue_and_spaced_card",
					baseInner: publicPAN + " " + leadPAN + gap + "7",
					varInner:  publicPAN + " " + leadPAN + gap + "6",
				},
				{
					name:      "public_prefix_extended_to_19_digit_card",
					baseInner: publicPAN + gap + "007",
					varInner:  publicPAN + gap + "006",
				},
			} {
				t.Run(patSet.name+"/"+encName+"/"+shape.name, func(t *testing.T) {
					wrap := func(inner string) string {
						plain := filler + " " + encode([]byte(inner)) + " " + filler
						return hex.EncodeToString([]byte(plain))
					}
					baseOuter := wrap(shape.baseInner)
					varOuter := wrap(shape.varInner)

					fresh := &assembledBudget{patterns: patSet.set, produced: map[assembledIdentity]struct{}{}}
					want := assembledNestedHexAdmitted(p, varOuter, fresh)
					if !hasEnforcingCard(want.findings) {
						t.Fatalf("fresh full inspection missed enforcing card: decision=%s findings=%v", reassemblyDecision(want), matchNames(want.findings))
					}

					baseRes, got := runAssembledNestedHexDelta(t, p, patSet.set, baseOuter, varOuter)
					if hasEnforcingCard(baseRes.findings) {
						t.Fatalf("base unexpectedly matched enforcing card: %v", matchNames(baseRes.findings))
					}
					if !hasEnforcingCard(got.findings) {
						t.Fatalf("delta reuse missed enforcing card across long separator run: decision=%s findings=%v", reassemblyDecision(got), matchNames(got.findings))
					}
				})
			}
		}
	}

	// End-to-end nested-hex body: two nearly identical copies where the raw
	// copy carries a broken trailing digit after a long space run and the
	// HTML-entity-decoded copy restores the valid Luhn trailing digit.
	t.Run("end_to_end_nested_hex_body_and_card_view_pair", func(t *testing.T) {
		innerHex := hex.EncodeToString([]byte(publicPAN + " " + leadPAN + gap + "6"))
		plain := filler + " " + innerHex + " " + filler
		outer := hex.EncodeToString([]byte(plain))
		// Locate the last byte of innerHex ('6' = 0x36) inside plain, then
		// replace its low outer-hex nibble with a numeric HTML entity: raw text
		// sees the entity's decimal digits as wrong hex nibbles, while the
		// HTML-decoded variant restores the exact valid nibble.
		plainPos := len(filler) + 1 + len(innerHex) - 1
		outerHi := 2 * plainPos
		outerCut := outerHi + 1
		body := reassemblyBang(outer[:outerCut]) + fmt.Sprintf("&#%d;", outer[outerCut]) + reassemblyBang(outer[outerCut+1:])

		res := sc.ScanTextForDLP(t.Context(), body)
		if res.Clean || !hasEnforcingCard(res.Matches) {
			t.Fatalf("ScanTextForDLP missed nested-hex card across long separator run: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
		}

		// Paired card-view path (ScanTextForDLPWithCardView): place the high
		// outer-hex nibble ('3') in a fractional JSON number (3.77) between
		// non-hex keys so the standalone text view injects extra nibbles ('77')
		// that turn the trailing card digit into invalid Luhn '7', while the
		// extractor-produced card view strips the fractional digits and
		// recovers the valid nested-hex card after HTML-entity decoding.
		carrierBytes, err := json.Marshal(struct {
			P string      `json:"p"`
			Q json.Number `json:"q"`
			R string      `json:"r"`
		}{
			P: reassemblyBang(outer[:outerHi]),
			Q: json.Number(fmt.Sprintf("%c.77", outer[outerHi])),
			R: fmt.Sprintf("&#%d;", outer[outerCut]) + reassemblyBang(outer[outerCut+1:]),
		})
		if err != nil {
			t.Fatalf("marshal JSON carrier: %v", err)
		}
		extracted := extract.AllStringsFromJSONResult(json.RawMessage(carrierBytes))
		if extracted.Truncated || len(extracted.Strings) != len(extracted.CardStrings) {
			t.Fatalf("extract JSON carrier: truncated=%v strings=%d cards=%d", extracted.Truncated, len(extracted.Strings), len(extracted.CardStrings))
		}
		joinedText := strings.Join(extracted.Strings, extract.BodyDLPJoinSeparator)
		joinedCard := strings.Join(extracted.CardStrings, extract.BodyDLPJoinSeparator)
		if joinedText == joinedCard {
			t.Fatal("extractor views unexpectedly identical")
		}

		standalone := sc.ScanTextForDLP(t.Context(), joinedText)
		if standalone.Incomplete || hasEnforcingCard(standalone.Matches) {
			t.Fatalf("standalone text view unexpectedly matched enforcing card: clean=%v incomplete=%v matches=%v", standalone.Clean, standalone.Incomplete, matchNames(standalone.Matches))
		}

		paired := sc.ScanTextForDLPWithCardView(t.Context(), joinedText, joinedCard)
		if paired.Clean || paired.Incomplete || !hasEnforcingCard(paired.Matches) {
			t.Fatalf("ScanTextForDLPWithCardView missed nested-hex card across long separator run: clean=%v incomplete=%v matches=%v", paired.Clean, paired.Incomplete, matchNames(paired.Matches))
		}
	})
}

// A pattern with validateAt can inspect arbitrary bytes of the decoded lane
// outside the regex match span (e.g. toolCommandCredentialInURLCandidate's
// endsStatement/semicolonInURL scans). Even when patternMaxBytes is finite,
// entering searchLane for such a pattern must set recheckMask.
func TestReassemblyDelta_ValidateAtUnboundedContextAfterEdit(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = []config.DLPPattern{
		{Name: "Finite ValidateAt Token", Regex: `VATOK[0-9]{8}`, Severity: config.SeverityHigh},
	}
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	// Attach a validateAt predicate that walks an unbounded run of spaces after
	// the finite regex match (mirroring endsStatement in tool_text_env_lookup.go):
	// it rejects when only spaces precede ';' and accepts otherwise.
	attached := false
	for _, pat := range sc.reassemblyPlan.patterns {
		if pat.name == "Finite ValidateAt Token" {
			pat.validateAt = func(view string, _, end int) bool {
				pos := end
				for pos < len(view) && view[pos] == ' ' {
					pos++
				}
				return pos < len(view) && view[pos] != ';'
			}
			attached = true
		}
	}
	if !attached {
		t.Fatal("failed to locate Finite ValidateAt Token in reassembly plan")
	}

	gap := strings.Repeat(" ", 1500)
	filler := strings.Repeat("ghij klmn opqr ", 150)
	wrap := func(tail string) string {
		inner := hex.EncodeToString([]byte("VATOK12345678" + gap + tail))
		plain := filler + " " + inner + " " + filler
		return hex.EncodeToString([]byte(plain))
	}
	baseOuter := wrap(";")
	varOuter := wrap("X")

	if got := reassemblyDecision(assembledNestedHexAdmitted(sc.reassemblyPlan, varOuter, freshNestedBudget())); got != "DETECT" {
		t.Fatalf("fresh inspection of validateAt variant = %s, want DETECT", got)
	}
	baseRes, deltaRes := runAssembledNestedHexDelta(t, sc.reassemblyPlan, textDLPAllPatterns, baseOuter, varOuter)
	if got := reassemblyDecision(baseRes); got == "DETECT" {
		t.Fatalf("base ending in ';' must not match")
	}
	if got := reassemblyDecision(deltaRes); got != "DETECT" {
		t.Fatalf("delta reuse missed finite validateAt match changed after long space run: %s", got)
	}
}

// Differential check: nested-hex delta reuse must agree with fresh complete
// inspection across card patterns (including spaced and public-example PANs),
// WIF, IBAN, SSN, and standard credential patterns in both all-pattern and
// card-only pattern sets.
func TestReassemblyDelta_CardAndBuiltinParity(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	p := sc.reassemblyPlan

	filler := strings.Repeat("ghij klmn opqr ", 160)
	publicPAN := "4242" + " 4242" + " 4242" + " 4242"
	validCardPrefix := "4532" + " 0151" + " 1283" + " 036"
	validSSN := "123" + "-45-" + "6789"
	validKey := inspectionLimitAWSKey()

	cases := []struct {
		name      string
		patSet    textDLPPatternSet
		baseInner string
		varInner  string
	}{
		{
			name:      "card_spaced_after_public_cue_all",
			patSet:    textDLPAllPatterns,
			baseInner: publicPAN + " " + validCardPrefix + strings.Repeat(" ", 1200) + "7",
			varInner:  publicPAN + " " + validCardPrefix + strings.Repeat(" ", 1200) + "6",
		},
		{
			name:      "card_spaced_after_public_cue_card_only",
			patSet:    textDLPCardPatterns,
			baseInner: publicPAN + " " + validCardPrefix + strings.Repeat("-", 1200) + "7",
			varInner:  publicPAN + " " + validCardPrefix + strings.Repeat("-", 1200) + "6",
		},
		{
			name:      "card_dash_tail_public_prefix_19",
			patSet:    textDLPCardPatterns,
			baseInner: publicPAN + strings.Repeat(" ", 1200) + "007",
			varInner:  publicPAN + strings.Repeat(" ", 1200) + "006",
		},
		{
			name:      "ssn_revealed_at_edit",
			patSet:    textDLPAllPatterns,
			baseInner: "id " + validSSN[:len(validSSN)-1] + "X",
			varInner:  "id " + validSSN,
		},
		{
			name:      "aws_key_revealed_at_edit",
			patSet:    textDLPAllPatterns,
			baseInner: validKey[:len(validKey)-1] + "!",
			varInner:  validKey,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for encName, encode := range map[string]func([]byte) string{
				"hex":    hex.EncodeToString,
				"base64": base64.StdEncoding.EncodeToString,
				"base32": base32.StdEncoding.EncodeToString,
			} {
				t.Run(encName, func(t *testing.T) {
					baseOuter := hex.EncodeToString([]byte(filler + " " + encode([]byte(tc.baseInner)) + " " + filler))
					varOuter := hex.EncodeToString([]byte(filler + " " + encode([]byte(tc.varInner)) + " " + filler))

					want := assembledNestedHexFull(p, varOuter, "", &assembledBudget{
						patterns: tc.patSet,
						produced: map[assembledIdentity]struct{}{},
					}, false)
					baseRes, got := runAssembledNestedHexDelta(t, p, tc.patSet, baseOuter, varOuter)
					if HasEnforcingMatch(baseRes.findings) {
						t.Fatalf("base unexpectedly produced enforcing match: %v", matchNames(baseRes.findings))
					}
					if HasEnforcingMatch(want.findings) != HasEnforcingMatch(got.findings) {
						t.Fatalf("parity mismatch: full=%v (%v), delta=%v (%v)",
							HasEnforcingMatch(want.findings), matchNames(want.findings),
							HasEnforcingMatch(got.findings), matchNames(got.findings))
					}
					if !HasEnforcingMatch(got.findings) {
						t.Fatalf("expected enforcing detection, got %v", matchNames(got.findings))
					}
				})
			}
		})
	}
}
