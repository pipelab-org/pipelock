// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/config/configtest"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
)

type enforcingMatchIdentity struct {
	pattern string
	value   [32]byte
}

func enforcingMatchIdentities(t *testing.T, findings []TextDLPMatch) map[enforcingMatchIdentity]struct{} {
	t.Helper()
	out := make(map[enforcingMatchIdentity]struct{})
	for _, f := range findings {
		if f.IsInformational() {
			continue
		}
		id, ok := f.ValueIdentity()
		if !ok {
			t.Fatalf("enforcing finding %q missing ValueIdentity", f.PatternName)
		}
		out[enforcingMatchIdentity{pattern: f.PatternName, value: id}] = struct{}{}
	}
	return out
}

func hasEnforcingMatchValue(findings []TextDLPMatch, pattern, value string) bool {
	wantID := sha256.Sum256([]byte(value))
	for _, f := range findings {
		if f.PatternName != pattern || f.IsInformational() {
			continue
		}
		if id, ok := f.ValueIdentity(); ok && id == wantID {
			return true
		}
	}
	return false
}

func requireEnforcingMatchValue(t *testing.T, label string, findings []TextDLPMatch, pattern, value string) {
	t.Helper()
	if !hasEnforcingMatchValue(findings, pattern, value) {
		t.Fatalf("%s: missing enforcing %q for expected value (findings=%v)", label, pattern, matchNames(findings))
	}
}

func sumNestedRegistryBytes(reg *assembledDeltaRegistry) int {
	if reg == nil {
		return 0
	}
	total := 0
	for _, slot := range reg.nestedBases {
		for _, base := range slot {
			total += assembledNestedBaseCost(base)
		}
	}
	return total
}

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
	cfg := configtest.Defaults()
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
	if !outInj.Clean || outInj.Failed() || outInj.InspectionIncomplete || len(outInj.Matches) != 0 || len(outInj.WarnedMatches) != 0 {
		t.Fatalf("harmless 300 KB marked prose failed outbound injection scan: clean=%v incomplete=%v err=%q matches=%d warned=%d",
			outInj.Clean, outInj.InspectionIncomplete, outInj.ScanError, len(outInj.Matches), len(outInj.WarnedMatches))
	}
}

func TestReassemblyDelta_MustDetectTransformedSplitSecrets(t *testing.T) {
	cfg := configtest.Defaults()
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
		if res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) {
			t.Fatalf("transformed split secret near edit unexpected state: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
		}
		requireEnforcingMatchValue(t, "transformed split secret near edit", res.Matches, "AWS Access ID", key)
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
		part2Escaped := fmt.Sprintf("&#%d;!&#%d;", part2Raw[0], part2Raw[1]) + reassemblyBang(part2Raw[2:])
		innerSpaceOuter := hex.EncodeToString([]byte("20"))
		body := filler[:2000] + " " + reassemblyBang(part1) + strings.Repeat("!", 6000) + hexSpaces + part2Escaped + reassemblyBang(innerSpaceOuter) + " " + filler[2000:]
		res := sc.ScanTextForDLP(t.Context(), body)
		if res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) {
			t.Fatalf("transformed split secret far from edit unexpected state: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
		}
		requireEnforcingMatchValue(t, "transformed split secret far from edit", res.Matches, "AWS Access ID", key)
	})

	t.Run("secret_in_unchanged_region_of_variant", func(t *testing.T) {
		// Place the split hex key far away in the unchanged tail while an
		// earlier edit flips hex parity in a variant.
		body := filler + " " + reassemblyBang(outerHex)
		res := sc.ScanTextForDLP(t.Context(), body)
		if res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) {
			t.Fatalf("secret in unchanged region unexpected state: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
		}
		requireEnforcingMatchValue(t, "secret in unchanged region", res.Matches, "AWS Access ID", key)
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
		if res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) {
			t.Fatalf("parity-flip stitched secret unexpected state: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
		}
		requireEnforcingMatchValue(t, "parity-flip stitched secret", res.Matches, "AWS Access ID", key)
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
		if res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) {
			t.Fatalf("even-nibble deletion seam secret unexpected state: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
		}
		requireEnforcingMatchValue(t, "even-nibble deletion seam secret", res.Matches, "AWS Access ID", key)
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
		if res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) {
			t.Fatalf("nested hex+HTML secret unexpected state: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
		}
		requireEnforcingMatchValue(t, "nested hex+HTML secret", res.Matches, "AWS Access ID", key)
	})

	t.Run("unbounded_pattern_completed_by_far_edit", func(t *testing.T) {
		customCfg := configtest.Defaults()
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
		if res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) {
			t.Fatalf("unbounded pattern unexpected state: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
		}
		requireEnforcingMatchValue(t, "unbounded pattern completed by far edit", res.Matches, "Unbounded Span Secret", secretPayload)
	})

	t.Run("keyword_gated_pattern_revealed_by_variant_edit", func(t *testing.T) {
		kwCfg := configtest.Defaults()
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
		if res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) {
			t.Fatalf("keyword-gated secret unexpected state: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
		}
		requireEnforcingMatchValue(t, "keyword-gated secret revealed in variant", res.Matches, "Keyword Token", "KWTX12345678")
	})
}

func TestReassemblyDelta_MustStillRefuseDeepStackedEncodings(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	// Deeply stacked HTML entities past maxHTMLEntityDecodePasses still fail
	// closed even inside a large marked body.
	deep := generateMarkedProse(16_000, true) + " &" + strings.Repeat("amp;", maxHTMLEntityDecodePasses+2) + "#105;"
	res := sc.ScanTextForDLP(t.Context(), deep)
	if res.Clean || !HasInspectionLimit(res.Matches) || !HasEnforcingMatch(res.Matches) {
		t.Fatalf("deep stacked HTML entities must still fail closed: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
	}

	// Deeply stacked base64 must still fail closed for outbound injection.
	b64 := "ordinary neutral text"
	for range 6 {
		b64 = base64.StdEncoding.EncodeToString([]byte(b64))
	}
	outInj := sc.ScanResponseOutbound(WithOutboundInjectionWork(t.Context()), b64)
	if outInj.Clean || !outInj.Failed() || !outInj.InspectionIncomplete || outInj.ScanError != injectionDecodeLimitReason {
		t.Fatalf("deep stacked base64 must still fail closed outbound: %+v", outInj)
	}
}

func TestReassemblyDelta_AdversarialDenseEditsFailClosed(t *testing.T) {
	p := reassemblyMarkerPlan(t)
	// Build a base view and many adversarial variants whose edits exceed
	// assembledDeltaMaxEdits (spread uniformly across the body, with >=
	// responseDeltaAnchor unchanged nibbles per unit so the aligner resyncs
	// cleanly and rejects strictly on assembledDeltaMaxEdits rather than the
	// 25% changed-byte cap) so delta alignment refuses them and every variant
	// pays its full decoded-byte cost, hitting maxDecodeTotalBytes.
	const unit = "zz0123456789abcdef012345zz"
	const count = assembledDeltaMaxEdits + 40
	base := strings.Repeat(unit, count)

	// Store the base view first and verify localized-edit alignment succeeds
	// while dense edits (> assembledDeltaMaxEdits) are rejected separately from
	// budget exhaustion.
	probeBudget := freshNestedBudget()
	if first := assembledNestedHexAdmitted(p, base, probeBudget); first.incomplete || first.stopped || len(first.findings) != 0 {
		t.Fatalf("base view probe failed: %+v", first)
	}
	if nestedBaseCount(probeBudget) != 1 {
		t.Fatalf("expected 1 stored base, got %d", nestedBaseCount(probeBudget))
	}
	storedBase := probeBudget.delta.nestedBases[textDLPAllPatterns][0]
	fullViewCost := len(storedBase.nibbles) - 1

	// Control: a single localized edit aligns within assembledDeltaMaxEdits,
	// reuses the stored base without adding a second base, and charges only
	// the localized changed bytes.
	localized := "zz0223456789abcdef012345zz" + strings.Repeat(unit, count-1)
	locNibbles, ok := assembledExtractHexSymbols(localized, freshNestedBudget())
	if !ok {
		t.Fatal("localized variant projection failed")
	}
	locEdits, _, locMatched := responseDeltaEditsWithin(storedBase.nibbles, locNibbles, assembledDeltaMaxEdits)
	if !locMatched || len(locEdits) == 0 {
		t.Fatalf("localized-edit control failed to align (matched=%v edits=%d)", locMatched, len(locEdits))
	}
	beforeLoc := probeBudget.used
	if r := assembledNestedHexAdmitted(p, localized, probeBudget); r.incomplete || r.stopped || len(r.findings) != 0 {
		t.Fatalf("localized-edit control failed: %+v", r)
	}
	if nestedBaseCount(probeBudget) != 1 {
		t.Fatalf("localized-edit control did not reuse stored base (bases=%d)", nestedBaseCount(probeBudget))
	}
	if locCharged := probeBudget.used - beforeLoc; locCharged == 0 || locCharged >= fullViewCost/4 {
		t.Fatalf("localized-edit control charged %d bytes, want small changed-only charge (full=%d)", locCharged, fullViewCost)
	}

	makeDenseVariant := func(v int) string {
		var b strings.Builder
		b.Grow(len(base))
		alt := fmt.Sprintf("zz%02x23456789abcdef012345zz", (v+2)&0xff)
		for range count {
			b.WriteString(alt)
		}
		return b.String()
	}

	// Dense variant: verify the aligner CAN align all count edits when given a
	// higher edit cap (proving rejection is specifically due to
	// assembledDeltaMaxEdits, not anchor/changed-ratio limits), then assert
	// rejection at assembledDeltaMaxEdits and full-inspection fallback on
	// assembledNestedHexAdmitted (charging full two-phase cost and storing a
	// new base).
	dense0 := makeDenseVariant(0)
	denseNibbles, ok := assembledExtractHexSymbols(dense0, freshNestedBudget())
	if !ok {
		t.Fatal("dense variant projection failed")
	}
	uncappedEdits, _, uncappedMatched := responseDeltaEditsWithin(storedBase.nibbles, denseNibbles, count)
	if !uncappedMatched || len(uncappedEdits) != count {
		t.Fatalf("dense fixture did not align under cap=%d (matched=%v edits=%d); rejection would not test assembledDeltaMaxEdits", count, uncappedMatched, len(uncappedEdits))
	}
	if denseEdits, _, denseMatched := responseDeltaEditsWithin(storedBase.nibbles, denseNibbles, assembledDeltaMaxEdits); denseMatched {
		t.Fatalf("aligner unexpectedly admitted dense fixture with %d edits (cap=%d)", len(denseEdits), assembledDeltaMaxEdits)
	}
	beforeDense := probeBudget.used
	if r := assembledNestedHexAdmitted(p, dense0, probeBudget); r.incomplete || r.stopped || len(r.findings) != 0 {
		t.Fatalf("dense variant with ample budget failed: %+v", r)
	}
	if nestedBaseCount(probeBudget) != 2 {
		t.Fatalf("dense variant reused base instead of taking full-inspection fallback (bases=%d, want 2)", nestedBaseCount(probeBudget))
	}
	if denseCharged := probeBudget.used - beforeDense; denseCharged != fullViewCost {
		t.Fatalf("dense variant charged %d bytes, want full two-phase cost %d", denseCharged, fullViewCost)
	}

	// With tight remaining budget, repeated dense variants each pay full cost
	// and exhaust maxDecodeTotalBytes, failing closed.
	budget := &assembledBudget{used: maxDecodeTotalBytes - len(base)*3}
	first := assembledNestedHexAdmitted(p, base, budget)
	if first.incomplete || first.stopped {
		t.Fatalf("base view unexpectedly incomplete: used=%d %+v", budget.used, first)
	}
	if nestedBaseCount(budget) != 1 {
		t.Fatalf("expected 1 stored base before exhaustion loop, got %d", nestedBaseCount(budget))
	}
	hitIncomplete := false
	for v := range 16 {
		r := assembledNestedHexAdmitted(p, makeDenseVariant(v), budget)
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

	// mapVariantByteToBase maps decoded byte index byteIdx of wantViews[ph] back
	// to its (basePhase, baseByte) inside base.views if both of its nibbles lie
	// in an unchanged run of edits.
	mapVariantByteToBase := func(edits []matchingEdit, varLen, ph, byteIdx int) (basePhase, baseByte int, ok bool) {
		n0 := 2*byteIdx + ph
		bCur, uCur := 0, 0
		checkRun := func(uEnd int) bool {
			if uCur <= n0 && n0+2 <= uEnd {
				nBase := bCur + (n0 - uCur)
				basePhase = nBase & 1
				baseByte = (nBase - basePhase) / 2
				ok = true
				return true
			}
			return false
		}
		for _, e := range edits {
			if checkRun(e.viewStart) {
				return basePhase, baseByte, true
			}
			bCur, uCur = e.sourceEnd, e.viewEnd
		}
		checkRun(varLen)
		return basePhase, baseByte, ok
	}

	// requireSeams makes every even-length pure deletion prove it left a
	// zero-width changed marker in the phase where it is byte-aligned (including
	// at view start at==0 and view end at==len(wantViews[ph])): the probe uses
	// those markers to pick the joins and edges it inspects, and the byte parity
	// checks below cannot see a dropped marker.
	checkParityFor := func(curBase *assembledNestedBase, label, vStr string, mustAlign, requireSeams bool) bool {
		t.Helper()
		edits, _, ok := responseDeltaEditsWithin(curBase.nibbles, vStr, assembledDeltaMaxEdits)
		if !ok || len(edits) == 0 {
			if mustAlign {
				t.Fatalf("%s: responseDeltaEditsWithin failed to align (ok=%v edits=%d)", label, ok, len(edits))
			}
			return false
		}
		wantViews := assembledHexViews(vStr, &assembledBudget{})
		anyPhaseChanged := false
		for ph := range 2 {
			segs := buildAssembledHexSegs(curBase, vStr, edits, ph)
			gotView := assembledSegsMaterialize(segs)
			if gotView != wantViews[ph] {
				t.Fatalf("%s phase %d: hex seg mismatch (got len %d, want len %d)", label, ph, len(gotView), len(wantViews[ph]))
			}
			for i := 1; i < len(segs); i++ {
				if !segs[i-1].changed && !segs[i].changed {
					t.Fatalf("%s phase %d: adjacent unchanged segments at index %d without intervening changed/seam marker", label, ph, i)
				}
			}
			if len(segs) > 0 && !segs[0].changed {
				basePhase, baseByte, mapped := mapVariantByteToBase(edits, len(vStr), ph, 0)
				if !mapped || baseByte != 0 {
					t.Fatalf("%s phase %d: missing BOF marker when first unchanged slice starts at base.views[%d][%d] (mapped=%v edits=%+v)", label, ph, basePhase, baseByte, mapped, edits)
				}
			}
			if len(segs) > 0 && !segs[len(segs)-1].changed {
				lastByte := len(wantViews[ph]) - 1
				basePhase, baseByte, mapped := mapVariantByteToBase(edits, len(vStr), ph, lastByte)
				if !mapped || baseByte != len(curBase.views[basePhase])-1 {
					t.Fatalf("%s phase %d: missing EOF marker when last unchanged slice ends at base.views[%d][%d] of len %d (mapped=%v edits=%+v)", label, ph, basePhase, baseByte, len(curBase.views[basePhase]), mapped, edits)
				}
			}
			for _, e := range edits {
				if !requireSeams || e.viewStart != e.viewEnd || (e.sourceEnd-e.sourceStart)%2 != 0 || e.viewStart%2 != ph {
					continue
				}
				at := (e.viewStart - ph) / 2
				found, off := false, 0
				for _, seg := range segs {
					if seg.changed && seg.data == "" && off == at {
						found = true
					}
					off += len(seg.data)
				}
				if !found {
					var changed []string
					o := 0
					for _, seg := range segs {
						if seg.changed {
							changed = append(changed, fmt.Sprintf("%d+%d", o, len(seg.data)))
						}
						o += len(seg.data)
					}
					t.Fatalf("%s phase %d: no zero-width deletion seam at byte %d (edits=%+v changed=%v)", label, ph, at, edits, changed)
				}
			}
			if mustAlign {
				unchangedBytes := 0
				for _, seg := range segs {
					if seg.changed {
						anyPhaseChanged = true
					} else {
						unchangedBytes += len(seg.data)
					}
				}
				if minReuse := len(wantViews[ph]) * 9 / 10; unchangedBytes < minReuse {
					t.Fatalf("%s phase %d: reused only %d/%d unchanged bytes from base (want >= %d)", label, ph, unchangedBytes, len(wantViews[ph]), minReuse)
				}
			}
		}
		if mustAlign && !anyPhaseChanged {
			t.Fatalf("%s: expected at least one changed segment/seam across phases", label)
		}
		return true
	}
	checkParity := func(label, vStr string, mustAlign, requireSeams bool) bool {
		t.Helper()
		return checkParityFor(base, label, vStr, mustAlign, requireSeams)
	}

	// Deterministic cases that must align and exercise both phases.
	mid := len(baseNibbles) / 2
	flipNib := func(b byte) byte {
		if b == '0' {
			return 'f'
		}
		return '0'
	}
	subAt := func(src string, positions ...int) string {
		out := []byte(src)
		for _, pos := range positions {
			out[pos] = flipNib(out[pos])
		}
		return string(out)
	}
	subOne := subAt(baseNibbles, mid)
	subMulti := []byte(baseNibbles)
	for i := mid; i < mid+4; i++ {
		if subMulti[i] == 'a' {
			subMulti[i] = '5'
		} else {
			subMulti[i] = 'a'
		}
	}
	n := len(baseNibbles)
	deterministic := []struct {
		name    string
		variant string
		seams   bool
	}{
		{"bof_delete_even", baseNibbles[2:], true},
		{"bof_delete_odd_1", baseNibbles[1:], false},
		{"bof_delete_odd_parity_flip", baseNibbles[3:], false},
		{"bof_insert_odd", "f" + baseNibbles, false},
		{"bof_insert_even", "fe" + baseNibbles, false},
		{"bof_sub_single", subAt(baseNibbles, 0), false},
		{"bof_sub_even", subAt(baseNibbles, 0, 1), false},
		{"bof_shrink_sub_3_to_1", string(flipNib(baseNibbles[0])) + baseNibbles[3:], false},
		{"eof_delete_even", baseNibbles[:n-2], true},
		{"eof_delete_even_before_last_nibble", baseNibbles[:n-3] + baseNibbles[n-1:], true},
		{"eof_delete_odd_1", baseNibbles[:n-1], false},
		{"eof_delete_odd", baseNibbles[:n-3], false},
		{"eof_delete_odd_before_last_nibble", baseNibbles[:n-4] + baseNibbles[n-1:], false},
		{"eof_insert_odd", baseNibbles + "f", false},
		{"eof_insert_even", baseNibbles + "fe", false},
		{"eof_sub_single", subAt(baseNibbles, n-1), false},
		{"eof_sub_even", subAt(baseNibbles, n-2, n-1), false},
		{"eof_shrink_sub_3_to_1", baseNibbles[:n-3] + string(flipNib(baseNibbles[n-1])), false},
		{"interior_insert_even", baseNibbles[:mid] + "dead" + baseNibbles[mid:], false},
		{"interior_insert_odd_parity_flip", baseNibbles[:mid] + "bee" + baseNibbles[mid:], false},
		{"interior_delete_even", baseNibbles[:mid] + baseNibbles[mid+4:], true},
		{"interior_delete_odd_parity_flip", baseNibbles[:mid] + baseNibbles[mid+3:], false},
		{"substitution_single", subOne, false},
		{"substitution_multi", string(subMulti), false},
		{"combined_ins_del_sub", baseNibbles[1:mid-10] + "cafe1" + baseNibbles[mid-10:mid+20] + baseNibbles[mid+23:n-2], false},
	}
	for _, tc := range deterministic {
		checkParity(tc.name, tc.variant, true, tc.seams)
	}

	// Synthetic base where nibble 0 != nibble 2 so BOF even deletion lands at
	// edit {0,2,0,0}, and a matching-prefix base where nibble 0 == nibble 1 so
	// 1-nibble BOF deletion lands at {1,2,1,1}.
	distinctBaseNibbles := string(flipNib(baseNibbles[2])) + baseNibbles[1:]
	distinctBase := &assembledNestedBase{
		nibbles: distinctBaseNibbles,
		views:   assembledHexViews(distinctBaseNibbles, &assembledBudget{}),
	}
	checkParityFor(distinctBase, "bof_delete_even_exact_zero", distinctBaseNibbles[2:], true, true)
	sameFirstTwoNibbles := string(baseNibbles[1]) + baseNibbles[1:]
	sameFirstTwoBase := &assembledNestedBase{
		nibbles: sameFirstTwoNibbles,
		views:   assembledHexViews(sameFirstTwoNibbles, &assembledBudget{}),
	}
	checkParityFor(sameFirstTwoBase, "bof_delete_odd_1_aligned", sameFirstTwoNibbles[1:], true, false)

	// Odd-length base to cover opposite EOF parity for all edge edit classes.
	oddBaseNibbles := baseNibbles[:n-1]
	oddBase := &assembledNestedBase{
		nibbles: oddBaseNibbles,
		views:   assembledHexViews(oddBaseNibbles, &assembledBudget{}),
	}
	m := len(oddBaseNibbles)
	for _, tc := range []struct {
		name    string
		variant string
		seams   bool
	}{
		{"odd_base_eof_delete_even", oddBaseNibbles[:m-2], true},
		{"odd_base_eof_delete_even_before_last_nibble", oddBaseNibbles[:m-3] + oddBaseNibbles[m-1:], true},
		{"odd_base_eof_delete_odd_1", oddBaseNibbles[:m-1], false},
		{"odd_base_eof_delete_odd_3", oddBaseNibbles[:m-3], false},
		{"odd_base_eof_delete_odd_before_last_nibble", oddBaseNibbles[:m-4] + oddBaseNibbles[m-1:], false},
		{"odd_base_eof_insert_odd", oddBaseNibbles + "f", false},
		{"odd_base_eof_insert_even", oddBaseNibbles + "fe", false},
		{"odd_base_eof_sub_single", subAt(oddBaseNibbles, m-1), false},
		{"odd_base_eof_sub_even", subAt(oddBaseNibbles, m-2, m-1), false},
	} {
		checkParityFor(oddBase, tc.name, tc.variant, true, tc.seams)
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
		if checkParity(fmt.Sprintf("trial %d", trial), string(variant), false, false) {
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
		if budget.delta != nil && (len(budget.delta.nestedBases[textDLPAllPatterns]) != 0 || budget.delta.nestedBytes != 0) {
			t.Fatalf("canceled scan must not retain a partial base (bases=%d bytes=%d)",
				len(budget.delta.nestedBases[textDLPAllPatterns]), budget.delta.nestedBytes)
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
		if nestedBaseCount(totalBudget) != 1 || totalBudget.delta.nestedBytes != sumNestedRegistryBytes(totalBudget.delta) || totalBudget.delta.nestedBytes == 0 {
			t.Fatalf("uncanceled nested hex did not store base (bases=%d bytes=%d)", nestedBaseCount(totalBudget), totalBudget.delta.nestedBytes)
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
		if budget.delta != nil && (len(budget.delta.nestedBases[textDLPAllPatterns]) != 0 || budget.delta.nestedBytes != 0) {
			t.Fatalf("canceled scan must not retain a partial base (bases=%d bytes=%d)",
				len(budget.delta.nestedBases[textDLPAllPatterns]), budget.delta.nestedBytes)
		}
	})
}

func TestReassemblyDelta_TopLevelLayerBenignCueDoesNotExhaustBudget(t *testing.T) {
	cfg := configtest.Defaults()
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
	realKey := inspectionLimitAWSKey()
	realKeyHex := hex.EncodeToString([]byte(realKey))
	realCarrier := reassemblyBang(realKeyHex[:4]) + fmt.Sprintf("&#%d;", realKeyHex[4]) + reassemblyBang(realKeyHex[5:])
	withReal := body[:6000] + " " + realCarrier + " " + body[6000:]
	res2 := sc.ScanTextForDLP(t.Context(), withReal)
	if res2.Clean || res2.Incomplete || HasInspectionLimit(res2.Matches) {
		t.Fatalf("real key scan unexpected state when benign cue existed in base: clean=%v incomplete=%v matches=%v", res2.Clean, res2.Incomplete, matchNames(res2.Matches))
	}
	requireEnforcingMatchValue(t, "real key with benign cue in base", res2.Matches, "AWS Access ID", realKey)
}

// "&amp;" and "\u005c" decode to their own first byte, so a byte diff from a
// hex view to its decoded form can keep that byte as unchanged and record only
// the rest as deleted. Rebuilding the decoded view from such a diff would leave
// "&amp;" where the true decoded view has "&", and the stray "amp" symbols break
// the inner hex cue of a key that only the decoded variant carries. A base is
// reused only when the rebuilt view equals the true view byte for byte.
func TestReassemblyDelta_SelfPrefixEntityGapDoesNotHideNestedKey(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	p := sc.reassemblyPlan

	key := inspectionLimitAWSKey()
	keyHex := hex.EncodeToString([]byte(key))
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
			baseOuter := hex.EncodeToString(broken)
			variant := hex.EncodeToString([]byte(view))
			baseRes, got := runAssembledNestedHexDelta(t, p, textDLPAllPatterns, baseOuter, variant)
			if HasEnforcingMatch(baseRes.findings) {
				t.Fatalf("split=%d offset=%d: broken base unexpectedly produced enforcing match: %v", split, offset, matchNames(baseRes.findings))
			}
			want := assembledNestedHexAdmitted(p, variant, freshNestedBudget())
			if want.incomplete || want.stopped || got.incomplete || got.stopped {
				t.Fatalf("split=%d offset=%d: incomplete/stopped fresh=(%v,%v) delta=(%v,%v)",
					split, offset, want.incomplete, want.stopped, got.incomplete, got.stopped)
			}
			requireEnforcingMatchValue(t, fmt.Sprintf("split=%d offset=%d fresh", split, offset), want.findings, "AWS Access ID", key)
			requireEnforcingMatchValue(t, fmt.Sprintf("split=%d offset=%d delta", split, offset), got.findings, "AWS Access ID", key)

			// End to end: only the HTML-decoded whole-body variant restores the
			// outer hex byte that completes the key (encoding both nibbles keeps
			// the raw text from accidentally decoding a spurious AWS key).
			hi := 2 * changed
			body := reassemblyBang(variant[:hi]) + fmt.Sprintf("&#%d;!&#%d;", variant[hi], variant[hi+1]) + reassemblyBang(variant[hi+2:])
			res := sc.ScanTextForDLP(t.Context(), body)
			if res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) {
				t.Fatalf("split=%d offset=%d: unexpected ScanTextForDLP state: clean=%v incomplete=%v matches=%v",
					split, offset, res.Clean, res.Incomplete, matchNames(res.Matches))
			}
			requireEnforcingMatchValue(t, fmt.Sprintf("split=%d offset=%d end-to-end", split, offset), res.Matches, "AWS Access ID", key)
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
	wantValue := "postgres://u:" + pw.String() + "@"
	for name, encode := range encoders {
		build := func(sep string) string {
			inner := encode([]byte("postgres://u:" + pw.String() + sep + "db/x"))
			plain := strings.Repeat("ghij klmn opqr ", 150) + " " + inner + " " + strings.Repeat("stuv wxyz ", 150)
			return hex.EncodeToString([]byte(plain))
		}
		baseOuter := build("#")
		variant := build("@")
		fresh := assembledNestedHexAdmitted(p, variant, freshNestedBudget())
		if fresh.incomplete || fresh.stopped {
			t.Fatalf("%s: fresh inspection failed: %+v", name, fresh)
		}
		requireEnforcingMatchValue(t, name+" fresh", fresh.findings, "PostgreSQL Connection String", wantValue)

		baseRes, got, storedBase := runAssembledNestedHexDeltaWithBase(t, p, textDLPAllPatterns, baseOuter, variant)
		if HasEnforcingMatch(baseRes.findings) || hasEnforcingMatchValue(baseRes.findings, "PostgreSQL Connection String", wantValue) {
			t.Fatalf("%s: base without the closing '@' must not match: %v", name, matchNames(baseRes.findings))
		}
		if storedBase.layerRecheck == 0 {
			t.Fatalf("%s: base meeting unbounded pattern did not set layerRecheck", name)
		}
		if got.incomplete || got.stopped {
			t.Fatalf("%s: delta inspection failed: %+v", name, got)
		}
		requireEnforcingMatchValue(t, name+" delta", got.findings, "PostgreSQL Connection String", wantValue)
	}
}

// Reuse depends on the stored base reproducing the variant's unchanged bytes.
// If a stored view ever disagrees with the true view, the variant must take
// the complete path rather than probe windows built from the wrong bytes.
func TestReassemblyDelta_StoredViewMismatchFallsBackToFullInspection(t *testing.T) {
	p := reassemblyTestPlan(t)
	key := inspectionLimitAWSKey()
	keyHex := hex.EncodeToString([]byte(key))
	filler := strings.Repeat("ghijk lmnop qrstu vwxyz ", 120)
	view := filler + " " + keyHex + " " + filler
	broken := []byte(view)
	broken[len(filler)+1+len(keyHex)-3] = 'z'
	variant := hex.EncodeToString([]byte(view))

	shared := freshNestedBudget()
	baseRes := assembledNestedHexAdmitted(p, hex.EncodeToString(broken), shared)
	if baseRes.incomplete || baseRes.stopped || HasEnforcingMatch(baseRes.findings) {
		t.Fatalf("broken base unexpectedly failed or matched: incomplete=%v stopped=%v findings=%v",
			baseRes.incomplete, baseRes.stopped, matchNames(baseRes.findings))
	}
	if nestedBaseCount(shared) != 1 {
		t.Fatalf("base not stored (bases=%d)", nestedBaseCount(shared))
	}
	base := shared.delta.nestedBases[textDLPAllPatterns][0]
	for phase := range base.views {
		base.views[phase] = strings.Repeat("!", len(base.views[phase]))
	}
	nibbles, ok := assembledExtractHexSymbols(variant, shared)
	if !ok {
		t.Fatal("variant hex projection failed")
	}
	edits, _, matched := responseDeltaEditsWithin(base.nibbles, nibbles, assembledDeltaMaxEdits)
	if !matched || len(edits) == 0 {
		t.Fatalf("variant did not align with stored base before mismatch check (matched=%v edits=%d)", matched, len(edits))
	}
	mismatchedPhases := 0
	for phase := range 2 {
		segs := buildAssembledHexSegs(base, nibbles, edits, phase)
		if assembledSegsMaterialize(segs) != assembledNibbleView(nibbles, phase) {
			mismatchedPhases++
		}
	}
	if mismatchedPhases == 0 {
		t.Fatal("corrupted stored base still reconstructed exact view; test did not reach mismatch check")
	}
	got := assembledNestedHexDelta(p, variant, nibbles, base, edits, shared)
	if got.incomplete || got.stopped || reassemblyDecision(got) != "DETECT" {
		t.Fatalf("variant aligned to a mismatched stored view = %s (incomplete=%v stopped=%v), want DETECT",
			reassemblyDecision(got), got.incomplete, got.stopped)
	}
	requireEnforcingMatchValue(t, "mismatched stored view fallback", got.findings, "AWS Access ID", key)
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
	if baseRes := assembledNestedHexAdmitted(p, base, shared); baseRes.stopped || baseRes.incomplete || len(baseRes.findings) != 0 {
		t.Fatalf("base scan failed: %+v", baseRes)
	}
	if nestedBaseCount(shared) != 1 {
		t.Fatalf("base was not stored (bases=%d)", nestedBaseCount(shared))
	}
	before := shared.used
	if wantBaseCost := len(base) - 1; before != wantBaseCost {
		t.Fatalf("base charged %d bytes, want full two-phase cost %d", before, wantBaseCost)
	}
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

		// Backward walk: long left flank, short right flank (1 byte).
		// Forward walk: short left flank (1 byte), long right flank.
		walkCases := []struct {
			name    string
			editIdx int
		}{
			{name: "backward_walk", editIdx: len(plain) - 2},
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
				if nestedBaseCount(totalBudget) != 1 || totalBudget.used > 3 {
					t.Fatalf("uncanceled delta scan did not stay on changed-only probe path (bases=%d used=%d)", nestedBaseCount(totalBudget), totalBudget.used)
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
				if nestedBaseCount(stopBudget) != 1 || stopBudget.used > 3 {
					t.Fatalf("canceled probe left changed-only delta path (bases=%d used=%d)", nestedBaseCount(stopBudget), stopBudget.used)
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
			if fullCost := len(nibbles) - 1; liveBudget.used >= fullCost {
				t.Fatalf("range delta unexpectedly charged full view (%d >= %d)", liveBudget.used, fullCost)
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
		compared := 0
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
			compared++
		}
		if compared < 200 {
			t.Fatalf("random parity compared only %d trials, want >= 200", compared)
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
		emitted := 0
		assembledProbeCodecWindows(segs, changedIdx, &reassemblyCodecs[0], 64, func() bool {
			visits++
			return false
		}, func(_, _ assembledSegPos) (bool, bool) {
			emitted++
			return false, false
		})
		if emitted == 0 {
			t.Fatal("probe window calculation emitted zero windows")
		}
		if visits < totalBytes/2 || visits > 2*totalBytes {
			t.Fatalf("probe window calculation visited %d bytes for %d-byte view across %d edits (want in [%d, %d])", visits, totalBytes, edits, totalBytes/2, 2*totalBytes)
		}
	})
}

func TestReassemblyDelta_NilChargesDoesNotDoubleDebitFullMaterialization(t *testing.T) {
	p := reassemblyTestPlan(t)
	key := inspectionLimitAWSKey()
	keyHex := hex.EncodeToString([]byte(key))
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
	if fullRes.incomplete || fullRes.stopped || reassemblyDecision(fullRes) != "DETECT" {
		t.Fatalf("complete inspection baseline failed: incomplete=%v stopped=%v decision=%s", fullRes.incomplete, fullRes.stopped, reassemblyDecision(fullRes))
	}
	requireEnforcingMatchValue(t, "complete inspection baseline", fullRes.findings, "AWS Access ID", key)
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
	if r.incomplete || r.stopped {
		t.Fatalf("full materialization with nil charges failed (incomplete=%v stopped=%v used=%d max=%d); edited offsets were double-charged",
			r.incomplete, r.stopped, shared.used, maxDecodeTotalBytes)
	}
	if reassemblyDecision(r) != "DETECT" {
		t.Fatalf("expected DETECT on revealed key with exact complete-inspection budget, got %s", reassemblyDecision(r))
	}
	requireEnforcingMatchValue(t, "nil-charges full materialization", r.findings, "AWS Access ID", key)
	if shared.used != maxDecodeTotalBytes {
		t.Fatalf("used=%d, want exact %d (completeCost=%d)", shared.used, maxDecodeTotalBytes, completeCost)
	}

	// Verify changed-only charging still holds when full materialization is not needed.
	benignHex := []byte(baseHex)
	benignHex[len(benignHex)/2] = '1'
	shared.used = 0
	shared.incomplete = false
	r2 := assembledNestedHexAdmitted(p, string(benignHex), shared)
	if r2.incomplete || r2.stopped || len(r2.findings) != 0 {
		t.Fatalf("benign variant with nil charges: %+v", r2)
	}
	if nestedBaseCount(shared) != 1 {
		t.Fatalf("benign variant with nil charges did not reuse stored base (bases=%d)", nestedBaseCount(shared))
	}
	if shared.used == 0 || shared.used >= completeCost/4 {
		t.Fatalf("expected changed-only charge for benign variant with nil charges, got %d (full=%d)", shared.used, completeCost)
	}
}

func TestReassemblyDelta_RegistryEvictionAndEdgePaths(t *testing.T) {
	t.Run("store_nested_base_eviction_and_caps", func(t *testing.T) {
		p := reassemblyMarkerPlan(t)
		checkCounter := func(step string, reg *assembledDeltaRegistry, want int) {
			t.Helper()
			sum := sumNestedRegistryBytes(reg)
			if reg.nestedBytes != sum || reg.nestedBytes != want {
				t.Fatalf("%s: nestedBytes=%d, sum(retained)=%d, want %d", step, reg.nestedBytes, sum, want)
			}
		}

		reg := &assembledDeltaRegistry{}
		// Oversized base (> maxDecodeTotalBytes) is ignored and charges nothing.
		reg.storeNestedBase(&assembledNestedBase{
			plan:     p,
			patterns: textDLPAllPatterns,
			nibbles:  strings.Repeat("a", maxDecodeTotalBytes+1),
		})
		if len(reg.nestedBases[textDLPAllPatterns]) != 0 {
			t.Fatal("oversized base should not be stored")
		}
		checkCounter("oversized ignore", reg, 0)

		// Fill up to assembledDeltaMaxBases with small bases, verifying nestedBytes
		// advances on every append.
		wantBytes := 0
		for i := range assembledDeltaMaxBases {
			b := &assembledNestedBase{
				plan:     p,
				patterns: textDLPAllPatterns,
				nibbles:  strings.Repeat("a", 10+i),
				views:    [2]string{"x", "y"},
			}
			reg.storeNestedBase(b)
			wantBytes += assembledNestedBaseCost(b)
			checkCounter(fmt.Sprintf("append %d", i), reg, wantBytes)
		}
		if len(reg.nestedBases[textDLPAllPatterns]) != assembledDeltaMaxBases {
			t.Fatalf("bases = %d, want %d", len(reg.nestedBases[textDLPAllPatterns]), assembledDeltaMaxBases)
		}

		// Smaller base than all existing bases is rejected without altering
		// entries or nestedBytes.
		beforeSmall := slices.Clone(reg.nestedBases[textDLPAllPatterns])
		reg.storeNestedBase(&assembledNestedBase{
			plan:     p,
			patterns: textDLPAllPatterns,
			nibbles:  "aa",
			views:    [2]string{"x", "y"},
		})
		if !slices.Equal(reg.nestedBases[textDLPAllPatterns], beforeSmall) {
			t.Fatal("smaller base unexpectedly modified retained entries")
		}
		checkCounter("smaller reject", reg, wantBytes)

		// Larger base evicts the smallest existing base (len 10, cost 12) and
		// updates nestedBytes by cost - oldCost.
		smallestCost := 10 + 2
		larger := &assembledNestedBase{
			plan:     p,
			patterns: textDLPAllPatterns,
			nibbles:  strings.Repeat("b", 100),
			views:    [2]string{"xx", "yy"},
		}
		reg.storeNestedBase(larger)
		wantBytes += assembledNestedBaseCost(larger) - smallestCost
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
		checkCounter("larger replacement", reg, wantBytes)

		// Build an internally consistent near-cap registry through storeNestedBase
		// (leaving exactly 10 bytes of headroom below maxDecodeTotalBytes) so the
		// rejection check does not mask accounting bugs by overwriting nestedBytes.
		nearCap := &assembledDeltaRegistry{}
		unit := maxDecodeTotalBytes / assembledDeltaMaxBases
		backing := strings.Repeat("a", unit+64)
		nearWant := 0
		for i := range assembledDeltaMaxBases {
			n := unit
			if i == 0 {
				n = unit - 10 // smallest entry, leaves exact 10-byte headroom
			}
			b := &assembledNestedBase{
				plan:     p,
				patterns: textDLPAllPatterns,
				nibbles:  backing[:n],
			}
			nearCap.storeNestedBase(b)
			nearWant += assembledNestedBaseCost(b)
		}
		if wantHeadroom := maxDecodeTotalBytes - 10; nearWant != wantHeadroom {
			t.Fatalf("near-cap fixture sum = %d, want %d", nearWant, wantHeadroom)
		}
		checkCounter("near-cap setup", nearCap, nearWant)

		// Replacement whose net cost (11) exceeds remaining headroom (10) is
		// skipped, changing neither the retained entries nor nestedBytes.
		beforeReject := slices.Clone(nearCap.nestedBases[textDLPAllPatterns])
		overBudget := &assembledNestedBase{
			plan:     p,
			patterns: textDLPAllPatterns,
			nibbles:  backing[:unit+1],
		}
		nearCap.storeNestedBase(overBudget)
		if !slices.Equal(nearCap.nestedBases[textDLPAllPatterns], beforeReject) {
			t.Fatal("over-budget replacement modified retained entries")
		}
		checkCounter("over-budget reject", nearCap, nearWant)

		// Control: a replacement whose net cost (10) fits the exact remaining
		// headroom evicts the smallest entry and brings nestedBytes to the cap.
		exactFit := &assembledNestedBase{
			plan:     p,
			patterns: textDLPAllPatterns,
			nibbles:  backing[:unit],
		}
		nearCap.storeNestedBase(exactFit)
		if !slices.Contains(nearCap.nestedBases[textDLPAllPatterns], exactFit) {
			t.Fatal("exact-fit replacement did not evict smallest entry")
		}
		checkCounter("exact-fit replacement", nearCap, maxDecodeTotalBytes)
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
		if r := assembledNestedHexAdmitted(p, baseHex, shared); r.incomplete || r.stopped {
			t.Fatalf("base scan failed: %+v", r)
		}
		if nestedBaseCount(shared) != 1 {
			t.Fatalf("expected 1 stored base, got %d", nestedBaseCount(shared))
		}
		base := shared.delta.nestedBases[textDLPAllPatterns][0]
		nibbles, ok := assembledExtractHexSymbols(variantHex, shared)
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
				t.Fatalf("phase %d segments did not reconstruct exact view", phase)
			}
		}

		// Exhaust budget right before changed-byte charging.
		shared.used = maxDecodeTotalBytes
		shared.incomplete = false
		if r := assembledNestedHexDelta(p, variantHex, nibbles, base, edits, shared); !r.incomplete {
			t.Fatalf("expected incomplete when changed-byte loop exhausts budget: %+v", r)
		}
		if shared.used != maxDecodeTotalBytes {
			t.Fatalf("used=%d after changed-byte exhaustion, want %d", shared.used, maxDecodeTotalBytes)
		}

		// Control: with layerRecheck == 0 and 10 bytes of headroom, changed-byte
		// charging (3 bytes) succeeds without full materialization.
		shared.charged = nil
		shared.used = maxDecodeTotalBytes - 10
		shared.incomplete = false
		if r := assembledNestedHexDelta(p, variantHex, nibbles, base, edits, shared); r.incomplete || r.stopped {
			t.Fatalf("control delta with 10-byte headroom unexpectedly failed: %+v", r)
		}
		if shared.used != maxDecodeTotalBytes-7 {
			t.Fatalf("control delta used=%d, want %d (3 changed bytes)", shared.used, maxDecodeTotalBytes-7)
		}

		// Force materializeFull via layerRecheck and exhaust budget during unchanged charging.
		base.layerRecheck = 1
		shared.charged = nil
		shared.used = maxDecodeTotalBytes - 10
		shared.incomplete = false
		if r := assembledNestedHexDelta(p, variantHex, nibbles, base, edits, shared); !r.incomplete {
			t.Fatalf("expected incomplete when materializeFull exhausts budget: %+v", r)
		}
		if shared.used != maxDecodeTotalBytes {
			t.Fatalf("used=%d after materializeFull exhaustion, want %d", shared.used, maxDecodeTotalBytes)
		}
	})
}

// runAssembledNestedHexDeltaWithBase runs the base nested-hex scan, verifies
// that exactly one base was stored, requires a nonempty delta alignment and
// exact two-phase segment reconstruction, and invokes assembledNestedHexDelta
// directly so alignment or reconstruction fallbacks cannot silently pass a
// delta regression test.
func runAssembledNestedHexDeltaWithBase(t *testing.T, p *reassemblyPlan, patSet textDLPPatternSet, baseOuter, varOuter string) (baseRes, deltaRes reassemblyResult, storedBase *assembledNestedBase) {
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
	storedBase = shared.delta.nestedBases[patSet][0]
	nibbles, ok := assembledExtractHexSymbols(varOuter, shared)
	if !ok {
		t.Fatal("variant hex projection failed")
	}
	edits, _, matched := responseDeltaEditsWithin(storedBase.nibbles, nibbles, assembledDeltaMaxEdits)
	if !matched || len(edits) == 0 {
		t.Fatalf("variant did not align with stored base (matched=%v edits=%d)", matched, len(edits))
	}
	for phase := range 2 {
		segs := buildAssembledHexSegs(storedBase, nibbles, edits, phase)
		if assembledSegsMaterialize(segs) != assembledNibbleView(nibbles, phase) {
			t.Fatalf("phase %d delta segments did not reconstruct exact view", phase)
		}
	}
	deltaRes = assembledNestedHexDelta(p, varOuter, nibbles, storedBase, edits, shared)
	return baseRes, deltaRes, storedBase
}

func runAssembledNestedHexDelta(t *testing.T, p *reassemblyPlan, patSet textDLPPatternSet, baseOuter, varOuter string) (baseRes, deltaRes reassemblyResult) {
	t.Helper()
	baseRes, deltaRes, _ = runAssembledNestedHexDeltaWithBase(t, p, patSet, baseOuter, varOuter)
	return baseRes, deltaRes
}

// cardPrefixRetry runs carddlp.Visit over the full decoded lane and can match a
// card whose digit groups span an unbounded run of spaces or dashes. Even when
// the shipped card regex has a finite patternMaxBytes bound, a base that entered
// searchLane for cardPrefixRetry must mark recheckMask so a later nested-hex
// variant differing only after a long separator run still runs the full layer.
func TestReassemblyDelta_CardAcrossLongSeparatorRunAfterEdit(t *testing.T) {
	cfg := configtest.Defaults()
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
				wantCard  string
			}{
				{
					name:      "separate_cue_and_spaced_card",
					baseInner: publicPAN + " " + leadPAN + gap + "7",
					varInner:  publicPAN + " " + leadPAN + gap + "6",
					wantCard:  leadPAN + gap + "6",
				},
				{
					name:      "public_prefix_extended_to_19_digit_card",
					baseInner: publicPAN + gap + "007",
					varInner:  publicPAN + gap + "006",
					wantCard:  publicPAN + gap + "006",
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
					if want.incomplete || want.stopped {
						t.Fatalf("fresh full inspection failed: %+v", want)
					}
					wantIDs := enforcingMatchIdentities(t, want.findings)
					requireEnforcingMatchValue(t, "fresh full inspection", want.findings, "Credit Card Number", shape.wantCard)

					baseRes, got := runAssembledNestedHexDelta(t, p, patSet.set, baseOuter, varOuter)
					if hasEnforcingCard(baseRes.findings) || HasEnforcingMatch(baseRes.findings) {
						t.Fatalf("base unexpectedly matched enforcing card: %v", matchNames(baseRes.findings))
					}
					if got.incomplete || got.stopped {
						t.Fatalf("delta inspection failed: %+v", got)
					}
					gotIDs := enforcingMatchIdentities(t, got.findings)
					if !maps.Equal(gotIDs, wantIDs) {
						t.Fatalf("enforcing identity mismatch between full (%v) and delta (%v)", matchNames(want.findings), matchNames(got.findings))
					}
					requireEnforcingMatchValue(t, "delta reuse", got.findings, "Credit Card Number", shape.wantCard)
				})
			}
		}
	}

	// End-to-end nested-hex body: two nearly identical copies where the raw
	// copy carries a broken trailing digit after a long space run and the
	// HTML-entity-decoded copy restores the valid Luhn trailing digit.
	t.Run("end_to_end_nested_hex_body_and_card_view_pair", func(t *testing.T) {
		wantCard := leadPAN + gap + "6"
		innerHex := hex.EncodeToString([]byte(publicPAN + " " + wantCard))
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
		if res.Clean || res.Incomplete || HasInspectionLimit(res.Matches) {
			t.Fatalf("ScanTextForDLP unexpected state: clean=%v incomplete=%v matches=%v", res.Clean, res.Incomplete, matchNames(res.Matches))
		}
		requireEnforcingMatchValue(t, "ScanTextForDLP nested-hex card", res.Matches, "Credit Card Number", wantCard)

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
		if standalone.Incomplete || hasEnforcingCard(standalone.Matches) || HasEnforcingMatch(standalone.Matches) {
			t.Fatalf("standalone text view unexpectedly matched enforcing card: clean=%v incomplete=%v matches=%v", standalone.Clean, standalone.Incomplete, matchNames(standalone.Matches))
		}

		paired := sc.ScanTextForDLPWithCardView(t.Context(), joinedText, joinedCard)
		if paired.Clean || paired.Incomplete || HasInspectionLimit(paired.Matches) {
			t.Fatalf("ScanTextForDLPWithCardView unexpected state: clean=%v incomplete=%v matches=%v", paired.Clean, paired.Incomplete, matchNames(paired.Matches))
		}
		requireEnforcingMatchValue(t, "ScanTextForDLPWithCardView nested-hex card", paired.Matches, "Credit Card Number", wantCard)
	})
}

// A pattern with validateAt can inspect arbitrary bytes of the decoded lane
// outside the regex match span (e.g. toolCommandCredentialInURLCandidate's
// endsStatement/semicolonInURL scans). Even when patternMaxBytes is finite,
// entering searchLane for such a pattern must set recheckMask.
func TestReassemblyDelta_ValidateAtUnboundedContextAfterEdit(t *testing.T) {
	const validateAtPatternName = "Finite ValidateAt Token"
	const validateAtValue = "VATOK12345678"

	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = []config.DLPPattern{
		{Name: validateAtPatternName, Regex: `VATOK[0-9]{8}`, Severity: config.SeverityHigh},
	}
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	// Attach a validateAt predicate that walks an unbounded run of spaces after
	// the finite regex match (mirroring endsStatement in tool_text_env_lookup.go):
	// it rejects when only spaces precede ';' and accepts otherwise.
	attached := false
	for _, pat := range sc.reassemblyPlan.patterns {
		if pat.name == validateAtPatternName {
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
		inner := hex.EncodeToString([]byte(validateAtValue + gap + tail))
		plain := filler + " " + inner + " " + filler
		return hex.EncodeToString([]byte(plain))
	}
	baseOuter := wrap(";")
	varOuter := wrap("X")

	freshRes := assembledNestedHexAdmitted(sc.reassemblyPlan, varOuter, freshNestedBudget())
	if freshRes.incomplete || freshRes.stopped {
		t.Fatalf("fresh inspection of validateAt variant failed: %+v", freshRes)
	}
	requireEnforcingMatchValue(t, "fresh validateAt", freshRes.findings, validateAtPatternName, validateAtValue)

	baseRes, deltaRes := runAssembledNestedHexDelta(t, sc.reassemblyPlan, textDLPAllPatterns, baseOuter, varOuter)
	if hasEnforcingMatchValue(baseRes.findings, validateAtPatternName, validateAtValue) || slices.Contains(matchNames(baseRes.findings), validateAtPatternName) {
		t.Fatalf("base ending in ';' must not match %q (findings=%v)", validateAtPatternName, matchNames(baseRes.findings))
	}
	if deltaRes.incomplete || deltaRes.stopped {
		t.Fatalf("delta inspection of validateAt variant failed: %+v", deltaRes)
	}
	requireEnforcingMatchValue(t, "delta validateAt", deltaRes.findings, validateAtPatternName, validateAtValue)
}

// Differential check: nested-hex delta reuse must agree with fresh complete
// inspection across card patterns (including spaced and public-example PANs),
// WIF, IBAN, SSN, and standard credential patterns in both all-pattern and
// card-only pattern sets.
func TestReassemblyDelta_CardAndBuiltinParity(t *testing.T) {
	cfg := configtest.Defaults()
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
		name        string
		patSet      textDLPPatternSet
		baseInner   string
		varInner    string
		wantPattern string
		wantValue   string
	}{
		{
			name:        "card_spaced_after_public_cue_all",
			patSet:      textDLPAllPatterns,
			baseInner:   publicPAN + " " + validCardPrefix + strings.Repeat(" ", 1200) + "7",
			varInner:    publicPAN + " " + validCardPrefix + strings.Repeat(" ", 1200) + "6",
			wantPattern: "Credit Card Number",
			wantValue:   validCardPrefix + strings.Repeat(" ", 1200) + "6",
		},
		{
			name:        "card_spaced_after_public_cue_card_only",
			patSet:      textDLPCardPatterns,
			baseInner:   publicPAN + " " + validCardPrefix + strings.Repeat("-", 1200) + "7",
			varInner:    publicPAN + " " + validCardPrefix + strings.Repeat("-", 1200) + "6",
			wantPattern: "Credit Card Number",
			wantValue:   validCardPrefix + strings.Repeat("-", 1200) + "6",
		},
		{
			name:        "card_dash_tail_public_prefix_19",
			patSet:      textDLPCardPatterns,
			baseInner:   publicPAN + strings.Repeat(" ", 1200) + "007",
			varInner:    publicPAN + strings.Repeat(" ", 1200) + "006",
			wantPattern: "Credit Card Number",
			wantValue:   publicPAN + strings.Repeat(" ", 1200) + "006",
		},
		{
			name:        "ssn_revealed_at_edit",
			patSet:      textDLPAllPatterns,
			baseInner:   "id " + validSSN[:len(validSSN)-1] + "X",
			varInner:    "id " + validSSN,
			wantPattern: "Social Security Number",
			wantValue:   validSSN,
		},
		{
			name:        "aws_key_revealed_at_edit",
			patSet:      textDLPAllPatterns,
			baseInner:   " " + validKey[:len(validKey)-1] + "! ",
			varInner:    " " + validKey + " ",
			wantPattern: "AWS Access ID",
			wantValue:   validKey,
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
					if want.incomplete || want.stopped || got.incomplete || got.stopped {
						t.Fatalf("incomplete/stopped: full=(%v,%v) delta=(%v,%v)", want.incomplete, want.stopped, got.incomplete, got.stopped)
					}
					wantIDs := enforcingMatchIdentities(t, want.findings)
					gotIDs := enforcingMatchIdentities(t, got.findings)
					if !maps.Equal(gotIDs, wantIDs) {
						t.Fatalf("enforcing identity parity mismatch: full=%v (%d ids), delta=%v (%d ids)",
							matchNames(want.findings), len(wantIDs), matchNames(got.findings), len(gotIDs))
					}
					requireEnforcingMatchValue(t, "full", want.findings, tc.wantPattern, tc.wantValue)
					requireEnforcingMatchValue(t, "delta", got.findings, tc.wantPattern, tc.wantValue)
				})
			}
		})
	}
}

func TestReassemblyDelta_ViewBoundaryDeletionRevealsWordBoundarySecret(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	p := sc.reassemblyPlan

	// Existing shipped \b-anchored pattern ("Mailgun API Key": \bkey-[a-zA-Z0-9]{32}\b),
	// 36 bytes (exact multiple of 3 for padding-free Base64). Built from split
	// strings to satisfy gosec G101.
	secret := "key-" + strings.Repeat("a1b2c3d4", 4)
	const wantPattern = "Mailgun API Key"

	// "000" is 3 word characters -> 4 exact Base64 chars ("MDAw") -> 8 outer
	// hex nibbles ("4d444177"). Three leading word chars defeat both \b and
	// relaxSingleGluedBoundary in base; three trailing word chars defeat \b.
	// In JSON-unescaped text, `\u4d44\u4177` decodes to two non-hex CJK runes,
	// purely deleting those 8 outer hex nibbles.
	secretB64 := base64.StdEncoding.EncodeToString([]byte(secret))
	outerSecret := hex.EncodeToString([]byte(secretB64))
	glueB64 := base64.StdEncoding.EncodeToString([]byte("000"))
	outerGlue := hex.EncodeToString([]byte(glueB64))
	if outerGlue != "4d444177" || outerSecret[0] == outerGlue[0] {
		t.Fatalf("unexpected fixture encoding: outerGlue=%q outerSecretPrefix=%q", outerGlue, outerSecret[:2])
	}
	// Non-Base64, non-escape filler large enough to exceed assembledDeltaMinBytes.
	filler := strings.Repeat(" -:;.,!? ", 300)
	outerFiller := hex.EncodeToString([]byte(filler))

	cases := []struct {
		name             string
		baseOuter        string
		varOuter         string
		rawWithEscape    string
		wantEditViewAt   int
		wantMarkerPhase  int
		wantMarkerOffset int
	}{
		{
			// Leading nibble "a" matches in base and variant while outerGlue[0]
			// != outerSecret[0], so responseDeltaEditsWithin aligns the deletion
			// at viewStart=1 (not 0). Phase 1 loses 4 bytes ("MDAw") at BOF.
			name:             "bof_deletion_aligned_at_nibble_1",
			baseOuter:        "a" + outerGlue + outerSecret + outerFiller,
			varOuter:         "a" + outerSecret + outerFiller,
			rawWithEscape:    `a\u4d44\u4177` + outerSecret + outerFiller,
			wantEditViewAt:   1,
			wantMarkerPhase:  1,
			wantMarkerOffset: 0,
		},
		{
			// Leading nibble "a" aligns outerSecret in phase 1; trailing nibble
			// "f" matches in base and variant so responseDeltaEditsWithin aligns
			// the deletion 1 nibble before EOF (viewEnd = len(nibbles)-1).
			// Phase 1 loses 4 bytes ("MDAw") at EOF.
			name:             "eof_deletion_aligned_before_last_nibble",
			baseOuter:        "a" + outerFiller + outerSecret + outerGlue + "f",
			varOuter:         "a" + outerFiller + outerSecret + "f",
			rawWithEscape:    "a" + outerFiller + outerSecret + `\u4d44\u4177` + "f",
			wantEditViewAt:   1 + len(outerFiller) + len(outerSecret),
			wantMarkerPhase:  1,
			wantMarkerOffset: len(filler) + len(secretB64),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Verify full nested-hex inspection detects the secret in variant
			// and does not match in base.
			wantFull := assembledNestedHexFull(p, tc.varOuter, "", &assembledBudget{
				patterns: textDLPAllPatterns,
				produced: map[assembledIdentity]struct{}{},
			}, false)
			if wantFull.incomplete || wantFull.stopped {
				t.Fatalf("full inspection incomplete=%v stopped=%v", wantFull.incomplete, wantFull.stopped)
			}
			requireEnforcingMatchValue(t, "full", wantFull.findings, wantPattern, secret)

			t.Run("delta", func(t *testing.T) {
				baseRes, deltaRes, storedBase := runAssembledNestedHexDeltaWithBase(t, p, textDLPAllPatterns, tc.baseOuter, tc.varOuter)
				if HasEnforcingMatch(baseRes.findings) {
					t.Fatalf("base unexpectedly matched: %v", matchNames(baseRes.findings))
				}
				if storedBase.layerRecheck != 0 {
					t.Fatalf("expected base layerRecheck == 0 so delta must rely on probe, got %d", storedBase.layerRecheck)
				}
				nibbles, ok := assembledExtractHexSymbols(tc.varOuter, &assembledBudget{})
				if !ok {
					t.Fatal("variant hex projection failed")
				}
				edits, _, matched := responseDeltaEditsWithin(storedBase.nibbles, nibbles, assembledDeltaMaxEdits)
				if !matched || len(edits) != 1 || edits[0].viewStart != tc.wantEditViewAt || edits[0].viewEnd != tc.wantEditViewAt {
					t.Fatalf("unexpected alignment: matched=%v edits=%+v wantViewAt=%d", matched, edits, tc.wantEditViewAt)
				}
				segs := buildAssembledHexSegs(storedBase, nibbles, edits, tc.wantMarkerPhase)
				foundMarker, off := false, 0
				for _, seg := range segs {
					if seg.changed && seg.data == "" && off == tc.wantMarkerOffset {
						foundMarker = true
					}
					off += len(seg.data)
				}
				if !foundMarker {
					t.Fatalf("phase %d missing zero-width boundary marker at byte %d", tc.wantMarkerPhase, tc.wantMarkerOffset)
				}
				if deltaRes.incomplete || deltaRes.stopped {
					t.Fatalf("delta incomplete=%v stopped=%v", deltaRes.incomplete, deltaRes.stopped)
				}
				requireEnforcingMatchValue(t, "delta", deltaRes.findings, wantPattern, secret)
			})

			// End-to-end check through ScanTextForDLP where raw text populates
			// the nested-hex base and JSON-unicode unescaping produces the
			// boundary-deleted variant.
			t.Run("scan_text_dlp", func(t *testing.T) {
				fullVarRes := sc.ScanTextForDLP(t.Context(), tc.varOuter)
				if fullVarRes.Incomplete || HasInspectionLimit(fullVarRes.Matches) {
					t.Fatalf("ScanTextForDLP(variant) incomplete=%v matches=%v", fullVarRes.Incomplete, matchNames(fullVarRes.Matches))
				}
				requireEnforcingMatchValue(t, "ScanTextForDLP(variant)", fullVarRes.Matches, wantPattern, secret)

				e2eRes := sc.ScanTextForDLP(t.Context(), tc.rawWithEscape)
				if e2eRes.Incomplete || HasInspectionLimit(e2eRes.Matches) {
					t.Fatalf("ScanTextForDLP(rawWithEscape) incomplete=%v matches=%v", e2eRes.Incomplete, matchNames(e2eRes.Matches))
				}
				requireEnforcingMatchValue(t, "ScanTextForDLP(rawWithEscape)", e2eRes.Matches, wantPattern, secret)
			})
		})
	}
}
