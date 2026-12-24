// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func testBundledShapePatterns() []config.DLPPattern {
	return []config.DLPPattern{
		{
			Name:  "DEA Registration Number",
			Regex: `\b[ABFMPRSX][A-Z9]\d{7}\b`,
		},
		{
			Name:  "ICD-10 Diagnosis Code (labeled)",
			Regex: `(?i)\b(icd[\s_-]?10|diagnosis[\s_-]?code|dx)[\s:#=]{1,4}[A-TV-Z][0-9][0-9AB](?:\.[0-9A-TV-Z]{1,4})?\b`,
		},
		{
			Name:  "IRS Individual Taxpayer Identification Number",
			Regex: `\b9\d{2}-(?:7[0-9]|8[0-8]|9[0-24-9])-\d{4}\b`,
		},
		{
			Name:  "Medicare Beneficiary Identifier",
			Regex: `\b[1-9][ACDEFGHJKMNPQRTUVWXY][A-Z0-9]\d[ACDEFGHJKMNPQRTUVWXY][A-Z0-9]\d[ACDEFGHJKMNPQRTUVWXY][ACDEFGHJKMNPQRTUVWXY]\d{2}\b`,
		},
		{
			Name:  "US Phone Number",
			Regex: `(?:^|[^0-9])(?:\+?1[\s\-\.]?)?(?:\((?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])\)[\s\-\.]?|(?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])[\s\-\.])(?:[2-46-9]\d{2}|5[0-46-9]\d|55[0-46-9])[\s\-\.]\d{4}\b`,
		},
		{
			Name:  "US Driver's License (labeled)",
			Regex: `(?i)\b(driver[\s_-]?(s|'s)?[\s_-]?(license|lic)|\bdl|\bdln)[\s:#=]{1,4}[A-Z]{0,3}\d{4,14}[A-Z]?\b`,
		},
		{
			Name:  "ZIP+4 Postal Code",
			Regex: `\b\d{5}-\d{4}\b`,
		},
	}
}

func newBundledShapeTestScanner(t *testing.T) *Scanner {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, testBundledShapePatterns()...)
	sc := WithoutTextProofs(MustNew(cfg))
	t.Cleanup(sc.Close)
	return sc
}

func encodeCodecPayload(codec int, raw string, unpadded bool) string {
	switch codec {
	case 0:
		return hex.EncodeToString([]byte(raw))
	case 1:
		if unpadded {
			return base64.RawStdEncoding.EncodeToString([]byte(raw))
		}
		return base64.StdEncoding.EncodeToString([]byte(raw))
	case 2:
		if unpadded {
			return base64.RawURLEncoding.EncodeToString([]byte(raw))
		}
		return base64.URLEncoding.EncodeToString([]byte(raw))
	case 3:
		if unpadded {
			return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(raw))
		}
		return base32.StdEncoding.EncodeToString([]byte(raw))
	case 4:
		if unpadded {
			return base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(raw))
		}
		return base32.HexEncoding.EncodeToString([]byte(raw))
	default:
		panic("unexpected codec")
	}
}

func TestBundledShapesReassemblyParity(t *testing.T) {
	sc := newBundledShapeTestScanner(t)
	plan := sc.reassemblyPlan
	if plan == nil || plan.assembled == nil {
		t.Fatal("expected assembled reassembly plan")
	}

	// Verify US Phone Number and DEA shapes were tightened, while ICD-10 and
	// US Driver's License use extended leading literal cues (no shape bloat).
	var phoneShape, deaShape *assembledShape
	for _, sh := range plan.assembled.shapes {
		switch plan.patterns[sh.id].name {
		case "US Phone Number":
			phoneShape = sh
		case "DEA Registration Number":
			deaShape = sh
		case "ICD-10 Diagnosis Code (labeled)", "US Driver's License (labeled)":
			t.Fatalf("expected %q to use extended leading literal AC cues instead of assembledShape", plan.patterns[sh.id].name)
		}
	}
	if phoneShape == nil || deaShape == nil {
		t.Fatalf("expected phone (%v) and DEA (%v) shapes compiled", phoneShape != nil, deaShape != nil)
	}
	phoneMembers := 0
	for _, ok := range phoneShape.members {
		if ok {
			phoneMembers++
		}
	}
	if phoneMembers >= 32 {
		t.Fatalf("US Phone Number shape members = %d, expected tightened sub-concat < 32", phoneMembers)
	}
	deaMembers := 0
	for _, ok := range deaShape.members {
		if ok {
			deaMembers++
		}
	}
	if deaMembers != 10 {
		t.Fatalf("DEA shape members = %d, want 10 (ASCII digits)", deaMembers)
	}

	cases := []struct {
		name    string
		payload string
		wantPat string
	}{
		{name: "phone-start", payload: "415-867-5309", wantPat: "US Phone Number"},
		{name: "phone-paren-prefix", payload: "call (415) 867-5309 now", wantPat: "US Phone Number"},
		{name: "phone-utf8-lead", payload: "é+1-800-234-5678", wantPat: "US Phone Number"},
		{name: "dea-upper", payload: "rx AB1234563 ok", wantPat: "DEA Registration Number"},
		{name: "dea-lower", payload: "rx ab1234563 ok", wantPat: "DEA Registration Number"},
		{name: "icd10-dx-colon", payload: "note dx:E11.9 done", wantPat: "ICD-10 Diagnosis Code (labeled)"},
		{name: "icd10-dx-space", payload: "note DX J06.9 done", wantPat: "ICD-10 Diagnosis Code (labeled)"},
		{name: "icd10-dx-eq", payload: "note dx=A01 done", wantPat: "ICD-10 Diagnosis Code (labeled)"},
		{name: "icd10-full", payload: "ICD-10: E11.9", wantPat: "ICD-10 Diagnosis Code (labeled)"},
		{name: "dl-colon", payload: "id dl:AB123456 end", wantPat: "US Driver's License (labeled)"},
		{name: "dl-space", payload: "id DL 9876543 end", wantPat: "US Driver's License (labeled)"},
		{name: "dln-hash", payload: "dln#1234567", wantPat: "US Driver's License (labeled)"},
		{name: "driver-lic", payload: "driver_license: 12345678", wantPat: "US Driver's License (labeled)"},
		{name: "mbi", payload: "id 1EG4TE5MK72 ok", wantPat: "Medicare Beneficiary Identifier"},
		{name: "itin", payload: "tax 91" + "2-75-" + "1234 ok", wantPat: "IRS Individual Taxpayer Identification Number"},
		{name: "zip4", payload: "zip 12345-6789 ok", wantPat: "ZIP+4 Postal Code"},
		{name: "benign-prose", payload: "On Monday begin at the garden and walk to the museum 123.", wantPat: ""},
	}

	// Compare cold legacy streaming vs predecoded vs StreamPhaseArena across all
	// 5 codecs, phase shifts, and padded/unpadded variants.
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for codec := range reassemblyCodecs {
				for _, unpadded := range []bool{false, true} {
					if codec == 0 && unpadded {
						continue
					}
					encoded := encodeCodecPayload(codec, tc.payload, unpadded)
					// Break into separator-interleaved wire text to force reassembly.
					var b strings.Builder
					for i := 0; i < len(encoded); i++ {
						if i > 0 && i%3 == 0 {
							b.WriteByte('!')
						}
						b.WriteByte(encoded[i])
					}
					wire := "prefix!" + b.String() + "!suffix"

					// 1. Canonical cold path (predecode disabled).
					disableAssembledPredecodeForTest = true
					coldBudget := &assembledBudget{patterns: textDLPAllPatterns}
					want := assembledLayer(plan, wire, coldBudget, 0)
					disableAssembledPredecodeForTest = false

					// 2. Predecoded phaseTape path.
					preBudget := &assembledBudget{patterns: textDLPAllPatterns}
					gotPre := assembledLayer(plan, wire, preBudget, 0)

					// 3. StreamPhaseArena path (with sliding prefix to test non-zero phase offset).
					arena := NewStreamPhaseArena(plan)
					padPrefix := "aaaa!bbbb!cccc!"
					full := padPrefix + wire
					rawL, rawR, ok := arena.SyncTail(full)
					if !ok {
						t.Fatalf("codec %d: SyncTail failed", codec)
					}
					winL := rawL + len(padPrefix)
					arenaBudget := &assembledBudget{patterns: textDLPAllPatterns}
					gotArena, handled := arena.AssembledLayerWindow(wire, winL, rawR, arenaBudget, 0)
					if !handled {
						t.Fatalf("codec %d: AssembledLayerWindow not handled", codec)
					}

					if tc.wantPat != "" {
						found := false
						for _, m := range want.findings {
							if m.PatternName == tc.wantPat {
								found = true
								break
							}
						}
						if !found {
							t.Fatalf("codec %d unpadded=%v: canonical missed expected pattern %q; got %+v", codec, unpadded, tc.wantPat, want.findings)
						}
					}
					if len(gotPre.findings) != len(want.findings) || len(gotArena.findings) != len(want.findings) {
						t.Fatalf("codec %d unpadded=%v: count mismatch want=%d pre=%d arena=%d", codec, unpadded, len(want.findings), len(gotPre.findings), len(gotArena.findings))
					}
					for i := range want.findings {
						if gotPre.findings[i].PatternName != want.findings[i].PatternName || gotPre.findings[i].span != want.findings[i].span {
							t.Fatalf("codec %d: predecoded finding[%d] mismatch: got %+v want %+v", codec, i, gotPre.findings[i], want.findings[i])
						}
						if gotArena.findings[i].PatternName != want.findings[i].PatternName || gotArena.findings[i].span != want.findings[i].span {
							t.Fatalf("codec %d: arena finding[%d] mismatch: got %+v want %+v", codec, i, gotArena.findings[i], want.findings[i])
						}
					}
					if preBudget.used != coldBudget.used || arenaBudget.used != coldBudget.used {
						t.Fatalf("codec %d: budget mismatch cold=%d pre=%d arena=%d", codec, coldBudget.used, preBudget.used, arenaBudget.used)
					}
				}
			}
		})
	}
}

func TestMatchGrammarZeroAllocAndGluedParity(t *testing.T) {
	sc := newBundledShapeTestScanner(t)
	var phoneShape, ssnShape *assembledShape
	for _, sh := range sc.reassemblyPlan.assembled.shapes {
		switch sc.reassemblyPlan.patterns[sh.id].name {
		case "US Phone Number":
			phoneShape = sh
		case "Social Security Number":
			ssnShape = sh
		}
	}
	if phoneShape == nil || ssnShape == nil {
		t.Fatal("expected phone and SSN shapes")
	}

	// Glued SSN must still match via s.glued != nil guard.
	if !ssnShape.matchGrammar([]byte("x123-45-6789")) {
		t.Fatal("expected glued SSN to match via matchGrammar")
	}
	if !phoneShape.matchGrammar([]byte("tel:415-867-5309")) {
		t.Fatal("expected valid US phone to match via matchGrammar")
	}

	if phoneShape.glued != nil {
		t.Fatal("expected US Phone Number shape to be non-glued")
	}

	// Non-matching non-glued shape with enough digits must allocate 0 bytes.
	nonMatch := []byte("0123456789abcdefghij0123456789abcdefghij")
	if phoneShape.matchGrammar(nonMatch) {
		t.Fatal("unexpected phone match on non-phone digits")
	}
	// Go's race detector drops 1 in 4 sync.Pool.Put calls (sync/pool.go), which
	// forces regexp.(*Regexp).Match to reallocate pooled bitState objects.
	// Keep functional parity in both modes and enforce 0 allocations without -race.
	if !raceEnabled {
		allocs := testing.AllocsPerRun(50, func() {
			if phoneShape.matchGrammar(nonMatch) {
				t.Fatal("unexpected match")
			}
		})
		if allocs != 0 {
			t.Fatalf("non-glued matchGrammar allocated %.1f times, want 0", allocs)
		}
	}
}

func TestBundledSlidingWindowAndEmptyLayerBudgetParity(t *testing.T) {
	// Build two identical bundled scanners: one warm with stream-shared caches
	// and arenas, one cold reference with predecode disabled and fresh cache.
	warmSC := newBundledShapeTestScanner(t)

	ctx, nextEvent, release := WithStreamSharedDecodes(t.Context())
	defer release()

	// Build a realistic rolling A2A-like window with punctuation-delimited
	// interior segments > 512 bytes, card \x1f separators, and a split secret
	// landing on event 18 plus a nested-hex secret on event 20.
	secretB64 := base64.StdEncoding.EncodeToString([]byte("call (415) 867-5309"))
	nestedHex := hex.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte("AKIA" + "IOSF" + "ODNN7EXAMPLE_REAL"))))

	var tail, cardTail string
	for ev := range 22 {
		nextEvent()
		var word string
		switch ev {
		case 16:
			word = "alpha " + secretB64[:len(secretB64)/2]
		case 17:
			word = secretB64[len(secretB64)/2:] + " omega."
		case 19:
			word = "nested " + nestedHex + " end."
		default:
			if ev%5 == 4 {
				word = fmt.Sprintf("museum%d.", ev)
			} else {
				word = fmt.Sprintf("garden%d", ev)
			}
		}
		curText := fmt.Sprintf("id task-1 seq %d status message parts kind text text %s  role agent state working ", ev+1, word)
		curCard := fmt.Sprintf("task-1,\x1ft,working,\x1ft,agent,\x1ft,text,\x1ft,%s ,\x1fn,%d", word, ev+1)
		if tail != "" {
			joined := tail + curText
			card := cardTail + ",\x1fs," + curCard
			SyncStreamWindow(ctx, warmSC, "a2a_rolling", joined, "")
			got := warmSC.ScanTextForDLPWithTypedCardView(ctx, joined, card)

			// Cold reference on a fresh scanner (no warm emptyShards, no sharedDecodes).
			coldSC := newBundledShapeTestScanner(t)
			want := coldSC.ScanTextForDLPWithTypedCardView(t.Context(), joined, card)

			if got.Clean != want.Clean || got.Incomplete != want.Incomplete {
				t.Fatalf("ev %d: Clean/Incomplete mismatch: got (%v,%v) want (%v,%v)", ev, got.Clean, got.Incomplete, want.Clean, want.Incomplete)
			}
			if len(got.Matches) != len(want.Matches) || len(got.InformationalMatches) != len(want.InformationalMatches) {
				t.Fatalf("ev %d: match count mismatch: got (%d,%d) want (%d,%d)\ngot=%+v\nwant=%+v",
					ev, len(got.Matches), len(got.InformationalMatches), len(want.Matches), len(want.InformationalMatches), got.Matches, want.Matches)
			}
			for i := range want.Matches {
				if got.Matches[i].PatternName != want.Matches[i].PatternName || got.Matches[i].Encoded != want.Matches[i].Encoded {
					t.Fatalf("ev %d: match[%d] mismatch: got %+v want %+v", ev, i, got.Matches[i], want.Matches[i])
				}
			}
		}
		tail += curText
		cardTail += ",\x1fs," + curCard
	}
}

func TestEmptyLayerNestedCleanBudgetExhaustionParity(t *testing.T) {
	for _, escape := range []string{"&amp;", `\u0041`} {
		t.Run(escape, func(t *testing.T) {
			text := hex.EncodeToString([]byte(escape))
			scan := func(plan *reassemblyPlan, start int, inbound bool) (TextDLPResult, int) {
				allowance := &assembledAllowance{used: start}
				m := textDecodingMemo(nil, false, allowance, plan.kindInsensitive)
				defer m.releaseTextDecodingMemo()
				m.reassemblyPlan, m.reassemblyPatterns, m.reassemblyInbound = plan, textDLPAllPatterns, inbound
				m.reassemblyObserve(text)
				result := finishAssembled(TextDLPResult{Clean: true}, m)
				return result, allowance.used
			}
			warm := newBundledShapeTestScanner(t).reassemblyPlan
			first, used := scan(warm, 0, false)
			outer := len(text) - 1
			if !first.Clean || used != outer+1 {
				t.Fatalf("cold result=%+v used=%d want %d", first, used, outer+1)
			}
			if replay, got := scan(warm, 0, false); got != used || !reflect.DeepEqual(first, replay) {
				t.Errorf("cold used=%d warm used=%d", used, got)
			}
			for _, inbound := range []bool{false, true} {
				start := maxDecodeTotalBytes - outer
				cold, want := scan(newBundledShapeTestScanner(t).reassemblyPlan, start, inbound)
				replay, got := scan(warm, start, inbound)
				if !inbound && !HasInspectionLimit(cold.Matches) || inbound && len(cold.InformationalMatches) == 0 {
					t.Fatalf("missing cold inspection evidence: %+v", cold)
				}
				if !reflect.DeepEqual(cold, replay) || got != want {
					t.Errorf("inbound=%v cold clean=%v limits=%v warnings=%d warm clean=%v limits=%v warnings=%d", inbound, cold.Clean, HasInspectionLimit(cold.Matches), len(cold.InformationalMatches), replay.Clean, HasInspectionLimit(replay.Matches), len(replay.InformationalMatches))
				}
			}
		})
	}

	sc := newBundledShapeTestScanner(t)
	plan := sc.reassemblyPlan

	// A benign segment containing hex symbols so outerAdmits is true, < 4096 bytes.
	seg := strings.Repeat("abcdef0123456789 ", 60) // 1020 bytes, 960 hex symbols -> 959 outer hex bytes
	hexSyms := assembledCountHexSymbols(seg)
	if hexSyms < 100 {
		t.Fatalf("expected >= 100 hex symbols, got %d", hexSyms)
	}

	// First scan warms emptyLayer + nestedClean.
	m1 := textDecodingMemo(nil, false, &assembledAllowance{}, plan.kindInsensitive)
	m1.reassemblyPlan = plan
	m1.reassemblyPatterns = textDLPAllPatterns
	m1.reassemblyObserve(seg)
	res1 := finishAssembled(TextDLPResult{Clean: true}, m1)
	used1 := m1.assembledBytes
	m1.releaseTextDecodingMemo()
	if !res1.Clean || used1 != hexSyms-1 {
		t.Fatalf("warm pass: clean=%v used=%d want used=%d", res1.Clean, used1, hexSyms-1)
	}

	key := assembledEmptyKey{plan, seg, textDLPAllPatterns, true}
	if entry, ok := plan.emptyEntry(key); !ok || entry.flags&emptyTerminalFlagNestedClean == 0 {
		t.Fatal("ordinary outer-only view should warm the nested cache")
	}

	// Second scan starts with budget nearly exhausted: must hit Incomplete at exact same byte.
	startUsed := maxDecodeTotalBytes - 10
	mWarm := textDecodingMemo(nil, false, &assembledAllowance{used: startUsed}, plan.kindInsensitive)
	mWarm.reassemblyPlan = plan
	mWarm.reassemblyPatterns = textDLPAllPatterns
	mWarm.reassemblyObserve(seg)
	resWarm := finishAssembled(TextDLPResult{Clean: true}, mWarm)
	usedWarm := mWarm.assembledBytes
	mWarm.releaseTextDecodingMemo()

	// Cold reference scanner.
	coldSC := newBundledShapeTestScanner(t)
	mCold := textDecodingMemo(nil, false, &assembledAllowance{used: startUsed}, coldSC.reassemblyPlan.kindInsensitive)
	mCold.reassemblyPlan = coldSC.reassemblyPlan
	mCold.reassemblyPatterns = textDLPAllPatterns
	mCold.reassemblyObserve(seg)
	resCold := finishAssembled(TextDLPResult{Clean: true}, mCold)
	usedCold := mCold.assembledBytes
	mCold.releaseTextDecodingMemo()

	if usedWarm != usedCold || resWarm.Clean != resCold.Clean || len(resWarm.Matches) != len(resCold.Matches) {
		t.Fatalf("near-budget parity mismatch: warm=(clean=%v used=%d matches=%d) cold=(clean=%v used=%d matches=%d)",
			resWarm.Clean, usedWarm, len(resWarm.Matches), resCold.Clean, usedCold, len(resCold.Matches))
	}
	if !HasInspectionLimit(resWarm.Matches) {
		t.Fatalf("expected inspection limit on exhausted nested-hex budget, got %+v", resWarm.Matches)
	}
}

func TestBundledArenaConcurrentFanOutAndCancel(t *testing.T) {
	sc := newBundledShapeTestScanner(t)
	ctx, nextEvent, release := WithStreamSharedDecodes(t.Context())
	defer release()

	baseText := strings.Repeat("id task-1 status working message garden museum market ", 20)
	baseCard := strings.Repeat("task-1,\x1ft,working,\x1ft,garden,\x1fn,1,\x1fs,", 20)
	SyncStreamWindow(ctx, sc, "fanout", baseText, "")

	var wg sync.WaitGroup
	for g := range 6 {
		wg.Go(func() {
			for iter := range 10 {
				txt := baseText + fmt.Sprintf("worker%d iter%d ", g, iter)
				card := baseCard + fmt.Sprintf("w%d,\x1fn,%d", g, iter)
				res := sc.ScanTextForDLPWithTypedCardView(ctx, txt, card)
				if !res.Clean || res.Incomplete {
					t.Errorf("worker %d iter %d: unexpected result clean=%v incomplete=%v matches=%+v", g, iter, res.Clean, res.Incomplete, res.Matches)
				}
			}
		})
	}
	wg.Wait()
	nextEvent()

	// Canceled context during reassembly must NEVER poison emptyShards with a
	// false-clean entry for a real encoded secret.
	secretWire := "prefix!" + base64.StdEncoding.EncodeToString([]byte("call (415) 867-5309")) + "!suffix"
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	canceledRes := sc.ScanTextForDLP(canceledCtx, secretWire)
	if !canceledRes.Incomplete {
		t.Fatalf("expected Incomplete on canceled context, got %+v", canceledRes)
	}
	liveRes := sc.ScanTextForDLP(t.Context(), secretWire)
	if liveRes.Clean || len(liveRes.Matches) == 0 {
		t.Fatalf("expected live scan after canceled scan to still detect secret, got %+v", liveRes)
	}
}
