// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDLPDeltaGroup_PromotedGenericCredentialAnchors(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := WithoutTextProofs(MustNew(cfg))
	t.Cleanup(func() { sc.Close() })

	// Build secrets at runtime (avoids gosec G101 static literals).
	envSecret := "VENDOR_API_" + "KEY=" + "AbCdEfGh12345678"
	urlSecret := "?pass" + "word=" + "supersecretval99"

	// Verify Environment Variable Secret and Credential in URL were promoted out of
	// alwaysRun into dlpDelta.configured.prefixes and that proveCleanWithEdits
	// certifies benign deltas while rejecting secret-bearing deltas directly.
	g := &sc.dlpDelta.configured
	alwaysSet := make(map[int]bool, len(g.alwaysRun))
	for _, idx := range g.alwaysRun {
		alwaysSet[idx] = true
	}
	promotedTargets := map[string]bool{
		"Environment Variable Secret": false,
		"Credential in URL":           false,
	}
	for idx, p := range g.patterns {
		if _, want := promotedTargets[p.name]; !want {
			continue
		}
		if alwaysSet[idx] {
			t.Fatalf("pattern %q (idx=%d) remained in dlpDelta.configured.alwaysRun instead of being promoted", p.name, idx)
		}
		for _, pfx := range g.prefixes {
			for _, pi := range pfx.indices {
				if pi == idx {
					promotedTargets[p.name] = true
					break
				}
			}
		}
	}
	for name, mapped := range promotedTargets {
		if !mapped {
			t.Fatalf("pattern %q was not mapped to any promoted anchor in dlpDelta.configured.prefixes", name)
		}
	}
	parentText := strings.Repeat("The quick brown fox jumps over the lazy dog. ", 25)
	parentBits := computePrefixBits(g, parentText)
	if _, ok := g.proveCleanWithEdits(parentText[10:]+"quiet prose ", parentText, 10, 0, len(parentText)-10, parentBits, false, textDLPAllPatterns, false, false); !ok {
		t.Fatal("expected proveCleanWithEdits to certify benign rolling delta with promoted anchors")
	}
	if _, ok := g.proveCleanWithEdits(parentText[10:]+envSecret+" ", parentText, 10, 0, len(parentText)-10, parentBits, true, textDLPAllPatterns, false, false); ok {
		t.Fatal("expected proveCleanWithEdits to reject rolling delta introducing Environment Variable Secret")
	}
	if _, ok := g.proveCleanWithEdits(parentText[10:]+"https://api.vendor.example/items"+urlSecret+"&ok=1", parentText, 10, 0, len(parentText)-10, parentBits, true, textDLPAllPatterns, false, false); ok {
		t.Fatal("expected proveCleanWithEdits to reject rolling delta introducing Credential in URL")
	}

	cases := []struct {
		name   string
		events []string
	}{
		{
			name: "env_secret_at_right_edge",
			events: []string{
				strings.Repeat("The quick brown fox jumps over the lazy dog. ", 25),
				envSecret[:8],
				envSecret[8:] + " trailing prose",
			},
		},
		{
			name: "credential_in_url_at_right_edge",
			events: []string{
				strings.Repeat("On Monday begin at the museum and continue to the market. ", 20),
				"https://api.vendor.example/items" + urlSecret[:6],
				urlSecret[6:] + "&ok=1",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, nextEvent, release := WithStreamSharedDecodes(context.Background())
			defer release()

			var joined string
			for step, ev := range tc.events {
				nextEvent()
				joined += ev
				SyncStreamWindow(ctx, sc, "rolling", joined, "")
				got := sc.ScanTextForDLP(ctx, joined)
				want := sc.ScanTextForDLP(context.Background(), joined)
				if got.Clean != want.Clean || got.Incomplete != want.Incomplete || len(got.Matches) != len(want.Matches) {
					t.Fatalf("step %d mismatch: got clean=%v inc=%v matches=%d, want clean=%v inc=%v matches=%d",
						step, got.Clean, got.Incomplete, len(got.Matches), want.Clean, want.Incomplete, len(want.Matches))
				}
			}
			finalWant := sc.ScanTextForDLP(context.Background(), joined)
			if finalWant.Clean || len(finalWant.Matches) == 0 {
				t.Fatalf("fixture %s did not trigger canonical DLP finding", tc.name)
			}
		})
	}
}

func TestSameEventCardAndNonCardCleanReuse_Parity(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := WithoutTextProofs(MustNew(cfg))
	t.Cleanup(func() { sc.Close() })

	awsKey := "AK" + "IA" + "IOSFODNN7EXAMPLE9"
	// Construct a Luhn-valid Visa test number at runtime.
	cardNum := "4111" + "1111" + "1111" + "1111"
	prose := strings.Repeat("The guide recommends an early visit because the paths are quieter then. ", 30)

	t.Run("cardClean_reused_then_planted_secret_still_caught", func(t *testing.T) {
		t.Parallel()
		ctx, nextEvent, release := WithStreamSharedDecodes(context.Background())
		defer release()

		// First scan: joined == card (records cardClean for prose).
		SyncStreamWindow(ctx, sc, "rolling", prose, prose[len(prose)-512:])
		r1 := sc.ScanTextForDLPWithCardView(ctx, prose, prose)
		if !r1.Clean || r1.Incomplete {
			t.Fatalf("expected clean prose, got %+v", r1)
		}
		// Second scan same event: fixed != card, hits cardClean for card=prose.
		fixedWithSecret := prose[len(prose)-512:] + " " + awsKey
		r2 := sc.ScanTextForDLPWithCardView(ctx, fixedWithSecret, prose)
		w2 := sc.ScanTextForDLPWithCardView(context.Background(), fixedWithSecret, prose)
		if r2.Clean != w2.Clean || len(r2.Matches) != len(w2.Matches) || r2.Clean {
			t.Fatalf("planted secret in fixed missed: got=%+v want=%+v", r2, w2)
		}
		nextEvent()
	})

	t.Run("nonCardClean_reused_then_card_still_caught", func(t *testing.T) {
		t.Parallel()
		ctx, nextEvent, release := WithStreamSharedDecodes(context.Background())
		defer release()

		// text has card digits, cardView suppresses them; text != cardView records nonCardClean.
		textWithCard := prose + " card " + cardNum
		r1 := sc.ScanTextForDLPWithCardView(ctx, textWithCard, prose)
		w1 := sc.ScanTextForDLPWithCardView(context.Background(), textWithCard, prose)
		if r1.Clean != w1.Clean || len(r1.Matches) != len(w1.Matches) {
			t.Fatalf("step 1 mismatch: got=%+v want=%+v", r1, w1)
		}
		// Same event: text == cardView hits nonCardClean and MUST still run card patterns.
		r2 := sc.ScanTextForDLP(ctx, textWithCard)
		w2 := sc.ScanTextForDLP(context.Background(), textWithCard)
		if r2.Clean != w2.Clean || len(r2.Matches) != len(w2.Matches) || len(r2.InformationalMatches) != len(w2.InformationalMatches) {
			t.Fatalf("step 2 mismatch: got=%+v want=%+v", r2, w2)
		}
		if len(w2.Findings()) == 0 {
			t.Fatalf("expected card finding on textWithCard")
		}
		nextEvent()
	})
}

func TestArenaStdBase32AsHexDecodes_DifferentialParity(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := WithoutTextProofs(MustNew(cfg))
	t.Cleanup(func() { sc.Close() })

	// Pure-digit rolling window followed by a transition containing W-Z and a
	// Base32Hex payload encoded strictly from characters in Base32Std ∩ Base32Hex.
	ctx, nextEvent, release := WithStreamSharedDecodes(context.Background())
	defer release()

	var digits strings.Builder
	for i := range 220 {
		fmt.Fprintf(&digits, "%d", i+3)
	}
	d1 := digits.String()
	// Also append a real Base32Hex-encoded AWS key (contains 0-9A-V, no W-Z).
	awsKey := "AK" + "IA" + "IOSFODNN7EXAMPLE9"
	b32hex := base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(awsKey))

	inputs := []string{
		d1,
		d1 + "999",
		d1 + "999" + b32hex,
		d1 + "999" + "WXYZ" + b32hex,
	}
	for i, text := range inputs {
		nextEvent()
		SyncStreamWindow(ctx, sc, "number", text, "")
		got := sc.ScanTextForDLP(ctx, text)
		want := sc.ScanTextForDLP(context.Background(), text)
		if got.Clean != want.Clean || got.Incomplete != want.Incomplete ||
			len(got.Matches) != len(want.Matches) || len(got.InformationalMatches) != len(want.InformationalMatches) {
			t.Fatalf("input %d mismatch: got=(clean=%v inc=%v m=%d info=%d) want=(clean=%v inc=%v m=%d info=%d)",
				i, got.Clean, got.Incomplete, len(got.Matches), len(got.InformationalMatches),
				want.Clean, want.Incomplete, len(want.Matches), len(want.InformationalMatches))
		}
	}
}

func TestPhaseTape_ParityWithStreaming(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := WithoutTextProofs(MustNew(cfg))
	t.Cleanup(func() { sc.Close() })

	awsKey := "AK" + "IA" + "IOSFODNN7EXAMPLE9"
	b32 := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(awsKey))
	// Build inputs with padding offsets 0..7 to hit every phase bit offset.
	for pad := range 8 {
		body := strings.Repeat("a", pad) + strings.Join(strings.Split(b32, ""), " ") + strings.Repeat(" z", 100)
		disableAssembledPredecodeForTest = false
		got := sc.ScanTextForDLP(context.Background(), body)
		disableAssembledPredecodeForTest = true
		want := sc.ScanTextForDLP(context.Background(), body)
		disableAssembledPredecodeForTest = false
		if got.Clean != want.Clean || len(got.Matches) != len(want.Matches) {
			t.Fatalf("pad=%d mismatch: got=(clean=%v m=%d) want=(clean=%v m=%d)",
				pad, got.Clean, len(got.Matches), want.Clean, len(want.Matches))
		}
	}
}

func TestUniformByteGlueRuns_FastPathParity(t *testing.T) {
	t.Parallel()
	// Verify ASCII newlines/non-glue skip doesn't miss real ASCII or Unicode glue runs.
	var numCard strings.Builder
	for i := 3; i < 300; i++ {
		fmt.Fprintf(&numCard, "%d\n", i)
	}
	if runs := uniformByteGlueRuns(numCard.String()); len(runs) != 0 {
		t.Fatalf("expected 0 glue runs on newline-separated numbers, got %d", len(runs))
	}
	// Valid ASCII '.'-glued decimal byte codes for "sk-test-123456".
	payload := "sk-test-123456"
	var dotGlued, uniGlued strings.Builder
	for i := range len(payload) {
		if i > 0 {
			dotGlued.WriteByte('.')
			uniGlued.WriteString("α")
		}
		fmt.Fprintf(&dotGlued, "%d", payload[i])
		fmt.Fprintf(&uniGlued, "%d", payload[i])
	}
	for name, in := range map[string]string{
		"ascii_dot":     "prefix 1\n2\n3 " + dotGlued.String() + " suffix",
		"unicode_alpha": "prefix 1\n2\n3 " + uniGlued.String() + " suffix",
	} {
		runs := uniformByteGlueRuns(in)
		if len(runs) != 1 || runs[0].text != payload {
			t.Fatalf("%s: got runs=%+v, want [%q]", name, runs, payload)
		}
	}
}

func TestCardDLPMayBeCorroborated(t *testing.T) {
	t.Parallel()
	if carddlp.MayBeCorroborated("345678910111213141516\n17\n18-19 20") {
		t.Fatal("pure digits/punctuation without letters or '/' should return false")
	}
	for _, s := range []string{"12/28", "visa 4111", "4111 \u0430"} {
		if !carddlp.MayBeCorroborated(s) {
			t.Fatalf("expected MayBeCorroborated(%q) == true", s)
		}
	}
}

func TestP8_10x_ArenaShapeInteriorCleanCacheParity(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{
			Name:     "Test DEA Shape",
			Regex:    `\b[ABFMPRSX][A-Z9]\d{7}\b`,
			Severity: config.SeverityHigh,
		},
		config.DLPPattern{
			Name:     "Test ITIN Shape",
			Regex:    `\b9\d{2}-7\d-\d{4}\b`,
			Severity: config.SeverityHigh,
		},
	)
	sc := WithoutTextProofs(MustNew(cfg))
	defer sc.Close()

	plan := sc.reassemblyPlan
	arena := NewStreamPhaseArena(plan)

	// Build a sliding base64-compatible prose stream that populates closed and
	// open shape runs, then plants an encoded DEA token near the moving edge.
	benign := strings.Repeat(`{"type":"delta","text":"The garden paths follow the river past the museum and bakery. "} `, 110)
	deaSecret := "AB" + "1234567"
	encodedDEA := base64.StdEncoding.EncodeToString([]byte("id " + deaSecret + " ok"))

	checkWindow := func(label, w string, rawL, rawR int, wantHit bool) {
		t.Helper()
		bGot := &assembledBudget{patterns: textDLPAllPatterns}
		bWant := &assembledBudget{patterns: textDLPAllPatterns}
		rGot, ok := arena.AssembledLayerWindow(w, rawL, rawR, bGot, 0)
		if !ok {
			t.Fatalf("%s: expected arena to handle window len=%d", label, len(w))
		}
		rWant := assembledLayer(plan, w, bWant, 0)
		if !reflect.DeepEqual(rGot, rWant) || bGot.used != bWant.used || bGot.incomplete != bWant.incomplete || bGot.admitted != bWant.admitted {
			t.Fatalf("%s mismatch: got=(res=%+v used=%d inc=%v adm=%v) want=(res=%+v used=%d inc=%v adm=%v)",
				label, rGot, bGot.used, bGot.incomplete, bGot.admitted, rWant, bWant.used, bWant.incomplete, bWant.admitted)
		}
		if wantHit && len(rGot.findings) == 0 {
			t.Fatalf("%s: expected shape match, got 0 findings", label)
		}
	}

	// Step 1: inspect fixed 4 KiB suffix BEFORE full long window (verifies
	// cleanLo prevents fixed-window interior proof from poisoning left-adjacent
	// bytes in the wider long window).
	w1 := benign[:6000]
	l1, r1, ok := arena.SyncTail(w1)
	if !ok {
		t.Fatal("SyncTail w1 failed")
	}
	sub1 := w1[len(w1)-4096:]
	sl1, sr1, ok := arena.SubWindowSuffix(sub1)
	if !ok {
		t.Fatal("SubWindowSuffix sub1 failed")
	}
	checkWindow("step1_fixed_first", sub1, sl1, sr1, false)
	checkWindow("step1_long_second", w1, l1, r1, false)

	// Step 2: slide forward, inspect long BEFORE fixed (reuses [cleanLo, cleanHi]).
	w2 := benign[120:6240]
	l2, r2, ok := arena.SyncTail(w2)
	if !ok {
		t.Fatal("SyncTail w2 failed")
	}
	sub2 := w2[len(w2)-4096:]
	sl2, sr2, ok := arena.SubWindowSuffix(sub2)
	if !ok {
		t.Fatal("SubWindowSuffix sub2 failed")
	}
	checkWindow("step2_long_first", w2, l2, r2, false)
	checkWindow("step2_fixed_second", sub2, sl2, sr2, false)

	// Step 3: append an encoded DEA shape match at the trailing edge and verify
	// both long and fixed detect it with exact parity against assembledLayer.
	w3 := benign[240:6240] + " " + encodedDEA + " tail"
	l3, r3, ok := arena.SyncTail(w3)
	if !ok {
		t.Fatal("SyncTail w3 failed")
	}
	sub3 := w3[len(w3)-4096:]
	sl3, sr3, ok := arena.SubWindowSuffix(sub3)
	if !ok {
		t.Fatal("SubWindowSuffix sub3 failed")
	}
	checkWindow("step3_long_with_match", w3, l3, r3, true)
	checkWindow("step3_fixed_with_match", sub3, sl3, sr3, true)
}

func TestP8_10x_WithStreamSharedDecodes_ConcurrentFanoutRace(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := WithoutTextProofs(MustNew(cfg))
	defer sc.Close()

	streamCtx, nextEvent, release := WithStreamSharedDecodes(t.Context())
	defer release()

	benign := strings.Repeat(`{"type":"delta","text":"The garden paths follow the river past the bakery. "} `, 80)
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	withSecret := benign[:2000] + " token=" + secret + " " + benign[2000:4200]

	var wg sync.WaitGroup
	// Concurrent producer syncing arena windows + advancing events while 4
	// goroutines concurrently scan benign and secret payloads on the same ctx.
	wg.Go(func() {
		for i := range 24 {
			nextEvent()
			start := (i * 37) % 500
			w := benign[start : start+4600]
			SyncStreamWindow(streamCtx, sc, "raw", w, w[len(w)-4096:])
			RegisterStreamSubWindow(streamCtx, sc, "raw", w[len(w)-1024:])
		}
	})
	for g := range 4 {
		worker := g
		wg.Go(func() {
			for i := range 16 {
				if (worker+i)%4 == 0 {
					res := sc.ScanTextForDLP(streamCtx, withSecret)
					if res.Clean || len(res.Matches) == 0 {
						t.Errorf("worker %d step %d missed planted secret under concurrent stream ctx", worker, i)
						return
					}
				} else {
					start := ((worker*19 + i*31) % 400)
					res := sc.ScanTextForDLP(streamCtx, benign[start:start+4200])
					if !res.Clean {
						t.Errorf("worker %d step %d false positive on benign text", worker, i)
						return
					}
				}
			}
		})
	}
	wg.Wait()
}
