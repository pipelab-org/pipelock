// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
)

// typedCardResultKey renders every observable part of a text DLP result.
func typedCardResultKey(r TextDLPResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "clean=%v incomplete=%v", r.Clean, r.Incomplete)
	for _, group := range [][]TextDLPMatch{r.Matches, r.InformationalMatches} {
		b.WriteString(" |")
		for _, m := range group {
			fmt.Fprintf(&b, " %s/%s/%s/%v/%+v", m.PatternName, m.Severity, m.Encoded, m.IsInformational(), m.Span())
		}
	}
	return b.String()
}

// typedCardRollingViews builds an extractor-typed card view the way the A2A
// stream does: string values and JSON numbers separated by typed boundaries,
// with the joined text of keys and values beside it.
func typedCardRollingViews(values []string, numbers map[int]bool) (joined, card string) {
	atoms := make([]extract.DLPAtom, 0, 2*len(values))
	var text []string
	for i, v := range values {
		atoms = append(atoms, extract.DLPAtom{Text: "k", Card: "k", Key: true})
		atoms = append(atoms, extract.DLPAtom{Text: v, Card: v, Number: numbers[i]})
		text = append(text, "k", v)
	}
	return strings.Join(text, " "), extract.JoinCardAtoms(atoms, " ")
}

func typedCardProse(words []string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = words[i%len(words)]
	}
	return out
}

// A rolling text and its fixed raw window share one typed card view. Once the
// long scan proves that view clean, the fixed scan may skip its identical card
// pass. Every result must equal a scan with no stream state at all.
func TestTypedCardViewCleanReuseParity(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(func() { sc.Close() })

	awsKey := "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"
	cardPieces := []string{"4111", "1111", "1111", "1111"}
	english := strings.Fields("On Monday begin at the garden and continue to the museum because the paths are quieter then")
	japanese := strings.Fields("朝日 川辺 山道 公園 青空 白雲 図書館 市場 駅 劇場")

	englishJoined, englishCard := typedCardRollingViews(typedCardProse(english, 900), map[int]bool{3: true, 40: true})
	japaneseJoined, japaneseCard := typedCardRollingViews(typedCardProse(japanese, 700), map[int]bool{7: true})
	cardValues := append(typedCardProse(english, 600), cardPieces...)
	cardNumbers := map[int]bool{600: true, 601: true, 602: true, 603: true}
	cardJoined, cardCard := typedCardRollingViews(cardValues, cardNumbers)

	fixedOf := func(joined string) string { return joined[len(joined)-4096:] }
	cases := []struct {
		name          string
		joined, card  string
		fixed         string
		wantReuse     bool
		wantFixedFind bool
	}{
		{name: "clean english", joined: englishJoined, card: englishCard, fixed: fixedOf(englishJoined), wantReuse: true},
		{name: "clean japanese", joined: japaneseJoined, card: japaneseCard, fixed: fixedOf(japaneseJoined), wantReuse: true},
		{name: "secret only in fixed window", joined: englishJoined, card: englishCard, fixed: fixedOf(englishJoined) + " " + awsKey, wantReuse: true, wantFixedFind: true},
		{name: "card in typed view is never reused", joined: cardJoined, card: cardCard, fixed: fixedOf(cardJoined), wantFixedFind: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if !hasCardControlsASCII(tc.card) {
				t.Fatal("typed card view has no boundary controls")
			}
			ctx, nextEvent, release := WithStreamSharedDecodes(context.Background())
			defer release()
			nextEvent()

			gotJoined := sc.ScanTextForDLPWithTypedCardView(ctx, tc.joined, tc.card)
			wantJoined := sc.ScanTextForDLPWithTypedCardView(context.Background(), tc.joined, tc.card)
			if typedCardResultKey(gotJoined) != typedCardResultKey(wantJoined) {
				t.Fatalf("long scan:\n got %s\nwant %s", typedCardResultKey(gotJoined), typedCardResultKey(wantJoined))
			}
			shared := contextDecodes(ctx, false)
			_, typedHit := shared.checkCardClean(sc, tc.card, false, false, true)
			_, untypedHit := shared.checkCardClean(sc, tc.card, false, false, false)
			if typedHit != tc.wantReuse || untypedHit {
				t.Fatalf("clean proof: typed=%v untyped=%v, want typed=%v untyped=false", typedHit, untypedHit, tc.wantReuse)
			}

			gotFixed := sc.ScanTextForDLPWithTypedCardView(ctx, tc.fixed, tc.card)
			wantFixed := sc.ScanTextForDLPWithTypedCardView(context.Background(), tc.fixed, tc.card)
			if typedCardResultKey(gotFixed) != typedCardResultKey(wantFixed) {
				t.Fatalf("fixed scan:\n got %s\nwant %s", typedCardResultKey(gotFixed), typedCardResultKey(wantFixed))
			}
			if len(gotFixed.Findings()) > 0 != tc.wantFixedFind {
				t.Fatalf("fixed scan findings %s, want findings=%v", typedCardResultKey(gotFixed), tc.wantFixedFind)
			}

			// The untyped scan of the same bytes must not borrow the typed proof.
			gotUntyped := sc.ScanTextForDLPWithCardView(ctx, tc.fixed, tc.card)
			wantUntyped := sc.ScanTextForDLPWithCardView(context.Background(), tc.fixed, tc.card)
			if typedCardResultKey(gotUntyped) != typedCardResultKey(wantUntyped) {
				t.Fatalf("untyped scan:\n got %s\nwant %s", typedCardResultKey(gotUntyped), typedCardResultKey(wantUntyped))
			}

			// The proof belongs to one event.
			nextEvent()
			if _, ok := contextDecodes(ctx, false).checkCardClean(sc, tc.card, false, false, true); ok {
				t.Fatal("card clean proof survived into the next event")
			}
		})
	}
}

// A clean proof whose recorded inspection cost no longer fits the decode
// allowance must not stand in for the card pass: the scan runs it and still
// reports the card it would otherwise have skipped.
func TestTypedCardViewCleanReuseRespectsAllowance(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(func() { sc.Close() })

	// Only the card pass finds this card: the value is an encoded string, so
	// neither the non-card text pass nor the typed number runs can see it.
	encodedCard := base64.StdEncoding.EncodeToString([]byte("4111" + "1111" + "1111" + "1111"))
	values := append(typedCardProse(strings.Fields("quiet rivers and open fields"), 400), encodedCard)
	joined, card := typedCardRollingViews(values, map[int]bool{7: true})
	fixed := joined[len(joined)-2048:]
	want := sc.ScanTextForDLPWithTypedCardView(context.Background(), fixed, card)
	if len(want.Findings()) == 0 {
		t.Fatal("reference scan found no card in the typed view")
	}
	if sameText := sc.ScanTextForDLPWithTypedCardView(context.Background(), fixed, ""); len(sameText.Findings()) != 0 {
		t.Fatalf("card is visible outside the card pass: %s", typedCardResultKey(sameText))
	}

	ctx, nextEvent, release := WithStreamSharedDecodes(context.Background())
	defer release()
	nextEvent()
	contextDecodes(ctx, false).recordCardClean(sc, card, false, false, true, maxDecodeTotalBytes)
	got := sc.ScanTextForDLPWithTypedCardView(ctx, fixed, card)
	if typedCardResultKey(got) != typedCardResultKey(want) {
		t.Fatalf("over-allowance proof changed the scan:\n got %s\nwant %s", typedCardResultKey(got), typedCardResultKey(want))
	}

	// A proof for different bytes or for untyped scans proves nothing here.
	nextEvent()
	shared := contextDecodes(ctx, false)
	shared.recordCardClean(sc, card+" ", false, false, true, 0)
	shared.recordCardClean(sc, card, false, false, false, 0)
	got = sc.ScanTextForDLPWithTypedCardView(ctx, fixed, card)
	if typedCardResultKey(got) != typedCardResultKey(want) {
		t.Fatalf("unrelated proof changed the scan:\n got %s\nwant %s", typedCardResultKey(got), typedCardResultKey(want))
	}
}

// A cancellation between the long and fixed scans marks the fixed scan
// incomplete, as it does without any stream state.
func TestTypedCardViewCleanReuseCanceled(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(func() { sc.Close() })

	joined, card := typedCardRollingViews(typedCardProse(strings.Fields("quiet rivers and open fields"), 700), map[int]bool{5: true})
	fixed := joined[len(joined)-4096:]
	parent, cancel := context.WithCancel(context.Background())
	ctx, nextEvent, release := WithStreamSharedDecodes(parent)
	defer release()
	nextEvent()
	if r := sc.ScanTextForDLPWithTypedCardView(ctx, joined, card); !r.Clean {
		t.Fatalf("long scan not clean: %s", typedCardResultKey(r))
	}
	cancel()
	got := sc.ScanTextForDLPWithTypedCardView(ctx, fixed, card)
	canceled, stop := context.WithCancel(context.Background())
	stop()
	want := sc.ScanTextForDLPWithTypedCardView(canceled, fixed, card)
	if !got.Incomplete || got.Clean || got.Incomplete != want.Incomplete || got.Clean != want.Clean {
		t.Fatalf("canceled fixed scan: got %s, want %s", typedCardResultKey(got), typedCardResultKey(want))
	}
}
