// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"fmt"
	"reflect"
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

// The rolling and fixed windows share a typed card view but have distinct
// text charges. Each scan must match a fresh scan.
func TestTypedCardViewCleanReuseParity(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(func() { sc.Close() })

	awsKey := strings.Join([]string{"AK", "IA", "IOSFODNN7", "EXAMPLE"}, "")
	cardPieces := []string{"4111", "1111", "1111", "1111"}
	english := strings.Fields("On Monday begin at the garden and continue to the museum because the paths are quieter then")
	japanese := strings.Fields("朝日 川辺 山道 公園 青空 白雲 図書館 市場 駅 劇場")

	englishJoined, englishCard := typedCardRollingViews(typedCardProse(english, 900), map[int]bool{3: true, 40: true})
	japaneseJoined, japaneseCard := typedCardRollingViews(typedCardProse(japanese, 700), map[int]bool{7: true})
	cardValues := append(typedCardProse(english, 600), cardPieces...)
	cardNumbers := map[int]bool{600: true, 601: true, 602: true, 603: true}
	cardJoined, cardCard := typedCardRollingViews(cardValues, cardNumbers)

	fixedOf := func(joined string) string { return joined[len(joined)-4096:] }
	for _, view := range []struct{ name, card string }{
		{"fixed window decode charge", englishCard},
		{"printable typed view", "quiet garden"},
	} {
		t.Run(view.name, func(t *testing.T) {
			scan := func(warm bool) (TextDLPResult, int) {
				ctx, nextEvent, release := WithStreamSharedDecodes(context.Background())
				defer release()
				nextEvent()
				if warm {
					if r := sc.ScanTextForDLPWithTypedCardView(ctx, englishJoined, view.card); !r.Clean {
						t.Fatalf("priming scan: %+v", r)
					}
				}
				allowance := &assembledAllowance{}
				opts := textDLPOptions{emitWarns: true, scanSecretLeak: true, typedCardView: true}
				r := sc.scanTextDLPViewsWithAllowance(ctx, fixedOf(englishJoined), view.card, opts, allowance)
				return r, allowance.used
			}
			cold, coldUsed := scan(false)
			warm, warmUsed := scan(true)
			if !cold.Clean || coldUsed == 0 || coldUsed != warmUsed || !reflect.DeepEqual(cold, warm) {
				t.Fatalf("cold charged %d: %+v, warm charged %d: %+v", coldUsed, cold, warmUsed, warm)
			}
		})
	}

	cases := []struct {
		name          string
		joined, card  string
		fixed         string
		wantFixedFind bool
	}{
		{name: "clean english", joined: englishJoined, card: englishCard, fixed: fixedOf(englishJoined)},
		{name: "clean japanese", joined: japaneseJoined, card: japaneseCard, fixed: fixedOf(japaneseJoined)},
		{name: "secret only in fixed window", joined: englishJoined, card: englishCard, fixed: fixedOf(englishJoined) + " " + awsKey, wantFixedFind: true},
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
			if _, ok := contextDecodes(ctx, false).checkCardClean(sc, tc.card, false, false); ok {
				t.Fatal("typed scan recorded a card proof")
			}

			gotFixed := sc.ScanTextForDLPWithTypedCardView(ctx, tc.fixed, tc.card)
			wantFixed := sc.ScanTextForDLPWithTypedCardView(context.Background(), tc.fixed, tc.card)
			if typedCardResultKey(gotFixed) != typedCardResultKey(wantFixed) {
				t.Fatalf("fixed scan:\n got %s\nwant %s", typedCardResultKey(gotFixed), typedCardResultKey(wantFixed))
			}
			if len(gotFixed.Findings()) > 0 != tc.wantFixedFind {
				t.Fatalf("fixed scan findings %s, want findings=%v", typedCardResultKey(gotFixed), tc.wantFixedFind)
			}

			// Check the same bytes as untyped input as well.
			gotUntyped := sc.ScanTextForDLPWithCardView(ctx, tc.fixed, tc.card)
			wantUntyped := sc.ScanTextForDLPWithCardView(context.Background(), tc.fixed, tc.card)
			if typedCardResultKey(gotUntyped) != typedCardResultKey(wantUntyped) {
				t.Fatalf("untyped scan:\n got %s\nwant %s", typedCardResultKey(gotUntyped), typedCardResultKey(wantUntyped))
			}
		})
	}
}

// Even a matching untyped proof must not suppress the typed card pass.
func TestTypedCardViewCleanReuseRespectsAllowance(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(func() { sc.Close() })

	// Only the card pass finds this card: the value is an encoded string, so
	// neither the non-card text pass nor the typed number runs can see it.
	encodedCard := base64.StdEncoding.EncodeToString([]byte(strings.Join([]string{"4111", "1111", "1111", "1111"}, "")))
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
	contextDecodes(ctx, false).recordCardClean(sc, card, false, false, maxDecodeTotalBytes)
	got := sc.ScanTextForDLPWithTypedCardView(ctx, fixed, card)
	if typedCardResultKey(got) != typedCardResultKey(want) {
		t.Fatalf("over-allowance proof changed the scan:\n got %s\nwant %s", typedCardResultKey(got), typedCardResultKey(want))
	}

	// A proof for different bytes or for untyped scans proves nothing here.
	nextEvent()
	shared := contextDecodes(ctx, false)
	shared.recordCardClean(sc, card+" ", false, false, 0)
	shared.recordCardClean(sc, card, false, false, 0)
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
