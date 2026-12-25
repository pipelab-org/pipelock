// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// A search in batches must return what one search of the whole list returns:
// the same secret, the same kind of match, the same place.
func TestDecodedSecretSearchMatchesWholeList(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 7)) //#nosec G404 -- repeatable test data
	word := func(n int) string {
		const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		var b strings.Builder
		for range n {
			b.WriteByte(letters[rng.IntN(len(letters))])
		}
		return b.String()
	}
	secrets := make([]string, 6)
	for i := range secrets {
		secrets[i] = word(48)
		t.Setenv(fmt.Sprintf("BATCH_VALUE_%d", i), secrets[i])
	}
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = true
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	for _, secret := range secrets {
		if s.knownSecretWindows[secret].len() == 0 {
			t.Fatal("test value isn't indexed")
		}
	}

	matched, partial := 0, 0
	for round := range 300 {
		views := make([]spanTextView, 2*decodedSecretBatchViews+rng.IntN(decodedSecretBatchViews))
		for i := range views {
			views[i] = spanTextView{text: word(20), viewLabel: dlpViewLabel(encodingBase64)}
		}
		for range rng.IntN(5) {
			secret := secrets[rng.IntN(len(secrets))]
			if rng.IntN(3) > 0 {
				from := rng.IntN(20)
				secret = secret[from : from+16+rng.IntN(12)]
			}
			views[rng.IntN(len(views))] = spanTextView{text: word(rng.IntN(9)) + secret + word(3), viewLabel: dlpViewLabel(encodingHex)}
		}

		var want decodedSecretSearch
		for i, secret := range secrets {
			if match, start, end, label, ok := matchDecodedKnownSecret(secret, s.knownSecretWindows[secret], views, newKnownValueWindowHits(views)); ok {
				want = decodedSecretSearch{matched: true, index: i, match: match, start: start, end: end, viewLabel: label}
				break
			}
		}
		got := decodedSecretSearch{scanner: s, secrets: secrets, decodes: &decodingMemo{}}
		held := 0
		for _, view := range views {
			got.add(view)
			held = max(held, len(got.views))
		}
		got.flush()
		if got.matched != want.matched || got.index != want.index || got.match != want.match || got.start != want.start || got.end != want.end || got.viewLabel != want.viewLabel {
			t.Fatalf("round %d: batches found %v #%d %+v [%d:%d] %s, the whole list %v #%d %+v [%d:%d] %s", round,
				got.matched, got.index, got.match, got.start, got.end, got.viewLabel,
				want.matched, want.index, want.match, want.start, want.end, want.viewLabel)
		}
		if held >= decodedSecretBatchViews {
			t.Fatalf("held %d views at once", held)
		}
		if want.matched {
			matched++
			if want.match.partialLen > 0 {
				partial++
			}
		}
	}
	if partial == 0 || matched == partial {
		t.Fatalf("rounds covered %d matches, %d partial; both kinds are needed", matched, partial)
	}
}

func TestDecodedSecretSearchLabelsSource(t *testing.T) {
	d := decodedSecretSearch{}
	add := d.addFrom("url_decoded")
	add(spanTextView{text: "x", viewLabel: dlpViewLabel(encodingHex)})
	add(spanTextView{text: "y", viewLabel: ViewDLPNormalized})
	want := relabelKnownSecretViews([]spanTextView{{text: "x", viewLabel: dlpViewLabel(encodingHex)}, {text: "y", viewLabel: ViewDLPNormalized}}, "url_decoded")
	for i := range want {
		if d.views[i] != want[i] {
			t.Errorf("view %d: %+v, want %+v", i, d.views[i], want[i])
		}
	}
}

// A stop late in the search must not lose a secret an earlier batch found.
func TestDecodedSecretSearchKeepsMatchWhenStopped(t *testing.T) {
	secret := "Zq7vKp2mXw9" + "tRb4nLs6yHd3" + "fGj8cAe5uQo1"
	t.Setenv("STOPPED_SEARCH_VALUE", secret)
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = true
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	encode := func(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) }
	var text strings.Builder
	text.WriteString(encode(encode(secret))) // one layer is found without decoding
	for i := range 2 * decodedSecretBatchViews {
		text.WriteString(" " + encode(fmt.Sprintf("ordinary words for item %06d", i)))
	}
	roots := newKnownSecretRoots(text.String())
	search := func(calls int) (found, stopped bool, left int) {
		inner, stop := context.WithCancel(t.Context())
		defer stop()
		ctx := &stopAfter{Context: inner, stop: stop, calls: calls}
		matches := s.checkSecretsInRoots([]string{secret}, roots, "Environment Variable Leak", "env", &decodingMemo{scanCtx: ctx, scanStop: true})
		return len(matches) == 1, ctx.calls < 0, ctx.calls
	}
	const plenty = 1 << 30
	found, _, left := search(plenty)
	if !found {
		t.Fatal("the full search found nothing")
	}
	if found, stopped, _ := search(plenty - left - 1); !found || !stopped {
		t.Errorf("stopped at its last check: stopped %v, found %v", stopped, found)
	}
	if found, stopped, _ := search(1); found || !stopped {
		t.Errorf("stopped before it searched: stopped %v, found %v", stopped, found)
	}
}
