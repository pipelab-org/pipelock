// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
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
