// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

const otherSeedPhrase12 = "legal winner thank year wave sausage worth useful legal winner thank yellow"

func TestSeedSearchFirstViewGivesTheFinding(t *testing.T) {
	search := newSeedSearch(12, true)
	search.add("an ordinary sentence", "", "first")
	search.add("my words are "+testSeedPhrase12, encodingHex, "second")
	search.add(otherSeedPhrase12, encodingBase64, "third")
	if search.found == nil {
		t.Fatal("no finding")
	}
	got := *search.found
	if got.Encoded != encodingHex || got.span.ViewLabel != "second" || got.PatternName != "BIP-39 Seed Phrase" || got.Severity != "critical" {
		t.Fatalf("finding = %+v, want the second view's", got)
	}
	if !got.hasValueIdentity || got.valueIdentity != sha256.Sum256([]byte(testSeedPhrase12)) {
		t.Fatal("the finding does not identify the phrase alone")
	}
}

func TestSeedSearchKeepsOnlyViewsWithTags(t *testing.T) {
	search := newSeedSearch(12, true)
	first, second := "a "+unicodeTags("one"), unicodeTags("two")+" b"
	for _, view := range []string{"plain", first, first, strings.Repeat("x", 1<<16), testSeedPhrase12} {
		search.add(view, "", "view")
	}
	// A phrase settles the finding, not the search: the decoder still has to read
	// the later views, because running out of allowance there refuses the text.
	search.add(second, "", "view")
	if got := search.takeTagged(); !slices.Equal(got, []string{first, second}) {
		t.Fatalf("tagged views = %q, want each once and in order", got)
	}
	if got := search.takeTagged(); len(got) != 0 {
		t.Fatalf("tagged views handed out twice: %q", got)
	}
}

func TestSeedSearchReadsInvisibleSeparators(t *testing.T) {
	joined := strings.ReplaceAll(testSeedPhrase12, " ", "\u200b")
	search := newSeedSearch(12, true)
	search.add(joined, "", "raw")
	if search.found != nil {
		t.Fatal("the words are already apart in the raw view; the test proves nothing")
	}
	search.addSpaced("no invisible characters", "", "plain")
	search.addSpaced(joined, encodingHex, "raw")
	if search.found == nil || search.found.span.ViewLabel != spanViewLabel("invisible_spaced", "raw") || search.found.Encoded != encodingHex {
		t.Fatalf("finding = %+v, want one from the spaced view", search.found)
	}
}

// Two phrases in one text give one finding, from the view made first.
func TestScanTextForDLP_SeedFindingOrder(t *testing.T) {
	cfg := testConfig()
	cfg.SeedPhraseDetection.Enabled = ptrBool(true)
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	b64 := base64.StdEncoding.EncodeToString([]byte(testSeedPhrase12))
	hexed := hex.EncodeToString([]byte(otherSeedPhrase12))
	for _, tc := range []struct{ name, text, phrase, encoded string }{
		{"plain before encoded", "see " + b64 + " then " + otherSeedPhrase12, otherSeedPhrase12, ""},
		{"first segment", "see " + b64 + " then " + hexed, testSeedPhrase12, encodingBase64},
		{"other first segment", "see " + hexed + " then " + b64, otherSeedPhrase12, encodingHex},
		{"segment before tags", unicodeTags(otherSeedPhrase12) + " then " + b64, testSeedPhrase12, encodingBase64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var found []TextDLPMatch
			for _, m := range s.ScanTextForDLP(t.Context(), tc.text).Matches {
				if m.PatternName == "BIP-39 Seed Phrase" {
					found = append(found, m)
				}
			}
			if len(found) != 1 || found[0].Encoded != tc.encoded || found[0].valueIdentity != sha256.Sum256([]byte(tc.phrase)) {
				t.Fatalf("findings = %+v, want one %q phrase", found, tc.encoded)
			}
		})
	}
}
