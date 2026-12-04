// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// The ASCII screen in front of the strict receipt card floor must answer
// exactly what normalizing first answers, for every text.
func TestStrictReceiptCardScreenMatchesNormalizedFloor(t *testing.T) {
	check := func(t *testing.T, text string) {
		t.Helper()
		got, gotFound := strictReceiptCardMatch(text, "")
		want, wantFound := strictReceiptCardMatchNormalized(normalize.ForCardText(text), "")
		if gotFound != wantFound || got.PatternName != want.PatternName || got.Encoded != want.Encoded || got.span != want.span {
			t.Fatalf("%q: screened (%v, %+v), normalized (%v, %+v)", text, gotFound, got, wantFound, want)
		}
	}
	fullwidth := strings.NewReplacer("0", "０", "1", "１", "2", "２", "3", "３", "4", "４", "5", "５", "6", "６", "7", "７", "8", "８", "9", "９")
	for _, pan := range []string{
		cardtest.Issuer("36", 14), cardtest.Issuer("4019", 16), cardtest.Issuer("4019", 19), cardtest.Issuer("37", 15),
	} {
		for _, text := range []string{
			pan, " " + pan + " ", fullwidth.Replace(pan), "id=" + fullwidth.Replace(pan), pan[:len(pan)-1],
			"\u200b" + pan, strings.Join(strings.Split(pan, ""), "\u200b"),
		} {
			check(t, text)
		}
		if _, found := strictReceiptCardMatch(pan, ""); !found {
			t.Fatalf("positive control: %d-digit card not found", len(pan))
		}
		if _, found := strictReceiptCardMatch(fullwidth.Replace(pan), ""); !found {
			t.Fatalf("positive control: %d-digit fullwidth card not found", len(pan))
		}
	}

	pieces := []string{
		"0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "4019", "3622", " ", "-", ".", "a", "x", "\x01", "\u200b", "\u00a0",
		"４", "０", "٤", `4`, `"c":"`, `"}`, "{", "[", "]", "\n", "=", "_",
	}
	r := newTestRand(482)
	for range 20000 {
		var b strings.Builder
		for n := 1 + r.IntN(24); n > 0; n-- {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		check(t, b.String())
	}
}

// A confusable label that needs two card-text normalization passes to read as
// "card_" must still report the card, as the merge base did.
func TestStrictReceiptCardHomoglyphLabelNeedsSecondPass(t *testing.T) {
	pan := "4532" + "0151" + "1283" + "0366"
	for _, text := range []string{"cάrd_" + pan, "{\"x\":\"cάrd_" + pan + "\"}"} {
		m, ok := strictReceiptCardMatch(text, "")
		if !ok {
			t.Fatalf("strictReceiptCardMatch(%q) missed the card", text)
		}
		if !m.hasValueIdentity || m.valueIdentity != sha256.Sum256([]byte(pan)) {
			t.Fatalf("strictReceiptCardMatch(%q) identity does not cover exactly the card digits", text)
		}
	}
}
