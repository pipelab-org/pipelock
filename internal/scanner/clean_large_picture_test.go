// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// TestLargeTextMatchesScanOnImageDataURLs holds the proof to the scan on verified
// pictures, whose bytes the scan reads in place of their base64: with a value in the
// picture, in its header, beside it, on both sides of it, and in a damaged one.
func TestLargeTextMatchesScanOnImageDataURLs(t *testing.T) {
	rounds, seed := largeTextRounds(t, 200)
	plain, screened := inertTestScanner(t, false), inertTestScanner(t, false)
	plain.inertSegmentsOnce.Do(func() {}) // leaves every proof unset
	rng := testrand.New(seed, 1151)
	proved, readable, dirty, missed, damaged := 0, 0, 0, 0, 0
	defer denseStretches(false)
	for round := range rounds {
		denseStretches(round%2 == 1)
		value := func() string {
			if rng.IntN(3) == 0 {
				return "AKIA" + awsTestKeyBody()
			}
			return cleanTextSample(rng)
		}
		picture := func() string {
			var raw []byte
			kind := "png"
			switch rng.IntN(5) {
			case 0:
				raw = pngWithLiteralInTextChunk(t, value())
			case 1:
				raw, kind = jpegWithLiteralInAppSegment(t, value()), "jpeg"
			default:
				raw = randomPNG(t, rng.Uint64())
			}
			if rng.IntN(6) == 0 {
				raw[len(raw)/2] ^= 0x55
				damaged++
			}
			header := "data:image/" + kind
			if rng.IntN(5) == 0 {
				header += ";name=" + strings.Map(func(r rune) rune {
					if r <= ' ' || r > '~' || r == ',' || r == ';' {
						return -1
					}
					return r
				}, value())
			}
			return header + ";base64," + base64.StdEncoding.EncodeToString(raw)
		}
		before, after := ordinaryText(rng, "prose", 300+rng.IntN(1500)), ordinaryText(rng, "json", 300+rng.IntN(600))
		sample := value()
		half := rng.IntN(len(sample) + 1)
		var text string
		switch rng.IntN(6) {
		case 0:
			text = before + sample[:half] + picture() + sample[half:] + after
		case 1:
			text = before + sample + " " + picture() + " " + after
		case 2:
			text = picture()
		case 3:
			text = before + picture() + " " + picture() + after
		default:
			text = before + ` {"image_url":{"url":"` + picture() + `"}} ` + after
		}
		verdicts := &inertVerdicts{c: screened.inertSegmentsFor("")}
		proof := newLargeText(t.Context(), verdicts, cleanTextPolicy{}, len(text)).prove(text, text)
		opts := textDLPOptions{scanSecretLeak: true}
		want := plain.scanTextDLPViewsFull(t.Context(), text, text, opts, &assembledAllowance{})
		wantClean := reflect.DeepEqual(want, TextDLPResult{Clean: true}) || onlyRanOut(want)
		switch {
		case proof == provedClean && !wantClean:
			t.Fatalf("proved a text clean, but the scan found %+v\n%q", want, text)
		case proof == provedClean:
			proved++
		case proof == provedReadable:
			readable++
			if got, whole := screened.scanTextDLPParts(t.Context(), text, text, opts, &assembledAllowance{}, true); whole && !sameButForLimit(got, want) {
				t.Fatalf("the readable half of the scan found %+v, the scan %+v\n%q", got, want, text)
			}
		case wantClean:
			missed++
		default:
			dirty++
		}
	}
	t.Logf("proved=%d readable=%d dirty=%d missed=%d damaged=%d", proved, readable, dirty, missed, damaged)
	if proved < rounds/4 || readable < rounds/10 || dirty < rounds/40 || missed > rounds/4 {
		t.Fatalf("vacuous corpus: proved=%d readable=%d dirty=%d missed=%d", proved, readable, dirty, missed)
	}
}

// TestLargeTextReadsTagsAsTheScanDoes covers the characters and the stray bytes that make
// the scan read textual encodings a second time, without what is invisible.
func TestLargeTextReadsTagsAsTheScanDoes(t *testing.T) {
	plain, screened := inertTestScanner(t, false), inertTestScanner(t, false)
	plain.inertSegmentsOnce.Do(func() {}) // leaves every proof unset
	key, around := "AKIA"+awsTestKeyBody(), ordinaryText(testrand.New(8, 1150), "prose", largeTextMinBytes)
	found, strayProved := 0, 0
	for _, mark := range []string{"", "\U000e0000", "\U000e0001", "\U000e0002", "\U000e001f", "\U000e0041", "\U000e007f", "\xf3\xa0\x80", "\xf3\xa0\x81", "\xf3\xa0"} {
		for _, hidden := range []string{"", mark, "\u200b", "\u200b" + mark, "\x01"} {
			for _, value := range []string{
				key, key[:9] + hidden + key[9:], key[:9] + "=" + hidden + "\n" + key[9:], key[:9] + "=" + hidden + "\r\n" + key[9:],
				key[:9] + "=" + hidden + fmt.Sprintf("%02X", key[9]) + key[10:], "ordinary=" + hidden + "\nwords",
			} {
				for _, text := range []string{around + value + " " + around + mark, around + mark + around + `"` + value + `"`, around + `"` + mark + value + `" ` + around} {
					proof := newLargeText(t.Context(), &inertVerdicts{c: screened.inertSegmentsFor("")}, cleanTextPolicy{}, len(text))
					clean := proof.cleanField(text, text)
					want := plain.scanTextDLPViewsFull(t.Context(), text, text, textDLPOptions{scanSecretLeak: true}, &assembledAllowance{})
					if clean && !want.Clean {
						t.Fatalf("proved a text clean, but the scan found %+v in %q beside %q", want.Matches, value, mark)
					}
					if !want.Clean {
						found++
					}
					if clean && normalize.ContainsTags(text) {
						strayProved++
					}
				}
			}
		}
	}
	if found < 100 || strayProved == 0 {
		t.Fatalf("vacuous corpus: the scan found %d, %d proved with stray bytes", found, strayProved)
	}
}

// TestPictureHeaderBesideText: without the picture its header follows the text, and a
// value may go on from one to the other. Only the full scan reads the two together.
func TestPictureHeaderBesideText(t *testing.T) {
	s := inertTestScanner(t, false)
	base := base64.StdEncoding.EncodeToString(randomPNG(t, 5))
	text := ordinaryText(testrand.New(9, 1150), "prose", largeTextMinBytes)
	const name = " ?pass" + "word="
	verdicts := &inertVerdicts{c: s.inertSegmentsFor("")}
	for _, tt := range []struct {
		name, field string
		want        textProof
	}{
		{"value in the text", text + name + "correct-horse data:image/png;base64," + base, provedReadable},
		{"name before a bare picture", text + name + "data:image/png;base64," + base, provedClean},
		{"name before a header", text + name + "data:image/png;name=a;base64," + base, unproved},
	} {
		if got := newLargeText(t.Context(), verdicts, cleanTextPolicy{}, len(tt.field)).prove(tt.field, tt.field); got != tt.want {
			t.Errorf("%s: proof = %d, want %d", tt.name, got, tt.want)
		}
	}
}
