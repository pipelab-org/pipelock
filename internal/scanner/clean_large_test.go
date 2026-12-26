// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

var largeTextWords = strings.Fields(`the service returns a list of items for every account and each page
holds up to fifty records sorted by creation date when a client asks for more the next cursor points at the
following page teams keep their own copy of this data in a small table and refresh it every hour because
reports are read in the morning weather traffic and shipping times change during the day so numbers can
differ between two screens we recommend checking the summary first then opening details for one order
support staff see the same view with a few extra columns such as region warehouse carrier and notes`)

// ordinaryText returns n bytes of one everyday shape.
func ordinaryText(rng *rand.Rand, shape string, n int) string {
	word := func() string { return largeTextWords[rng.IntN(len(largeTextWords))] }
	sentence := func() string {
		words := make([]string, 6+rng.IntN(12))
		for i := range words {
			words[i] = word()
		}
		return strings.ToUpper(words[0][:1]) + strings.Join(words, " ")[1:] + "."
	}
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		switch shape {
		case "prose":
			b.WriteString(sentence())
			b.WriteString([]string{" ", " ", "\n", "\n\n"}[rng.IntN(4)])
		case "json":
			line, _ := json.Marshal(map[string]any{
				"id": i, "name": word() + "-" + word(), "count": rng.IntN(100000), "price": float64(rng.IntN(100000)) / 100,
				"at": fmt.Sprintf("2026-%02d-%02dT%02d:%02d:00Z", 1+rng.IntN(12), 1+rng.IntN(28), rng.IntN(24), rng.IntN(60)), "text": sentence(),
			})
			b.Write(line)
			b.WriteByte('\n')
		case "log":
			_, _ = fmt.Fprintf(&b, "2026-12-%02dT%02d:%02d:%02d.%03dZ INFO %s/%s: %s took=%dms rows=%d\n", 1+rng.IntN(28),
				rng.IntN(24), rng.IntN(60), rng.IntN(60), rng.IntN(1000), word(), word(), sentence(), rng.IntN(900), rng.IntN(5000))
		case "code":
			_, _ = fmt.Fprintf(&b, "func %s%d(%s []byte, n int) (%s string, err error) {\n\tif n > %d && len(%s) != 0 {\n\t\treturn fmt.Sprintf(\"%%s: %%d\\n\", %q, n+%d), nil // %s\n\t}\n}\n",
				word(), i, word(), word(), rng.IntN(1<<20), word(), word(), rng.IntN(99), sentence())
		case "html":
			_, _ = fmt.Fprintf(&b, "<div class=\"card col-%d\"><h2 id=\"s%d\">%s</h2><p>%s &amp; %s</p><a href=\"https://www.vendor.example/items/%d?page=%d&amp;sort=%s\">%s</a></div>\n",
				rng.IntN(12), i, word(), sentence(), word(), rng.IntN(9999), rng.IntN(40), word(), word())
		case "unicode":
			b.WriteString(sentence() + []string{" \u201cquoted\u201d ", " caf\u00e9 \u2014 ", " \u4f60\u597d\u4e16\u754c ", " \u2192 ", " \U0001f600 ", " \u043f\u0440\u0438\u0432\u0435\u0442 "}[rng.IntN(6)])
		case "base64":
			line := make([]byte, 57)
			for at := range line {
				line[at] = byte(rng.Uint32() & 0xff)
			}
			b.WriteString(base64.StdEncoding.EncodeToString(line) + "\n")
		}
	}
	return b.String()[:n]
}

// plantSamples inserts a few samples, some of them cut by a character that one
// reading of the text removes and another stops at.
func plantSamples(rng *rand.Rand, text string) string {
	breaks := []string{"\t", "\n", "\r\n", "\x01", "\v", "\u200b", "\u00ad", "\ufffd", "=\n", "#", ".", " ", "\"", "=", "/"}
	for range 1 + rng.IntN(5) {
		sample := cleanTextSample(rng)
		if rng.IntN(6) == 0 {
			var file bytes.Buffer
			archive := gzip.NewWriter(&file)
			_, _ = archive.Write([]byte(sample))
			_ = archive.Close()
			sample = " " + base64.StdEncoding.EncodeToString(file.Bytes()[:file.Len()-rng.IntN(3)*5]) + " "
		}
		for range rng.IntN(3) {
			at := rng.IntN(len(sample) + 1)
			sample = sample[:at] + breaks[rng.IntN(len(breaks))] + sample[at:]
		}
		// A check that reads bytes must step over a whole character beside a value.
		if beside := []string{"\u03bb", "\u4f60", "\U0001f600", "\u017f", "\u00e9"}; rng.IntN(4) == 0 {
			sample = beside[rng.IntN(len(beside))] + sample + beside[rng.IntN(len(beside))]
		}
		at := rng.IntN(len(text) + 1)
		text = text[:at] + sample + text[at:]
	}
	return text
}

// layeredText encodes text up to three times and lays each result out in lines or
// groups, as mail and certificates do. The whole text is then one value, however
// long it is.
func layeredText(rng *rand.Rand, text string) string {
	encoders := []func([]byte) string{
		base64.StdEncoding.EncodeToString, base64.RawURLEncoding.EncodeToString, base32.StdEncoding.EncodeToString,
		base32.HexEncoding.EncodeToString, hex.EncodeToString,
	}
	gaps := []string{"", "", " ", " ", "\n", "\r\n", "\t", "  ", ", ", ".", "-", "\"", "/", ":"}
	for range 1 + rng.IntN(3) {
		if len(text) > 1<<14 {
			break
		}
		coded, gap, width := encoders[rng.IntN(len(encoders))]([]byte(text)), gaps[rng.IntN(len(gaps))], 4+rng.IntN(90)
		var b strings.Builder
		for ; len(coded) > width; coded = coded[width:] {
			b.WriteString(coded[:width] + gap)
		}
		text = b.String() + coded
	}
	return text
}

// denseStretches makes the proof cut a text wherever it may.
func denseStretches(on bool) { largeTextDenseCuts = on }

var largeTextShapes = []string{"prose", "json", "log", "code", "html", "unicode", "base64"}

func largeTextRounds(t *testing.T, rounds int) (int, uint64) {
	t.Helper()
	seed, rounds := parseInertSeedAndRounds(rounds, rounds/10, 1)
	return rounds, seed
}

// Most tests ask for a clean proof alone.
func (t *largeText) cleanField(text, cards string) bool { return t.prove(text, cards) == provedClean }

func (s *Scanner) cleanLargeField(ctx context.Context, text, cards string) bool {
	return s.proveLargeField(ctx, text, cards, cleanTextPolicy{}) == provedClean
}

func (s *Scanner) cleanAnyField(ctx context.Context, text, cards string) bool {
	return s.proveAnyField(ctx, text, cards, cleanTextPolicy{}) == provedClean
}

// sameButForLimit compares the whole results, allowing a clean proof when the
// full scan refused solely because it used up its decode allowance.
func sameButForLimit(readable, full TextDLPResult) bool {
	return reflect.DeepEqual(readable, full) ||
		onlyRanOut(full) && reflect.DeepEqual(readable, TextDLPResult{Clean: true})
}

// onlyRanOut reports that the full scan refused text only because it used up
// its decode allowance, which the proof does not spend.
func onlyRanOut(result TextDLPResult) bool {
	if result.Incomplete || len(result.InformationalMatches) != 0 {
		return false
	}
	for _, match := range result.Matches {
		if match.PatternName != UninspectableEncodedContentPattern || match.InspectionDetail() != "" {
			return false
		}
	}
	return len(result.Matches) != 0
}

// TestLargeTextMatchesScan holds the proof for large texts to the scan it
// replaces: ordinary text of every shape, with and without a value planted
// whole, split, escaped or encoded somewhere in it.
func TestLargeTextMatchesScan(t *testing.T) {
	rounds, seed := largeTextRounds(t, 200)
	for _, secret := range []bool{false, true} {
		t.Run(fmt.Sprintf("secret=%v", secret), func(t *testing.T) {
			plain, screened := inertTestScanner(t, secret), inertTestScanner(t, secret)
			plain.inertSegmentsOnce.Do(func() {}) // leaves every proof unset
			rng := testrand.New(seed, 77)
			ordinary, provedOrdinary := map[string]int{}, map[string]int{}
			proved, dirty, missed, reasons := 0, 0, 0, map[string]int{}
			booked, readable := 0, 0
			defer denseStretches(false)
			for round := range rounds {
				denseStretches(round%2 == 1)
				shape := largeTextShapes[rng.IntN(len(largeTextShapes))]
				text := ordinaryText(rng, shape, largeTextMinBytes+rng.IntN(1<<(10+rng.IntN(4))))
				planted := rng.IntN(3) != 0
				if planted {
					text = plantSamples(rng, text)
				}
				if rng.IntN(6) == 0 {
					text = layeredText(rng, text)
				}
				inbound := rng.IntN(4) == 0
				opts := textDLPOptions{scanSecretLeak: !inbound}
				// Request bodies are scanned under a context that also reports
				// attachments the scan could not read, within a limit of its own.
				ctx, unread, fullCtx := t.Context(), func() string { return "" }, t.Context()
				if rng.IntN(2) == 0 {
					limit := []int{0, 1 + rng.IntN(1<<8), 1 << 12, maxDecodeTotalBytes}[rng.IntN(4)]
					ctx, _ = WithHTTPUploadCompression(ctx, limit)
					fullCtx, unread = WithHTTPUploadCompression(fullCtx, limit)
				}
				verdicts, policy := &inertVerdicts{c: screened.inertSegmentsFor("")}, cleanTextPolicy{inbound: inbound}
				proof := newLargeText(ctx, verdicts, policy, len(text)).prove(text, text)
				clean := proof == provedClean
				want := plain.scanTextDLPViewsFull(fullCtx, text, text, opts, &assembledAllowance{})
				if reason := unread(); clean && reason != "" {
					t.Fatalf("proved a text clean that has an unreadable attachment: %s\n%q", reason, text)
				}
				if proof == provedReadable {
					if got, whole := screened.scanTextDLPParts(ctx, text, text, opts, &assembledAllowance{}, true); whole {
						readable++
						if !sameButForLimit(got, want) {
							t.Fatalf("the readable half of the scan of a %s text found %+v, the scan %+v\n%q", shape, got, want, text)
						}
					}
				}
				if got, full := httpUploadCompressionFrom(ctx), httpUploadCompressionFrom(fullCtx); got != nil {
					if got.unread.kind != "" || proof == unproved && len(got.reads) != 0 {
						t.Fatalf("the proof left something in the upload's record: %+v\n%q", got.unread, text)
					}
					// The proof also reads words the scan can tell are parts of longer
					// ones, a few bytes each. It must not book less than the scan.
					if spent := full.remaining - got.remaining; proof != unproved && !onlyRanOut(want) && (spent < 0 || spent > zlibConfirmBytes) {
						t.Fatalf("the proof books %d reads and leaves %d bytes, the scan %d and %d\n%q", len(got.reads), got.remaining, len(full.reads), full.remaining, text)
					}
					if clean && len(got.reads) != 0 {
						booked++
					}
				}
				wantClean := reflect.DeepEqual(want, TextDLPResult{Clean: true}) || onlyRanOut(want)
				if clean && !wantClean {
					t.Fatalf("proved a %s text clean, but the scan found %+v\n%q", shape, want, text)
				}
				switch {
				case clean:
					proved++
				case wantClean:
					missed++
					proof := newLargeText(t.Context(), verdicts, policy, len(text))
					proof.cleanField(text, text)
					reasons[proof.why]++
				default:
					dirty++
				}
				if !planted && wantClean {
					ordinary[shape]++
					if clean {
						provedOrdinary[shape]++
					}
				}
			}
			t.Logf("proved=%d readable=%d dirty=%d missed=%d %v ordinary=%v proved=%v booked=%d", proved, readable, dirty, missed, reasons, ordinary, provedOrdinary, booked)
			if proved < rounds/5 || dirty < rounds/10 || readable < rounds/20 {
				t.Fatalf("vacuous corpus: proved=%d readable=%d dirty=%d", proved, readable, dirty)
			}
		})
	}
}

// TestLargeTextReadsRawSegments pins a miss the comparison above once found: a
// soft line break makes the scan look for known values in the segments of the
// text as it was before line breaks were removed.
func TestLargeTextReadsRawSegments(t *testing.T) {
	s := inertTestScanner(t, true)
	carrier := base32.StdEncoding.EncodeToString([]byte(inertTestSecret))
	filler := strings.Repeat("each page holds up to fifty records. ", 30)
	text := filler + "s\n" + carrier[:len(carrier)-2] + "=\n" + filler
	if s.cleanLargeField(t.Context(), text, text) {
		t.Fatal("proved a text with an encoded known value clean")
	}
	if result := s.ScanTextForDLP(t.Context(), text); result.Clean {
		t.Fatal("the scan missed the known value")
	}
}

// TestAutomataStepOverWholeCharacters covers a value right after a character of
// two, three or four bytes, in the automata of every pattern that has one.
func TestAutomataStepOverWholeCharacters(t *testing.T) {
	s := inertTestScanner(t, false)
	plan, lazy, tried := s.inertSegmentsFor("").plan, &lazyDFAs{}, 0
	for _, value := range []string{"219-" + "09-" + "9999", "AKIA" + "QZ7RNP4XWM2KTJ8L", "ghp_" + strings.Repeat("aB3dE6gH9", 4)} {
		for pattern, proof := range plan.proofs {
			dfas := proof.automata()
			for i := range dfas {
				if dfas[i].rejects(value, lazy) || dfas[i].rejects(" "+value, lazy) {
					continue
				}
				tried++
				for _, before := range []string{"\u03bb", "\u4f60", "\U0001f600", "\ufffd"} {
					if dfas[i].rejects(before+value, lazy) {
						t.Errorf("%s: missed after %q", pattern.name, before)
					}
				}
			}
		}
	}
	if tried < 3 {
		t.Fatalf("only %d automata accept a value", tried)
	}
}

// TestLargeTextReadsJoinedWhole pins a miss found by reading: without its spaces
// the whole text is one segment. The scan decodes it as such even where it is too
// long to be decoded with the spaces in it.
func TestLargeTextReadsJoinedWhole(t *testing.T) {
	s := inertTestScanner(t, false)
	rng := testrand.New(5, 5)
	found := 0
	for _, encode := range []func([]byte) string{base64.StdEncoding.EncodeToString, base64.RawURLEncoding.EncodeToString, base32.StdEncoding.EncodeToString, hex.EncodeToString} {
		noise := make([]byte, 6000)
		for i := range noise {
			noise[i] = byte(rng.Uint32() & 0xff)
		}
		value := string(noise[:3000]) + " " + "AKIA" + "QZ7RNP4XWM2KTJ8L" + " " + string(noise[3000:])
		coded := base64.RawURLEncoding.EncodeToString([]byte(encode([]byte(value))))
		var text strings.Builder
		for ; len(coded) > 60; coded = coded[60:] {
			text.WriteString(coded[:60] + " ")
		}
		text.WriteString(coded)
		if s.scanTextDLPViewsFull(t.Context(), text.String(), text.String(), textDLPOptions{scanSecretLeak: true}, &assembledAllowance{}).Clean {
			continue
		}
		found++
		if s.cleanLargeField(t.Context(), text.String(), text.String()) {
			t.Error("proved a text with a doubly encoded value clean")
		}
	}
	if found < 3 {
		t.Fatalf("the scan finds only %d of the values", found)
	}
}

// TestLargeTextSplitHexKeepsCardDelimiters covers a card in split hex whose line
// breaks keep it apart from the digits beside it.
func TestLargeTextSplitHexKeepsCardDelimiters(t *testing.T) {
	s := inertTestScanner(t, false)
	filler := strings.Repeat("each page holds up to fifty records. ", 30)
	for _, delimiter := range []string{"\n", "\t", "\r\n"} {
		for _, beside := range []string{"77", "1234", "98765432", "1234567890123", "55555555555555555555"} {
			carrier := hex.EncodeToString([]byte(beside + delimiter + "4532" + "0151" + "1283" + "0366" + delimiter + beside))
			text := filler + "\"" + carrier[:16] + "\",\"" + carrier[16:] + "\" " + filler
			result := s.scanTextDLPViewsFull(t.Context(), text, text, textDLPOptions{scanSecretLeak: true}, &assembledAllowance{})
			if result.Clean && len(result.InformationalMatches) == 0 {
				t.Fatalf("the scan missed the card between %q%q", beside, delimiter)
			}
			if s.cleanLargeField(t.Context(), text, text) {
				t.Fatalf("proved a split card between %q%q clean", beside, delimiter)
			}
		}
	}
}

// TestLargeTextMatchesScanAcrossConfigs repeats the comparison for every
// configuration the short proofs are held to: presets, rule bundles, custom
// patterns, replaced card rules, known values and seed settings.
func TestLargeTextMatchesScanAcrossConfigs(t *testing.T) {
	// With these every large text gets the full scan. Any other configuration that
	// ends up there has lost the proof.
	fullScan := []string{
		"custom_short_2", "custom_keywords", "card_replaced_luhn",
		"custom_extra_luhn", "custom_empty_optional", "custom_empty_star", "secrets_file_short_zero_nibble", "secrets_file_non_ascii",
	}
	// These name one character outside ASCII. A text with any other gets the full
	// scan, so how many are proved depends on the texts drawn. What they prove is
	// covered by TestLargeTextRulesThatNameOneCharacter.
	oneCharacter := []string{"custom_non_ascii_literal", "custom_non_ascii_greek", "custom_foreign_letter"}
	seed, rounds := parseInertSeedAndRounds(12, 6, 11)
	for idx, tc := range cleanProofConfigCases() {
		if skipConfigUnderRace(idx) {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			plain, screened := buildScannerPair(t, tc.build(t))
			eligible := screened.inertSegmentsFor("") != nil
			rng := testrand.New(seed+uint64(idx&0xffff)*7919, 83)
			proved, dirty, missed := 0, 0, 0
			defer denseStretches(false)
			for round := range rounds {
				denseStretches(round%2 == 1)
				text := ordinaryText(rng, largeTextShapes[rng.IntN(len(largeTextShapes))], largeTextMinBytes+rng.IntN(3000))
				if rng.IntN(3) != 0 {
					for range 1 + rng.IntN(2) {
						at := rng.IntN(len(text) + 1)
						text = text[:at] + configSampleText(rng, tc.planted) + text[at:]
					}
				}
				clean := screened.cleanLargeField(t.Context(), text, text)
				want := plain.scanTextDLPViewsFull(t.Context(), text, text, textDLPOptions{scanSecretLeak: true}, &assembledAllowance{})
				wantClean := reflect.DeepEqual(want, TextDLPResult{Clean: true}) || onlyRanOut(want)
				if clean && !wantClean {
					t.Fatalf("proved a text clean, but the scan found %+v\n%q", want, text)
				}
				switch {
				case clean:
					proved++
				case wantClean:
					missed++
				default:
					dirty++
				}
			}
			t.Logf("eligible=%v proved=%d dirty=%d missed=%d", eligible, proved, dirty, missed)
			if rounds >= 6 && (proved == 0) != slices.Contains(fullScan, tc.name) && !slices.Contains(oneCharacter, tc.name) {
				t.Fatalf("proved %d of %d large texts", proved, rounds)
			}
		})
	}
}

// TestLargeTextRulesThatNameOneCharacter: such a rule keeps the proof for texts
// without other characters outside ASCII, and only for those.
func TestLargeTextRulesThatNameOneCharacter(t *testing.T) {
	seen := 0
	for _, tc := range cleanProofConfigCases() {
		if !slices.Contains([]string{"custom_non_ascii_literal", "custom_non_ascii_greek", "custom_foreign_letter"}, tc.name) {
			continue
		}
		seen++
		plain, s := buildScannerPair(t, tc.build(t))
		// The words of prose, read as encoded data, decode to characters of any
		// script. Brackets and quotes keep code from being read so.
		filler := ordinaryText(testrand.New(5, 9), "code", largeTextMinBytes)
		value := filler + tc.planted[0] + " " + filler
		found := "other scripts"
		if plain.scanTextDLPViewsFull(t.Context(), value, value, textDLPOptions{scanSecretLeak: true}, &assembledAllowance{}).Clean {
			found = "" // normalization drops the accent the rule asks for
		}
		for _, c := range []struct {
			name, text, why string
		}{
			{"no other script", filler + filler, ""},
			{"another letter", filler + "\u05d0 " + filler, "other scripts"},
			{"the value", value, found},
		} {
			proof := newLargeText(t.Context(), &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, 2*len(c.text))
			if clean := proof.cleanField(c.text, c.text); clean != (c.why == "") || proof.why != c.why {
				t.Errorf("%s, %s: clean %v, declined by %q", tc.name, c.name, clean, proof.why)
			}
		}
	}
	if seen != 3 {
		t.Fatalf("%d of the three rules are left", seen)
	}
}

// TestLargeTextReadsSegmentEdges pins misses the comparison once found.
// Each value ends with its segment or, for the card in a URL, at a tab. In the
// normalized whole text the next character runs on from it. The last one is a URL
// that starts only in the raw text.
func TestLargeTextReadsSegmentEdges(t *testing.T) {
	s := inertTestScanner(t, false)
	filler := strings.Repeat("each page holds up to fifty records. ", 30)
	for _, carrier := range []string{"ZGQ2TGMR" + "QGE2TCMJ" + "SHAZTAMZWGY=2n", "e/f746f6b" + "656e3d4b" + "64383f", "http://#51#5256" + "98765432\tr", "\u0435http://.a"} {
		text := filler + carrier + " " + filler
		if s.cleanLargeField(t.Context(), text, text) {
			t.Fatalf("proved %q clean", carrier)
		}
		if s.ScanTextForDLP(t.Context(), text).Clean {
			t.Fatalf("the scan missed the value in %q", carrier)
		}
	}
}

// TestLargeTextReadsSpacedCards writes a card number with every separator between
// groups of every size, beside payment words and other digits.
func TestLargeTextReadsSpacedCards(t *testing.T) {
	s := inertTestScanner(t, false)
	number := "4532" + "0151" + "1283" + "0366"
	filler := strings.Repeat("each page holds up to fifty records. ", 40)
	found, proved := 0, 0
	for _, separator := range []string{"", ".", " ", "-", ", ", "/", "_", ":", "\n", "\t", "\"", "#"} {
		for group := 1; group <= 8; group += 1 + group/4 {
			var written strings.Builder
			for i := 0; i < len(number); i += group {
				if i > 0 {
					written.WriteString(separator)
				}
				written.WriteString(number[i:min(i+group, len(number))])
			}
			for _, around := range [][2]string{{"", ""}, {"visa: ", " exp 12/27"}, {"1234567 ", " 98765432109876543210"}, {"0", ".5"}} {
				text := filler + around[0] + written.String() + around[1] + " " + filler
				clean := s.cleanLargeField(t.Context(), text, text)
				result := s.scanTextDLPViewsFull(t.Context(), text, text, textDLPOptions{scanSecretLeak: true}, &assembledAllowance{})
				switch {
				case !result.Clean || len(result.InformationalMatches) != 0:
					if found++; clean {
						t.Errorf("proved %q clean", around[0]+written.String()+around[1])
					}
				case clean:
					proved++
				}
			}
		}
	}
	if found < 30 || proved < 30 {
		t.Fatalf("vacuous: found=%d proved=%d", found, proved)
	}
}

// TestLargeTextReadsEncodedCardsInURLs covers cards a URL carries encoded, ended
// by a line or column break that normalization removes.
func TestLargeTextReadsEncodedCardsInURLs(t *testing.T) {
	s := inertTestScanner(t, false)
	filler := strings.Repeat("each page holds up to fifty records. ", 30)
	card := []byte("4532" + "0151" + "1283" + "0366")
	found := 0
	for _, encoded := range []string{base64.StdEncoding.EncodeToString(card), base64.RawURLEncoding.EncodeToString(card), base32.StdEncoding.EncodeToString(card)} {
		for _, place := range []string{"x?q=", "", "#"} {
			for _, end := range []string{"\t", "\n", "\r\n"} {
				text := filler + "https://api.vendor.example/" + place + encoded + end + "next " + filler
				result := s.scanTextDLPViewsFull(t.Context(), text, text, textDLPOptions{scanSecretLeak: true}, &assembledAllowance{})
				if result.Clean && len(result.InformationalMatches) == 0 {
					continue
				}
				found++
				if s.cleanLargeField(t.Context(), text, text) {
					t.Errorf("proved a card encoded as %q%q%q clean", place, encoded, end)
				}
			}
		}
	}
	if found < 9 {
		t.Fatalf("the scan finds only %d of the cards", found)
	}
}

// TestLargeTextMatchesScanOnTypedFields covers the joined fields of a JSON
// request, whose card text is kept apart: typed, empty, or the text itself.
//
// Loaded presets carry patterns that make terminal reassembly keep a text's
// kind, which the default configuration does not, so both are covered.
func TestLargeTextMatchesScanOnTypedFields(t *testing.T) {
	for name, build := range map[string]func(*testing.T) *config.Config{
		"defaults": func(*testing.T) *config.Config { return defaultCleanProofConfig() },
		"balanced": loadPresetConfig("balanced"),
	} {
		t.Run(name, func(t *testing.T) {
			plain, screened := buildScannerPair(t, build(t))
			if insensitive := screened.reassemblyPlan.kindInsensitive; insensitive != (name == "defaults") {
				t.Fatalf("kindInsensitive = %v: the two configurations no longer cover both cases", insensitive)
			}
			compareTypedFields(t, plain, screened)
		})
	}
}

func compareTypedFields(t *testing.T, plain, screened *Scanner) {
	t.Helper()
	rounds, seed := largeTextRounds(t, 100)
	rng := testrand.New(seed, 91)
	proved, dirty, missed := 0, 0, 0
	defer denseStretches(false)
	for round := range rounds {
		denseStretches(round%2 == 1)
		var fields []any
		for range 3 + rng.IntN(8) {
			switch rng.IntN(4) {
			case 0:
				fields = append(fields, json.Number(strconv.Itoa(rng.IntN(1<<30))))
			case 1:
				fields = append(fields, json.RawMessage(validOr(cleanDocumentSample(rng), "7")))
			default:
				text := ordinaryText(rng, largeTextShapes[rng.IntN(len(largeTextShapes))], 200+rng.IntN(900))
				if rng.IntN(4) == 0 {
					text = plantSamples(rng, text)
				}
				fields = append(fields, map[string]any{"role": "user", "content": text, "n": rng.IntN(1 << 20)})
			}
		}
		body, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		extracted := extract.AllStringsFromJSONResult(body)
		var texts []string
		for _, atom := range extracted.Atoms {
			texts = append(texts, atom.Text)
		}
		text, cards := strings.Join(texts, "."), extract.JoinCardAtoms(extracted.Atoms, ".")
		opts := textDLPOptions{scanSecretLeak: true, typedCardView: true}
		switch rng.IntN(4) {
		case 0:
			cards = ""
		case 1:
			text, cards, opts.typedCardView = string(body), "", false
		}
		if len(text) < largeTextMinBytes {
			continue
		}
		// A body's fields and joins share what was proved about their parts.
		ctx := screened.WithBodyFieldMemo(t.Context())
		for _, field := range texts {
			if len(field) >= largeTextMinBytes {
				screened.cleanLargeField(ctx, field, field)
			}
		}
		clean := screened.cleanLargeField(ctx, text, cards)
		want := plain.scanTextDLPViewsFull(t.Context(), text, cards, opts, &assembledAllowance{})
		wantClean := reflect.DeepEqual(want, TextDLPResult{Clean: true}) || onlyRanOut(want)
		switch {
		case clean && !wantClean:
			t.Fatalf("proved fields clean, but the scan found %+v\ntext %q\ncards %q", want, text, cards)
		case clean:
			proved++
		case wantClean:
			missed++
		default:
			dirty++
		}
	}
	t.Logf("proved=%d dirty=%d missed=%d", proved, dirty, missed)
	if proved < rounds/6 || dirty < rounds/20 {
		t.Fatalf("vacuous corpus: proved=%d dirty=%d", proved, dirty)
	}
}

// TestLargeTextFactsStayWithTheirBody checks that passes of one body share what
// they proved, that another body starts from nothing, and that shared facts do
// not hide a value only one pass can see.
func TestLargeTextFactsStayWithTheirBody(t *testing.T) {
	s := inertTestScanner(t, false)
	rng := testrand.New(5, 5)
	text := ordinaryText(rng, "log", 6000)
	body := s.WithBodyFieldMemo(t.Context())
	if !s.cleanLargeField(body, text, text) {
		t.Fatal("ordinary text was not proved")
	}
	if facts := s.largeTextFacts(body, cleanTextPolicy{}); len(facts.views) == 0 {
		t.Fatal("the body kept no facts")
	}
	if facts := s.largeTextFacts(s.WithBodyFieldMemo(t.Context()), cleanTextPolicy{}); len(facts.views) != 0 {
		t.Fatal("a new body started with another body's facts")
	}
	if s.largeTextFacts(t.Context(), cleanTextPolicy{}) != nil {
		t.Fatal("a scan outside a body has a store")
	}
	value := "4532" + "0151" + "1283" + "0366"
	half := len(value) / 2
	first, second := text+" "+value[:half], value[half:]+" "+text
	for _, part := range []string{first, second} {
		if !s.cleanLargeField(body, part, part) {
			t.Fatalf("half a card was not proved clean")
		}
	}
	joined := first + second
	if s.ScanTextForDLP(t.Context(), joined).Clean {
		t.Fatal("the scan missed the card")
	}
	if s.cleanLargeField(body, joined, joined) {
		t.Fatal("facts about the halves proved the whole card clean")
	}
}

func TestLargeTextReadableProofDoesNotTeachCleanFacts(t *testing.T) {
	s := inertTestScanner(t, false)
	full := inertTestScanner(t, false)
	full.inertSegmentsOnce.Do(func() {})
	policy := cleanTextPolicy{}
	opts := textDLPOptions{scanSecretLeak: true}
	text := ordinaryText(testrand.New(19, 5), "prose", largeTextMinBytes) + " id: AK" + "IA" + awsTestKeyBody()
	body := s.WithBodyFieldMemo(t.Context())
	s.inertSegmentsFor("").offered.Store(largeTextPayoff)
	if proof := s.proveLargeField(body, text, text, policy); proof != provedReadable {
		t.Fatalf("proof = %d, want provedReadable", proof)
	}
	facts := s.largeTextFacts(body, policy)
	if facts.knowsField(largeField{text: text}) {
		t.Fatal("readable proof cached the field as clean")
	}
	if _, ok := facts.views[largeKeyOf(text)]; ok {
		t.Fatal("readable proof cached the view as clean")
	}
	want := full.scanTextDLPViewsFull(t.Context(), text, text, opts, &assembledAllowance{})
	if !HasEnforcingMatch(want.Matches) {
		t.Fatal("full scan must report the synthetic credential")
	}
	for _, ctx := range []context.Context{body, s.WithBodyFieldMemo(t.Context())} {
		got := s.scanTextDLPViewsWithAllowance(ctx, text, text, opts, &assembledAllowance{})
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("scan after readable proof = %+v, want %+v", got, want)
		}
	}
}

func TestLargeTextReadableRoleDoesNotCoverFullView(t *testing.T) {
	role := largeRoot | largeRaw | largeSegments
	if (role | largeReadable).covers(role) {
		t.Fatal("readable role covered the full view")
	}
	if !role.covers(role | largeReadable) {
		t.Fatal("full role did not cover the readable view")
	}
}

func TestLargeTextReadableInspectionLimitReturnsToFullScan(t *testing.T) {
	s := decodeLimitScanner(t)
	text := entityChain(maxHTMLEntityDecodePasses+1, false)
	for _, inbound := range []bool{false, true} {
		t.Run(fmt.Sprintf("inbound=%v", inbound), func(t *testing.T) {
			opts := textDLPOptions{scanSecretLeak: !inbound}
			if _, complete := s.scanTextDLPParts(t.Context(), text, text, opts, &assembledAllowance{}, true); complete {
				t.Fatal("readable pass reported a final result after an inspection limit")
			}
			full := s.scanTextDLPViewsFull(t.Context(), text, text, opts, &assembledAllowance{})
			if inbound && (!full.Clean || !hasPartial(full)) {
				t.Fatalf("full inbound scan = %+v, want a partial inspection warning", full)
			}
			if !inbound && (full.Clean || !HasInspectionLimit(full.Matches)) {
				t.Fatalf("full outbound scan = %+v, want an inspection refusal", full)
			}
		})
	}
}

func TestLargeTextReadableURLTerminalLimitReturnsToFullScan(t *testing.T) {
	s := inertTestScanner(t, false)
	card := "4532" + "0151" + "1283" + "0366"
	text := "https://api.vendor.example/?value=" + reassemblyBang(hex.EncodeToString([]byte(card)))
	for _, inbound := range []bool{false, true} {
		t.Run(fmt.Sprintf("inbound=%v", inbound), func(t *testing.T) {
			opts := textDLPOptions{scanSecretLeak: !inbound}
			newAllowance := func() *assembledAllowance {
				return &assembledAllowance{used: maxDecodeTotalBytes - 1}
			}
			full := s.scanTextDLPViewsFull(t.Context(), text, text, opts, newAllowance())
			if inbound && !hasPartial(full) || !inbound && !HasInspectionLimit(full.Matches) {
				t.Fatalf("fixture did not reach the full scan's terminal limit: %v", matchNamesOf(full.Findings()))
			}
			if got, complete := s.scanTextDLPParts(t.Context(), text, text, opts, newAllowance(), true); complete {
				t.Fatalf("readable pass returned a final result after the URL terminal limit: %v", matchNamesOf(got.Findings()))
			}
		})
	}
}

func TestLargeTextTagProbe(t *testing.T) {
	for _, tc := range []struct {
		name, suffix string
		want         bool
	}{
		{name: "first rune", suffix: "\U000e0000", want: true},
		{name: "last rune", suffix: "\U000e007f", want: true},
		{name: "incomplete rune", suffix: "\xf3\xa0\x80"},
		{name: "outside tag block", suffix: "\U000e0080"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasTags("quarterly operations notes " + tc.suffix); got != tc.want {
				t.Fatalf("hasTags = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLargeTextReadsOrdinaryQuotedPrintableWithStrayTagBytes(t *testing.T) {
	s := inertTestScanner(t, false)
	proof := newLargeText(t.Context(), &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, 128)
	const carrier = "quarterly operations=2\u200b0notes \xf3\xa0\x80"
	var census textCensus
	census.read(carrier)
	if !proof.addEscapes(carrier, census.flags, largeReadable) {
		t.Fatal("proof declined the carrier")
	}
	found := false
	for _, decoded := range decodeEncodings(carrier) {
		if decoded.encoding == encodingQuotedPrintable && strings.Contains(decoded.text, "quarterly operations notes") {
			found = true
			if _, ok := proof.queued[largeKeyOf(decoded.text)]; !ok {
				t.Fatal("proof omitted a quoted-printable view of the ordinary text")
			}
		}
	}
	if !found {
		t.Fatal("fixture did not produce a quoted-printable view in the scanner")
	}
}

func TestLargeTextSeedSpanAcrossStretches(t *testing.T) {
	cfg := defaultCleanProofConfig()
	checksum := false
	cfg.SeedPhraseDetection.VerifyChecksum = &checksum
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	denseStretches(true)
	t.Cleanup(func() { denseStretches(false) })
	s.inertSegmentsFor("").offered.Store(largeTextPayoff)
	const prefix = "quarterly notes. "
	const gap = " monthly reconciliation, "
	one := strings.Repeat("abandon, ", 12)
	two := strings.Repeat("absurd, ", 12)
	text := prefix + one + gap + two + prefix
	proof := newLargeText(t.Context(), &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, len(text))
	read, ok := proof.readStretches(text, largeRoot|largeRaw|largeSegments)
	if !ok || len(proof.cuts.cuts) < 8 || len(read.seeds) == 0 {
		t.Fatalf("fixture must find seed spans across dense cuts, cuts=%v spans=%v", proof.cuts.cuts, read.seeds)
	}
	for _, phrase := range []string{one, two} {
		start := strings.Index(text, phrase)
		end := start + len(strings.TrimSuffix(phrase, ", "))
		if !slices.ContainsFunc(read.seeds, func(span textByteSpan) bool { return span.start <= start && span.end >= end }) {
			t.Fatalf("no seed span covers [%d, %d) across cuts %v", start, end, proof.cuts.cuts)
		}
	}
	if got := s.proveLargeField(t.Context(), text, text, cleanTextPolicy{}); got != unproved {
		t.Fatalf("proof = %d, want unproved with seed detection enabled", got)
	}
	opts := textDLPOptions{scanSecretLeak: true}
	full := s.scanTextDLPViewsFull(t.Context(), text, text, opts, &assembledAllowance{})
	if !slices.Contains(matchNamesOf(full.Matches), "BIP-39 Seed Phrase") {
		t.Fatal("full scan must report a synthetic seed phrase")
	}
	got := s.scanTextDLPViewsWithAllowance(t.Context(), text, text, opts, &assembledAllowance{})
	if !reflect.DeepEqual(got, full) {
		t.Fatalf("optimized scan = %+v, want %+v", got, full)
	}
}

// TestLargeTextDeclinesWithoutRoom covers a queue the first text used up: what
// no longer fits must decline the proof, not go unchecked.
func TestLargeTextDeclinesWithoutRoom(t *testing.T) {
	s := inertTestScanner(t, false)
	text := strings.Repeat("each page holds up to fifty records. ", 30)
	cards := text + "4532" + "0151" + "1283" + "0366"
	proof := func() *largeText {
		return newLargeText(t.Context(), &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, len(text))
	}
	if !proof().cleanField(text, text) {
		t.Fatal("ordinary text was not proved")
	}
	full := proof()
	if !full.clean(text) {
		t.Fatal("ordinary text was not proved")
	}
	full.cardsOnly, full.bound = true, full.bytes // no bytes left
	if full.clean(cards) {
		t.Fatal("a card text that did not fit was called clean")
	}
	none := proof()
	none.bound = 0
	if none.clean(text) {
		t.Fatal("a text that did not fit was called clean")
	}
}

// stackedEscapes returns text of about size bytes that ends in an escape with this
// many layers. Each layer makes one more nearly whole copy of the text.
func stackedEscapes(line string, size, layers int) string {
	return strings.Repeat(line, size/len(line)) + stackedEscape(layers)
}

func stackedEscape(layers int) string {
	escape := `\u0068ello`
	for range layers {
		escape = strings.ReplaceAll(escape, `\`, `\u005c`)
	}
	return escape
}

const (
	linesWithCuts = "each page holds up to fifty records, then the next one starts. "
	lineWithout   = "each page holds up to fifty records and then the next one starts. "
)

// TestLargeTextLetsGoOfDerivedTexts holds a finished proof to memory in proportion to
// its text, however many copies of it were read. Anything the proof keeps that is
// a part of a copy would keep all of that copy.
func TestLargeTextLetsGoOfDerivedTexts(t *testing.T) {
	const size, layers = 1 << 20, 10
	s := inertTestScanner(t, false)
	live := func() uint64 {
		var stats runtime.MemStats
		runtime.GC()
		runtime.GC() // what a pool held is gone after the second
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}
	plain := strings.Repeat(lineWithout, size/len(lineWithout))
	for _, tc := range []struct {
		name, text string
		copies     int
	}{
		{"stretches", stackedEscapes(linesWithCuts, size, layers), layers},
		{"one stretch", stackedEscapes(lineWithout, size, layers), layers},
		// Normalization and the entity decoder make two copies whose words and
		// link are looked up one by one.
		{"words", "\u200b" + plain + "a&amp;b reference0451value https://api.vendor.example/a?b=1&amp;c=2", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.cleanLargeField(t.Context(), tc.text, tc.text) // builds the automata
			before := live()
			var proofs map[cleanTextPolicy]*largeTextFacts
			facts := s.factsIn(&proofs, cleanTextPolicy{}, false)
			proof := newLargeText(t.Context(), facts.verdicts, cleanTextPolicy{}, 2*len(tc.text))
			proof.facts = facts
			if !proof.cleanField(tc.text, tc.text) {
				t.Fatalf("ordinary text was not proved: %s", proof.why)
			}
			facts.learn(proof)
			proof.cuts = stretchCuts{} // positions only
			held := max(live(), before) - before
			t.Logf("read %d bytes, holds %d", proof.bytes, held)
			if proof.bytes < tc.copies*size {
				t.Fatalf("the proof read %d bytes, not %d copies", proof.bytes, tc.copies)
			}
			if held > size/2 {
				t.Fatalf("%d bytes are still held after a proof of %d", held, len(tc.text))
			}
			runtime.KeepAlive(proof)
			runtime.KeepAlive(facts)
		})
	}
}

// TestLargeTextBoundsDerivedTexts covers both sides of the limit: stacked escapes end
// the proof, and the nesting of ordinary tools stays well inside it.
func TestLargeTextBoundsDerivedTexts(t *testing.T) {
	s := inertTestScanner(t, false)
	prove := func(text string) *largeText {
		proof := newLargeText(t.Context(), &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, 2*len(text))
		proof.cleanField(text, text)
		return proof
	}
	stacked := prove(stackedEscapes(linesWithCuts, 1<<16, 120))
	if stacked.why != "too many derived texts" && stacked.why != "escapes" || stacked.bytes > stacked.bound {
		t.Fatalf("120 layers: declined by %q after %d of %d bytes", stacked.why, stacked.bytes, stacked.bound)
	}
	// The largest text there is, with its card view, may derive 16 times its size.
	verdicts := &inertVerdicts{c: s.inertSegmentsFor("")}
	for size, times := range map[int]int{1 << 20: 32, maxDecodeTotalBytes: 32, 2 * maxDecodeTotalBytes: 16} {
		if proof := newLargeText(t.Context(), verdicts, cleanTextPolicy{}, size); proof.bound != times*size+largeTextSlack {
			t.Fatalf("a text of %d bytes may derive %d", size, proof.bound)
		}
	}
	nested := strings.Repeat("each page holds up to fifty records, then the next one starts.\n\tlevel=info path=C:\\\\tmp\\\\run ", 1<<10)
	for range 5 {
		encoded, err := json.Marshal(map[string]string{"body": nested})
		if err != nil {
			t.Fatal(err)
		}
		nested = string(encoded)
	}
	if proof := prove(nested); proof.why != "" || proof.bytes > proof.bound*3/4 {
		t.Fatalf("JSON in JSON: declined by %q after %d of %d bytes", proof.why, proof.bytes, proof.bound)
	}
	// Each of these alone takes little. Together, their escapes are undone in many
	// orders, and a joined conversation is one text without a card view.
	page := "\tif path == \"\" {\n\t\treturn fmt.Errorf(\"no path for %s\\n\", name)\n\t}\n" +
		"<p class=\"lead\">Pages &amp; records &lt;fifty&gt; each&nbsp;day.</p>\n" +
		"see https://docs.vendor.example/a%20b/list?q=page%26size&amp;sort=up for more\n" +
		"Subject: =?utf-8?Q?notes?= width=3D100 soft=\nbreak here\n"
	encoded, err := json.Marshal(map[string]string{"content": strings.Repeat(page, 1<<10)})
	if err != nil {
		t.Fatal(err)
	}
	mixed := string(encoded)
	proof := newLargeText(t.Context(), &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, len(mixed))
	if !proof.cleanField(mixed, "") || proof.bytes > proof.bound*3/4 {
		t.Fatalf("code, markup, links and mail: declined by %q after %d of %d bytes", proof.why, proof.bytes, proof.bound)
	}
}

// TestLargeKeyReadsTheTextInPlace covers the digest that stands for a derived text. A
// copy to hash would cost as much memory as the text that the proof lets go of.
func TestLargeKeyReadsTheTextInPlace(t *testing.T) {
	const size, runs = 1 << 20, 8
	text := strings.Repeat("a", size)
	seen := map[largeKey]bool{largeKeyOf(text): true}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range runs {
		seen[largeKeyOf(text)] = true
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > size {
		t.Fatalf("%d digests of a %d byte text allocated %d bytes", runs, size, allocated)
	}
	if other := largeKeyOf(text[1:] + "b"); len(seen) != 1 || seen[other] || other.text != "" {
		t.Fatal("texts are not told apart by their digests")
	}
}

// TestLargeTextWithoutRoomForStretches covers a proof that may keep no more stretches
// of the texts it lets go of. It reads them again and proves the same.
func TestLargeTextWithoutRoomForStretches(t *testing.T) {
	s := inertTestScanner(t, false)
	prove := func(text string, copied int) (*largeText, bool) {
		proof := newLargeText(t.Context(), &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, 2*len(text))
		proof.copied = copied
		clean := proof.cleanField(text, text)
		return proof, clean
	}
	text := strings.Repeat(`each page holds \u005cu0066ifty records, then the next one starts. `, 200)
	some, clean := prove(text, 0)
	none, cleanWithout := prove(text, largeCopiedBytes)
	if !clean || !cleanWithout {
		t.Fatalf("ordinary text was not proved: %q, without room %q", some.why, none.why)
	}
	if some.copied == 0 || none.copied != largeCopiedBytes || len(none.stretches) >= len(some.stretches) {
		t.Fatalf("copied %d and %d bytes, kept %d and %d stretches", some.copied, none.copied, len(some.stretches), len(none.stretches))
	}
	planted := text + strings.ReplaceAll("AKIA"+"QZ7RNP4XWM2KTJ8L", "K", `\u005cu004b`)
	if s.ScanTextForDLP(t.Context(), planted).Clean {
		t.Fatal("the full scan does not find the value")
	}
	if _, clean := prove(planted, largeCopiedBytes); clean {
		t.Fatal("a value in a derived text was called clean")
	}
}

// TestLargeFieldLeavesNumberTables covers texts that the proof could settle only at the
// cost of the scan.
func TestLargeFieldLeavesNumberTables(t *testing.T) {
	s := inertTestScanner(t, false)
	numbers := strings.Repeat("12345678 ", 2000)
	if !newLargeText(t.Context(), &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, 2*len(numbers)).cleanField(numbers, numbers) {
		t.Fatal("the numbers hold something to find")
	}
	if s.cleanLargeField(t.Context(), numbers, numbers) {
		t.Fatal("a table of numbers was proved")
	}
	for text, want := range map[string]bool{"": false, "12": true, "ab1234": false, "a12345": true, "2026-01-02 order 17 shipped": false} {
		if mostlyDigits(text) != want {
			t.Errorf("mostlyDigits(%q) = %v", text, !want)
		}
	}
}

// TestLargeTextReadsChanceArchives covers ordinary words that spell a complete
// compressed stream, and an archive whose contents are a finding.
func TestLargeTextReadsChanceArchives(t *testing.T) {
	s := inertTestScanner(t, false)
	filler := strings.Repeat("each page holds up to fifty records. ", 30)
	if text := filler + "528 slate become long" + " " + filler + "528slatebecomelong"; !s.cleanLargeField(t.Context(), text, text) {
		t.Fatal("ordinary words were not proved")
	}
	var file bytes.Buffer
	archive := gzip.NewWriter(&file)
	_, _ = archive.Write([]byte("card 4532" + "0151" + "1283" + "0366 on file"))
	_ = archive.Close()
	for name, size := range map[string]int{"whole": file.Len(), "cut short": file.Len() - 12} {
		text := filler + base64.StdEncoding.EncodeToString(file.Bytes()[:size]) + " " + filler
		if s.cleanLargeField(t.Context(), text, text) {
			t.Fatalf("an archive (%s) with a card was proved clean", name)
		}
	}
}

// TestLargeTextReadsArchivesInsideDamagedStreams covers an archive with a finding
// inside a damaged stream whose other contents are not text.
func TestLargeTextReadsArchivesInsideDamagedStreams(t *testing.T) {
	s := inertTestScanner(t, false)
	filler := strings.Repeat("each page holds up to fifty records. ", 30)
	pack := func(contents []byte) string {
		var file bytes.Buffer
		archive := gzip.NewWriter(&file)
		_, _ = archive.Write(contents)
		_ = archive.Close()
		return base64.StdEncoding.EncodeToString(file.Bytes())
	}
	inner := pack([]byte("card 4532" + "0151" + "1283" + "0366 on file"))
	found := 0
	for _, beside := range []string{"", "\xff\xfe ", "plain "} {
		for _, cut := range []int{0, 1, 4, 5, 8} {
			var stream bytes.Buffer
			writer, _ := zlib.NewWriterLevel(&stream, zlib.NoCompression)
			_, _ = writer.Write([]byte(beside + inner + " " + beside))
			_ = writer.Close()
			carrier := base64.StdEncoding.EncodeToString(stream.Bytes()[:stream.Len()-cut])
			text := filler + carrier + " " + filler
			for _, ctx := range []context.Context{t.Context(), func() context.Context { c, _ := WithHTTPUploadCompression(t.Context(), maxDecodeTotalBytes); return c }()} {
				result := s.scanTextDLPViewsFull(ctx, text, text, textDLPOptions{scanSecretLeak: true}, &assembledAllowance{})
				if result.Clean && len(result.InformationalMatches) == 0 {
					continue
				}
				found++
				if s.cleanLargeField(ctx, text, text) {
					t.Errorf("beside %q, cut %d: proved clean, but the scan found %v", beside, cut, result.Matches)
				}
			}
		}
	}
	if found < 10 {
		t.Fatalf("the scan finds only %d of the archives", found)
	}
}

// TestLargeTextProvesKeyValueLogs covers log lines in which "=20" and the like
// read as quoted-printable, so that one text derives thousands of tiny ones.
func TestLargeTextProvesKeyValueLogs(t *testing.T) {
	rng := testrand.New(9, 9)
	word := func() string { return largeTextWords[rng.IntN(len(largeTextWords))] }
	var b strings.Builder
	for b.Len() < 64<<10 {
		_, _ = fmt.Fprintf(&b, "ts=2026-12-%02dT%02d:%02d:%02dZ level=info svc=%s op=%s count=%d took=%dms rows=%d id=%012x\n", 1+rng.IntN(28),
			rng.IntN(24), rng.IntN(60), rng.IntN(60), word(), word(), rng.IntN(1000), rng.IntN(900), rng.IntN(5000), rng.Uint64()>>16)
	}
	_, s := buildScannerPair(t, loadPresetConfig("balanced")(t))
	text := b.String()
	if result := s.ScanTextForDLP(t.Context(), text); !result.Clean || len(result.InformationalMatches) != 0 {
		t.Fatalf("an ordinary log was not clean: %+v", result.Matches)
	}
	at := strings.LastIndexByte(text[:len(text)/2], '\n') + 1
	planted := text[:at] + "note=4532" + "0151" + "1283" + "0366 " + text[at:]
	if s.cleanLargeField(t.Context(), planted, planted) {
		t.Fatal("proved a log with a card clean")
	}
}

func validOr(document, other string) string {
	if json.Valid([]byte(document)) {
		return document
	}
	return other
}

// TestLargeTextProofWaitsForEnoughText checks that a scanner of a few short texts
// never builds the automata of this proof, and that one of more texts does.
func TestLargeTextProofWaitsForEnoughText(t *testing.T) {
	filler := strings.Repeat("each page holds up to fifty records. ", 60)
	secret := filler + "AKIA" + "QZ7RNP4XWM2KTJ8L"
	s := inertTestScanner(t, false)
	for offered := 0; offered+len(filler)+len(secret) < largeTextPayoff; offered += len(filler) + len(secret) {
		if !s.ScanTextForDLP(t.Context(), filler).Clean || s.ScanTextForDLP(t.Context(), secret).Clean {
			t.Fatal("wrong result before the proof starts")
		}
		if s.inertSegmentsFor("").plan.screen != nil {
			t.Fatalf("built after %d bytes", offered)
		}
	}
	for range 2 {
		if !s.ScanTextForDLP(t.Context(), filler).Clean || s.ScanTextForDLP(t.Context(), secret).Clean {
			t.Fatal("wrong result once the proof has started")
		}
	}
	if s.inertSegmentsFor("").plan.screen == nil {
		t.Fatal("the proof never started")
	}
	long := strings.Repeat(filler, 1+largeTextPayoff/len(filler))
	if s = inertTestScanner(t, false); !s.cleanAnyField(t.Context(), long, long) {
		t.Fatal("one long text was not enough")
	}
}

// TestLargeTextProofStaysLinear repeats the start of every pattern over a whole
// text. An expression that begins at each of them and reads on to the end would
// take minutes on these texts, where one pass takes milliseconds.
func TestLargeTextProofStaysLinear(t *testing.T) {
	cfg := defaultCleanProofConfig()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "open end", Regex: `MARK.*END`, Severity: "high"})
	s := newTestScannerFor(t, cfg)
	c := s.inertSegmentsFor("")
	starts := map[string]bool{"MARK": true}
	for _, prefix := range append(s.dlpDelta.core.prefixes, s.dlpDelta.configured.prefixes...) {
		starts[prefix.text] = prefix.text != ""
	}
	size := 32 << 10
	if raceEnabled {
		size = 8 << 10
	}
	if len(starts) < 50 {
		t.Fatalf("only %d patterns", len(starts))
	}
	limit := testwait.Deadline(3 * time.Second)
	for start, ok := range starts {
		if !ok {
			continue
		}
		text := strings.Repeat(start, size/len(start))
		began := time.Now()
		newLargeText(t.Context(), &inertVerdicts{c: c}, cleanTextPolicy{}, len(text)).cleanField(text, text)
		if took := time.Since(began); took > limit {
			t.Fatalf("%q: %v for %d bytes", start, took, len(text))
		}
	}
}

// TestLargeTextCanceledRepeat scans a proved text again after the caller gave up.
// What was proved must not turn that into a complete result.
func TestLargeTextCanceledRepeat(t *testing.T) {
	s := inertTestScanner(t, false)
	text := strings.Repeat("each page holds up to fifty records. ", 1+largeTextPayoff/30)
	for name, share := range map[string]func(context.Context) context.Context{
		"message": func(ctx context.Context) context.Context {
			ctx, release := WithSharedDecodes(ctx)
			t.Cleanup(release)
			return ctx
		},
		"stream": func(ctx context.Context) context.Context {
			ctx, next, release := WithStreamSharedDecodes(ctx)
			t.Cleanup(release)
			next()
			return ctx
		},
		"body": s.WithBodyFieldMemo,
	} {
		ctx, cancel := context.WithCancel(share(t.Context()))
		for range 2 {
			if result := s.ScanTextForDLP(ctx, text); !result.Clean || result.Incomplete {
				t.Fatalf("%s: ordinary text gave %+v", name, result)
			}
		}
		cancel()
		if result := s.ScanTextForDLP(ctx, text); !result.Incomplete {
			t.Errorf("%s: a canceled scan was complete: %+v", name, result)
		}
	}
}

type countingDeadlineContext struct {
	context.Context
	live  int
	calls int
}

func (c *countingDeadlineContext) Err() error {
	c.calls++
	if c.calls <= c.live {
		return nil
	}
	return context.DeadlineExceeded
}

type proofDeadlineContext struct {
	context.Context
	errCalls  atomic.Int32
	doneCalls atomic.Int32
	done      chan struct{}
	once      sync.Once
}

func (c *proofDeadlineContext) Done() <-chan struct{} {
	c.doneCalls.Add(1)
	return c.done
}

func (c *proofDeadlineContext) Err() error {
	if c.errCalls.Add(1) == 1 {
		return nil
	}
	c.once.Do(func() { close(c.done) })
	return context.DeadlineExceeded
}

func TestScanTextDLPViewsLargeCardViewCancellationReturnsIncomplete(t *testing.T) {
	s := inertTestScanner(t, false)
	warm := strings.Repeat("each page holds up to fifty records. ", 1+largeTextPayoff/30)
	if !s.ScanTextForDLP(t.Context(), warm).Clean {
		t.Fatal("warm-up text was not clean")
	}
	// Short text (< largeTextMinBytes) paired with a large cardView (>= largeTextMinBytes).
	cardView := strings.Repeat("0 ,\x1f, ", largeTextMinBytes)
	ctx := &proofDeadlineContext{Context: t.Context(), done: make(chan struct{})}
	res := s.scanTextDLPViewsWithAllowance(ctx, "short", cardView, textDLPOptions{scanSecretLeak: true}, &assembledAllowance{})
	if !res.Incomplete {
		t.Fatalf("cancellation during large cardView proof must return Incomplete, got %+v (Err calls=%d)", res, ctx.errCalls.Load())
	}
	if ctx.errCalls.Load() < 2 {
		t.Fatalf("proof did not observe a mid-scan cancellation: Err calls=%d", ctx.errCalls.Load())
	}
	if got := ctx.doneCalls.Load(); got > 8 {
		t.Fatalf("canceled large cardView fell through to full scan: Done checks=%d", got)
	}
}

func TestCleanSeedPiecesHonorsCancellationWithoutShortPieceChatter(t *testing.T) {
	s := inertTestScanner(t, false)
	shortPieces := strings.Repeat("0 ", 5000)

	t.Run("skips per-short-piece context polling", func(t *testing.T) {
		ctx := &countingDeadlineContext{Context: t.Context(), live: 1 << 20}
		proof := newLargeText(ctx, &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, len(shortPieces))
		if !proof.cleanSeedPieces(shortPieces, false) {
			t.Fatal("short inert pieces should be proved clean")
		}
		if ctx.calls > 4 {
			t.Fatalf("cleanSeedPieces polled ctx.Err %d times on short pieces, want <= 4", ctx.calls)
		}
	})

	t.Run("fails closed when canceled before return", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		proof := newLargeText(ctx, &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, len(shortPieces))
		if proof.cleanSeedPieces(shortPieces, false) {
			t.Fatal("canceled cleanSeedPieces returned true")
		}
	})

	t.Run("stops on cancellation across long segments", func(t *testing.T) {
		longPiece := strings.Repeat("abcdefghij", 8)
		longText := strings.Repeat(longPiece+" ", 200)
		ctx := &countingDeadlineContext{Context: t.Context(), live: 1}
		proof := newLargeText(ctx, &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, len(longText))
		if proof.cleanSeedPieces(longText, false) {
			t.Fatal("cleanSeedPieces with mid-walk cancellation returned true")
		}
	})
}
