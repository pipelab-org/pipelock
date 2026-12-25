// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

const segmentTestWords = "the request was sent to upstream service and returned an error because connection timed out while reading " +
	"response headers from remote peer garden weather report shows that several people arrived early for their appointment " +
	"yesterday evening after dinner configuration manager updated every setting without warning"

// segmentTestShapes builds about size bytes of each kind of ordinary text.
func segmentTestShapes(tb testing.TB, size int) map[string]string {
	tb.Helper()
	rng := testrand.New(5, 5)
	words := strings.Fields(segmentTestWords)
	pick := func(items ...string) string { return items[rng.IntN(len(items))] }
	word := func() string { return pick(words...) }
	sentence := func(n int) string {
		out := make([]string, n)
		for i := range out {
			out[i] = word()
		}
		return strings.Join(out, " ")
	}
	hexes := func(n int) string {
		out := make([]byte, n)
		for i := range out {
			out[i] = "0123456789abcdef"[rng.IntN(16)]
		}
		return string(out)
	}
	stamp := func() string {
		return fmt.Sprintf("2026-12-%02dT%02d:%02d:%02d.%06dZ", 1+rng.IntN(28), rng.IntN(24), rng.IntN(60), rng.IntN(60), rng.IntN(1000000))
	}
	raw := make([]byte, 57)
	lines := map[string]func() string{
		"prose": func() string {
			return sentence(4+rng.IntN(6)) + ", " + sentence(3+rng.IntN(5)) + pick(". ", ".\n", "; ", ": ")
		},
		"json": func() string {
			return fmt.Sprintf(`{"id":%d,"user_name":"%s_%s","request_id":"%s-%s-4%s-a%s-%s","created_at":%q,"status":%q,"path":"/v1/%s/%s/%d","elapsed_ms":%d,"message":%q},`+"\n",
				rng.IntN(1<<20), word(), word(), hexes(8), hexes(4), hexes(3), hexes(3), hexes(12), stamp(), pick("complete", "failed", "in_progress"),
				word(), word(), rng.IntN(1000), rng.IntN(5000), sentence(4))
		},
		"log": func() string {
			return fmt.Sprintf("%s %s [worker-%d] component=%s-%s trace_id=%s span_id=%s duration=%dms bytes=%d addr=10.%d.%d.%d:%d msg=%q\n",
				stamp(), pick("INFO", "WARN", "DEBUG"), rng.IntN(16), word(), word(), hexes(32), hexes(16), rng.IntN(9000), rng.IntN(1<<20),
				rng.IntN(255), rng.IntN(255), rng.IntN(255), rng.IntN(60000), sentence(5))
		},
		"base64": func() string {
			for i := range raw {
				raw[i] = byte(rng.Uint32() & 0xff)
			}
			return base64.StdEncoding.EncodeToString(raw) + "\n"
		},
	}
	shapes := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(lines)) { // they share one generator
		var b strings.Builder
		for b.Len() < size {
			b.WriteString(lines[name]())
		}
		shapes[name] = b.String()
	}
	var source strings.Builder
	for _, name := range []string{"scanner.go", "text_dlp.go", "receipt_fragment_proof.go", "clean_text.go"} {
		code, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			tb.Fatal(err)
		}
		source.Write(code)
	}
	shapes["go"] = source.String()[:min(size, source.Len())]
	return shapes
}

// segmentTestPieces lists the segments largeText asks about for one text.
func segmentTestPieces(text string) (pieces []string) {
	for _, view := range []string{text, compactTextDLPWhitespace(text)} {
		walkTextDLPSegments(view, func(piece string, _ int) bool {
			if len(piece) >= dlpMinSegmentLen && len(piece) != len(view) {
				pieces = append(pieces, piece)
			}
			return true
		})
	}
	return pieces
}

// segmentTestSample draws one segment, or all those of one text. ordinary marks
// the kinds that hide nothing on purpose.
func segmentTestSample(rng *rand.Rand) (segments []string, ordinary bool) {
	token := func(alphabet string, n int) string {
		out := make([]byte, n)
		for i := range out {
			out[i] = alphabet[rng.IntN(len(alphabet))]
		}
		return string(out)
	}
	words := strings.Fields(segmentTestWords)
	size := 1 + rng.IntN(inertViewMaxBytes)
	raw := make([]byte, size)
	for i := range raw {
		raw[i] = byte(rng.Uint32() & 0xff)
	}
	one := func(segment string) []string { return []string{segment} }
	switch rng.IntN(14) {
	case 0: // identifiers
		out := make([]string, 1+rng.IntN(4))
		for i := range out {
			out[i] = words[rng.IntN(len(words))]
		}
		return one(strings.Join(out, []string{"_", "-", ".", ""}[rng.IntN(4)])), true
	case 1: // paths
		return one("/v" + strconv.Itoa(rng.IntN(9)) + "/" + words[rng.IntN(len(words))] + "/" + token("0123456789", 1+rng.IntN(9))), true
	case 2: // hashes
		return one(token("0123456789abcdef", 8<<rng.IntN(5))), true
	case 3: // numbers
		return one(token("0123456789", 1+rng.IntN(12)) + []string{"", ".", "-", "e"}[rng.IntN(4)] + token("0123456789", rng.IntN(4))), true
	case 4:
		return one(base64.StdEncoding.EncodeToString(raw)[:size]), true
	case 5:
		return one(base64.RawURLEncoding.EncodeToString(raw)[:size]), true
	case 6:
		return one(string(raw)), true
	case 7:
		return one(token("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", size)), true
	case 8, 9:
		return segmentTestPieces(cleanTextSample(rng)), false
	case 10, 11:
		return segmentTestPieces(inertSegmentText(rng)), false
	default: // encoded once more, so its decodes are the views of the existing test
		view := inertTestView(rng)
		switch rng.IntN(5) {
		case 0:
			return one(hex.EncodeToString(view)), false
		case 1:
			return one(base64.StdEncoding.EncodeToString(view)), false
		case 2:
			return one(base64.RawURLEncoding.EncodeToString(view)), false
		case 3:
			return one(rawBase32Standard.EncodeToString(view)), false
		default:
			return one(string(view)), false
		}
	}
}

// cleanRootMatched is what largeText matches on the normalized text and on its
// readings without dots and without whitespace.
func cleanRootMatched(text *largeText, view, source string) bool {
	compact := compactTextDLPWhitespace(view)
	return text.cleanMatched(view, source) && text.cleanPatterns(removeHostnameDots(view), "") && (compact == view || text.cleanPatterns(compact, view))
}

// checkSegmentScreen holds one answer of the screen to inert and to the full
// scan of the segment alone. inert says nothing about a segment's own
// characters or about the smaller segments in it, so the scan is compared when
// largeText's checks of those pass, and then has to be clean without exception.
func checkSegmentScreen(t *testing.T, s *Scanner, screen *segmentScreen, segment string) (proved, inert, scanned bool) {
	t.Helper()
	verdicts := s.newInertVerdicts("text", false, nil)
	inert = verdicts.inert(t.Context(), segment)
	if !screen.proves(segment) {
		return false, inert, false
	}
	if len(segment) <= inertViewMaxBytes && !inert {
		t.Fatalf("the screen proved %q, which inert refuses", segment)
	}
	c := verdicts.c
	text := newLargeText(t.Context(), verdicts, cleanTextPolicy{}, len(segment))
	// The scan normalizes a text before it takes segments, so it decodes this one
	// the way ForDLP spells it.
	if normalized := normalize.ForDLP(segment); normalized != segment && !screen.proves(normalized) {
		return true, inert, false
	}
	if normalize.ContainsTags(segment) || !cleanRootMatched(text, normalize.ForDLP(segment), segment) ||
		c.hasSecrets && (!c.plan.secretPlan.cleanText(segment) || !c.plan.secretPlan.cleanText(normalize.ForDLP(segment)) || !text.cleanLeadingRun(segment) || len(text.views) != 0) ||
		!c.plan.canaries.clean(segment) || s.seedEnabled && s.textRunsHaveSeed(segment) || !text.cleanSplitHex(segment) || !text.cleanSeedPieces(segment, false) {
		return true, inert, false
	}
	// Known values are also looked for in the segments of its URL decodes.
	for _, spelling := range []string{segment, IterativeDecode(segment), iterativePercentDecode(segment)} {
		for _, piece := range segmentTestPieces(spelling) {
			if (spelling == segment || c.hasSecrets) && !verdicts.inert(t.Context(), piece) {
				return true, inert, false
			}
		}
	}
	for _, dropped := range invalidPercentEscapeViews(segment) {
		view := normalize.ForDLP(IterativeDecode(dropped))
		if !cleanRootMatched(text, view, view) || c.hasSecrets && !c.plan.secretPlan.cleanText(view) {
			return true, inert, false
		}
	}
	result := s.scanTextDLPViewsFull(t.Context(), segment, segment, textDLPOptions{scanSecretLeak: true}, &assembledAllowance{})
	if !result.Clean || result.Incomplete || len(result.InformationalMatches) != 0 {
		t.Fatalf("the screen proved %q, but its scan found %+v", segment, result)
	}
	return true, inert, true
}

func segmentTestRounds(rounds int) (uint64, int) {
	return parseInertSeedAndRounds(rounds, rounds/10, 11)
}

type segmentTestRule struct {
	name, regex string
	values      []string
}

// segmentTestRules are written as rules for health and payment records often are: a
// short label with any separators, a number that must not follow a digit, and marks
// of four characters. In a lane the separators can be tabs and
// line ends too.
func segmentTestRules() []segmentTestRule {
	return []segmentTestRule{
		{"Labelled Code", `(?i)\bks[\s:#=]{1,4}[A-TV-Z]\d{2}(?:\.[0-9A-Z]{1,4})?\b`, []string{"ks: K47.10", "KS\t#q82", "ks\r\n=\tB19.7", "ks    m30"}},
		{"Group Number", `(?:^|[^0-9])(?:\(\d{3}\)[\s\-\.]?|\d{3}[\s\-\.])\d{3}[\s\-\.]\d{4}\b`, []string{"x(482)" + "731-" + "6284", "\t482\t" + "731\n" + "6284", "\u0429" + "482-" + "731." + "6284"}},
		{"Record Mark", `(?m)^SKZ\|`, []string{"SKZ|", "\nSKZ|"}},
		{"Field Mark", `\bQKX!`, []string{"QKX!", "\xffQKX!"}},
		{"Spaced Number", `\b[1-8]\d{2}[\s\-](?:0[1-9]|[1-9]\d)[\s\-]\d{4}\b`, []string{"731 " + "09\t" + "4821"}},
	}
}

// eachSegmentTestScanner runs a comparison with the default rules, and with those of
// segmentTestRules added.
func eachSegmentTestScanner(t *testing.T, secret bool, compare func(t *testing.T, s *Scanner)) {
	t.Helper()
	for name, rules := range map[string][]segmentTestRule{"default rules": nil, "with more rules": segmentTestRules()} {
		t.Run(fmt.Sprintf("%s, known=%v", name, secret), func(t *testing.T) {
			s := inertTestScanner(t, secret, rules...)
			if c := s.inertSegmentsFor("text"); c.segmentScreen() == nil {
				t.Fatal("no segment plan")
			} else if want := map[bool]int{true: segmentRun, false: segmentRun - 1}[rules == nil]; c.segmentPlan.run != want {
				t.Fatalf("every match has a run of %d, want %d", c.segmentPlan.run, want)
			}
			compare(t, s)
		})
	}
}

// TestSegmentScreenMatchesScan holds the fast proof of a segment to the general
// one and to the scan.
func TestSegmentScreenMatchesScan(t *testing.T) {
	seed, rounds := segmentTestRounds(12000)
	for _, secret := range []bool{false, true} {
		eachSegmentTestScanner(t, secret, func(t *testing.T, s *Scanner) {
			screen := s.inertSegmentsFor("text").segmentScreen()
			rng := testrand.New(seed, 77)
			ordinary, ordinaryProved, planted, plantedRefused, compared := 0, 0, 0, 0, 0
			for range rounds {
				segments, plain := segmentTestSample(rng)
				for _, segment := range segments {
					proved, inert, scanned := checkSegmentScreen(t, s, screen, segment)
					if scanned {
						compared++
					}
					switch {
					case plain && inert:
						ordinary++
						if proved {
							ordinaryProved++
						}
					case !plain && !inert:
						planted++
						if !proved {
							plantedRefused++
						}
					}
				}
			}
			t.Logf("ordinary segments proved: %d of %d; planted ones refused: %d of %d; full scans compared: %d", ordinaryProved, ordinary, plantedRefused, planted, compared)
			if ordinary < rounds/4 || ordinaryProved < ordinary/2 || planted < rounds/20 || compared < rounds/4 {
				t.Fatal("vacuous corpus")
			}
		})
	}
}

// TestSegmentScreenRefusesFoundCases holds inputs the comparison above once
// found, which a short run may not draw again.
func TestSegmentScreenRefusesFoundCases(t *testing.T) {
	card := hex.EncodeToString([]byte("4532" + "0151" + "1283" + "0366"))
	for name, segment := range map[string]string{
		"scheme separator in base64":     "Oi8v",
		"scheme separator in base32":     "HIXS6",
		"start of a Unicode tag":         "6OQIC",
		"start of a Unicode tag, base64": "86-CB",
		"lane run behind DEL":            "15.461204174Z92573dc5-bb89-7f7f" + card + "Yg26gUt0RzPpAmKigEUWN0aUP1Tg0",
	} {
		for _, secret := range []bool{false, true} {
			s := inertTestScanner(t, secret)
			if screen := s.inertSegmentsFor("text").segmentScreen(); screen.proves(segment) {
				t.Errorf("%s (known=%v): the screen proves %q", name, secret, segment)
			}
			if s.newInertVerdicts("text", false, nil).inert(t.Context(), segment) {
				t.Errorf("%s (known=%v): inert proves %q, so this case tests nothing", name, secret, segment)
			}
		}
	}
}

// TestSegmentScreenReadsShortMatches puts matches of a few characters at every place
// in a short view. One rune can stand for several characters, so a match can take
// fewer bytes than it has characters.
func TestSegmentScreenReadsShortMatches(t *testing.T) {
	for _, rule := range []segmentTestRule{
		{"five characters", `kcal\d`, []string{"\u33897", "kcal7"}},
		{"four characters", `\bqkx!`, []string{"QKX!", "\uff31KX!"}},
		{"a literal in one", `vii[ij]\d`, []string{"\u21778", "\u21678"}},
	} {
		s := inertTestScanner(t, false, rule)
		c := s.inertSegmentsFor("text")
		if c.segmentScreen() == nil {
			t.Fatalf("%s: no segment plan", rule.name)
		}
		for _, value := range rule.values {
			for place := range 13 * 6 {
				// Bytes of ones are no text at any bit offset.
				view := []byte(strings.Repeat("\xff", place/6) + value + strings.Repeat("\xff", place%6))
				for _, segment := range []string{base64.StdEncoding.EncodeToString(view), hex.EncodeToString(view), rawBase32Standard.EncodeToString(view)} {
					if s.ScanTextForDLPQuiet(t.Context(), segment).Clean {
						t.Fatalf("%s: %q, which spells %q, holds no value", rule.name, segment, view)
					}
					if c.segmentScreen().proves(segment) {
						t.Errorf("%s: the screen proves %q, which spells %q", rule.name, segment, view)
					}
				}
			}
		}
	}
}

// segmentTestShortForms maps ASCII letters to a two-byte rune that ForDLP folds
// to them.
var segmentTestShortForms = sync.OnceValue(func() map[rune]rune {
	forms := map[rune]rune{}
	for r, entry := range inertTwoByteRunes() {
		if entry.kind == inertRuneText && len(entry.ascii) == 1 && isASCIIAlphaByte(entry.ascii[0]) {
			forms[rune(entry.ascii[0])] = rune(r)
		}
	}
	return forms
})

// segmentTestFramed puts one value or cue between bytes that decide where a run
// of text starts and ends, some of its letters spelled with their case folds.
func segmentTestFramed(rng *rand.Rand, s *Scanner) string {
	edge := func() string {
		out := string(randomBytes(rng, 6))
		for range rng.IntN(3) {
			out += []string{"\x7f", "\x01", "\x0b", "\x0e", "\t", "\r", "\n", " ", "+", "_", "-", "0", "A", "\u017f", "\u212a", "\u00ad", "\u0301", "\u00e9", "\u200b", "\uff21", "\xff", "\xc2", "\U0001d400", "\U0001f600"}[rng.IntN(24)]
		}
		return out
	}
	cues := s.reassemblyPlan.assembled.cues
	values := []string{
		"AKIA" + "QZ7RNP4XWM2KTJ8L", "ghp_" + strings.Repeat("aB3dE6gH9", 4), "219-" + "09-" + "9999", "4532" + "0151" + "1283" + "0366",
		"?token=" + "Kd82jfPq", inertTestSecret, cues[rng.IntN(len(cues))], cues[rng.IntN(len(cues))] + "aB3dE6gH9aB3dE6gH9aB3dE6gH9",
	}
	for _, rule := range segmentTestRules() {
		if slices.ContainsFunc(s.dlpPatterns, func(p *compiledPattern) bool { return p.name == rule.name }) {
			values = append(values, rule.values...)
		}
	}
	value := values[rng.IntN(len(values))]
	for range 2 {
		switch rng.IntN(7) {
		case 0:
			value = strings.NewReplacer("s", "\u017f", "S", "\u017f").Replace(value)
		case 1:
			value = strings.NewReplacer("k", "\u212a", "K", "\u212a").Replace(value)
		case 2:
			at := rng.IntN(len(value) + 1)
			value = value[:at] + edge() + value[at:]
		case 3: // one letter in a form ForDLP folds, of three bytes or four
			if at := rng.IntN(len(value)); value[at] >= 'A' && value[at] <= 'Z' {
				value = value[:at] + string([]rune{0xff21, 0x1d400}[rng.IntN(2)]+rune(value[at]-'A')) + value[at+1:]
			}
		case 4: // every letter in a form of two bytes
			value = strings.Map(func(r rune) rune {
				if folded, ok := segmentTestShortForms()[r]; ok {
					return folded
				}
				return r
			}, value)
		}
	}
	return edge() + value + edge()
}

// TestSegmentLanesMatchReassembly compares the word-parallel search with the
// terminal reassembly it stands for, at every phase of every codec.
func TestSegmentLanesMatchReassembly(t *testing.T) {
	seed, rounds := segmentTestRounds(40000)
	eachSegmentTestScanner(t, false, func(t *testing.T, s *Scanner) {
		c := s.inertSegmentsFor("text")
		screen := c.segmentScreen()
		rng := testrand.New(seed, 79)
		proved, found := 0, 0
		for range rounds {
			text := "0a2BcQ7"[:rng.IntN(8)] + assembledTestEncode(rng, segmentTestFramed(rng, s))
			if rng.IntN(4) == 0 { // behind an outer hex layer
				text = "0a2"[:rng.IntN(4)] + hex.EncodeToString([]byte(text))
			}
			clean := c.cleanTerminal(t.Context(), text)
			if !clean {
				found++
			}
			if screen.proves(text) {
				proved++
				if !clean {
					t.Fatalf("the screen proved %q, in which terminal reassembly finds something", text)
				}
			}
		}
		t.Logf("proved=%d found=%d of %d", proved, found, rounds)
		if proved < rounds/20 || found < rounds/20 {
			t.Fatal("vacuous corpus")
		}
	})
}

// TestSegmentScreenReadsAcrossForeignSymbols interleaves an encoded value with
// symbols its codec leaves out, for each token the decoders read. The last one
// is standard base32 read as extended hex, where 0, 1, 8 and 9 are left out.
func TestSegmentScreenReadsAcrossForeignSymbols(t *testing.T) {
	_, rounds := segmentTestRounds(3000)
	s := inertTestScanner(t, false)
	c := s.inertSegmentsFor("text")
	screen := c.segmentScreen()
	rng := testrand.New(4, 82)
	for name, codec := range map[string]struct {
		encode  func([]byte) string
		foreign string
	}{
		"hex":                 {hex.EncodeToString, "+/-_.!"},
		"base64":              {base64.StdEncoding.EncodeToString, "-_.!"},
		"base64, no padding":  {base64.RawStdEncoding.EncodeToString, "-_.!"},
		"base64url":           {base64.RawURLEncoding.EncodeToString, "+/.!"},
		"base32":              {rawBase32Standard.EncodeToString, "0189+/-_.!"},
		"base32hex as base32": {rawBase32Hex.EncodeToString, "0189"},
		"base64 behind base32": {func(b []byte) string {
			return rawBase32Standard.EncodeToString([]byte(base64.StdEncoding.EncodeToString(b)))
		}, "0189."},
		"hex behind base64": {func(b []byte) string { return base64.RawStdEncoding.EncodeToString([]byte(hex.EncodeToString(b))) }, "-_.!"},
		"percent escaped base64": {func(b []byte) string {
			return strings.ReplaceAll(url.QueryEscape(base64.StdEncoding.EncodeToString(b)), "A", "%41")
		}, "."},
	} {
		t.Run(name, func(t *testing.T) {
			refused := 0
			for range rounds {
				value := []byte("AKIA")
				for range 16 {
					value = append(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[rng.IntN(32)])
				}
				text := codec.encode(value)
				if name == "base32hex as base32" { // 'A' alone gives an '8'
					if text = codec.encode(bytes.ToLower(value)); strings.ContainsAny(text, codec.foreign) {
						continue
					}
				}
				for range 1 + rng.IntN(4) {
					at := rng.IntN(len(text) + 1)
					if strings.Contains(text[max(0, at-2):at], "%") {
						continue // not inside an escape
					}
					text = text[:at] + string(codec.foreign[rng.IntN(len(codec.foreign))]) + text[at:]
				}
				if s.newInertVerdicts("text", false, nil).inert(t.Context(), text) {
					continue // the noise hid the value from the scanner too
				}
				refused++
				if screen.proves(text) {
					t.Fatalf("the screen proved %q, which holds an encoded %s", text, value)
				}
			}
			if refused < rounds/200 {
				t.Fatalf("vacuous corpus: %d of %d", refused, rounds)
			}
		})
	}
}

// TestSegmentViewsMatchDecoder compares the proof of a single decoded view with
// the decoder and detectors.
func TestSegmentViewsMatchDecoder(t *testing.T) {
	seed, rounds := segmentTestRounds(20000)
	compare := func(t *testing.T, s *Scanner) {
		secret := len(s.envSecrets) != 0
		c := s.inertSegmentsFor("text")
		screen := c.segmentScreen()
		rng := testrand.New(seed, 80)
		proved, refused := 0, 0
		for range rounds {
			var view string
			switch rng.IntN(4) {
			case 0:
				view = string(inertTestView(rng))
			case 1:
				view = segmentTestFramed(rng, s)
			case 2: // across the 64-byte blocks of the masks
				view = string(randomBytes(rng, 140)) + segmentTestFramed(rng, s) + string(randomBytes(rng, 80))
			default: // up to the length the two-word check takes
				view = segmentTestFramed(rng, s)
				at := rng.IntN(len(view))
				view = view[at:min(len(view), at+1+rng.IntN(screen.p.pairBytes+2))]
			}
			screen.walked = 0
			inert := screen.textViewInert(view, 1)
			_, _, _, clean := s.verifySingleDecodedViewClean(t.Context(), c.plan, view, encodingBase64, c.hasSecrets, c.knownMin, s.seedEnabled)
			if !clean {
				refused++
			}
			if inert {
				proved++
				if !clean {
					t.Fatalf("known=%v: the screen proved the view %q, which the decoder refuses", secret, view)
				}
			}
		}
		t.Logf("proved=%d refused by the decoder=%d of %d", proved, refused, rounds)
		if proved < rounds/4 || refused < rounds/10 {
			t.Fatal("vacuous corpus")
		}
	}
	for _, secret := range []bool{false, true} {
		eachSegmentTestScanner(t, secret, compare)
	}
}

// segmentMarkedText hides "://", which no proof accepts in a view, under up to three
// layers of encoding with stray bytes around them and separators inside.
func segmentMarkedText(rng *rand.Rand) string {
	pick := func(items ...string) string { return items[rng.IntN(len(items))] }
	encoders := []func([]byte) string{
		base64.StdEncoding.EncodeToString, base64.RawStdEncoding.EncodeToString, base64.URLEncoding.EncodeToString,
		rawBase32Standard.EncodeToString, rawBase32Hex.EncodeToString, hex.EncodeToString,
	}
	stray := func() string {
		var b strings.Builder
		for range rng.IntN(5) {
			b.WriteString(pick(string([]byte{byte(rng.IntN(256) & 0xff)}), pick("a", "Z", "7", "x", "+", "/", "=", "-", "_"),
				pick(".", ",", ";", "&", "%", "\n", "\u00e9"), pick("&lt", "%41", "=E9", "&#9;")))
		}
		return b.String()
	}
	text := stray() + pick("k9", "", "Tw4", "page") + pick("://", "://", "=3A//", "&#58;//", "%3A//", ":=2F/") + pick("k9", "", "Tw4", "page") + stray()
	for range 1 + rng.IntN(3) {
		coded := encoders[rng.IntN(len(encoders))]([]byte(text))
		if rng.IntN(3) == 0 {
			size, between := 1+rng.IntN(8), pick("\n", "-", ".", "\t", "\u00e9", "+", "=")
			var b strings.Builder
			for i := range len(coded) {
				if i > 0 && i%size == 0 {
					b.WriteString(between)
				}
				b.WriteByte(coded[i])
			}
			coded = b.String()
		}
		text = stray() + coded + stray()
	}
	return text
}

// TestProofsSkipNoDecode asks the scan's own decoder for every view of a proved
// segment. A comparison of findings shows a skipped view only when a finding happens
// to lie in it; here every view that matters is marked.
func TestProofsSkipNoDecode(t *testing.T) {
	seed, rounds := parseInertSeedAndRounds(4000, 400, 7)
	for _, secret := range []bool{false, true} {
		s := inertTestScanner(t, secret)
		c := s.inertSegmentsFor("")
		screen, carrier := c.segmentScreen(), s.newInertViewScan(c.plan, secret, c.knownMin, s.seedEnabled)
		rng := testrand.New(seed, 8)
		proved, marked := 0, 0
		for range rounds {
			walkTextDLPSegments(segmentMarkedText(rng), func(piece string, _ int) bool {
				bySegment, byCarrier := screen.proves(piece), carrier.provesCarrier(piece)
				memo := textDecodingMemo(nil, false, &assembledAllowance{}, s.reassemblyPlan.kindInsensitive)
				defer memo.releaseTextDecodingMemo()
				memo.scanCtx, memo.reassemblyPlan = t.Context(), s.reassemblyPlan
				memo.reassemblyPatterns, memo.reassemblyPatternSelected = textDLPAllPatterns, true
				var run, known decodedRun
				views := memo.decodeWithRun(piece, true, &run)
				if secret {
					memo.knownPrefixMinimum = uint8(c.knownMin & 0xff)
					views = append(slices.Clone(views), memo.decodeKnownSecretRunAfterBase(piece, c.knownMin, views, &known, &run)...)
				}
				if bySegment {
					proved++
				}
				// The mark alone is too short to hold anything, and one proof allows it.
				hidden := func(d decodedResult) bool {
					return len(d.text) > len(textURLTokenSeparator) && strings.Contains(d.text, textURLTokenSeparator)
				}
				if at := slices.IndexFunc(views, hidden); at >= 0 {
					marked++
					if bySegment || byCarrier {
						t.Errorf("secret=%v: proved %q (segment=%v carrier=%v), whose %s decode is %q", secret, piece, bySegment, byCarrier, views[at].encoding, views[at].text)
					}
				}
				return true
			})
		}
		if proved < rounds/2 || marked < rounds/8 {
			t.Errorf("vacuous corpus: secret=%v proved=%d marked=%d of %d", secret, proved, marked, rounds)
		}
	}
}

// TestPaddingEndsOneAlphabetOnly covers a character behind the padding that only one
// base64 alphabet has. The other skips it and decodes what stands before.
func TestPaddingEndsOneAlphabetOnly(t *testing.T) {
	key := "ghp_" + strings.Repeat("Ab3dE6", 6)
	bodies := map[string]string{"base64": base64.StdEncoding.EncodeToString([]byte(key)), "base32": rawBase32Standard.EncodeToString([]byte(key)), "entity": "&#103;" + key[1:]}
	full, proofs := inertTestScanner(t, false), inertTestScanner(t, false)
	full.inertSegmentsOnce.Do(func() {}) // leaves every proof unset
	screen := proofs.inertSegmentsFor("").segmentScreen()
	for name, body := range bodies {
		for _, behind := range []string{"/", "+", "-", "_", "+-", "./", ".+", ".-", "\x01+-", "\xff/", "\xff_"} {
			tested := 0
			for front := range 3 {
				for alphabet, encoding := range map[string]*base64.Encoding{"standard": base64.StdEncoding, "URL-safe": base64.URLEncoding} {
					inner := encoding.EncodeToString([]byte("+?~"[:front] + body))
					if !strings.HasSuffix(inner, "=") {
						continue
					}
					text := base64.RawStdEncoding.EncodeToString([]byte(inner + behind))
					if full.ScanTextForDLP(t.Context(), text).Clean {
						continue
					}
					tested++
					if proved, scan := screen.proves(text), proofs.ScanTextForDLP(t.Context(), "note "+text+" ends"); proved || scan.Clean {
						t.Errorf("%s, %s alphabet, %q behind the padding: proved=%v clean=%v", name, alphabet, behind, proved, scan.Clean)
					}
				}
			}
			if tested == 0 {
				t.Errorf("%s: the scan refuses nothing with %q behind the padding", name, behind)
			}
		}
	}
}

// literalFreeValues has a value for each kind of built-in check that has no literal
// to look for, apart from seed phrases.
func literalFreeValues() []string {
	return []string{
		"219-" + "09-" + "9999",
		"MT84" + "MALT" + "0110" + "0001" + "2345" + "MTLC" + "AST0" + "01S",
		"S" + "K" + "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
		"vc" + "p_" + "aB3dE6gH9kL2mN5pQ8rS1tU4",
		"0x" + "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318",
		"5Hue" + "CGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
		"4532" + "0151" + "1283" + "0366",
	}
}

// TestCleanTextFindsValuesBesideOthers compares whole answers for such values and a
// seed phrase among other encoded bytes, in one or more layers.
func TestCleanTextFindsValuesBesideOthers(t *testing.T) {
	cfg := defaultCleanProofConfig()
	cfg.DLP.Patterns = append(append([]config.DLPPattern(nil), cfg.DLP.Patterns...), manyCustomPatterns()...)
	plain, screened := buildScannerPair(t, cfg)
	phrase := strings.Repeat("abandon ", 11) + "about"
	seed, rounds := segmentTestRounds(150)
	rng := testrand.New(seed, 81)
	clean := 0
	for _, value := range append(append(literalFreeValues(), phrase, strings.ReplaceAll(phrase, " ", ",")), manyCustomValues()...) {
		for range rounds {
			text := plantedInCarrier(rng, value)
			for rng.IntN(3) == 0 {
				text = plantedInCarrier(rng, text)
			}
			switch rng.IntN(16) {
			case 0, 1, 2, 3:
				text = "note " + text + " end"
			case 4:
				text = ordinaryText(rng, "prose", 6000) + " " + text + " " + ordinaryText(rng, "prose", 14000)
			}
			if !screened.ScanTextForDLPQuiet(t.Context(), text).Clean {
				continue
			}
			clean++
			if want := plain.ScanTextForDLPQuiet(t.Context(), text); !want.Clean && !onlyRanOut(want) {
				t.Fatalf("clean, but the scan finds %q for %q in %q", want.Matches[0].PatternName, value, text)
			}
		}
	}
	if clean == 0 {
		t.Fatal("no text was clean")
	}
}

// TestSegmentScreenRefusesValuesAnywhere holds the screen to refusing every segment
// that decodes to a value of a pattern without a literal, wherever a decoder starts
// and stops. Whether the bytes beside the value fit the pattern's boundaries depends
// on that, and the screen reads all of them in one row.
func TestSegmentScreenRefusesValuesAnywhere(t *testing.T) {
	cfg := defaultCleanProofConfig()
	cfg.DLP.Patterns = append(append([]config.DLPPattern(nil), cfg.DLP.Patterns...), manyCustomPatterns()...)
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	screen := s.inertSegmentsFor("").segmentScreen()
	if screen == nil {
		t.Fatal("no segment plan")
	}
	seed, rounds := segmentTestRounds(400)
	rng := testrand.New(seed, 79)
	for _, value := range append(literalFreeValues(), manyCustomValues()...) {
		if result := s.ScanTextForDLPQuiet(t.Context(), value); result.Clean {
			t.Fatalf("%q is no value of any pattern", value)
		}
		for range rounds {
			if segment := plantedInCarrier(rng, value); screen.proves(segment) {
				t.Fatalf("proved %q, which decodes to %q", segment, value)
			}
		}
	}
}

// TestSegmentScreenAcrossConfigs repeats the comparison for custom patterns and
// known values, where the screen may instead decline to cover the scanner.
func TestSegmentScreenAcrossConfigs(t *testing.T) {
	seed, rounds := segmentTestRounds(50)
	covered := 0
	for i, tc := range cleanProofConfigCases() {
		if skipConfigUnderRace(i) {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(tc.build(t))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			c := s.inertSegmentsFor("text")
			if c == nil {
				t.Skip("no fragment plan")
			}
			screen := c.segmentScreen()
			if screen == nil {
				t.Skip("no segment plan")
			}
			covered++
			rng := testrand.New(seed+uint64(i&0xffff), 78)
			for range rounds {
				segments, _ := segmentTestSample(rng)
				if len(tc.planted) > 0 && rng.IntN(3) == 0 {
					planted := transformPlanted(rng, tc.planted[rng.IntN(len(tc.planted))])
					segments = append(segmentTestPieces(planted), planted)
				}
				for _, segment := range segments {
					if len(segment) <= inertViewMaxBytes {
						checkSegmentScreen(t, s, screen, segment)
					}
				}
			}
		})
	}
	t.Logf("%d configurations have a segment plan", covered)
	if covered < 8 && !raceEnabled {
		t.Fatalf("only %d configurations have a segment plan", covered)
	}
}

// TestSegmentScreenProvesOrdinaryText keeps the screen from quietly becoming a
// slow path in front of a slower one.
func TestSegmentScreenProvesOrdinaryText(t *testing.T) {
	for _, secret := range []bool{false, true} {
		s := inertTestScanner(t, secret)
		screen := s.inertSegmentsFor("text").segmentScreen()
		for name, text := range segmentTestShapes(t, 64<<10) {
			pieces, proved := segmentTestPieces(text), 0
			for _, piece := range pieces {
				if screen.proves(piece) {
					proved++
				}
			}
			share := float64(proved) / float64(len(pieces))
			t.Logf("known=%v %s: %d of %d segments proved (%.2f%%)", secret, name, proved, len(pieces), 100*share)
			if share < 0.9 {
				t.Errorf("known=%v: the screen proves only %.2f%% of the segments of %s", secret, 100*share, name)
			}
		}
	}
}

// TestSegmentSharedOnlySkipsProvedSegments checks that a segment of the joined
// text is only skipped when the text it was joined from has the same one.
func TestSegmentSharedOnlySkipsProvedSegments(t *testing.T) {
	_, rounds := segmentTestRounds(4000)
	rng := testrand.New(3, 81)
	skipped, asked := 0, 0
	for range rounds {
		source := cleanTextSample(rng)
		if rng.IntN(2) == 0 {
			source = inertSegmentText(rng)
		}
		for range rng.IntN(6) { // whitespace in odd places, some of it not a delimiter
			at := rng.IntN(len(source) + 1)
			source = source[:at] + []string{" ", "\n", "\t ", "\v", "\u00a0", "\u2003", "\xff", "\"", ","}[rng.IntN(9)] + source[at:]
		}
		proved := map[string]bool{}
		walkTextDLPSegments(source, func(piece string, _ int) bool {
			proved[piece] = len(piece) != len(source)
			return true
		})
		shared := segmentShared{source: source}
		walkTextDLPSegments(compactTextDLPWhitespace(source), func(piece string, start int) bool {
			asked++
			if shared.has(piece, start) {
				skipped++
				if !proved[piece] {
					t.Fatalf("%q was skipped, but is no segment of %q", piece, source)
				}
			}
			return true
		})
	}
	t.Logf("skipped %d of %d", skipped, asked)
	if skipped < asked/4 {
		t.Fatal("hardly any segment is shared")
	}
}

// TestSegmentScreenIsSafeAcrossGoroutines gives each goroutine a screen from the
// scanner's pool, as the passes over one request body do.
func TestSegmentScreenIsSafeAcrossGoroutines(t *testing.T) {
	s := inertTestScanner(t, true)
	c := s.inertSegmentsFor("text")
	rng := testrand.New(9, 83)
	var segments []string
	for len(segments) < 1500 {
		drawn, _ := segmentTestSample(rng)
		segments = append(segments, drawn...)
	}
	want := make([]bool, len(segments))
	screen := c.segmentScreen()
	for i, segment := range segments {
		want[i] = screen.proves(segment)
	}
	c.segments.Put(screen)
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			for i, segment := range segments {
				screen := c.segmentScreen()
				if got := screen.proves(segment); got != want[i] {
					t.Errorf("%q: got %v, want %v", segment, got, want[i])
				}
				c.segments.Put(screen)
			}
		})
	}
	group.Wait()
}

// TestSegmentRuneBounds checks, over all of Unicode, how many printable
// characters one rune can add to a view, and that no rune is a run by itself. Those
// that are one character short of it have to be listed.
func TestSegmentRuneBounds(t *testing.T) {
	for r := rune(utf8.RuneSelf); r <= utf8.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		room := segmentRuneRoom
		if utf8.RuneLen(r) == 2 {
			room = segmentShortRuneRoom
		}
		out := normalize.ForDLP(string(r))
		printable, run := 0, 0
		for i := range len(out) {
			if out[i] < 0x20 || out[i] > 0x7e {
				run = 0
				continue
			}
			printable++
			if run++; run >= segmentRun {
				t.Fatalf("%U normalizes to a run of %d characters", r, run)
			}
			if run == segmentRun-1 && !slices.Contains(segmentRuneTexts, strings.ToLower(out)) {
				t.Fatalf("%U normalizes to %q, which segmentRuneTexts lacks", r, out)
			}
		}
		if printable > room {
			t.Fatalf("%U normalizes to %d printable characters, more than %d", r, printable, room)
		}
	}
}

// TestSegmentSpellsInRun checks the argument that lets the screen look for short
// literals in long runs only.
func TestSegmentSpellsInRun(t *testing.T) {
	short := map[string]bool{"abc_": true, "ab c": true}
	if !segmentSpellsInRun(`(?im)^abc_`, short, 4) || segmentSpellsInRun(`(?im)^abc_`, short, 5) ||
		!segmentSpellsInRun(`(?im)^abc_`, map[string]bool{"abc": true}, 4) || segmentSpellsInRun(`(?i)abc(?:_|\x00)`, map[string]bool{"abc": true}, 4) {
		t.Error("the length of the run is not taken into account")
	}
	for expr, want := range map[string]bool{
		`(?i)abc_[a-z0-9]{20}`:                   true,
		`(?i)(?:^|[^a-z])abc_[a-z0-9]{2,}`:       true,
		`(?i)abc_`:                               false,
		`(?i)abc_[^\s]{20}`:                      false, // may continue outside ASCII
		`(?i)[xy]{2}abc_\s+[a-z]{20}`:            true,
		`(?i)xabc_\s*=`:                          true,
		`(?i)abc_\s*=[a-z]{20}`:                  true, // whitespace is part of a run
		`(?i)abc_[\s:#=]{1,4}[0-9]`:              true,
		`(?i)abc_\x0b*=[a-z]{20}`:                false,
		`(?i)ab[ _]c\x0b[0-9]{9}`:                false, // a set of separators is no fixed text
		`(?i)ab[ _]c[0-9]`:                       true,
		`(?i)token\s*=\s*[^\s]{8}`:               true, // spells no short literal
		`(?i)(?:abc_|token)=[a-z]`:               true,
		`(?i)(?:abc_|token)\s`:                   true,
		`(?i)(?:abc_|token)\s?`:                  false,
		`(?i)(?:x.)+abc_`:                        false,
		`(?i)(?:abc_ )+`:                         true,
		`(?i)(?:[a-c_]+\n)+[0-9]{12}`:            true,
		`(?i)(?:[a-c_]+\x0b)+[0-9]{12}`:          false,
		`(?i)[0-9]+\n[0-9]{12}`:                  true,
		"(?i)ab[ck]_\u212a?[0-9]{4}":             true,
		`(?i)\babc_[0-9]\b(?:-[0-9]{4})*$`:       true,
		`(?i)a.?b.?c.?_.?[0-9]{20}`:              false,
		`(?i)[^x]?abc_?[0-9]`:                    true, // five with it, or none
		`(?i)(?-i:[A-Z][A-Z0-9]*_ABC_KEY)\b\s*=`: true,
	} {
		if got := segmentSpellsInRun(expr, short, segmentRun); got != want {
			t.Errorf("%s: got %v, want %v", expr, got, want)
		}
	}
}

// TestSegmentPlanDeclines keeps the screen off for patterns its bounds do not
// hold for.
func TestSegmentPlanDeclines(t *testing.T) {
	for name, expr := range map[string]string{
		"two characters":       `q[89]`,
		"literal before noise": `qx9[^\s]{20}`,
		"short match":          `qx9`,
		"what one rune spells": `vii[i-k]`,
		"literal by itself":    `qx9_\x{0429}\d{9}`,
	} {
		cfg := withCustomPattern(config.DLPPattern{Name: "Custom", Regex: expr, Severity: config.SeverityHigh})(t)
		s, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		if c := s.inertSegmentsFor("text"); c != nil && c.segmentScreen() != nil {
			t.Errorf("%s: %s has a segment plan", name, expr)
		}
	}
}

func BenchmarkSegmentScreen(b *testing.B) {
	s := inertTestScanner(b, false)
	screen := s.inertSegmentsFor("text").segmentScreen()
	for name, text := range segmentTestShapes(b, 256<<10) {
		pieces := segmentTestPieces(text)
		b.Run(name, func(b *testing.B) {
			for range b.N {
				for _, piece := range pieces {
					screen.proves(piece)
				}
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(len(pieces)), "ns/segment")
		})
	}
}
