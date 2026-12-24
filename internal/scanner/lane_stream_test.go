// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// laneStreamShapes are the ordinary texts of the benchmark and of the
// differential test, by name.
var laneStreamShapes = []string{"prose", "json", "numbers", "source", "base64 lines", "base64 of source", "hex lines", "random bytes"}

// laneStreamText builds size bytes of one ordinary shape.
func laneStreamText(tb testing.TB, rng *rand.Rand, shape string, size int) string {
	tb.Helper()
	files := func(pattern string) string {
		names, err := filepath.Glob(pattern)
		if err != nil || len(names) == 0 {
			tb.Fatalf("no files match %s: %v", pattern, err)
		}
		var b strings.Builder
		for at := rng.IntN(len(names)); b.Len() < size; at++ {
			data, err := os.ReadFile(filepath.Clean(names[at%len(names)]))
			if err != nil {
				tb.Fatal(err)
			}
			_, _ = b.Write(data)
		}
		return b.String()[:size]
	}
	random := func(n int) []byte {
		out := make([]byte, n)
		for i := range out {
			out[i] = byte(rng.Uint32() & 0xff)
		}
		return out
	}
	lines := func(text string) string {
		var b strings.Builder
		for ; len(text) > 76; text = text[76:] {
			b.WriteString(text[:76] + "\n")
		}
		return b.String() + text
	}
	var b strings.Builder
	switch shape {
	case "prose":
		words := strings.Fields("the report covers each ordinary operation and lists what changed since the last review of this service together with notes for readers who maintain a similar setup or plan one later")
		for b.Len() < size {
			b.WriteString(words[rng.IntN(len(words))])
			b.WriteString([]string{" ", " ", " ", " ", " ", ", ", ". ", "\n"}[rng.IntN(8)])
		}
	case "json":
		for b.Len() < size {
			_, _ = fmt.Fprintf(&b, `{"id":"%s-%04x","name":"item %d","count":%d,"ratio":%.4f,"active":%t,"path":"/v1/items/%d","note":"plain words, reviewed"},`+"\n",
				hex.EncodeToString(random(4)), rng.IntN(1<<16), rng.IntN(5000), rng.IntN(100000), rng.Float64(), rng.IntN(2) == 0, rng.IntN(900))
		}
	case "numbers":
		for b.Len() < size {
			_, _ = fmt.Fprintf(&b, "%d, %.3f, ", rng.IntN(1000000), rng.Float64()*100)
		}
	case "source":
		return files("../config/*.go")
	case "base64 lines":
		b.WriteString(lines(base64.StdEncoding.EncodeToString(random(size))))
	case "base64 of source":
		b.WriteString(lines(base64.StdEncoding.EncodeToString([]byte(files("../jsonnumber/*.go")))))
	case "hex lines":
		b.WriteString(lines(hex.EncodeToString(random(size))))
	default:
		return string(random(size))
	}
	return b.String()[:size]
}

// laneStreamPlants draws values that patterns of one plan match.
type laneStreamPlants struct {
	rng    *rand.Rand
	shapes *testRand
	trees  []*syntax.Regexp
	fixed  []string
}

func newLaneStreamPlants(tb testing.TB, p *reassemblyPlan, rng *rand.Rand, fixed []string) *laneStreamPlants {
	tb.Helper()
	plants := &laneStreamPlants{rng: rng, shapes: newTestRand(rng.Uint64()), fixed: append([]string{
		"AKIA" + "QZ7RNP4XWM2KTJ8L", "ghp_" + strings.Repeat("aB3dE6gH9", 4), "219-" + "09-" + "9999",
		"4532" + "0151" + "1283" + "0366", "4532 " + "0151 " + "1283 " + "0366",
		"GB82" + "WEST" + "1234" + "5698" + "7654" + "32", "5HueCGU8r" + "MjxEXxiPu" + "D5BDku4Mk" + "FqeZyd4dZ" + "1jvhTVqvb" + "TLvyTJ",
	}, fixed...)}
	for id, pattern := range p.patterns {
		if pattern = p.assembled.terminalPattern(id, pattern); pattern == nil {
			continue
		}
		tree, err := syntax.Parse(pattern.re.String(), syntax.Perl)
		if err != nil {
			tb.Fatal(err)
		}
		plants.trees = append(plants.trees, tree)
	}
	return plants
}

func (p *laneStreamPlants) value() string {
	if p.rng.IntN(4) == 0 {
		return p.fixed[p.rng.IntN(len(p.fixed))]
	}
	var b strings.Builder
	b.WriteString(shapeGateContexts[p.rng.IntN(len(shapeGateContexts))])
	generateShapeMatch(p.shapes, p.trees[p.rng.IntN(len(p.trees))], &b)
	return b.String() + shapeGateContexts[p.rng.IntN(len(shapeGateContexts))]
}

// encoded hides a value the way the nested terminal undoes: in one codec from
// any phase, and perhaps in hex again, with escapes between the two.
func (p *laneStreamPlants) encoded() string {
	rng, value := p.rng, p.value()
	escape := func(text string) string {
		at := rng.IntN(len(text) + 1)
		until := at + rng.IntN(len(text)+1-at)
		if rng.IntN(2) == 0 {
			return text[:at] + html.EscapeString("<&") + text[at:]
		}
		var b strings.Builder
		b.WriteString(text[:at])
		for _, c := range []byte(text[at:until]) {
			if rng.IntN(2) == 0 {
				_, _ = fmt.Fprintf(&b, "&#%d;", c)
			} else {
				b.WriteByte(c)
			}
		}
		if rng.IntN(2) == 0 {
			return b.String() + text[until:]
		}
		b.Reset()
		b.WriteString(text[:at])
		for _, c := range []byte(text[at:until]) {
			_, _ = fmt.Fprintf(&b, "\\u%04x", c)
		}
		return b.String() + text[until:]
	}
	// Any prefix moves the value to another bit position.
	shift := string(randomBytes(rng, 9))
	switch rng.IntN(5) {
	case 0:
		return hex.EncodeToString([]byte(shift + escape(value)))
	case 1:
		return hex.EncodeToString([]byte(shift + escape(assembledTestEncode(rng, shift+value+"...")) + shift))
	default:
		return "0a2BcQ7"[:rng.IntN(7)] + assembledTestEncode(rng, shift+value+shift+"...")
	}
}

// laneStreamCarrier builds the text around a plant: an ordinary shape, or bytes
// that few or no codecs read.
func laneStreamCarrier(tb testing.TB, rng *rand.Rand, size int) string {
	tb.Helper()
	switch rng.IntN(6) {
	case 0:
		return strings.Repeat([]string{"!", " ", "\xff", "\u00e9"}[rng.IntN(4)], size)[:size]
	case 1:
		text := []byte(strings.Repeat("~", size))
		for range size / 40 {
			text[rng.IntN(size)] = "aZ09+/-_"[rng.IntN(8)]
		}
		return string(text)
	default:
		return laneStreamText(tb, rng, laneStreamShapes[rng.IntN(len(laneStreamShapes))], size)
	}
}

// compareLaneStream holds the proof to the terminal it stands in for, on texts
// from one byte to about 64 KiB. A text it proves must also admit no lane at
// all, which is what the proof claims.
func compareLaneStream(t *testing.T, s *Scanner, set textDLPPatternSet, rng *rand.Rand, rounds int, fixed []string) (plainTexts, plainQuiet, admitted, refused int) {
	t.Helper()
	c := s.inertSegmentsFor("")
	if c == nil {
		// The callers of the proof do not take this scanner, but the proof is
		// about its terminal plan alone.
		c = &inertSegments{s: s}
	}
	l := laneStreamFor(c, set)
	if l == nil {
		return 0, 0, 0, 0
	}
	plants := newLaneStreamPlants(t, s.reassemblyPlan, rng, fixed)
	for round := range rounds {
		size := 1 + int(rng.ExpFloat64()*6000)
		if rng.IntN(4) == 0 {
			size = 1 + rng.IntN(300)
		}
		size = min(size, 64<<10)
		text := laneStreamCarrier(t, rng, size)
		planted := rng.IntN(4) != 0
		if planted {
			value := plants.encoded()
			if rng.IntN(3) == 0 {
				value = reassemblySplit(value, []string{"!", " ", "\n", "=", "\xff", "-"}[rng.IntN(6)])
			}
			at := rng.IntN(len(text) + 1)
			if blocks := len(text) / laneBlockBytes; blocks > 0 && rng.IntN(2) == 0 {
				at = min(len(text), max(0, laneBlockBytes*(1+rng.IntN(blocks))-rng.IntN(len(value)+20)))
			}
			text = text[:at] + value + text[at:]
		}
		quiet := l.quiet(t.Context(), text)
		budget := assembledBudget{patterns: set}
		exact := reassemblyTerminal(s.reassemblyPlan, text, &budget)
		if quiet && (budget.admitted || budget.incomplete || len(exact.findings) != 0) {
			t.Fatalf("round %d: quiet text of %d bytes is admitted, findings %d: %.2000q", round, len(text), len(exact.findings), text)
		}
		if quiet && set == textDLPAllPatterns && !c.cleanTerminal(t.Context(), text) {
			t.Fatalf("round %d: quiet text of %d bytes is not clean: %.2000q", round, len(text), text)
		}
		switch {
		case !planted:
			plainTexts++
			if quiet {
				plainQuiet++
			}
		case budget.admitted:
			admitted++
			if !quiet {
				refused++
			}
		}
	}
	return plainTexts, plainQuiet, admitted, refused
}

// CheckLaneStream runs the differential for a scanner built by an external
// package's test, such as one with a published rule bundle.
func CheckLaneStream(t *testing.T, s *Scanner, rounds int) {
	t.Helper()
	for part := range uint64(2) {
		t.Run(fmt.Sprintf("part_%d", part), func(t *testing.T) {
			t.Parallel()
			plain, quiet, admitted, refused := compareLaneStream(t, s, textDLPAllPatterns, testrand.New(77, part), rounds/2, nil)
			t.Logf("ordinary=%d quiet=%d admitted=%d refused=%d", plain, quiet, admitted, refused)
			if quiet < plain/2 || refused < rounds/8 || refused != admitted {
				t.Fatalf("vacuous corpus: ordinary=%d quiet=%d admitted=%d refused=%d", plain, quiet, admitted, refused)
			}
		})
	}
}

// TestLaneStreamAcrossConfigs runs the differential on every configuration the
// other clean proofs are held to, with that configuration's planted values.
func TestLaneStreamAcrossConfigs(t *testing.T) {
	rounds := 40
	if raceEnabled {
		rounds = 20
	}
	screened, refused, stream := 0, 0, uint64(0)
	for i, tc := range cleanProofConfigCases() {
		stream++
		if skipConfigUnderRace(i) {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(tc.build(t))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			_, _, _, caught := compareLaneStream(t, s, textDLPAllPatterns, testrand.New(78, stream), rounds, tc.planted)
			refused += caught
			if c := s.inertSegmentsFor(""); c != nil && laneStreamFor(c, textDLPAllPatterns) != nil {
				screened++
			}
		})
	}
	t.Logf("screened=%d refused=%d", screened, refused)
	if screened < 8 || refused < 10*screened {
		t.Fatalf("vacuous corpus: screened=%d refused=%d", screened, refused)
	}
}

// TestLaneStreamForCards screens for the card class alone, which a separate card
// text is checked with. Values of other patterns are then ordinary text.
func TestLaneStreamForCards(t *testing.T) {
	rounds := 2000
	if raceEnabled {
		rounds = 200
	}
	s := inertTestScanner(t, false)
	card := "4532" + "0151" + "1283" + "0366"
	cards := []string{card, card[:4] + " " + card[4:8] + " " + card[8:12] + " " + card[12:], card[:4] + "-" + card[4:8] + "-" + card[8:12] + "-" + card[12:]}
	var fixed []string
	for range 20 {
		fixed = append(fixed, cards...)
	}
	plain, quiet, admitted, refused := compareLaneStream(t, s, textDLPCardPatterns, testrand.New(79, 0), rounds, fixed)
	t.Logf("ordinary=%d quiet=%d admitted=%d refused=%d", plain, quiet, admitted, refused)
	if quiet < plain*9/10 || refused < rounds/20 || refused != admitted {
		t.Fatalf("vacuous corpus: ordinary=%d quiet=%d admitted=%d refused=%d", plain, quiet, admitted, refused)
	}
	c := s.inertSegmentsFor("")
	key := assembledTestEncode(testrand.New(79, 1), "AKIA"+"QZ7RNP4XWM2KTJ8L...")
	if !c.quietTerminal(t.Context(), key, textDLPCardPatterns) || c.quietTerminal(t.Context(), key, textDLPAllPatterns) {
		t.Fatal("the pattern set does not select what is screened for")
	}
}

func TestLaneStreamOnlyQuietsCleanText(t *testing.T) {
	rounds := 3000
	if raceEnabled {
		rounds = 200
	}
	CheckLaneStream(t, inertTestScanner(t, false), rounds)
}

// BenchmarkLaneStream compares the proof with the exact terminal it saves, on
// large texts and on the short ones a request derives by the thousand.
func BenchmarkLaneStream(b *testing.B) {
	s := inertTestScanner(b, false)
	c := s.inertSegmentsFor("")
	for _, set := range []textDLPPatternSet{textDLPAllPatterns, textDLPCardPatterns} {
		if laneStreamFor(c, set) == nil {
			b.Fatal("the shipped patterns do not fit the screen")
		}
	}
	bench := func(shape string, size int) {
		text := laneStreamText(b, testrand.New(3, 90), shape, size)
		run := func(name string, prove func() bool) {
			b.Run(fmt.Sprintf("%s/%d/%s", strings.ReplaceAll(shape, " ", "_"), size, name), func(b *testing.B) {
				b.SetBytes(int64(size))
				b.ReportAllocs()
				declined := 0.0
				for b.Loop() {
					if !prove() {
						declined = 1
					}
				}
				b.ReportMetric(declined, "declined")
			})
		}
		run("stream", func() bool { return c.quietTerminal(b.Context(), text, textDLPAllPatterns) })
		run("cards", func() bool { return c.quietTerminal(b.Context(), text, textDLPCardPatterns) })
		run("exact", func() bool {
			return !s.reassemblyPlan.admitsAssembledView(text) || c.cleanTerminal(b.Context(), text)
		})
	}
	for _, shape := range laneStreamShapes {
		bench(shape, 64<<10)
		bench(shape, 1<<20)
	}
	for _, size := range []int{50, 200, 800, 2000} {
		bench("prose", size)
		bench("json", size)
	}
}

// TestLaneStreamSeesEveryPosition moves one value through a text of several
// blocks. That puts it across every block boundary, across every point where
// screened bits are dropped, and at every alignment of samples and groups.
func TestLaneStreamSeesEveryPosition(t *testing.T) {
	s := inertTestScanner(t, false)
	l := laneStreamFor(s.inertSegmentsFor(""), textDLPAllPatterns)
	rng := testrand.New(12, 94)
	dense := strings.ReplaceAll(laneStreamText(t, rng, "base64 lines", 5*laneBlockBytes), "\n", "")
	// Short words keep the hex lane, which reads the outer bytes, without runs.
	var words strings.Builder
	for at := 0; at < 3*laneBlockBytes; at += 9 {
		words.WriteString(dense[at:at+9] + "~")
	}
	nested := hex.EncodeToString([]byte(words.String()))
	cue, run := []byte("AKIA"+"QZ7RNP4XWM2KTJ8L"), []byte("\xfb219-"+"09-"+"9999\xfb")
	// The bytes around the run share no bits with its own, so it has its
	// shortest length. A dotted token goes on behind its run, so it also needs
	// the bits that follow. It stops at the last dot, because its long third part
	// would be one more run to find it by.
	dotted := []byte("(M" + strings.Repeat("a1B2", 6) + "." + "Ab3-_9" + ".)")
	step := 3 // odd, so that both hex phases occur
	if raceEnabled {
		step = 151
	}
	for _, tc := range []struct{ name, text, value string }{
		{"cue_base64", dense[:7*laneBlockBytes/2], base64.StdEncoding.EncodeToString(cue)},
		{"run_base64", dense[:7*laneBlockBytes/2], base64.StdEncoding.EncodeToString(run)},
		{"dotted_base64", dense[:7*laneBlockBytes/2], base64.StdEncoding.EncodeToString(dotted)},
		{"run_base32", dense[:7*laneBlockBytes/2], base32.StdEncoding.EncodeToString(run)},
		{"run_hex", strings.Repeat("7e", 5*laneBlockBytes/2), hex.EncodeToString(run)},
		{"nested_cue", nested, hex.EncodeToString([]byte(base64.StdEncoding.EncodeToString(cue)))},
		{"nested_run", nested, hex.EncodeToString([]byte(base64.StdEncoding.EncodeToString(run)))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if !l.quiet(t.Context(), tc.text) {
				t.Fatal("the carrier is not quiet")
			}
			for at := 0; at <= len(tc.text); at += step {
				if l.quiet(t.Context(), tc.text[:at]+tc.value+tc.text[at:]) {
					t.Fatalf("the value at %d was not seen", at)
				}
			}
		})
	}
}

// TestLaneStreamSeesUndoneEscapes hides values in the outer hex layer of long
// texts so that only undoing an escape completes them. The proof then screens
// parts of the text again, and those parts have to hold the whole value.
func TestLaneStreamSeesUndoneEscapes(t *testing.T) {
	rounds := 60
	if raceEnabled {
		rounds = 10
	}
	s := inertTestScanner(t, false)
	l := laneStreamFor(s.inertSegmentsFor(""), textDLPAllPatterns)
	for part := range uint64(2) {
		t.Run(fmt.Sprintf("part_%d", part), func(t *testing.T) {
			t.Parallel()
			rng := testrand.New(80, part)
			plants := newLaneStreamPlants(t, s.reassemblyPlan, rng, nil)
			admitted, quiet, harmless := 0, 0, 0
			for round := range rounds {
				var text string
				switch rng.IntN(4) {
				case 0: // the outer bytes hold no symbols
					text = hex.EncodeToString([]byte(strings.Repeat("!~", 30<<10)))
				case 1:
					text = laneStreamText(t, rng, "numbers", 120<<10)
				default:
					text = laneStreamText(t, rng, "hex lines", 120<<10)
				}
				planted := rng.IntN(2) == 0
				for range 1 + rng.IntN(4) {
					// Each byte of the value is escaped on its own, or a harmless
					// escape stands alone.
					value := "&lt;"
					if planted {
						var b strings.Builder
						style := []string{"&#%d;", "&#x%x;", "\\u%04x"}[rng.IntN(3)]
						inner := plants.value()
						if rng.IntN(2) == 0 {
							inner = assembledTestEncode(rng, inner+"...")
						}
						for _, c := range []byte(inner) {
							if rng.IntN(3) == 0 {
								_, _ = fmt.Fprintf(&b, style, c)
							} else {
								b.WriteByte(c)
							}
						}
						value = b.String()
					}
					at := rng.IntN(len(text) + 1)
					text = text[:at] + hex.EncodeToString([]byte(value)) + text[at:]
				}
				var budget assembledBudget
				exact := reassemblyTerminal(s.reassemblyPlan, text, &budget)
				proved := l.quiet(t.Context(), text)
				found := budget.admitted || len(exact.findings) != 0
				if proved && found {
					t.Fatalf("round %d: quiet text of %d bytes has %d findings", round, len(text), len(exact.findings))
				}
				switch {
				case found:
					admitted++
				case !planted:
					if harmless++; proved {
						quiet++
					}
				}
			}
			t.Logf("admitted=%d harmless=%d quiet=%d", admitted, harmless, quiet)
			if admitted < rounds/5 || quiet < harmless*9/10 || quiet < rounds/5 {
				t.Fatalf("vacuous corpus: admitted=%d harmless=%d quiet=%d", admitted, harmless, quiet)
			}
		})
	}
}

// TestLaneEscapesMatchWholeText compares escapes undone block by block with the
// whole-text transforms.
func TestLaneEscapesMatchWholeText(t *testing.T) {
	rng := testrand.New(9, 91)
	pieces := []string{
		"&", "&amp;", "&lt", "&gt;x", "&#52;", "&#5", "&#53x", "&#x41;", "&#x", "&#;", "&notit;", "&ltfoo", "&zz;", ";", "#",
		"&CounterClockwiseContourIntegral;", `\u0041`, `\u004`, `\ud83d\ude00`, `\ud83d`, `\ude00`, `\\u0042`, `\`, "u", "plain ", "A", "7", "\xff", "\x00",
	}
	changed := [2]int{}
	for range 20000 {
		var b strings.Builder
		for range rng.IntN(40) {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}
		text := b.String()
		for kind := range changed {
			var out []byte
			var escape laneEscape
			escape.reset(kind)
			joined := make([]byte, laneBlockBytes+laneEscapeBytes)
			emit := func(part []byte) bool { out = append(out, part...); return true }
			decided := true
			for rest := text; decided; {
				n := min(len(rest), rng.IntN(120))
				last := n == len(rest)
				decided = escape.feed(joined, []byte(rest[:n]), last, emit)
				if rest = rest[n:]; last {
					break
				}
			}
			want := assembledUnescapeString(text, kind+1)
			if !decided {
				t.Fatalf("undecided escape in %q", text)
			}
			if string(out) != want || escape.changed != (want != text) {
				t.Fatalf("kind %d of %q: got %q, want %q", kind, text, out, want)
			}
			if escape.changed {
				changed[kind]++
			}
		}
	}
	if changed[0] < 1000 || changed[1] < 1000 {
		t.Fatalf("vacuous corpus: %v", changed)
	}
	var long laneEscape
	long.reset(0)
	if long.feed(make([]byte, laneBlockBytes+laneEscapeBytes), []byte("&#"+strings.Repeat("0", 80)+"65;"), true, nil) {
		t.Fatal("a number that goes on past the bound was decided")
	}
}

// TestLaneCardBytesCoverCandidates checks the claim laneCardBytes stands for.
func TestLaneCardBytesCoverCandidates(t *testing.T) {
	rng := testrand.New(10, 92)
	groups := []string{"4532", "0151", "1283", "0366", "4532" + "0151" + "1283" + "0366", "a", "x"}
	found := 0
	for range 60000 {
		var b strings.Builder
		for i := range 3 + rng.IntN(5) {
			b.WriteString(groups[min(i, 3)+rng.IntN(8)/7*rng.IntN(4)])
			for range rng.IntN(3) {
				b.WriteByte(byte(rng.IntN(128) & 0xff))
			}
		}
		check := func(c carddlp.Candidate) bool {
			found++
			digits := 0
			for _, char := range []byte(b.String()[c.Start:c.End]) {
				if !strings.ContainsRune(laneCardBytes, rune(char)) {
					t.Fatalf("candidate %q holds byte %q", b.String()[c.Start:c.End], char)
				}
				if isASCIIDigit(char) {
					digits++
				}
			}
			if digits < carddlp.MinDigits {
				t.Fatalf("candidate %q has %d digits", b.String()[c.Start:c.End], digits)
			}
			return false
		}
		carddlp.Visit(b.String(), false, check)
		carddlp.VisitWindow(b.String(), check)
	}
	if found < 1000 {
		t.Fatalf("vacuous corpus: %d candidates", found)
	}
}

func TestLaneStreamStopsWithItsContext(t *testing.T) {
	c := inertTestScanner(t, false).inertSegmentsFor("")
	text := laneStreamText(t, testrand.New(4, 93), "prose", 40<<10)
	if !c.quietTerminal(t.Context(), text, textDLPAllPatterns) {
		t.Fatal("ordinary text was refused")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if c.quietTerminal(ctx, text, textDLPAllPatterns) {
		t.Fatal("a canceled proof was accepted")
	}
}
