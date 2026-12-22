// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// pathProofPieces draws the pieces of one receipt: request URLs, labels and, in
// about half the draws, the parts of a sensitive value that a combination joins.
// The value's parts are returned last, or are empty.
func pathProofPieces(rng *rand.Rand) (pieces []string, parts [3]string) {
	pick := func(items ...string) string { return items[rng.IntN(len(items))] }
	number := func(limit int) string { return strconv.Itoa(rng.IntN(limit)) }
	id := func(n int) string {
		out := make([]byte, n)
		for i := range out {
			out[i] = "0123456789abcdef"[rng.IntN(16)]
		}
		return string(out)
	}
	pieces = make([]string, 3+rng.IntN(5))
	for i := range pieces {
		host := pick("http", "https") + "://" + pick("garden", "api", "registry", "api"+number(9)) + pick("", "-"+number(200)) + ".example" + pick("", ":"+number(60000))
		switch rng.IntN(12) {
		case 0:
			pieces[i] = host
		case 1:
			pieces[i] = host + "/v1/notes?per_page=30&page=" + number(300)
		case 2:
			pieces[i] = host + "/search?q=" + pick("green%20beans", "green+beans", "a%2Fb", "%7Ename", "x%zz", "50%") + "&page=" + number(300)
		case 3:
			pieces[i] = host + "/@scope/pkg-" + number(300)
		case 4:
			pieces[i] = host + "/v1/notes/" + id(8) + "-" + id(4) + "-4" + id(3) + "-a" + id(3) + "-" + id(12)
		case 5:
			pieces[i] = host + "/org/repo/commits/" + id(40)
		case 6:
			pieces[i] = host + "/x?id=" + id(rng.IntN(12)) + pick("", "&k", "&k=", "=", "#", "%", "%4")
		default:
			pieces[i] = pick("forward_response", "allow", "GET", "outcome", "local", "1", "external read", "action_receipt", "=", "&", "a=b", "[1e", "10001]", "[", number(1<<20), "taint_safe_read_only_action")
		}
	}
	if rng.IntN(2) == 0 {
		value := pick(inertTestSecret, "AKIA"+"QZ7RNP4XWM2KTJ8L", "ghp_"+strings.Repeat("aB3dE6gH9", 4), "219-"+"09-"+"9999",
			"4532"+"0151"+"1283"+"0366", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
		switch rng.IntN(7) {
		case 0:
			value = hex.EncodeToString([]byte(value))
		case 1:
			value = base64.StdEncoding.EncodeToString([]byte(value))
		case 2:
			value = url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(value)))
		case 3:
			value = strings.ReplaceAll(url.QueryEscape(strings.ReplaceAll(value, "a", "\x01a")), "%", pick("%", "="))
		case 4: // letters that normalization folds, in escapes of several bytes
			letter := pick("a", "o", "A", "1")
			value = strings.Replace(url.QueryEscape(value), letter, url.QueryEscape(map[string]string{"a": "\u00e1", "o": "\u00f3", "A": "\u00c1", "1": "\uff11"}[letter]), 1+rng.IntN(2))
			value = strings.ReplaceAll(value, "+", pick("+", " ", "%20"))
		}
		first := rng.IntN(len(value) + 1)
		if at := strings.LastIndexByte(value, '%'); at >= 0 && rng.IntN(2) == 0 {
			first = min(at+rng.IntN(4), len(value)) // inside or beside an escape
		}
		second := min(first+1+rng.IntN(3), len(value))
		if rng.IntN(2) == 0 {
			second = len(value)
		}
		parts = [3]string{value[:first], value[first:second], value[second:]}
		if rng.IntN(2) == 0 {
			parts[0] = pieces[0] + pick("", "/", "?q=", "&k=") + parts[0]
		}
	}
	return pieces, parts
}

// TestPathProofMatchesScan compares the shared proof of each combination with
// the scan of its text, with every proof switched off in that scan.
func TestPathProofMatchesScan(t *testing.T) {
	rounds := 160
	if raceEnabled {
		rounds = 12
	}
	if v, err := strconv.Atoi(os.Getenv("PIPELOCK_INERT_ROUNDS")); err == nil {
		rounds = v
	}
	seed := uint64(3)
	if v, err := strconv.ParseUint(os.Getenv("PIPELOCK_INERT_SEED"), 10, 64); err == nil {
		seed = v
	}
	for _, secret := range []bool{false, true} {
		plain, screened := inertTestScanner(t, secret), inertTestScanner(t, secret)
		plain.inertSegmentsOnce.Do(func() {}) // leaves the proofs unset
		rng := testrand.New(seed, 31)
		proved, whole, dirty, missed, long := 0, 0, 0, 0, 0
		for range rounds {
			pieces, parts := pathProofPieces(rng)
			p := newPathProof(t.Context(), screened.newInertVerdicts("", true, nil))
			for range 60 {
				var path piecePath
				for i := range path[:2+rng.IntN(3)] {
					path[i] = p.piece(pieces[rng.IntN(len(pieces))])
				}
				if parts[1] != "" && rng.IntN(3) == 0 {
					at := rng.IntN(2)
					path[at], path[at+1] = p.piece(parts[0]), p.piece(parts[1])
					if parts[2] != "" {
						path[at+2] = p.piece(parts[2])
					}
				}
				text := p.text(path)
				if text == "" || len(text) > inertViewMaxBytes {
					long++
					continue
				}
				clean := p.proves(path)
				want := plain.ScanTextForReceiptDLP(t.Context(), text)
				isClean := want.Clean && !want.Incomplete && len(want.Matches) == 0 && len(want.InformationalMatches) == 0
				if clean && !isClean {
					t.Fatalf("proved %q (from pieces %q) clean, but the scan found %+v", text, pieces, want)
				}
				switch {
				case clean:
					proved++
				case !isClean:
					dirty++
				default:
					missed++
					if p.v.cleanText(t.Context(), text, p.policy) {
						whole++
					}
				}
			}
			p.release()
		}
		t.Logf("secret=%v proved=%d dirty=%d missed=%d (cleanText proves %d of them) long=%d", secret, proved, dirty, missed, whole, long)
		if proved < rounds*15 || dirty < rounds {
			t.Fatalf("vacuous corpus: proved=%d dirty=%d", proved, dirty)
		}
	}
}

// TestProvenFragmentsScanClean scans every combination of a search the prover
// accepted. Unlike the test above it goes through the whole prover, so it also
// holds the fragment graph to the scan.
func TestProvenFragmentsScanClean(t *testing.T) {
	rounds := 60
	if raceEnabled {
		rounds = 6
	}
	if v, err := strconv.Atoi(os.Getenv("PIPELOCK_INERT_ROUNDS")); err == nil {
		rounds = v
	}
	seed := uint64(1)
	if v, err := strconv.ParseUint(os.Getenv("PIPELOCK_INERT_SEED"), 10, 64); err == nil {
		seed = v
	}
	for _, secret := range []bool{false, true} {
		plain, prover := inertTestScanner(t, secret), inertTestScanner(t, secret)
		plain.inertSegmentsOnce.Do(func() {}) // leaves the proofs unset
		rng := testrand.New(seed, 57)
		proved, declined := 0, 0
		for range rounds {
			pieces, split := pathProofPieces(rng)
			pieces = pieces[:min(len(pieces), 5)]
			for _, part := range split {
				if part != "" && rng.IntN(3) == 0 {
					pieces = append(pieces, part)
				}
			}
			if !prover.ProveReceiptFragmentsClean(t.Context(), ReceiptFragmentProofInput{Parts: pieces, MaxSize: 3}) {
				declined++
				continue
			}
			proved++
			var walk func(text string, used, size int)
			walk = func(text string, used, size int) {
				if size > 1 && !plain.scansClean(t.Context(), text) {
					t.Fatalf("proved %q clean, but the scan flags %q", pieces, text)
				}
				if size == 3 {
					return
				}
				for i, piece := range pieces {
					if used>>i&1 == 0 {
						walk(text+piece, used|1<<i, size+1)
					}
				}
			}
			walk("", 0, 0)
		}
		t.Logf("secret=%v proved=%d declined=%d", secret, proved, declined)
		if proved < rounds/8 || declined < rounds/20 {
			t.Fatalf("vacuous corpus: proved=%d declined=%d", proved, declined)
		}
	}
}

// A piece that decodes to nothing must not hide that its neighbours' malformed
// ends meet in one rune, which normalizes to a letter.
func TestPathProofJoinsRunesAcrossEmptyPieces(t *testing.T) {
	s := inertTestScanner(t, false)
	const words = "abandon abandon abandon abandon abandon "
	for _, pieces := range [][]string{
		{words + "aband%C3", "%B3n " + words + "about"},
		{words + "aband%C3", "%", "B3n " + words + "about"},
		{words + "aband%C3", "%B", "3n " + words + "about"},
		{"AKI%C3", "%81QZ7RNP4XWM2KTJ8L"},
		{"AKI%C3", "%", "81QZ7RNP4XWM2KTJ8L"},
		{"AKI%C3", "%8", "1QZ7RNP4XWM2KTJ8L"},
		{"note AKI%C3", "%", "8", "1QZ7RNP4XWM2KTJ8L"},
	} {
		p := newPathProof(t.Context(), s.newInertVerdicts("", true, nil))
		var path piecePath
		for i, piece := range pieces {
			path[i] = p.piece(piece)
		}
		if s.scansClean(t.Context(), p.text(path)) {
			t.Fatalf("%q: the scan finds nothing, so the case proves nothing", pieces)
		}
		if p.proves(path) {
			t.Errorf("%q proved clean", pieces)
		}
		p.release()
	}
}

// Raw decoders skip line breaks, but the leading-run proof stops at one. With
// known values loaded, a view that holds a line break is left to the scan.
func TestPathProofLeavesLineBreaksToScan(t *testing.T) {
	for _, secret := range []bool{false, true} {
		s := inertTestScanner(t, secret)
		for _, lineBreak := range []string{"%0A", "%0D%0A", "=0A", "=0D=0A"} {
			for _, pair := range [][2]string{{"green beans", "sweet peas"}, {"note", " two"}, {"garden/", "notes!"}, {"https://garden.example/notes?q=a", "b"}} {
				p := newPathProof(t.Context(), s.newInertVerdicts("", true, nil))
				if got := p.proves(piecePath{p.piece(pair[0] + lineBreak), p.piece(pair[1])}); got == secret {
					t.Errorf("known values %v, %q broken by %q: proved = %v", secret, pair, lineBreak, got)
				}
				p.release()
			}
		}
	}
}

// The checks remember automaton states by number. After an automaton started
// over, a combination that shares a piece with an earlier one must not use them.
func TestPathProofDropsStatesOfRestartedAutomaton(t *testing.T) {
	s := inertTestScanner(t, false)
	p := newPathProof(t.Context(), s.newInertVerdicts("", true, nil))
	defer p.release()
	shared := p.piece("https://garden.example/v1/notes/")
	if !p.proves(piecePath{shared, p.piece("3f2a9c1d-77aa-4bcd-a123-0123456789ab")}) {
		t.Fatal("the first combination is not proved")
	}
	if len(p.lazy.byProg) == 0 {
		t.Fatal("no automaton was used")
	}
	for _, d := range p.lazy.byProg {
		d.reset()
		p.lazy.resets++
	}
	if !p.proves(piecePath{shared, p.piece("8b1e44d2-10ff-4aaa-a999-ba9876543210")}) {
		t.Fatal("the search did not resume after a restart")
	}
}

// A pattern whose automaton is full starts it over in the middle of a search.
// The search must go on, and what it proves must still scan clean.
func TestPathProofContinuesAfterFullAutomaton(t *testing.T) {
	plain, screened := inertTestScanner(t, false), inertTestScanner(t, false)
	plain.inertSegmentsOnce.Do(func() {}) // leaves the proofs unset
	rng := testrand.New(7, 19)
	resets, resumed, declined := 0, 0, 0
	for range 40 {
		pieces, parts := pathProofPieces(rng)
		p := newPathProof(t.Context(), screened.newInertVerdicts("", true, nil))
		reset := false
		for i := range 60 {
			if i%10 == 9 {
				for _, d := range p.lazy.byProg { // the next new state overflows
					if spare := lazyDFAMaxStates - len(d.nodes); spare > 0 {
						d.nodes = append(d.nodes, make([]lazyDFANode, spare)...)
						d.states = append(d.states, make([][receiptDFAColumns]uint16, spare)...)
					}
				}
			}
			path := piecePath{p.piece(pieces[rng.IntN(len(pieces))]), p.piece(pieces[rng.IntN(len(pieces))])}
			if parts[1] != "" && i%4 == 0 {
				path = piecePath{p.piece(parts[0]), p.piece(parts[1]), p.piece(parts[2] + "x")}
			}
			before := p.lazy.resets
			clean := p.proves(path)
			if p.lazy.resets != before {
				resets, reset = resets+1, true
			} else if clean && reset {
				resumed++
			}
			if clean && !plain.scansClean(t.Context(), p.text(path)) {
				t.Fatalf("proved %q clean after a restart, but the scan flags it", p.text(path))
			}
			if !clean {
				declined++
			}
		}
		p.release()
	}
	t.Logf("resets=%d resumed=%d declined=%d", resets, resumed, declined)
	if resets < 5 || resumed < 100 {
		t.Fatalf("vacuous corpus: resets=%d resumed=%d", resets, resumed)
	}
}

// TestPathViewsMatchWholeText compares every view derived piece by piece with
// the transform of the whole text, wherever the pieces were cut.
func TestPathViewsMatchWholeText(t *testing.T) {
	rounds := 60000
	if raceEnabled {
		rounds = 3000
	}
	if v, err := strconv.Atoi(os.Getenv("PIPELOCK_INERT_ROUNDS")); err == nil {
		rounds = v
	}
	seed := uint64(1)
	if v, err := strconv.ParseUint(os.Getenv("PIPELOCK_INERT_SEED"), 10, 64); err == nil {
		seed = v
	}
	s := inertTestScanner(t, false)
	rng := testrand.New(seed, 5)
	tokens := []string{
		"%", "%4", "%41", "%2B", "%25", "%2541", "%C3", "%A9", "%c3%a9", "%0a", "%00", "%zz", "+", "=", "=4", "=41", "=C3", "=A9", "=\r\n", "=\n", "=\r", "=3D",
		"&", "&amp;", "&#52;", ".", " ", "a", "4", "1", "Z", "/", "?q=", "note", "\uFFFD", "\u00e9", "\x01", "\t",
	}
	decoded, printable := 0, 0
	for range rounds {
		var b strings.Builder
		for range 1 + rng.IntN(14) {
			b.WriteString(tokens[rng.IntN(len(tokens))])
		}
		text := b.String()
		p := newPathProof(t.Context(), s.newInertVerdicts("", true, nil))
		cuts := []int{0, rng.IntN(len(text) + 1), rng.IntN(len(text) + 1), rng.IntN(len(text) + 1), len(text)}
		for i, cut := range cuts {
			for cut < len(text) && !utf8.RuneStart(text[cut]) {
				cut++ // provesView refuses a rune cut in two
			}
			cuts[i] = cut
		}
		slices.Sort(cuts)
		var path piecePath
		for i := range path {
			path[i] = p.piece(text[cuts[i]:cuts[i+1]])
		}
		pieces := []string{text[:cuts[1]], text[cuts[1]:cuts[2]], text[cuts[2]:cuts[3]], text[cuts[3]:]}
		for kind, whole := range map[pieceMap]func(string) string{pieceDotless: removeHostnameDots, pieceCompact: compactTextDLPWhitespace} {
			if got, want := p.text(p.apply(kind, path)), whole(text); got != want {
				t.Fatalf("map %d of %q is %q, whole text gives %q", kind, pieces, got, want)
			}
		}
		var views []string
		add := func(view piecePath) bool {
			views = append(views, p.text(view))
			return true
		}
		if p.addUnescaped(path, add) {
			decoded++
			for _, want := range []string{IterativeDecode(text), iterativePercentDecode(text)} {
				if want != text && !slices.Contains(views, want) {
					t.Fatalf("pieces %q decode to %q, missing %q", pieces, views, want)
				}
			}
		}
		if views = nil; hasQuotedPrintable(text) && p.addPrintable(path, text, add) {
			printable++
			for _, want := range textEncodingViews(text) {
				if !slices.Contains(views, want.text) {
					t.Fatalf("pieces %q decode to %q, missing %q", pieces, views, want.text)
				}
			}
		}
		p.release()
	}
	t.Logf("decoded=%d printable=%d", decoded, printable)
	if decoded < rounds/10 || printable < rounds/50 {
		t.Fatalf("vacuous corpus: decoded=%d printable=%d", decoded, printable)
	}
}

// TestPathLanesSeeEveryRun supports laneWindow: a codec whose lanes the screen
// admits on the whole text is refused piece by piece too, wherever the cuts are.
func TestPathLanesSeeEveryRun(t *testing.T) {
	rounds := 30000
	if raceEnabled {
		rounds = 1500
	}
	if v, err := strconv.Atoi(os.Getenv("PIPELOCK_INERT_ROUNDS")); err == nil {
		rounds = v
	}
	s := inertTestScanner(t, false)
	screen := s.reassemblyPlan.assembled.quiet
	if screen == nil || screen.run > 11 {
		t.Fatal("the default configuration has no lane screen the path proof can use")
	}
	rng := testrand.New(4, 11)
	loud, quiet, refused := 0, 0, 0
	for i := range rounds {
		codec := i % len(reassemblyCodecs)
		alphabet := reassemblyCodecs[codec].alphabet
		// Printable bytes of about the critical length at any bit offset.
		inner := make([]byte, 6+rng.IntN(12))
		for j := range inner {
			inner[j] = byte((0x20 + rng.IntN(0x5f)) & 0x7f)
		}
		if rng.IntN(3) == 0 {
			inner = append([]byte([]string{"AKIA", "ghp_", "sk-"}[rng.IntN(3)]), inner...)
		}
		shift, bits := uint(rng.IntN(8)), []byte(nil)
		bits = append(bits, make([]byte, shift)...)
		for _, b := range inner {
			for k := 7; k >= 0; k-- {
				bits = append(bits, b>>k&1)
			}
		}
		var b strings.Builder
		noise := func() {
			for range rng.IntN(30) {
				b.WriteByte(alphabet[rng.IntN(len(alphabet))])
			}
		}
		noise()
		width := reassemblyCodecs[codec].width
		for at := 0; at+width <= len(bits); at += width {
			value := 0
			for _, bit := range bits[at : at+width] {
				value = value<<1 | int(bit)
			}
			b.WriteByte(alphabet[value])
			if rng.IntN(10) == 0 {
				b.WriteByte("-_./ "[rng.IntN(5)])
			}
		}
		noise()
		text := b.String()
		if len(text) > laneScreenMaxBytes {
			continue
		}
		p := newPathProof(t.Context(), s.newInertVerdicts("", true, nil))
		cuts := []int{0, rng.IntN(len(text) + 1), rng.IntN(len(text) + 1), rng.IntN(len(text) + 1), len(text)}
		slices.Sort(cuts)
		var path piecePath
		for j := range path {
			path[j] = p.piece(text[cuts[j]:cuts[j+1]])
		}
		_, ok := p.lanes[codec].run(p, path)
		whole := laneQuietCodec(screen, codec, text)
		switch {
		case ok && !whole:
			t.Fatalf("codec %d: %q cut at %v passes piece by piece, but not whole", codec, text, cuts)
		case !whole:
			loud++
		case ok:
			quiet++
		default:
			refused++
		}
		p.release()
	}
	t.Logf("loud=%d quiet=%d refused=%d", loud, quiet, refused)
	if loud < rounds/10 || quiet < rounds/50 {
		t.Fatalf("vacuous corpus: loud=%d quiet=%d", loud, quiet)
	}
}

// TestPathPiecesNormalizeOneByOne supports the piecewise normalized view: the
// bytes a decoded piece may hold normalize without regard to their neighbours.
func TestPathPiecesNormalizeOneByOne(t *testing.T) {
	rng := testrand.New(8, 8)
	draw := func() string {
		out := make([]byte, rng.IntN(6))
		for i := range out {
			if out[i] = byte(rng.Uint32() & 0x7f); rng.IntN(4) == 0 {
				out[i] = 0x80 | byte(rng.Uint32()&0x3f) // a stray continuation byte
			}
		}
		return string(out)
	}
	for range 200000 {
		a, b := draw(), draw()
		if got, want := normalize.ForDLP(a)+normalize.ForDLP(b), normalize.ForDLP(a+b); got != want {
			t.Fatalf("%q and %q normalize to %q apart and %q together", a, b, got, want)
		}
	}
}
