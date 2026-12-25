// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/config/configtest"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

func screenFilters(s *Scanner) []*responsePreFilter {
	return []*responsePreFilter{
		s.responsePreFilter, s.responseOptSpacePreFilter, s.responseVowelFoldPreFilter,
		s.core.responsePreFilter, s.core.responseOptSpacePreFilter, s.core.responseVowelFoldPreFilter,
	}
}

// screenCorpus mixes the compiled patterns' own literals with ordinary words,
// encodings, multibyte text and malformed bytes, at lengths around every word
// and table threshold.
func screenCorpus(t *testing.T, s *Scanner, rnd *rand.Rand, count int) []string {
	t.Helper()
	words := strings.Fields("report 42 a.b==c {\"k\": \u017fhow \u212aey \u200b \u00a0 \u00e9 \u5f00\u53d1 \xff \xc3 \xe5\xbc aGVsbG8gd29ybGQ= 48656c6c6f %68%65 == the queue drains")
	for _, filter := range screenFilters(s) {
		words = append(words, filter.windowAnchors...)
		words = append(words, filter.chainLiterals...)
	}
	corpus := []string{"", " ", "a", "\t\r\n\f", "\v\x00\x7f\x80"}
	limits := []int{7, 8, 9, 31, 33, 500, 520, 2040, 2060, 4090, 4200, 9000}
	for i := range count {
		limit := limits[i%len(limits)]
		var b strings.Builder
		for b.Len() < limit {
			b.WriteString(words[rnd.Intn(len(words))])
			if rnd.Intn(4) > 0 {
				b.WriteByte(" \n\t,"[rnd.Intn(4)])
			}
		}
		text := b.String()[:limit] // may cut a rune
		switch i % 4 {
		case 0:
			text = strings.ToUpper(text)
		case 1:
			// Keep a share of pure ASCII views, which the position index needs.
			text = strings.Map(func(r rune) rune {
				if r >= utf8.RuneSelf {
					return 'x'
				}
				return r
			}, text)
		}
		corpus = append(corpus, text)
	}
	return corpus
}

func TestResponseTextKernelsMatchByteLoops(t *testing.T) {
	s := MustNew(configtest.Defaults())
	defer s.Close()
	rnd := rand.New(rand.NewSource(21)) // #nosec G404 -- deterministic property corpus.
	for _, text := range screenCorpus(t, s, rnd, 1200) {
		ascii := true
		for i := range len(text) {
			ascii = ascii && text[i] < utf8.RuneSelf
		}
		if got := asciiText(text); got != ascii {
			t.Fatalf("asciiText(%q) = %v", text, got)
		}
		if ascii {
			upper := []byte(text)
			for i, c := range upper {
				if c >= 'a' && c <= 'z' {
					upper[i] = c - ('a' - 'A')
				}
			}
			if got := asciiUpperResponse(text); got != string(upper) {
				t.Fatalf("asciiUpperResponse(%q) = %q", text, got)
			}
		}
		distance := strings.Map(func(r rune) rune {
			if responseDistanceWhitespace(r) {
				return -1
			}
			return r
		}, text)
		if got := responseDistanceText(text); got != distance {
			t.Fatalf("responseDistanceText(%q) = %q, want %q", text, got, distance)
		}
		var want, table bytePairFilter
		for i := 1; i < len(text); i++ {
			pair := bytePairIndex(text[i-1], text[i])
			want[pair>>6] |= 1 << (pair & 63)
		}
		if len(text) > 0 {
			table.addTable(text)
		}
		if table != want {
			t.Fatalf("addTable differs on %q", text)
		}
		// isTextualResponseBody and isPrintableText count the same runes.
		total, printable := 0, 0
		for i := 0; i < len(text); {
			r, size := utf8.DecodeRuneInString(text[i:])
			total++
			if isPrintableResponseRune(r, size) {
				printable++
			}
			i += size
		}
		textual, err := isTextualResponseBody(context.Background(), []byte(text))
		if err != nil || textual != (printable*5 >= total*4) {
			t.Fatalf("isTextualResponseBody(%q) = %v, %v", text, textual, err)
		}
		if got := isPrintableText([]byte(text)); got != (text != "" && utf8.ValidString(text) && printable*5 >= total*4) {
			t.Fatalf("isPrintableText(%q) = %v", text, got)
		}
	}
	for c := range utf8.RuneSelf {
		word := strings.Repeat(string(rune(c)), 9)
		if got, want := responseSimpleFold(word), strings.ToUpper(word); got != want {
			t.Fatalf("fold %q = %q, want %q", word, got, want)
		}
	}
}

func TestResponseGramFilterNeverRejectsPresentLiteral(t *testing.T) {
	s := MustNew(configtest.Defaults())
	defer s.Close()
	rnd := rand.New(rand.NewSource(22)) // #nosec G404 -- deterministic property corpus.
	for _, text := range screenCorpus(t, s, rnd, 240) {
		var filter responseGramFilter
		filter.add(text)
		for range 400 {
			if text == "" {
				break
			}
			start := rnd.Intn(len(text))
			end := min(len(text), start+rnd.Intn(24))
			if !filter.mayContain(literalGrams(text[start:end])) {
				t.Fatalf("substring %q rejected", text[start:end])
			}
		}
	}
	var filter responseGramFilter
	filter.add(strings.Repeat("ordinary prose ", 100))
	if filter.mayContain(literalGrams("SUMMARY TABLE")) {
		t.Fatal("absent literal admitted")
	}
}

// The length and byte floor, the shared filters and the distance filter change
// which gates are searched, never a gate's answer.
func TestResponseGateScreensMatchPlainGates(t *testing.T) {
	s := MustNew(configtest.Defaults())
	defer s.Close()
	rnd := rand.New(rand.NewSource(23)) // #nosec G404 -- deterministic property corpus.
	accepted, screened := 0, 0
	for i, raw := range screenCorpus(t, s, rnd, 360) {
		content := raw
		if i%2 == 0 {
			content = normalize.ForMatching(raw)
		}
		folded := responseSimpleFold(content)
		distance := responseDistanceText(folded)
		have := newResponseGateHave(content)
		for _, record := range []bool{false, true} {
			view := &responsePreFilterView{
				positions:    newMatchingView(content, s.responseMatchingLiterals),
				recordAbsent: record,
			}
			pairs := view.prepareLegacy(content)
			for _, filter := range screenFilters(s) {
				for g, gate := range filter.gates {
					if gate == nil {
						continue
					}
					want := gate.matchesWithMemo(content, folded, distance, nil)
					got := false
					if have.excludes(gate.need) {
						screened++
					} else {
						got = gate.matchesWithPairs(content, view.folded, "", view.literals, &pairs)
					}
					if got && !want || want && !got && !denseNearGate(gate, distance) {
						t.Fatalf("gate %d record=%v on %q: screened %v, plain %v", g, record, content, got, want)
					}
					if want {
						accepted++
					}
				}
			}
		}
	}
	if accepted == 0 || screened == 0 {
		t.Fatalf("corpus exercised accepted=%d screened=%d gates", accepted, screened)
	}
}

// denseNearGate reports a gate whose plain answer may be the "too many
// candidates" fallback. A filter can still decide such a gate exactly.
func denseNearGate(g *responseGate, distance string) bool {
	if g.near != nil {
		for _, right := range g.near.right {
			if strings.Count(distance, right) > 1024 {
				return true
			}
		}
	}
	dense := func(child *responseGate) bool { return denseNearGate(child, distance) }
	return slices.ContainsFunc(g.all, dense) || slices.ContainsFunc(g.any, dense)
}

func TestResponseChainStageFiltersMatchPositions(t *testing.T) {
	s := MustNew(configtest.Defaults())
	defer s.Close()
	rnd := rand.New(rand.NewSource(24)) // #nosec G404 -- deterministic property corpus.
	refuted, kept := 0, 0
	for _, raw := range screenCorpus(t, s, rnd, 96) {
		content := normalize.ForMatching(raw)
		plain := newMatchingView(content, s.responseMatchingLiterals)
		filtered := newMatchingView(content, s.responseMatchingLiterals)
		if plain == nil || len(content) < responseMemoMinBytes {
			continue
		}
		view := &responsePreFilterView{positions: filtered}
		view.prepareLegacy(content)
		if filtered.isASCII() && filtered.responseFilters == nil {
			t.Fatal("the gate did not share its filters with the chain index")
		}
		for _, filter := range screenFilters(s) {
			for _, chain := range filter.chains {
				for _, branch := range chain.branches {
					for _, stage := range branch.stages {
						want, got := stage.mayHaveHits(plain), stage.mayHaveHits(filtered)
						// The filters may only turn an unknown hit list into none.
						if got && !want || want && !got && len(stage.hits(plain).lists) != 0 {
							t.Fatalf("stage %q: filtered %v, plain %v", stage.key, got, want)
						}
						if got {
							kept++
						} else {
							refuted++
						}
					}
				}
			}
		}
	}
	if refuted == 0 || kept == 0 {
		t.Fatalf("corpus exercised refuted=%d kept=%d stages", refuted, kept)
	}
}

// The configured pass skips its decode walk only when the core pass walked the
// same text without producing a view, so its result never changes.
func TestResponseDecodePassSharesOnlyEmptyWalks(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.ResponseScanning.Patterns = append(cfg.ResponseScanning.Patterns, config.ResponseScanPattern{
		Name: "Report Marker", Regex: `(?i)quarterly\s+report\s+marker`,
	})
	s := MustNew(cfg)
	defer s.Close()
	carrier := base64.StdEncoding.EncodeToString([]byte("the quarterly report marker follows"))
	rnd := rand.New(rand.NewSource(27)) // #nosec G404 -- deterministic property corpus.
	corpus := screenCorpus(t, s, rnd, 240)
	for _, n := range []int{0, 40, 400} {
		prose := strings.Repeat("the queue is empty now. ", n)
		corpus = append(corpus, prose, prose+carrier, carrier+" "+prose, prose+hex.EncodeToString([]byte("quarterly report marker")))
	}
	skipped, found := 0, 0
	for _, content := range corpus {
		for _, recoverQP := range []bool{false, true} {
			memo := &responseMatchMemo{}
			core := s.decodeEventPass(content, nil, recoverQP, true, memo)
			if want := s.decodeEventPass(content, nil, recoverQP, true, nil); !reflect.DeepEqual(core, want) {
				t.Fatalf("core pass on %q: %+v, want %+v", content, core, want)
			}
			if memo.decodesToNothing(content, recoverQP) {
				skipped++
			}
			if memo.decodesToNothing(content, !recoverQP) || memo.decodesToNothing(content+" ", recoverQP) {
				t.Fatal("an empty walk was reused for a different walk")
			}
			got := s.decodeEventPass(content, nil, recoverQP, false, memo)
			want := s.decodeEventPass(content, nil, recoverQP, false, nil)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("configured pass on %q: %+v, want %+v", content, got, want)
			}
			found += len(want.matches)
		}
		if got := s.ScanResponse(context.Background(), content); strings.Contains(content, carrier) && got.Clean {
			t.Fatalf("encoded marker missed in %q", content)
		}
	}
	if skipped == 0 || found == 0 {
		t.Fatalf("corpus exercised skipped=%d found=%d", skipped, found)
	}
}

func TestASCIIUpperResponseAllocations(t *testing.T) {
	for _, tc := range []struct {
		name      string
		input     string
		want      string
		maxAllocs float64
	}{
		{"unchanged", "A 1234567", "A 1234567", 0},
		{"prefix words and tail", "123abcDEfgHijklmnopq", "123ABCDEFGHIJKLMNOPQ", 1},
		{"large", strings.Repeat("abcDEF12", 1<<17), strings.Repeat("ABCDEF12", 1<<17), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			allocs := testing.AllocsPerRun(10, func() {
				got = asciiUpperResponse(tc.input)
			})
			if got != tc.want {
				t.Fatal("unexpected uppercase bytes")
			}
			if allocs > tc.maxAllocs {
				t.Fatalf("got %.1f allocations, want at most %.0f", allocs, tc.maxAllocs)
			}
		})
	}
}

func BenchmarkASCIIUpperResponse(b *testing.B) {
	body := strings.Repeat("abcDEF12", 9<<17)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		asciiUpperResponse(body)
	}
}
