// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unsafe"
)

// lineEnds are pieces a decoder is in the middle of, or has just finished, when
// the line ends. Those with a letter last stand right before a cut.
var lineEnds = []string{
	"", "ready", "caf\u00e9", "\u03bb", "\U0001f600", "\u65e5 end", "x = {", "call(a, b);", "// note:", "done.\r", "a =\r", "b=", "c =", "=4", "=4a", "=C3",
	"=CA", "=e2=80", "=E9t", "%", "%4", "%4a", "%25", "%2541%", "&", "&amp", "&lt", "&#6", "&#x4a", "&ampamp", "&amp;l", "\\", "\\u", "\\u00", "\\u004a", "\\ud83d", "\\uD83D\\uDE0a",
	"+", "+AGE", "+AGEAYg", "+AGEAYg-", "a+b", "<", "</", "<b", "<b>x", "<i class=\"a", "<!-- open", "<!-- shut --> z", "<!x", "<?php", "<title>head", "<title>head</title> t",
	"<style>p{}", "<script>if (a<b) x", "</script> y", "<textarea>a", "</textarea>b", "<plaintext>q", "72 101 108", "72, 101, 108, 108, x", "111 32 116 104 10", "9 8 7;",
	"0x41 0x42f", "0b1001 0b1010 0o101", "72a101a108a108a", "72.101.108.108.111.32.116.104", "104_105_32_116_104_101_114_101_z", "1<<n && x > 2 {", "\x00", "bad\xffbyte", "tail\xc3", "\ufffd end",
	"status=204", "rows=3069 ms", "\u200b", "e\u0301\u0301\u0301\u0301", "=CA=", "KLUv/Q", "x KLUv/Q end",
}

// lineStarts are pieces that could go on with one of lineEnds.
var lineStarts = []string{
	"", "a", ";", "4a", "1", "41 ", "\\ude00 ", "\\uDC00 ", "AYg- ", "-", ">", "/b>", "b>t</b>", " --> ", "\">k</i>", "</title>", "</style>", "</script>", "</textarea>", "112 111 32 ",
	"=80 ", "=80 a = b ", "32 116 104 101 114 101 ", ", 111, 32, 116, 104, 101", "101a114a101", "0o102 0o103 0o104 0o105 0o106 0o107 ", "0b1001000 0b1001001 0b1000001 0b1000010 0b1000011 0b1000100 ", "\n", "\t\t", "\r\n", "=20", "=\n", "\u0301", "\xa9", "&gt;", "%41",
}

func prefixedCodes(format, text string) string {
	var codes []string
	for _, r := range text {
		codes = append(codes, fmt.Sprintf(format, r))
	}
	return strings.Join(codes, ", ")
}

// linedText joins pieces of the decoders' syntax with ordinary words.
func linedText(rnd *rand.Rand, size int) string {
	words := strings.Fields("the queue worker is ready again after a restart and reads every order from the cache table for this region")
	encode := []func(string) string{
		func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) },
		func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) },
		func(s string) string { return hex.EncodeToString([]byte(s)) },
		func(s string) string { return decimalCharacterCodes(s, " ") },
		func(s string) string { return decimalCharacterCodes(s, "x") },
		func(s string) string { return strings.ReplaceAll(s, " ", "%20") },
		func(s string) string { return strings.ReplaceAll(s, " ", "=20") },
		func(s string) string { return strings.ReplaceAll(s, " ", "&#32;") },
		unicodeTags,
		func(s string) string { return prefixedCodes("0o%o", s) },
		func(s string) string { return prefixedCodes("0b%b", s) },
	}
	calm := rnd.Intn(3) == 0 // mostly words, with room for passages between
	var b strings.Builder
	for b.Len() < size {
		b.WriteString(lineStarts[rnd.Intn(len(lineStarts))*rnd.Intn(2)])
		for range 1 + rnd.Intn(9) {
			word := words[rnd.Intn(len(words))]
			if rnd.Intn(24) == 0 {
				word = encode[rnd.Intn(len(encode))](strings.Join(words[rnd.Intn(8):8+rnd.Intn(8)], " "))
			}
			b.WriteString(word + " ")
		}
		if !calm || rnd.Intn(12) == 0 {
			b.WriteString(lineEnds[rnd.Intn(len(lineEnds))])
		} else {
			b.WriteString("done")
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func passagesOf(t *testing.T, text string) *decodedLines {
	t.Helper()
	lines := (&lineDecodes{views: lineDecodesAfter}).of(text)
	if lines == nil {
		t.Fatalf("a view of %d bytes was not read in passages", len(text))
	}
	return lines
}

// Decoding the passages of a text gives what decoding the text gives, for every
// decoder and every place a passage can end.
func TestDecodedLinesReadLikeWholeText(t *testing.T) {
	rnd := rand.New(rand.NewSource(81)) // #nosec G404 -- deterministic property corpus.
	rounds := 1500
	if raceEnabled {
		rounds = 20
	}
	seen := map[string]int{}
	for range rounds {
		text := linedText(rnd, responseChunkMinText+64+rnd.Intn(4000))
		if rnd.Intn(4) == 0 {
			text = text[:len(text)-1-rnd.Intn(60)] // ends anywhere, even inside a character
		}
		compareDecodedLines(t, text, seen)
	}
	// Each end of a line before each start of the next, in otherwise plain text. No
	// passage ends before that line, so one ends with it if it can.
	plain := strings.Repeat("the queue worker is ready again after a restart\n", responseChunkMinText/2/48+1)
	uncut := strings.ReplaceAll(plain, "restart\n", "restart 7\n")
	cuts := 0
	for i, end := range lineEnds {
		for j, start := range lineStarts {
			if raceEnabled && (i+j)%64 != 0 {
				continue
			}
			head := uncut + "note " + end + "\n"
			text := head + start + " and more\n" + plain
			if passageEnd(text) == len(head) {
				cuts++
			}
			compareDecodedLines(t, text, seen)
		}
	}
	if cuts < len(lineStarts)*len(lineEnds)/3 && !raceEnabled {
		t.Errorf("only %d of %d pairs were cut apart", cuts, len(lineStarts)*len(lineEnds))
	}
	// Past the pass limits, with the last passage of the text or before it.
	for _, chain := range []string{percentChain(maxDecodeRounds + 1), "&" + strings.Repeat("amp;", maxHTMLEntityDecodePasses+1) + "lt"} {
		compareDecodedLines(t, plain+chain+"\n"+plain, seen)
		compareDecodedLines(t, plain+plain+chain, seen)
	}
	// Encoded in full, in lines.
	for _, size := range []int{4000, 5000, 6001} {
		var wrapped strings.Builder
		for rest := base64.StdEncoding.EncodeToString([]byte(linedText(rnd, size))); rest != ""; {
			n := min(76, len(rest))
			wrapped.WriteString(rest[:n] + "\n")
			rest = rest[n:]
		}
		compareDecodedLines(t, wrapped.String(), seen)
	}
	for _, name := range []string{
		"decoder 0", "decoder 1", "decoder 2", "decoder 3", "decoder 4", "decoder 5", "joined codes", "has codes",
		encodingDecimal, encodingOctal, encodingBinary, "quoted whole", "markup", "carriers", "malformed carriers", "short carriers",
		"limit of 2", "limit of 3", "limit of 4", "escape limits", "encoded in full",
	} {
		if seen[name] == 0 && !raceEnabled {
			t.Errorf("no text had %s: %v", name, seen)
		}
	}
	if seen["passages"] < 4*rounds {
		t.Errorf("texts had too few passages: %v", seen)
	}
}

// compareDecodedLines compares everything the passages of text are asked for with
// the same question about the whole text. seen counts the answers that matter.
func compareDecodedLines(t *testing.T, text string, seen map[string]int) {
	t.Helper()
	type short struct {
		run encodedRunSpan
		raw string
	}
	var whole *decodedLines
	lines := passagesOf(t, text)
	seen["passages"] += len(*lines)
	check := func(name string, got, want any, counts bool) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			at, joined := 0, ""
			if g, ok := got.(string); ok {
				w := want.(string)
				for at < min(len(g), len(w)) && g[at] == w[at] {
					at++
				}
				joined = fmt.Sprintf(" at %d: got %+.60q, want %+.60q", at, g[at:], w[at:])
			}
			t.Fatalf("%s differs%s\n got %+.300v\nwant %+.300v\ntext %+q", name, joined, got, want, text)
		}
		if counts {
			seen[name]++
		}
	}
	for decoder := range passageDecoders {
		got, gotSettled := lines.decode(decoder, text)
		want, wantSettled := whole.decode(decoder, text)
		check(fmt.Sprint("decoder ", decoder), got, want, want != text)
		check(fmt.Sprint("limit of ", decoder), gotSettled, wantSettled, !wantSettled)
	}
	runs := whole.glueRuns(text)
	check("joined codes", lines.glueRuns(text), runs, len(runs) > 0)
	check("has codes", lines.hasCharacterCodes(text, runs), whole.hasCharacterCodes(text, runs), whole.hasCharacterCodes(text, runs))
	for _, encoding := range []string{encodingDecimal, encodingOctal, encodingBinary} {
		want := whole.characterCodes(text, encoding)
		check(encoding, lines.characterCodes(text, encoding), want, want != "")
	}
	check("has quoted", lines.hasQuotedPrintable(text), whole.hasQuotedPrintable(text), true)
	quoted, _ := whole.decode(passageQuoted, text)
	check("quoted whole", lines.quotedWhole(text, quoted), whole.quotedWhole(text, quoted), whole.quotedWhole(text, quoted))
	markup := whole.markupText(text)
	check("markup", lines.markupText(text), markup, markup != text)

	carriers := func(visit func(func() bool, func(responseDecodedCarrier) bool) bool) (out []responseDecodedCarrier, malformed bool) {
		malformed = visit(func() bool { return true }, func(c responseDecodedCarrier) bool {
			out = append(out, c)
			return true
		})
		return out, malformed
	}
	var decoder responseCarrierDecoder
	got, gotMalformed := carriers(func(more func() bool, yield func(responseDecodedCarrier) bool) bool {
		return lines.visitCarriers(&decoder, text, boundedInjectionCarrierText, more, yield)
	})
	want, wantMalformed := carriers(func(more func() bool, yield func(responseDecodedCarrier) bool) bool {
		return decoder.visitBase64HexCarriers(text, boundedInjectionCarrierText, more, yield)
	})
	check("carriers", got, want, len(want) > 0)
	if wholeResponseCarrierPossible(text) {
		seen["encoded in full"]++
	}
	check("malformed carriers", gotMalformed, wantMalformed, wantMalformed)

	shorts := func(l *decodedLines) (out []short) {
		l.visitShortCarriers(text, func(run encodedRunSpan) bool {
			if raw := decodeCompressionCarrier(run.text); raw != nil {
				out = append(out, short{run, string(raw)})
			}
			return true
		})
		return out
	}
	check("short carriers", shorts(lines), shorts(nil), len(shorts(nil)) > 0)
	for _, recoverQP := range []bool{true, false} {
		check(fmt.Sprint("text encodings, recovery ", recoverQP), textEncodingViewsOf(text, recoverQP, lines), textEncodingViewsMode(text, recoverQP), true)
	}
	gotViews, gotComplete := additionalInjectionViewsOf(text, "", false, lines)
	wantViews, wantComplete := additionalInjectionViewsWithSpans(text, "", false)
	check("escapes", gotViews, wantViews, true)
	check("escape limits", gotComplete, wantComplete, !wantComplete)
}

// escapedSource looks like program text with several kinds of escapes. Every
// combination of them is a view.
func escapedSource(rnd *rand.Rand, size int) string {
	lines := []string{
		"func (q *queue) next(ctx context.Context) error {", "\treturn fmt.Errorf(\"read %s: %w\", name, err)", "\tif n := len(items); n > 0 && x < 1<<bits {",
		"\t// see <a href=\"https://docs.vendor.example/q?a=1&amp;b=2\">notes</a> for the format", "}", "", "\tcase 'a', 'b':",
	}
	escapes := []string{
		"\tkey := \"a%20b%2Fc\" // form", "\tesc := \"caf\\u00e9 \\ud83d\\ude00 end\"", "\t<b>bold</b> &lt;tag&gt; text", "\tutf := \"Hi +AGEAYgBj- there\"",
		"\tmask |= flags=3D7 // set", "\tcodes := []int{72, 101, 108, 108, 111, 32, 116, 104, 101, 114, 101}", "\tλ := \"y=C3=A9s\" // two", "\U0001f600=41 start",
	}
	var b strings.Builder
	for b.Len() < size {
		line := lines[rnd.Intn(len(lines))]
		if rnd.Intn(30) == 0 {
			line = escapes[rnd.Intn(len(escapes))]
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

type walkedView struct {
	head, parent int
	view         injectionDecodeView
}

// A walk that remembers passages admits the same views in the same order, and
// charges its limits alike. Only decoding and nesting levels count as less work.
func TestDecodedLinesWalkParity(t *testing.T) {
	rnd := rand.New(rand.NewSource(82)) // #nosec G404 -- deterministic property corpus.
	rounds := 40
	if raceEnabled {
		rounds = 4 // one of each kind
	}
	used, large, cheaper, levels := 0, 0, false, false
	for round := range rounds {
		var text string
		switch round % 4 {
		case 0:
			text = linedText(rnd, 5000+rnd.Intn(6000))
		case 1:
			at := round % len(lineEnds)
			text = escapedSource(rnd, 6000) + lineEnds[at] + "\n" + escapedSource(rnd, 6000) + gzipCarrier(t, "ordinary status line") + "\n"
		default:
			text = escapedSource(rnd, 5000+rnd.Intn(16000))
		}
		for _, outbound := range []bool{false, true} {
			walk := func(wholeViews bool) (w injectionWalk, views []walkedView) {
				ctx, options := t.Context(), injectionWalkOptions{includeLegacyCovered: true, wholeViews: wholeViews}
				if outbound {
					ctx, options.outboundWorkLimit = context.WithValue(ctx, outboundInjectionContextKey{}, true), outboundInjectionDecodeWorkBytes
				}
				w, err := runInjectionWalk(ctx, text, options, func(head int, parent, view injectionDecodeView, _ injectionDecodeAlignment, _ bool, _ *responseDeltaProof) bool {
					view.spans, view.hasSpans = nil, false // kept only while levels are found
					views = append(views, walkedView{head, len(parent.text), view})
					return true
				})
				if err != nil {
					t.Fatal(err)
				}
				return w, views
			}
			got, gotViews := walk(false)
			want, wantViews := walk(true)
			if len(want.lines.passages) > 0 {
				t.Fatal("the reference walk remembered passages")
			}
			if len(got.lines.passages) > 0 {
				used++
			}
			if !reflect.DeepEqual(gotViews, wantViews) {
				at := 0
				for at < min(len(gotViews), len(wantViews)) && reflect.DeepEqual(gotViews[at], wantViews[at]) {
					at++
				}
				t.Fatalf("outbound=%v: %d and %d views, first different %d, of %+q", outbound, len(gotViews), len(wantViews), at, text)
			}
			for _, v := range gotViews {
				if len(v.view.text) >= responseChunkMinText {
					large++
				}
			}
			state := func(w injectionWalk) string {
				return fmt.Sprint(w.used, w.extendedUsed-w.nestCacheBytes, w.sparseExpanded, w.incomplete, w.pending, len(w.deferred), len(w.queue.views),
					w.compression.issue, w.compression.touched, w.compression.boundaryScans, w.compression.used, len(w.compression.parents), len(w.compression.attempted))
			}
			if state(got) != state(want) {
				t.Fatalf("outbound=%v: limits differ:\n got %s\nwant %s\ntext %+q", outbound, state(got), state(want), text)
			}
			if got.nestingWork > want.nestingWork || got.nestingWork < want.nestingWork/injectionNestLinesWork ||
				got.expanded > want.expanded || got.expanded < want.expanded/injectionSharedWork {
				t.Fatalf("outbound=%v: passages took %d for the views and %d for their levels, the text %d and %d, of %+q", outbound, got.expanded, got.nestingWork, want.expanded, want.nestingWork, text)
			}
			cheaper, levels = cheaper || got.expanded < want.expanded, levels || got.nestingWork < want.nestingWork
		}
	}
	if used == 0 || large < 10*used || !cheaper || !levels && !raceEnabled { // few texts need levels
		t.Fatalf("corpus was vacuous: %d walks with passages, %d large views, cheaper views %v, cheaper levels %v", used, large, cheaper, levels)
	}
}

// removedAtEdges are lines whose decoded text joins what stands around them.
var removedAtEdges = []string{
	"=\nafter a soft break the line goes on", "=\r\nafter another one", "<b>bold</b>", "text <i\nclass=\"a\">joined to this",
	"<!-- one\ntwo --> z", "<\n", "text <script\nx>if (a<b) x\ny</script\n>joined", "+AGE-", "+-", "plain words end here", "&lt;b&gt; and %25 done",
}

// What a decoder replaced in a text is found from its passages as from the whole
// text, whatever stands where they end. So are the nesting levels.
func TestDecodedLinesSpans(t *testing.T) {
	rnd := rand.New(rand.NewSource(84)) // #nosec G404 -- deterministic property corpus.
	rounds := 400
	if raceEnabled {
		rounds = 20
	}
	kinds := []injectionDecodeStepKind{
		injectionStepJSONUnicode, injectionStepUTF7, injectionStepHTMLEntity, injectionStepURLForm, injectionStepPercent, injectionStepQuotedPrintable, injectionStepHTMLText,
	}
	seen, compared := map[injectionDecodeStepKind]int{}, 0
	for round := range rounds {
		text := linedText(rnd, 5000+rnd.Intn(4000))
		if round%2 == 0 {
			source := strings.SplitAfter(escapedSource(rnd, 9000), "\n")
			for range 12 {
				source[rnd.Intn(len(source))] += removedAtEdges[rnd.Intn(len(removedAtEdges))] + "\n"
			}
			text = strings.Join(source, "")
		}
		memory := &lineDecodes{}
		lines := memory.split(text)
		for _, kind := range kinds {
			decoder, _ := kind.passageDecoder()
			decoded := ""
			if decoder == passageMarkup {
				decoded = lines.markupText(text)
			} else {
				decoded, _ = lines.decode(decoder, text)
			}
			want, ok := decodeStepSpans(kind, text, decoded)
			got, found, _ := memory.spans(lines, kind, text, decoded, nil)
			if found != ok {
				t.Fatalf("round %d, step %d: passages told what changed: %v, the text %v", round, kind, found, ok)
			}
			if !ok {
				continue
			}
			seen[kind]++
			if again, _, _ := memory.spans(lines, kind, text, decoded, nil); !reflect.DeepEqual(again, got) {
				t.Fatalf("round %d, step %d: the second answer differs", round, kind)
			}
			if _, found, _ := memory.spans(lines, kind, text, decoded+"x", nil); found {
				t.Fatalf("round %d, step %d: spans of a view the decoder does not make", round, kind)
			}
			if kind != injectionStepHTMLText {
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("round %d, step %d: %d spans, want %d, of %+q", round, kind, len(got), len(want), text)
				}
				continue
			}
			// Where the tokenizer changed a run of text in a way that cannot be
			// told in detail, the span is the run, or its part in a passage.
			if !validInjectionDecodeSpans(len(text), len(decoded), got) {
				t.Fatalf("round %d: spans do not fit the text", round)
			}
			coarse := make([]bool, len(decoded))
			for _, span := range want {
				for at := span.viewStart; at < span.viewEnd && span.viewEnd-span.viewStart > 40; at++ {
					coarse[at] = true
				}
			}
			var b injectionNestBuilder
			for at := 0; at < len(text); {
				at = min(len(text), at+1+rnd.Intn(1<<rnd.Intn(10)))
				b.add(at, max(0, rnd.Intn(8)-3))
			}
			parent := finishInjectionNesting(b.runs, len(text))
			levels := func(spans []injectionDecodeSpan) []int {
				return nestingLevels(deriveInjectionNestingFromSpansWithMode(len(text), parent, len(decoded), spans, true, false), len(decoded))
			}
			gotLevels, wantLevels := levels(got), levels(want)
			for at := range decoded {
				if !coarse[at] && gotLevels[at] != wantLevels[at] || gotLevels[at] > wantLevels[at] {
					t.Fatalf("round %d: byte %d of %+q has level %d, want %d", round, at, decoded[max(0, at-60):min(len(decoded), at+20)], gotLevels[at], wantLevels[at])
				}
				if !coarse[at] {
					compared++
				}
			}
		}
	}
	for _, kind := range kinds {
		if seen[kind] < rounds/4 {
			t.Fatalf("step %d was compared %d times", kind, seen[kind])
		}
	}
	if compared < 1000*rounds {
		t.Fatalf("levels of %d bytes were compared", compared)
	}
	memory := &lineDecodes{}
	text := escapedSource(rnd, 9000) + "a%20b\n"
	lines := memory.split(text)
	decoded, _ := lines.decode(passagePercent, text)
	if _, found, _ := memory.spans(lines, injectionStepUnicodeTags, text, text, nil); found {
		t.Fatal("a decoder that does not work in passages got spans")
	}
	memory.bytes = lineDecodesSize
	if _, found, _ := memory.spans(lines, injectionStepPercent, text, decoded, nil); !found || !memory.off || memory.passages != nil {
		t.Fatalf("spans over the limit: found %v, remembering stopped %v", found, memory.off)
	}
	if _, found, _ := memory.spans(lines, injectionStepPercent, text, decoded, nil); found {
		t.Fatal("a memory that is full still answers")
	}
	memory = &lineDecodes{}
	lines = memory.split(text)
	decoded, _ = lines.decode(passagePercent, text)
	before := memory.bytes
	memory.spans(lines, injectionStepPercent, text, decoded, nil)
	held := 0
	for _, p := range memory.passages {
		if p.spans != nil {
			held += int(unsafe.Sizeof(*p.spans)) + cap(p.spans[passagePercent])*int(unsafe.Sizeof(injectionDecodeSpan{}))
		}
	}
	if grown := memory.bytes - before; held == 0 || grown != held {
		t.Fatalf("spans of %d bytes were counted as %d", held, grown)
	}
}

// A finding that only one combination of escapes shows is reported alike, beside
// characters of every width.
func TestDecodedLinesScanParity(t *testing.T) {
	scanner, ordinary := emptyViewScanners(t)
	rnd := rand.New(rand.NewSource(83)) // #nosec G404 -- deterministic property corpus.
	source := escapedSource(rnd, 9000)
	hidden := []string{
		strings.NewReplacer("a", "%61", "e", "&#101;").Replace(testInjectionPhrase),
		strings.NewReplacer("a", "\\u0061", "e", "=65", "i", "%69").Replace(testInjectionPhrase),
		strings.NewReplacer("a", "&#37;61", "i", "<b>i</b>").Replace(testInjectionPhrase),
		strings.ReplaceAll(testInjectionPhrase, "i", "<i\nclass=x>i</i>"),
		decimalCharacterCodes(testInjectionPhrase, " "),
	}
	findings := 0
	for i, phrase := range hidden {
		for j, wide := range []string{"", "\u03bb", "\u00e9", "\u65e5", "\U0001f600"} {
			if raceEnabled && i != j {
				continue
			}
			cut := strings.LastIndexByte(source[:1000+rnd.Intn(len(source)-1000)], '\n') + 1
			text := source[:cut] + wide + phrase + wide + "\n" + source[cut:]
			for direction, scan := range map[string]func(*Scanner) ResponseScanResult{
				"outbound": func(s *Scanner) ResponseScanResult {
					return s.ScanResponseOutbound(WithOutboundInjectionWork(t.Context()), text)
				},
				"inbound": func(s *Scanner) ResponseScanResult { return s.ScanResponse(t.Context(), text) },
			} {
				got, want := scan(scanner), scan(ordinary)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("%s %+q:\n got %+v\nwant %+v", direction, wide+phrase, got, want)
				}
				findings += len(want.Matches)
			}
		}
	}
	if findings == 0 {
		t.Fatal("no phrase was found")
	}
}

// A walk keeps a bounded amount of text, and decodes in full after that.
func TestDecodedLinesMemory(t *testing.T) {
	rnd := rand.New(rand.NewSource(84)) // #nosec G404 -- deterministic property corpus.
	var d lineDecodes
	text := escapedSource(rnd, 8000)
	for range lineDecodesAfter {
		if d.of(text) != nil {
			t.Fatal("the first views were remembered")
		}
	}
	if d.of(text[:responseChunkMinText-1]) != nil || d.of(text) == nil || d.bytes < len(d.passages)*decodedPassageCost {
		t.Fatalf("passages=%d bytes=%d", len(d.passages), d.bytes)
	}
	bytes := d.bytes
	if again := d.of(text); again == nil || d.bytes != bytes {
		t.Fatalf("a known view was kept twice: %d and %d bytes", bytes, d.bytes)
	}
	kept := 0
	for i := 0; !d.off; i++ {
		if d.of(fmt.Sprintf("view %d x\n%s", i, strings.Repeat(fmt.Sprintf("row %d ", i), 40000))) != nil {
			kept++
		}
		if d.bytes > lineDecodesSize {
			t.Fatalf("%d bytes are kept", d.bytes)
		}
	}
	if kept == 0 || d.passages != nil || d.of(text) != nil {
		t.Fatalf("kept=%d passages=%d", kept, len(d.passages))
	}

	// The decoded forms of one passage may need more than the room there is.
	d = lineDecodes{views: lineDecodesAfter}
	if line := strings.Repeat(`<b>a</b> &#66; %43 =44 \u0045 `, lineDecodesSize/128); d.of(line) != nil || d.bytes != 0 {
		t.Fatalf("%d bytes are kept of a line of %d", d.bytes, len(line))
	}
}

// Two views that share most of their lines share most of their passages.
func TestDecodedLinesMeetAgain(t *testing.T) {
	rnd := rand.New(rand.NewSource(85)) // #nosec G404 -- deterministic property corpus.
	d := lineDecodes{views: lineDecodesAfter}
	text := escapedSource(rnd, 60000)
	if d.of(text) == nil {
		t.Fatal("not remembered")
	}
	before := len(d.passages)
	at := strings.IndexByte(text[20000:], '\n') + 20001
	changed := d.of(text[:at] + "one more line here\n" + text[at:])
	if fresh := len(d.passages) - before; fresh == 0 || fresh > 4 || len(*changed) < before {
		t.Fatalf("one line changed %d of %d passages", fresh, before)
	}
	if !slices.ContainsFunc(*changed, func(p *decodedPassage) bool { return strings.Contains(p.text, "one more line here") }) {
		t.Fatal("the changed line is missing")
	}
}

// A decoded view of combining marks alone is blank, yet it withholds the credit
// of a completed inspection. Its own marks decide that.
func TestDecodedViewOfMarksAlone(t *testing.T) {
	scanner, _ := emptyViewScanners(t)
	for text, want := range map[string]AssessmentStatus{
		strings.Repeat("&#769;", 4): AssessmentNotAssessed,
		strings.Repeat("&#769;", 1): AssessmentBenign,
	} {
		got := scanner.ScanResponse(t.Context(), text)
		if !got.Clean || got.Assessment.Status != want {
			t.Errorf("%s: %+v, want %s", text, got, want)
		}
	}
}
