// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type decoderClass uint8

const (
	decoderHex decoderClass = 1 << iota
	decoderBase64
	decoderBase32
	decoderAll = decoderHex | decoderBase64 | decoderBase32
)

var decoderAlphabetClasses = func() (classes [256]decoderClass) {
	// The raw and liberal decoders use the same RFC 4648 alphabets as
	// encoded reassembly. Padding and separators do not contribute data.
	codecClasses := [5]decoderClass{decoderHex, decoderBase64, decoderBase64, decoderBase32, decoderBase32}
	for id, codec := range reassemblyCodecs {
		for b, value := range codec.values {
			if value >= 0 {
				classes[b] |= codecClasses[id]
			}
		}
	}
	return classes
}()

// Adding 0x80 - '!' to each low seven bits sets its high bit for
// values >= '!'. Remove the original non-ASCII lanes. A zero mask leaves
// only controls, spaces and non-ASCII bytes, outside all five alphabets.
// The masked operands cannot carry across byte boundaries.
func noAlphabetBytes(word uint64) bool {
	const low = 0x7f7f7f7f7f7f7f7f
	const bias = 0x5f5f5f5f5f5f5f5f
	const high = 0x8080808080808080
	return ((word&low)+bias)&^word&high == 0
}

// decoderClasses identifies families that could yield a nonempty decode.
// All binary variants need two data symbols to emit even one byte. Their
// carrier transforms remove bytes, change ASCII case or translate equivalent
// alphabet symbols. None creates a data symbol from outside its family.
func decoderClasses(text string) decoderClass {
	var seen, enough decoderClass
	for i := 0; i < len(text); i++ {
		if len(text)-i >= 8 && (text[i] >= 128 || text[i] <= ' ') && noAlphabetBytes(binary.LittleEndian.Uint64([]byte(text[i:i+8]))) {
			i += 7
			continue
		}
		classes := decoderAlphabetClasses[text[i]]
		enough |= seen & classes
		if enough == decoderAll {
			break
		}
		seen |= classes
	}
	return enough
}

func isBase64DataByte(b byte) bool {
	return decoderAlphabetClasses[b]&decoderBase64 != 0
}

// base64DecodeScratchLen covers every decode attempted by decodeEncodingsModeInto.
// The unmodified and mixed-alphabet inputs cannot decode beyond a byte outside
// the union of the RFC 4648 section 4/5 alphabets (CR/LF are ignored by Go's
// decoder). Include a full quantum at that boundary for partial-output writes.
// Normalized variants cannot exceed normalizeEncodedToken's existing carrier
// bound. This only sizes output storage; the decoder still receives all input.
func base64DecodeScratchLen(text string) int {
	for i := 0; i < len(text); i++ {
		c := text[i]
		if isBase64DataByte(c) || c == '=' || c == '\r' || c == '\n' {
			continue
		}
		return base64.RawStdEncoding.DecodedLen(min(len(text), max(maxReassembledTokenLen, i+4)))
	}
	return base64.RawStdEncoding.DecodedLen(len(text))
}

type encodingSourceRange struct {
	start, end int
}

// canonicalMixedBase64 uses RFC 4648 sections 4 and 5: '+' and '-' both
// encode 62; '/' and '_' both encode 63. No symbol acquires a second meaning.
// Padding, invalid bytes and decode errors still belong to the existing decoder.
func canonicalMixedBase64(s string) string {
	if !strings.ContainsAny(s, "+/") || !strings.ContainsAny(s, "-_") {
		return s
	}
	return mixedBase64Symbols.Replace(s)
}

var mixedBase64Symbols = strings.NewReplacer("-", "+", "_", "/")

// appendMixedBase64Views keeps the raw view before the separator-stripped
// view, as for the other alphabets. Failed complete decodes need no copy of
// their whole input. Prefix recovery still uses the original full carrier.
func appendMixedBase64Views(out []decodedResult, text string, scratch []byte, minimum int, probe *knownPrefixProbe) []decodedResult {
	return (*preparedTokens)(nil).appendMixedBase64(out, text, scratch, minimum, probe)
}

func (p *preparedTokens) appendMixedBase64(out []decodedResult, text string, scratch []byte, minimum int, probe *knownPrefixProbe) []decodedResult {
	if !strings.ContainsAny(text, "+/") || !strings.ContainsAny(text, "-_") {
		return out
	}
	if minimum > 0 || mixedBase64AlphabetPossible(text) {
		// Both symbol families were found in the whole text above, so every
		// '-' and '_' is canonicalized. Prefix recovery needs only the bytes
		// the decoder can consume; the alphabet map is bytewise, so mapping
		// that prefix gives the prefix of the mapped text.
		raw := text
		if minimum > 0 {
			raw = text[:mixedBase64DecodeEnd(text)]
		}
		mixed := mixedBase64Symbols.Replace(raw)
		for _, decoded := range decodeBase64PaddingVariantsProbed(mixed, base64.StdEncoding, base64.RawStdEncoding, scratch, minimum, probe) {
			out = appendBase64View(out, decoded)
		}
	} else if probe != nil && !probe.possible && len(text)*6/8 >= probe.minimum {
		probe.noteRecovery(mixedBase64Symbols.Replace(text[:mixedBase64DecodeEnd(text)]), encodedTokenBase64Std, 6)
	}
	if normalized := p.token(text, mixedToken); normalized != "" {
		for _, decoded := range decodeBase64PaddingVariantsProbed(normalized, base64.StdEncoding, base64.RawStdEncoding, scratch, minimum, probe) {
			out = appendBase64View(out, decoded)
		}
	}
	return out
}

// RFC 4648 sections 4 and 5 give these symbols the same sextet values.
func mixedBase64Byte(c byte) byte {
	switch c {
	case '-':
		return '+'
	case '_':
		return '/'
	default:
		return c
	}
}

// Go's complete decoder accepts only its alphabet, padding and CR/LF. A byte
// outside their union cannot be repaired by alphabet canonicalization.
func mixedBase64AlphabetPossible(text string) bool {
	for i := range len(text) {
		c := text[i]
		if c != '\r' && c != '\n' && !encodedTokenBytes[encodedTokenBase64Std][mixedBase64Byte(c)] {
			return false
		}
	}
	return true
}

// mixedBase64DecodeEnd returns how much of text Go's standard base64 decoders
// can consume once '-' and '_' are mapped to '+' and '/'. They ignore CR and LF,
// accept the alphabet, and stop with an error at the first other byte, having
// written exactly the groups before it. That byte is included so the error and
// its offset are unchanged. Padding ('=') makes them inspect what follows, so
// the whole text is used.
func mixedBase64DecodeEnd(text string) int {
	for i := range len(text) {
		c := text[i]
		if c == '\r' || c == '\n' {
			continue
		}
		if c == '=' {
			return len(text)
		}
		if !encodedTokenBytes[encodedTokenBase64Std][mixedBase64Byte(c)] {
			return i + 1
		}
	}
	return len(text)
}

// normalizeMixedBase64Token is normalizeEncodedToken of the canonicalized
// carrier, under the same bound, without first copying rejected whole inputs.
func normalizeMixedBase64Token(text string) string {
	kept, firstSeparator := 0, -1
	for i := range len(text) {
		if encodedTokenBytes[encodedTokenBase64Std][mixedBase64Byte(text[i])] {
			kept++
			if kept > maxReassembledTokenLen {
				return ""
			}
		} else if firstSeparator < 0 {
			firstSeparator = i
		}
	}
	if firstSeparator < 0 || kept < 4 {
		return ""
	}
	var out strings.Builder
	out.Grow(kept)
	for i := range len(text) {
		c := mixedBase64Byte(text[i])
		if encodedTokenBytes[encodedTokenBase64Std][c] {
			out.WriteByte(c)
		}
	}
	return out.String()
}

func hasTextEncoding(s string) bool {
	return hasQuotedPrintable(s) || hasCharacterCodeRun(s)
}

// hasCharacterCodeRun requires the existing minDecimalCodeRun consecutive
// NumericLiteral fields, rather than counting unrelated digits in prose.
// The existing decimal parser accepts JSON number spellings (RFC 8259
// section 6); prefixed integers use ECMA-262 section 12.9.3. Reuse those
// parsers so malformed fields break the same runs here and in the decoder.
func hasCharacterCodeRun(s string) bool {
	return hasCharacterCodeRunPrepared(s, nil, false)
}

func hasCharacterCodeRunPrepared(s string, runs []uniformByteGlueRun, ready bool) bool {
	if !hasMinimumASCIIDigits(s, minDecimalCodeRun) {
		return false
	}
	// A uniform letter, "_", ".", or "-" glue is a byte list even though those
	// runes stay attached for the ordinary numeric-code parser. Only a run
	// whose decoded bytes are printable text opens this pass. A dotted list
	// of small integers decodes to control bytes; isPrintableText already
	// refuses that, and scanning it would decode the whole carrier.
	if len(runs) != 0 || !ready && hasUniformByteGlueRun(s) {
		return true
	}
	// A run needs at least this many fields, regardless of their values.
	// Count before parsing: one large hex/base64 field cannot be a code list,
	// and strconv error reporting would otherwise copy that entire field.
	if !hasMinimumCharacterCodeFields(s) {
		return false
	}
	var counts [3]int
	for i := 0; i < len(s); {
		// Before a run, unrelated fields only reset already-zero counts.
		// Once a run has started, consume every following field in order.
		if counts == [3]int{} {
			i = nextCharacterCodeField(s, i)
			if i == len(s) {
				break
			}
		} else {
			for i < len(s) {
				b := s[i]
				if b < utf8.RuneSelf {
					if !asciiCharacterCodeSeparators[b] {
						break
					}
					i++
					continue
				}
				r, size := utf8.DecodeRuneInString(s[i:])
				if !characterCodeSeparatorFast(r) {
					break
				}
				i += size
			}
			if i == len(s) {
				break
			}
		}
		start := i
		first := s[i]
		if !characterCodeFirst[first] {
			counts = [3]int{}
			i++
			continue
		}
		i++
		for i < len(s) {
			b := s[i]
			if b < utf8.RuneSelf {
				if asciiCharacterCodeSeparators[b] {
					break
				}
				i++
				continue
			}
			r, n := utf8.DecodeRuneInString(s[i:])
			if characterCodeSeparatorFast(r) {
				break
			}
			i += n
		}
		field := s[start:i]
		for kind := range counts {
			var ok bool
			switch kind {
			case 0:
				_, ok = parseDecimalCharacterCode(field)
			case 1:
				_, ok = parsePrefixedCharacterCode(field, 'o', 8)
			case 2:
				_, ok = parsePrefixedCharacterCode(field, 'b', 2)
			}
			if ok {
				counts[kind]++
				if counts[kind] >= minDecimalCodeRun {
					return true
				}
			} else {
				counts[kind] = 0
			}
		}
	}
	return false
}

var characterCodeFirst = func() (out [256]bool) {
	for _, b := range []byte("0123456789+-.") {
		out[b] = true
	}
	return
}()

// Only seek between runs. Each eligible field starts with an ASCII
// digit, sign or dot, which cannot occur inside a UTF-8 encoding.
// The preceding rune must satisfy the original separator predicate.
// DecodeLastRuneInString also handles malformed input as RuneError.
func nextCharacterCodeField(s string, i int) int {
	for ; i < len(s); i++ {
		if !characterCodeFirst[s[i]] {
			continue
		}
		if i == 0 {
			return i
		}
		prev := s[i-1]
		if prev < utf8.RuneSelf {
			if asciiCharacterCodeSeparators[prev] {
				return i
			}
			continue
		}
		r, _ := utf8.DecodeLastRuneInString(s[:i])
		if characterCodeSeparatorFast(r) {
			return i
		}
	}
	return len(s)
}

func hasMinimumCharacterCodeFields(s string) bool {
	fields := 0
	inField := false
	for i := 0; i < len(s); {
		b := s[i]
		var sep bool
		if b < utf8.RuneSelf {
			sep = asciiCharacterCodeSeparators[b]
			i++
		} else {
			r, size := utf8.DecodeRuneInString(s[i:])
			sep = characterCodeSeparatorFast(r)
			i += size
		}
		if sep {
			inField = false
			continue
		}
		if !inField {
			inField = true
			fields++
			if fields >= minDecimalCodeRun {
				return true
			}
		}
	}
	return false
}

type textEncodingView struct {
	decodedResult
	sourceRange encodingSourceRange
}

// appendTextEncodingViews joins textual carriers to the existing decode graph.
// Each result is at most the input size; the caller owns recursive budgets.
func appendTextEncodingViews(out []decodedResult, s string) []decodedResult {
	for _, view := range textEncodingViews(s) {
		out = append(out, view.decodedResult)
	}
	return out
}

func textEncodingViews(s string) []textEncodingView { return textEncodingViewsMode(s, true) }

// A stitched binary-fragment view retains the original whole-carrier admission.
// Damaged-carrier recovery belongs to retained source runs and real codec output.
func textEncodingViewsMode(s string, recoverQP bool) []textEncodingView {
	return textEncodingViewsOf(s, recoverQP, nil)
}

// textEncodingViewsOf reads what lines, the passages of s, already know. It is
// nil when nothing is known.
func textEncodingViewsOf(s string, recoverQP bool, lines *decodedLines) []textEncodingView {
	var out []textEncodingView

	// One view per run. Joining runs with a newline would make keyword offsets
	// fail closed for every run in the carrier, including a run that decoded
	// on its own.
	runs := lines.glueRuns(s)
	for _, run := range runs {
		out = append(out, textEncodingView{
			decodedResult: decodedResult{text: run.text, encoding: encodingDecimal},
			sourceRange:   encodingSourceRange{start: run.start, end: run.end},
		})
	}
	if lines.hasCharacterCodes(s, runs) {
		if decoded := lines.characterCodes(s, encodingDecimal); decoded != "" && decoded != s {
			out = append(out, textEncodingView{decodedResult{text: decoded, encoding: encodingDecimal}, encodingSourceRange{0, len(s)}})
		}
		for _, encoding := range []string{encodingOctal, encodingBinary} {
			prefix, upperPrefix := "0o", "0O"
			if encoding == encodingBinary {
				prefix, upperPrefix = "0b", "0B"
			}
			if !strings.Contains(s, prefix) && !strings.Contains(s, upperPrefix) {
				continue
			}
			if decoded := lines.characterCodes(s, encoding); decoded != "" && decoded != s {
				out = append(out, textEncodingView{decodedResult{text: decoded, encoding: encoding}, encodingSourceRange{0, len(s)}})
			}
		}
	}
	// RFC 2045 section 6.7 permits binary octets inside a valid carrier.
	// Otherwise, retain the existing printable-text admission and recover
	// embedded text runs independently of malformed or non-text padding.
	// decodeQuotedPrintable returns s verbatim without a valid escape or soft
	// line break. Avoid a UTF-8 prepass when the input has no RFC 2045 markers.
	if !lines.hasQuotedPrintable(s) {
		return out
	}
	if (recoverQP && hasQuotedPrintableSourceRun(s)) || (!recoverQP && utf8.ValidString(s)) {
		if decoded, _ := lines.decode(passageQuoted, s); decoded != s && decoded != "" {
			if lines.quotedWhole(s, decoded) {
				out = append(out, textEncodingView{decodedResult{text: decoded, encoding: encodingQuotedPrintable}, encodingSourceRange{0, len(s)}})
			} else if recoverQP {
				visitQuotedPrintableTextRunsOf(s, decoded, lines, func(text string, sourceRange encodingSourceRange) bool {
					out = append(out, textEncodingView{decodedResult{text: text, encoding: encodingQuotedPrintable}, sourceRange})
					return true
				})
			}
		}
	}
	return out
}

// hasQuotedPrintableSourceRun keeps binary noise out of the decoder before
// allocating a whole-input view. Valid UTF-8 retains its existing admission;
// embedded carriers use opaqueResponseTextView's existing text-run floor.
func hasQuotedPrintableSourceRun(s string) bool {
	if utf8.ValidString(s) {
		return true
	}
	for offset := 0; offset < len(s); {
		next := strings.IndexByte(s[offset:], '=')
		if next < 0 {
			return false
		}
		i := offset + next
		offset = i + 1
		if !hasQuotedPrintable(s[i:min(len(s), i+3)]) {
			continue
		}
		// Only inspect the neighborhood of an actual escape. Walking every
		// rune of a binary body would repeat work for each recursive view.
		start := i
		for start > 0 && i-start < binaryResponseTextRunMinBytes {
			r, size := utf8.DecodeLastRuneInString(s[:start])
			if r == utf8.RuneError {
				break
			}
			start -= size
		}
		end := i
		for end < len(s) && end-start < binaryResponseTextRunMinBytes {
			r, size := utf8.DecodeRuneInString(s[end:])
			if r == utf8.RuneError {
				break
			}
			end += size
		}
		if end-start >= binaryResponseTextRunMinBytes {
			return true
		}
	}
	return false
}

// visitQuotedPrintableTextRuns uses opaqueResponseTextView's existing
// binaryResponseTextRunMinBytes floor and printable-rune classification.
// Each emitted slice has its own source coordinates. Malformed escapes and
// invalid UTF-8 end a run. Non-text edges are trimmed; interior controls retain
// the existing isPrintableText contract and normalization semantics.
func visitQuotedPrintableTextRuns(source, decoded string, yield func(string, encodingSourceRange) bool) {
	visitQuotedPrintableTextRunsOf(source, decoded, nil, yield)
}

// visitQuotedPrintableTextRunsOf passes over the plain passages of source. They
// neither end a run nor hold an escape, and no escape or character spans a cut.
func visitQuotedPrintableTextRunsOf(source, decoded string, lines *decodedLines, yield func(string, encodingSourceRange) bool) {
	emit := func(start, end, sourceStart, sourceEnd int) bool {
		text := decoded[start:end]
		left := strings.TrimLeftFunc(text, func(r rune) bool { return !isPrintableResponseRune(r, utf8.RuneLen(r)) })
		trimStart := len(text) - len(left)
		trimmed := strings.TrimRightFunc(left, func(r rune) bool { return !isPrintableResponseRune(r, utf8.RuneLen(r)) })
		if len(trimmed) < binaryResponseTextRunMinBytes || !isPrintableText([]byte(trimmed)) {
			return true
		}
		bounds := encodingSourceRange{sourceStart, sourceEnd}
		if trimStart != 0 || len(trimmed) != len(text) {
			// A run without an escape decodes to itself with no byte map. Keep
			// the whole run span then: it still contains the trimmed text.
			_, ranges := decodeQuotedPrintable(source[sourceStart:sourceEnd], true)
			if last := trimStart + len(trimmed) - 1; last < len(ranges) {
				bounds.start += ranges[trimStart].start
				bounds.end = sourceStart + ranges[last].end
			}
		}
		if trimmed == source[bounds.start:bounds.end] {
			return true
		}
		// Detach the recovered run from decoded's parent-sized buffer so
		// retaining a short run as a flat view or dedup key cannot pin it.
		return yield(strings.Clone(trimmed), bounds)
	}
	start, offset, nextRune, sourceStart := 0, 0, 0, 0
	transformed := false
	passage, cut := 0, len(source) // the next passage and where it starts
	sound := false                 // the text up to there is UTF-8 without U+FFFD
	if lines != nil {
		cut = 0
	} else {
		sound = !strings.ContainsRune(source, utf8.RuneError) // finds invalid bytes too
	}
	for i := 0; i < len(source); {
		if i == cut {
			plain, next := lines.plainFrom(passage)
			if i, offset = i+plain, offset+plain; i == len(source) {
				break
			}
			cut, passage, sound = i+len((*lines)[next].text), next+1, (*lines)[next].sound
		}
		if sound && offset >= nextRune && source[i] != '=' {
			// Whole characters that stand for themselves change nothing here.
			n := strings.IndexByte(source[i:cut], '=')
			if n < 0 {
				n = cut - i
			}
			i, offset = i+n, offset+n
			nextRune = offset
			continue
		}
		end := i + 1
		if source[i] == '=' {
			switch {
			case i+1 < len(source) && source[i+1] == '\n':
				// A soft break before the run's first rune belongs to the
				// previous run, like any other skipped byte.
				transformed = transformed || offset >= start
				i += 2
				continue
			case i+2 < len(source) && source[i+1:i+3] == "\r\n":
				transformed = transformed || offset >= start
				i += 3
				continue
			case i+2 < len(source):
				if _, ok := quotedPrintableByte(source[i+1], source[i+2]); ok {
					end = i + 3
				}
			}
		}
		malformed := source[i] == '=' && end == i+1
		text := true
		if offset >= nextRune {
			// Escaped multibyte characters use the same classification as
			// literal Unicode; continuation bytes belong to this rune.
			// U+FFFD also separates opaque-response fragments; it must
			// not join binary noise into an apparent text run.
			r, size := utf8.DecodeRuneInString(decoded[offset:])
			nextRune = offset + size
			text = r != utf8.RuneError
		}
		if malformed || !text {
			if transformed && offset-start >= binaryResponseTextRunMinBytes {
				if !emit(start, offset, sourceStart, i) {
					return
				}
			}
			start, transformed, sourceStart = nextRune, false, end
		} else if offset >= start {
			transformed = transformed || end-i > 1
		} else {
			sourceStart = end
		}
		i = end
		offset++
	}
	if transformed && offset-start >= binaryResponseTextRunMinBytes {
		emit(start, offset, sourceStart, len(source))
	}
}

var asciiCharacterCodeSeparators = func() [utf8.RuneSelf]bool {
	var separators [utf8.RuneSelf]bool
	for i := range separators {
		separators[i] = characterCodeSeparator(rune(i))
	}
	return separators
}()

func characterCodeSeparatorFast(r rune) bool {
	if r < utf8.RuneSelf {
		return asciiCharacterCodeSeparators[r]
	}
	return characterCodeSeparator(r)
}

// uniformByteGlueRun is one decimal byte list whose gaps are the same single
// rune. The rune is a letter, "_", ".", or "-". Mixed gaps and values above
// 255 do not decode. Versions, dates, addresses, and phone numbers fail that
// bar. The ordinary characterCodeSeparator set is unchanged, so comma and
// space lists, JSON exponents, and "\u" escapes keep their existing meaning.
type uniformByteGlueRun struct {
	text       string
	start, end int
}

var asciiUniformByteGlue = func() [utf8.RuneSelf]bool {
	var t [utf8.RuneSelf]bool
	t['_'] = true
	t['.'] = true
	t['-'] = true
	for b := 'A'; b <= 'Z'; b++ {
		t[b] = true
	}
	for b := 'a'; b <= 'z'; b++ {
		t[b] = true
	}
	return t
}()

func hasUniformByteGlueRun(s string) bool {
	return len(uniformByteGlueRuns(s)) > 0
}

// uniformGlueTextAdmitted reports whether a decoded glue run is text worth
// scanning. isPrintableText is the existing 80% rule. Bytes that rule does
// not count, when they sit only at the ends, are framing: a credential
// followed by zero bytes is still the credential. The trimmed core has to
// pass the same rule, and it has to be at least as long as the framing.
// Otherwise one printable byte at the edge of a control run would open the
// decode pass for the whole carrier.
func uniformGlueTextAdmitted(text string) bool {
	if text == "" {
		return false
	}
	if isPrintableText([]byte(text)) {
		return true
	}
	core := strings.TrimFunc(text, isGlueControlPad)
	if core == "" || !isPrintableText([]byte(core)) {
		return false
	}
	pad := len(text) - len(core)
	return len(core) >= pad
}

// isGlueControlPad is a byte isPrintableText does not count. Tab and the
// line breaks stay, because that rule already accepts them as text.
// A lone non-UTF-8 byte is reported as RuneError; that byte is padding too.
// A real U+FFFD at the end is the same rune and is not part of a credential.
func isGlueControlPad(r rune) bool {
	if r == utf8.RuneError {
		return true
	}
	size := utf8.RuneLen(r)
	if size < 1 {
		return true
	}
	return !isPrintableResponseRune(r, size)
}

func uniformByteGlueRuns(s string) []uniformByteGlueRun {
	if !hasMinimumASCIIDigits(s, minDecimalCodeRun) {
		return nil
	}
	var runs []uniformByteGlueRun
	for i := 0; i < len(s); {
		if s[i] < '0' || s[i] > '9' || (i > 0 && s[i-1] >= '0' && s[i-1] <= '9') {
			i++
			continue
		}
		j := i + 1
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j >= len(s) {
			break
		}
		if s[j] < utf8.RuneSelf && (!asciiUniformByteGlue[s[j]] || j+1 >= len(s) || s[j+1] < '0' || s[j+1] > '9') {
			i = j + 1
			continue
		}
		text, _, next, ok := parseUniformByteGlueRun(s, i, false)
		if next <= i {
			i++
			continue
		}
		// Same printable-text rule as other decoded views. A dotted list of
		// small integers is all control bytes and must not open the decode
		// pass. Control bytes wrapped around a printable core still count:
		// trimming them is the pad, and the core is the carrier.
		if ok && uniformGlueTextAdmitted(text) {
			runs = append(runs, uniformByteGlueRun{text: text, start: i, end: next})
		}
		i = next
	}
	return runs
}

func decodeUniformByteGlue(s string, withRanges bool) (string, []encodingSourceRange) {
	if !hasMinimumASCIIDigits(s, minDecimalCodeRun) {
		return "", nil
	}
	var out strings.Builder
	var ranges []encodingSourceRange
	for i := 0; i < len(s); {
		if s[i] < '0' || s[i] > '9' || (i > 0 && s[i-1] >= '0' && s[i-1] <= '9') {
			i++
			continue
		}
		text, runRanges, next, ok := parseUniformByteGlueRun(s, i, withRanges)
		if next <= i {
			i++
			continue
		}
		if ok {
			if out.Len() > 0 {
				out.WriteByte('\n')
				if withRanges {
					ranges = append(ranges, encodingSourceRange{})
				}
			}
			out.WriteString(text)
			ranges = append(ranges, runRanges...)
		}
		i = next
	}
	return out.String(), ranges
}

func parseUniformByteGlueRun(s string, start int, withRanges bool) (text string, ranges []encodingSourceRange, next int, ok bool) {
	i := start
	var glue rune
	var stackBuf [64]byte
	buf := stackBuf[:0]
	count := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		j := i
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		code, good := integerByteCode(s[i:j])
		if !good {
			if count >= minDecimalCodeRun && glue != 0 {
				return string(buf), ranges, i, true
			}
			return "", nil, j, false
		}
		buf = append(buf, code)
		if withRanges {
			ranges = append(ranges, encodingSourceRange{start: i, end: j})
		}
		count++
		i = j
		if i >= len(s) {
			break
		}
		var r rune
		var size int
		if s[i] < utf8.RuneSelf {
			if !asciiUniformByteGlue[s[i]] {
				break
			}
			r, size = rune(s[i]), 1
		} else {
			r, size = utf8.DecodeRuneInString(s[i:])
			if (r == utf8.RuneError && size == 1) || !unicode.IsLetter(r) {
				break
			}
		}
		if i+size >= len(s) || s[i+size] < '0' || s[i+size] > '9' {
			break
		}
		if glue == 0 {
			glue = r
		} else if r != glue {
			return "", nil, i + size, false
		}
		i += size
	}
	if count >= minDecimalCodeRun && glue != 0 {
		return string(buf), ranges, i, true
	}
	if i <= start {
		return "", nil, start + 1, false
	}
	return "", nil, i, false
}

func integerByteCode(field string) (byte, bool) {
	if field == "" {
		return 0, false
	}
	// The same base-10, unsigned, eight-bit grammar as ParseUint, without
	// constructing a NumError (and copying the field) for ordinary numerals
	// outside the byte range. Check before multiplying to avoid overflow.
	var n byte
	for i := range len(field) {
		c := field[i]
		if c < '0' || c > '9' || n > 25 || n == 25 && c > '5' {
			return 0, false
		}
		n = n*10 + (c - '0')
	}
	return n, true
}

// A number literal cannot contain arbitrary letters. Keeping them attached
// prevents digits inside another carrier (such as JSON \u0041 escapes) from
// manufacturing numeric-code views. The numeric parser still owns exponent
// forms. Known-value matching retains its existing liberal delimiter handling.
func characterCodeSeparator(r rune) bool {
	// NumericLiteral carriers are text. Invalid UTF-8 and non-whitespace
	// controls break a run instead of joining unrelated digits in binary.
	// Known-value numeric matching keeps its separate liberal separator rule.
	if r == utf8.RuneError || unicode.IsControl(r) && !unicode.IsSpace(r) {
		return false
	}
	return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '.' && r != '+' && r != '-' && r != '_'
}

// Prefixed codes use ECMAScript NumericLiteral (ECMA-262, 12.9.3): each
// integer has an explicit 0o/0O or 0b/0B prefix. Bare octal/binary digits and
// legacy leading-zero octal are deliberately not inferred. Numeric separators
// within a literal are outside this view's supported subset.
func decodePrefixedCharacterCodes(s, encoding string, withRanges bool) (string, []encodingSourceRange) {
	prefix, base := byte('o'), 8
	if encoding == encodingBinary {
		prefix, base = 'b', 2
	}
	return decodeCharacterCodes(s, nil, func(field string) (rune, bool) {
		return parsePrefixedCharacterCode(field, prefix, base)
	}, withRanges)
}

func parsePrefixedCharacterCode(field string, prefix byte, base int) (rune, bool) {
	if len(field) < 3 || field[0] != '0' || field[1]|0x20 != prefix {
		return 0, false
	}
	value, err := strconv.ParseUint(field[2:], base, 32)
	if err != nil {
		return 0, false
	}
	return validDecimalCharacterCode(int64(value))
}

func quotedPrintableByte(a, b byte) (byte, bool) {
	var value byte
	for _, c := range [2]byte{a, b} {
		value <<= 4
		switch {
		case c >= '0' && c <= '9':
			value |= c - '0'
		case c >= 'a' && c <= 'f':
			value |= c - 'a' + 10
		case c >= 'A' && c <= 'F':
			value |= c - 'A' + 10
		default:
			return 0, false
		}
	}
	return value, true
}

// hasQuotedPrintable avoids allocating identity views for ordinary equals signs.
func hasQuotedPrintable(s string) bool {
	for offset := 0; offset < len(s); {
		i := strings.IndexByte(s[offset:], '=')
		if i < 0 {
			return false
		}
		i += offset
		if i+1 < len(s) && s[i+1] == '\n' {
			return true
		}
		if i+2 < len(s) {
			if s[i+1:i+3] == "\r\n" {
				return true
			}
			if _, ok := quotedPrintableByte(s[i+1], s[i+2]); ok {
				return true
			}
		}
		offset = i + 1
	}
	return false
}

// hasQuotedPrintableCarrier checks the '=' productions of RFC 2045 section
// 6.7: each equals sign introduces two hexadecimal digits or a soft line break.
// Lowercase hexadecimal and local LF line endings retain the decoder's existing
// tolerant handling. This is not a line-length or content-size heuristic.
func hasQuotedPrintableCarrier(s string) bool {
	for offset := 0; offset < len(s); {
		next := strings.IndexByte(s[offset:], '=')
		if next < 0 {
			return true
		}
		i := offset + next
		switch {
		case i+1 < len(s) && s[i+1] == '\n':
			offset = i + 2
		case i+2 < len(s) && s[i+1:i+3] == "\r\n":
			offset = i + 3
		case i+2 < len(s):
			if _, ok := quotedPrintableByte(s[i+1], s[i+2]); !ok {
				return false
			}
			offset = i + 3
		default:
			return false
		}
	}
	return true
}

// decodeQuotedPrintable implements the RFC 2045 section 6.7 byte escapes and
// soft line breaks (including the permitted local LF newline convention).
// Malformed escapes stay verbatim, so one cannot discard a later valid view.
// No line-length admission heuristic is used for this scanner-only view.
func decodeQuotedPrintable(s string, withRanges bool) (string, []encodingSourceRange) {
	if !hasQuotedPrintable(s) {
		return s, nil
	}
	var out strings.Builder
	out.Grow(len(s))
	var ranges []encodingSourceRange
	for i := 0; i < len(s); {
		start, end, value := i, i+1, s[i]
		if s[i] == '=' {
			if i+1 < len(s) && s[i+1] == '\n' {
				i += 2
				continue
			}
			if i+2 < len(s) && s[i+1:i+3] == "\r\n" {
				i += 3
				continue
			}
			if i+2 < len(s) {
				if decoded, ok := quotedPrintableByte(s[i+1], s[i+2]); ok {
					value, end = decoded, i+3
				}
			}
		}
		out.WriteByte(value)
		if withRanges {
			ranges = append(ranges, encodingSourceRange{start, end})
		}
		i = end
	}
	result := out.String()
	if out.Len()*2 < out.Cap() {
		result = strings.Clone(result)
	}
	return result, ranges
}

func mapTextEncodingViewSources(set responseMatchSet, source string, view textEncodingView) responseMatchSet {
	set = mapTextEncodingSources(set, source[view.sourceRange.start:view.sourceRange.end], view.decodedResult)
	for i := range set.matches {
		for j := range set.matches[i].fragmentBoundaries {
			set.matches[i].fragmentBoundaries[j] += view.sourceRange.start
		}
		if set.matches[i].hasDecodedSource {
			set.matches[i].decodedSourceStart += view.sourceRange.start
			set.matches[i].decodedSourceEnd += view.sourceRange.start
		}
	}
	return set
}

// mapTextEncodingSources retains exact source ranges for the existing opaque
// fragment boundary check. Build the byte map only after a match, not for every
// clean decoded view. Encoded matches remain ineligible for unsafe stripping.
func mapTextEncodingSources(set responseMatchSet, source string, view decodedResult) responseMatchSet {
	mappers := responseSourceMappers{source: view.text}
	var ranges []encodingSourceRange
	var decoded string
	switch view.encoding {
	case encodingDecimal:
		decoded, ranges = decodeCharacterCodes(source, characterCodeSeparator, parseDecimalCharacterCode, true)
		if decoded != view.text {
			decoded, ranges = decodeUniformByteGlue(source, true)
			if decoded != view.text {
				ranges = nil
			}
		}
	case encodingOctal, encodingBinary:
		_, ranges = decodePrefixedCharacterCodes(source, view.encoding, true)
	case encodingQuotedPrintable:
		_, ranges = decodeQuotedPrintable(source, true)
	}
	for i := range set.matches {
		m := &set.matches[i]
		start, end := m.decodedSourceStart, m.decodedSourceEnd
		hadDecodedSource := m.hasDecodedSource
		hadBoundaryEvidence := m.fragmentBoundaries != nil
		m.hasDecodedSource = false
		// A decoded newline is data unless its byte range is a literal source
		// newline. Preserve only proven fragment separators from inner layers.
		if !hadDecodedSource && m.fragmentBoundaries == nil {
			m.fragmentBoundaries = mappers.forLabel(m.span.ViewLabel).fragmentBoundaries(*m)
		}
		boundaries := []int{}
		for _, at := range m.fragmentBoundaries {
			if at >= 0 && at < len(ranges) {
				r := ranges[at]
				if r.end == r.start+1 && r.start < len(source) && source[r.start] == '\n' {
					boundaries = append(boundaries, r.start)
				}
			}
		}
		m.fragmentBoundaries = boundaries
		m.crossesFragmentBoundary = len(boundaries) > 0
		if !hadDecodedSource {
			if hadBoundaryEvidence {
				continue
			}
			var ok bool
			start, end, ok = mappers.forLabel(m.span.ViewLabel).sourceRange(*m)
			if !ok {
				continue
			}
		}
		if start < 0 || end <= start || end > len(ranges) || ranges[start].end == 0 || ranges[end-1].end == 0 {
			continue
		}
		transformed := view.encoding != encodingQuotedPrintable
		if !transformed {
			// A leading or trailing soft break can change an anchor boundary.
			transformed = start == 0 && ranges[start].start > 0 || end == len(ranges) && ranges[end-1].end < len(source)
			// Adjacent decoded bytes can supply a regex word or line boundary.
			// Include those bytes when deciding whether this match depended on
			// a byte escape or soft break, rather than unrelated literal text.
			for j := max(0, start-1); j < min(len(ranges), end+1); j++ {
				if ranges[j].end-ranges[j].start != 1 || j > 0 && ranges[j].start != ranges[j-1].end {
					transformed = true
					break
				}
			}
		}
		m.decodedSourceTransformed = m.decodedSourceTransformed || transformed
		m.decodedSourceStart, m.decodedSourceEnd = ranges[start].start, ranges[end-1].end
		m.hasDecodedSource = true
		if m.decodedSourceTransformed {
			setFragmentBoundaries(m, source, m.decodedSourceStart, m.decodedSourceEnd)
		}
	}
	if view.encoding == encodingQuotedPrintable {
		// Literal text was already checked before decoding. An escape elsewhere
		// must not promote unchanged opaque fragments into decoded prose, or
		// stop the decoder before another carrier exposes an actual match.
		kept := set.matches[:0]
		for _, match := range set.matches {
			if match.hasDecodedSource && !match.decodedSourceTransformed {
				continue
			}
			kept = append(kept, match)
		}
		set.matches = kept
	}
	return set
}

// DecodeTextEncoding reproduces a complete textual carrier for receipt rechecks.
// It uses the same admission rules as response scanning.
func DecodeTextEncoding(source, encoding string) (string, bool) {
	for _, view := range textEncodingViews(source) {
		if view.encoding == encoding && view.sourceRange.start == 0 && view.sourceRange.end == len(source) {
			return view.text, true
		}
	}
	return "", false
}
