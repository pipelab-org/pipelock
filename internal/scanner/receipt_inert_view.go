// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"encoding/hex"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// The receipt fragment prover decodes every distinct concatenation of receipt
// fields with every binary codec. Almost all of those outputs are short runs
// of arbitrary bytes that hold too few codec symbols to decode again into
// anything a detector could match. inertViewScan proves that directly for one
// decoded view, without the recursive decoder or its bookkeeping.
//
// Contract: when inert returns true, verifySingleDecodedViewClean returns ok
// for the same view, and views and bytes are upper bounds on the candidate and
// byte work it reports, with no terminal reassembly charge. No walk reaches
// maxDecodeCandidates, because inertViewMaxViews is below it. When inert returns
// false nothing is known, and the caller runs verifySingleDecodedViewClean.
// TestReceiptInertViewMatchesDecoder holds it to that contract.
//
// The proof enumerates a superset of the views decodeEncodingsOnceInto can
// derive. Any input that could reach a textual carrier (percent, JSON, HTML or
// quoted-printable escapes, character-code lists, tag runes) or a compressed
// member declines, so only these children remain: '+' read as a space, and
// the separator-stripped hex, base64 and base32 decodes. A complete raw
// decode has no byte outside its alphabet, so it equals the stripped one.
type inertViewScan struct {
	s          *Scanner
	plan       *receiptFragmentPlan
	hasSecrets bool
	knownMin   int
	checkSeed  bool
	canaries   *canaryScreen // with hasSecrets only

	// views and bytes bound the candidates and bytes of the decode walks a
	// proof stands for. pending bounds the views that also reach terminal
	// reassembly, whose registry one scan shares; it takes only views with
	// nestedMinimum codec symbols (reassemblyObserveView).
	views, bytes, pending int
	walked                int // views scanned

	// uncharged drops the claim that no view charges terminal work, for a proof
	// about one short text rather than about the budget of many.
	uncharged bool

	// cardsOnly limits the proof to card numbers, for views only the card class
	// is matched against.
	cardsOnly bool

	// concrete, when set, settles a decode of the text itself that the screen
	// cannot, by running the decoder and detectors on it.
	concrete func(decoded string) bool

	scratch [inertViewMaxDepth]inertScratch
}

// inertScratch is one recursion level's storage. Nothing in it outlives the
// view being proved.
type inertScratch struct {
	view      [inertViewMaxBytes]byte     // one derived view
	symbols   [inertViewMaxBytes]byte     // codec symbols of the proved view
	values    [inertViewMaxBytes]byte     // one token's symbol values
	hexValues [2 * inertViewMaxBytes]byte // that token in the other base32 alphabet
}

const (
	// inertViewMaxBytes bounds one view, and so every buffer above.
	inertViewMaxBytes = 256
	// inertViewMaxDepth bounds nesting. Views shrink by at least a quarter per
	// codec step, so ordinary inputs stay far below it.
	inertViewMaxDepth = 10
	// inertViewMaxWalked bounds the views scanned from one view or token, and
	// inertViewMaxViews the candidates they can stand for.
	inertViewMaxWalked = 512
	inertViewMaxViews  = maxDecodeCandidates / 2
	// inertTokenMaxSymbols bounds one token to what fills a view buffer.
	inertTokenMaxSymbols = inertViewMaxBytes / 3 * 4
	// inertCarrierRun is the shortest encoded run the compression walk tries
	// inside a longer text (compressionWalk.expandDLP).
	inertCarrierRun = 6 // base64.RawStdEncoding.EncodedLen(4)
	// inertSeedWords is the shortest BIP-39 phrase and inertSeedWordLetters its
	// shortest word.
	inertSeedWords       = 12
	inertSeedWordLetters = 3
	// inertRecoveredViews bounds how many views known-value recovery reports
	// for one token: padded and unpadded, raw and separator-stripped.
	inertRecoveredViews = 4
)

func (s *Scanner) newInertViewScan(plan *receiptFragmentPlan, hasSecrets bool, knownMin int, checkSeed bool) *inertViewScan {
	v := &inertViewScan{s: s, plan: plan, hasSecrets: hasSecrets, knownMin: knownMin, checkSeed: checkSeed}
	if hasSecrets {
		v.canaries = plan.canaries
	}
	return v
}

// proves runs the screen on one view with fresh counters.
func (v *inertViewScan) proves(view []byte) bool {
	v.reset()
	return v.inert(view, 0)
}

func (v *inertViewScan) reset() { v.views, v.bytes, v.pending, v.walked = 0, 0, 0, 0 }

// inertRune is how one valid two-byte rune normalizes under ForDLP.
type inertRune struct {
	ascii string // Output when it is entirely printable ASCII.
	kind  inertRuneKind
}

type inertRuneKind uint8

const (
	inertRuneBreak inertRuneKind = iota // Only non-ASCII output: ends every run.
	inertRuneGone                       // Removed: neighbours become adjacent.
	inertRuneText                       // Printable ASCII output.
	inertRuneFull                       // Context dependent: normalize the whole view.
)

// inertTwoByteRunes covers U+0080 to U+07FF. No rune in this range composes
// with a preceding ASCII character unless it is a combining mark, so every
// other rune normalizes independently of its neighbours.
var inertTwoByteRunes = sync.OnceValue(func() *[0x800]inertRune {
	var table [0x800]inertRune
	for r := rune(utf8.RuneSelf); r < 0x800; r++ {
		entry := &table[r]
		out := normalize.ForDLP(string(r))
		switch {
		case unicode.Is(unicode.M, r):
			entry.kind = inertRuneFull
		case out == "":
			entry.kind = inertRuneGone
		default:
			ascii, other := 0, 0
			for i := range len(out) {
				if out[i] >= 0x20 && out[i] <= 0x7e {
					ascii++
				} else {
					other++
				}
			}
			switch {
			case other == 0:
				entry.kind, entry.ascii = inertRuneText, out
			case ascii == 0:
				entry.kind = inertRuneBreak
			default:
				entry.kind = inertRuneFull
			}
		}
	}
	return &table
})

const (
	inertSymbol    uint8 = 1 << iota // data symbol of any codec, or '='
	inertDigit                       // ASCII digit
	inertPrintable                   // kept by ForDLP
	inertTrigger                     // may start an escape, or picks a base64 alphabet
	inertHexLetter                   // letter that normalizeHex refuses
	inertHighBit                     // not ASCII
)

var inertByteClass = func() (class [256]uint8) {
	for i := range class {
		b := byte(i & 0xff)
		if decoderAlphabetClasses[b] != 0 || b == '=' {
			class[i] |= inertSymbol
		}
		if b >= '0' && b <= '9' {
			class[i] |= inertDigit
		}
		if b >= 0x20 && b <= 0x7e {
			class[i] |= inertPrintable
		}
		if (b >= 'g' && b <= 'z' || b >= 'G' && b <= 'Z') && b != 'x' && b != 'X' {
			class[i] |= inertHexLetter
		}
		if b >= utf8.RuneSelf {
			class[i] |= inertHighBit
		}
	}
	for _, b := range []byte("+/-_=%\\&:") {
		class[b] |= inertTrigger
	}
	return class
}()

// inertDLPRun follows printable-ASCII runs, digits and the prefix automaton
// through ForDLP output, as verifyDecodedViewSliceClean screens them.
type inertDLPRun struct {
	ac             *literalAutomaton[int]
	state          uint32
	cur, longest   int
	digits         int // since the last ASCII letter: no card spans one
	longestDigits  int
	prefixReported bool
}

func (r *inertDLPRun) ascii(b byte) {
	r.cur++
	r.longest = max(r.longest, r.cur)
	if class := inertByteClass[b]; class&inertDigit != 0 {
		r.digits++
		r.longestDigits = max(r.longestDigits, r.digits)
	} else if isASCIIAlphaByte(b) {
		r.digits = 0
	}
	if r.ac != nil {
		r.state = r.ac.step(r.state, receiptLowerASCIIValues[b])
		r.prefixReported = r.prefixReported || r.state&literalAutomatonOutBit != 0
	}
}

func (r *inertDLPRun) stop() { r.cur, r.state = 0, 0 }

// inertTriggers records which bytes of a view select optional decodes.
type inertTriggers struct {
	plus, plusSlash, dashUnder, hexLetter bool
}

// note records the byte at i and reports whether it could start an escape that
// the enumeration does not model.
func (f *inertTriggers) note(view []byte, i int) bool {
	at := func(j int) byte {
		if j < len(view) {
			return view[j]
		}
		return 0
	}
	next, after := at(i+1), at(i+2)
	switch view[i] {
	case '+':
		f.plus, f.plusSlash = true, true
	case '/':
		f.plusSlash = true
	case '-', '_':
		f.dashUnder = true
	case '=':
		return next == '\r' || next == '\n' || isHexDigitByte(next) && isHexDigitByte(after)
	case '%':
		return isHexDigitByte(next) && isHexDigitByte(after)
	case '\\':
		return next == 'u'
	case '&':
		return next == '#' || isASCIIAlphanumeric(next)
	case ':':
		return next == '/' && after == '/'
	}
	return false
}

// htmlUnchanged reports that text holds no HTML entity, only ampersands.
func htmlUnchanged(text string) bool {
	decoded, converged := decodeHTMLEntitiesChecked(text)
	return converged && decoded == text
}

func isASCIIAlphanumeric(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// inertCount holds one byte's contributions to the counters of scan.
type inertCount struct {
	symbol, digit, letter uint8
	printable, bridge     uint8 // ForDLP keeps it; it does not end a printable run
	keepsDigits           uint8 // zero for letters
	keepsSymbols          uint8 // decoders read across it
	special               uint8 // may start an escape or a rune
}

var inertCounts = func() (counts [256]inertCount) {
	flag := func(set bool) uint8 {
		if set {
			return 1
		}
		return 0
	}
	for i := range counts {
		b := byte(i & 0xff)
		class := inertByteClass[b]
		symbol := class&inertSymbol != 0
		counts[i] = inertCount{
			symbol: flag(symbol), digit: flag(class&inertDigit != 0), letter: flag(isASCIIAlphaByte(b)),
			printable: flag(class&inertPrintable != 0), bridge: flag(b < utf8.RuneSelf),
			keepsDigits:  flag(!isASCIIAlphaByte(b)),
			keepsSymbols: flag(symbol || b == '\r' || b == '\n'),
			special:      flag(class&inertTrigger != 0 || b >= 0xc2 && b <= 0xf4),
		}
	}
	return counts
}()

// inertScanned summarizes one view. Each count is an upper bound for ForDLP
// output: a run may be reported longer than it is, never shorter.
type inertScanned struct {
	symbols, symbolRun int // the view's codec symbols, and their longest run
	run, digits        int // longest printable run; most digits with no letter between
	anyDigits, letters int
	asciiRun           int // longest run of raw ASCII bytes
	triggers           inertTriggers
}

// scan reads view once and stores its codec symbols. It returns false for an
// escape the enumeration does not model and for a possible Unicode tag.
func (v *inertViewScan) scan(view []byte, symbols []byte) (out inertScanned, ok bool) {
	run, digits, symbolRun, asciiFrom := 0, 0, 0, 0
	hexLetter := uint8(0)
	for i := 0; i < len(view); i++ {
		b := view[i]
		count := &inertCounts[b]
		if count.special != 0 {
			switch {
			case b < utf8.RuneSelf:
				if out.triggers.note(view, i) && (b != '&' || !htmlUnchanged(string(view))) {
					return out, false
				}
			case b == 0xf3 && i+1 < len(view) && view[i+1] == 0xa0:
				return out, false // whole or truncated tag
			case i+1 < len(view) && view[i+1]&0xc0 == 0x80:
				r, size := utf8.DecodeRune(view[i:])
				if size == 1 {
					break
				}
				room := 0 // printable ASCII the rune can normalize to
				if size == 2 {
					switch entry := &inertTwoByteRunes()[r]; entry.kind {
					case inertRuneBreak:
						run = 0
					case inertRuneText:
						room = len(entry.ascii)
					case inertRuneGone, inertRuneFull: // a mark at most joins its neighbours
					}
				} else if normalize.DLPInert(r) {
					run = 0
				} else {
					room = inertRuneSeedRoom(size)
				}
				run += room
				digits += room
				out.anyDigits += room
				out.run, out.digits = max(out.run, run), max(out.digits, digits)
				out.letters += inertRuneSeedRoom(size)
				out.asciiRun = max(out.asciiRun, i-asciiFrom)
				symbolRun = 0
				i += size - 1
				asciiFrom = i + 1
				continue
			}
		}
		symbols[out.symbols] = b
		out.symbols += int(count.symbol)
		symbolRun = symbolRun*int(count.keepsSymbols) + int(count.symbol)
		out.symbolRun = max(out.symbolRun, symbolRun)
		run = run*int(count.bridge) + int(count.printable)
		out.run = max(out.run, run)
		digits = digits*int(count.keepsDigits) + int(count.digit)
		out.digits = max(out.digits, digits)
		out.anyDigits += int(count.digit)
		out.letters += int(count.letter)
		hexLetter |= inertByteClass[b] & inertHexLetter
		if count.bridge == 0 {
			out.asciiRun = max(out.asciiRun, i-asciiFrom)
			asciiFrom = i + 1
		}
	}
	out.asciiRun = max(out.asciiRun, len(view)-asciiFrom)
	out.triggers.hexLetter = hexLetter != 0
	return out, true
}

// matchFree settles a view whose counts scan could not rule out, from its
// actual ForDLP output: no pattern literal, no run an unprefixed pattern could
// match and no room for a card.
func (v *inertViewScan) matchFree(view []byte) bool {
	run := inertDLPRun{}
	if v.plan.hasPrefixAC && !v.cardsOnly {
		run.ac = &v.plan.prefixAC
	}
	full := false
	for i := 0; i < len(view) && !full; i++ {
		if b := view[i]; b >= utf8.RuneSelf {
			size, whole, ok := v.inertRune(view[i:], &run)
			if !ok {
				return false
			}
			full = whole
			i += size - 1
		} else if inertByteClass[b]&inertPrintable != 0 {
			run.ascii(b)
		}
	}
	if full {
		run = inertDLPRun{ac: run.ac}
		normalized := normalize.ForDLP(string(view))
		for i := range len(normalized) {
			if b := normalized[i]; b >= 0x20 && b <= 0x7e {
				run.ascii(b)
			} else {
				run.stop()
			}
		}
	}
	return !run.prefixReported && (v.cardsOnly || run.longest < v.plan.minNormalizedMatchLen) && run.longestDigits < carddlp.MinDigits
}

// seedWordRoom bounds how many words of a seed phrase view can hold.
func seedWordRoom(view []byte) int {
	letters, words := 0, 0
	for i := 0; i < len(view); i++ {
		b := view[i]
		if isASCIIAlphaByte(b) {
			letters++
			continue
		}
		if b < utf8.RuneSelf && inertByteClass[b]&inertPrintable == 0 {
			continue // removed, so its neighbours join
		}
		if b >= utf8.RuneSelf {
			if _, size := utf8.DecodeRune(view[i:]); size > 1 {
				letters += inertRuneSeedRoom(size)
				i += size - 1
				continue
			}
		}
		words += (letters + 1) / (inertSeedWordLetters + 1)
		letters = 0
	}
	return words + (letters+1)/(inertSeedWordLetters+1)
}

// inert proves view and everything derived from it.
func (v *inertViewScan) inert(view []byte, depth int) bool { return v.textInert(view, depth, true) }

// textInert proves view, and its binary decodes only if asked.
func (v *inertViewScan) textInert(view []byte, depth int, decodes bool) bool {
	n := len(view)
	if n == 0 {
		return true
	}
	// Only cleanWhole supplies concrete. Its first decode may exceed a
	// scratch buffer, as may the same bytes with plus replaced by space.
	// Never expand the receipt prover's input or accounting bounds.
	if n > inertViewMaxBytes && (v.concrete == nil || n >= inertSegmentTextLimit) {
		return false
	}
	if depth >= inertViewMaxDepth || v.plan.minNormalizedMatchLen <= 0 || v.hasSecrets && v.knownMin <= 0 {
		return false
	}
	v.views++
	v.walked++
	v.bytes += n
	if v.views > inertViewMaxViews || v.walked > inertViewMaxWalked || decodedViewIsWrapper(view) {
		return false
	}
	// Preserve the entire symbol stream across the first decode. Refuse
	// before packing unless every child fits the fixed scratch storage.
	symbolStore := v.scratch[depth].symbols[:]
	if n > len(symbolStore) {
		symbolStore = make([]byte, n)
	}
	if v.cardsOnly {
		if ok, settled := v.cardInert(view, symbolStore, depth, decodes); settled {
			return ok
		}
	}
	seen, ok := v.scan(view, symbolStore)
	if !ok || seen.symbols > inertTokenMaxSymbols || v.hasSecrets && seen.asciiRun >= v.knownMin {
		return false
	}
	// A canary token itself is a run too long for the checks below, even where
	// lowercasing makes a letter of it.
	if seen.anyDigits >= minDecimalCodeRun && (hasUniformByteGlueRun(string(view)) || hasCharacterCodeRun(string(view)) || !v.canaries.codesClean(string(view))) ||
		seen.symbolRun >= inertCarrierRun && !v.inertCarriers(string(view), seen.symbolRun) {
		return false
	}
	if (seen.digits >= carddlp.MinDigits || seen.run >= v.plan.minViewRun && !v.cardsOnly) && !v.matchFree(view) {
		return false
	}
	if v.checkSeed && seen.letters >= inertSeedWords*inertSeedWordLetters && seedWordRoom(view) >= inertSeedWords && v.s.decodedViewHasSeed(string(view)) {
		return false
	}
	if seen.triggers.plus && !v.inertSpaced(view, depth, decodes) {
		return false
	}
	if seen.symbols < 2 {
		return true
	}
	symbols := symbolStore[:seen.symbols]
	if len(symbols) >= v.s.reassemblyPlan.assembled.nestedMinimum {
		v.pending += 1 + inertRecoveredViews // recovery can report it again
		// Lanes read codec symbols only, so the symbols stand for the view.
		if v.uncharged {
			if !v.s.reassemblyPlan.terminalQuiet(string(symbols), v.patterns()) && v.admits(string(view)) {
				return false
			}
		} else if !laneQuiet(v.s.reassemblyPlan.assembled.laneScreenFor(v.patterns()), symbols) && v.admits(string(view)) ||
			v.s.reassemblyPlan.assembled.nestedHex && assembledOuterAdmits(v.s.reassemblyPlan, string(symbols)) {
			return false
		}
	}
	return !decodes || v.inertSymbols(view, symbols, seen.triggers, depth)
}

// cardInert is inert for the card class. Outside ASCII a rune normalizes to at
// most three characters if it has two bytes, and to few enough digits if it has
// more that inert's exact count decides. settled is false when it should.
func (v *inertViewScan) cardInert(view, symbols []byte, depth int, decodes bool) (ok, settled bool) {
	digits, count, run, longest := 0, 0, 0, 0
	var triggers inertTriggers
	for i := 0; i < len(view); i++ {
		b := view[i]
		c := &inertCounts[b]
		if c.special != 0 {
			if b < utf8.RuneSelf {
				if triggers.note(view, i) && (b != '&' || !htmlUnchanged(string(view))) {
					return false, true
				}
			} else if i+1 < len(view) && view[i+1]&0xc0 == 0x80 {
				if b >= 0xe0 {
					return false, false
				}
				digits += 3
			}
		}
		symbols[count] = b
		count += int(c.symbol)
		run = run*int(c.keepsSymbols) + int(c.symbol)
		longest = max(longest, run)
		digits += int(c.digit)
		triggers.hexLetter = triggers.hexLetter || inertByteClass[b]&inertHexLetter != 0
	}
	if digits >= minDecimalCodeRun && (digits >= carddlp.MinDigits || hasUniformByteGlueRun(string(view)) || hasCharacterCodeRun(string(view))) || count > inertTokenMaxSymbols {
		return false, false
	}
	if longest >= inertCarrierRun && !v.inertCarriers(string(view), longest) || triggers.plus && !v.inertSpaced(view, depth, decodes) {
		return false, true
	}
	if count < 2 {
		return true, true
	}
	symbols = symbols[:count]
	if count >= v.s.reassemblyPlan.assembled.nestedMinimum && !v.s.reassemblyPlan.terminalQuiet(string(symbols), textDLPCardPatterns) {
		return false, false
	}
	return !decodes || v.inertSymbols(view, symbols, triggers, depth), true
}

// admits reports whether terminal reassembly would inspect view for the
// patterns this proof covers.
func (v *inertViewScan) admits(view string) bool {
	return v.s.reassemblyPlan.admitsAssembledViewFor(view, v.patterns())
}

func (v *inertViewScan) patterns() textDLPPatternSet {
	if v.cardsOnly {
		return textDLPCardPatterns
	}
	return textDLPAllPatterns
}

// inertRune advances run over the non-ASCII sequence at the start of view. It
// returns the rune's length, whether its output depends on its neighbours, and
// false when it may lead a Unicode tag.
func (v *inertViewScan) inertRune(view []byte, run *inertDLPRun) (size int, full, ok bool) {
	if view[0] == 0xf3 && len(view) > 1 && view[1] == 0xa0 {
		return 0, false, false // whole or truncated
	}
	r, size := utf8.DecodeRune(view)
	if r == utf8.RuneError {
		run.stop()
		return size, false, true
	}
	if size != 2 {
		if normalize.DLPInert(r) {
			run.stop()
			return size, false, true
		}
		return size, true, true
	}
	switch entry := &inertTwoByteRunes()[r]; entry.kind {
	case inertRuneBreak:
		run.stop()
	case inertRuneText:
		for i := range len(entry.ascii) {
			run.ascii(entry.ascii[i])
		}
	case inertRuneFull:
		return size, true, true
	case inertRuneGone:
	}
	return size, false, true
}

// inertCarriers proves that no encoded run inside a longer text holds a file
// the compression walk would open, using the walk's own carrier decoders. It
// declines when a run is long enough for known-value recovery to read from a
// carrier that fails later, which inertToken does not model.
func (v *inertViewScan) inertCarriers(text string, longest int) bool {
	return !v.recovers(inertBase64Std, longest) && v.carriesNoWrapper(text)
}

func (v *inertViewScan) carriesNoWrapper(text string) bool { return carriesNoWrapper(text) }

// carriesNoWrapper tries every carrier that compressionWalk.expandDLP does: the whole
// text, in which base64 may have line breaks, and each encoded run in it.
func carriesNoWrapper(text string) bool {
	if whole := strings.TrimSpace(text); (len(whole) < inertCarrierRun || strings.ContainsAny(whole, "\r\n")) &&
		(decodeCompressionCarrier(whole) != nil || decodeCompressionBase32(whole) != nil) {
		return false
	}
	clean := true
	visitEncodedRunSpans(text, inertCarrierRun, func(run encodedRunSpan) bool {
		for end := run.end; clean; end++ { // base32 padding may continue
			carrier := text[run.start:end]
			clean = decodeCompressionCarrier(carrier) == nil && decodeCompressionBase32(carrier) == nil
			if end == len(text) || text[end] != '=' {
				break
			}
		}
		return clean
	})
	return clean
}

// inertRuneSeedRoom bounds the ASCII letters one rune of size bytes can
// normalize to. TestInertSeedRoomBoundsEveryRune checks it over all of Unicode.
func inertRuneSeedRoom(size int) int {
	if size == 2 {
		return 2
	}
	return 2 * size
}

// inertSpaced proves the form-decoded view, where '+' reads as a space.
func (v *inertViewScan) inertSpaced(view []byte, depth int, decodes bool) bool {
	spaced := v.scratch[depth].view[:]
	if len(view) > len(spaced) {
		spaced = make([]byte, len(view))
	}
	spaced = spaced[:len(view)]
	for i, b := range view {
		if b == '+' {
			b = ' '
		}
		spaced[i] = b
	}
	if v.hasSecrets && len(view) >= v.knownMin {
		v.views++ // The known-value walk reports this view again.
		v.bytes += len(view)
	}
	return v.textInert(spaced, depth+1, decodes)
}

// inertSymbols proves every codec output of view, given its codec symbols in
// order with '=' kept as padding.
func (v *inertViewScan) inertSymbols(view, symbols []byte, triggers inertTriggers, depth int) bool {
	hexDigits, hexMarker := 0, false
	if !triggers.hexLetter {
		for _, b := range symbols {
			if isHexDigitByte(b) {
				hexDigits++
			} else if b == 'x' || b == 'X' {
				hexMarker = true
			}
		}
	}
	// normalizeHex refuses any other letter and an odd digit count.
	switch {
	case hexDigits < 2:
	case hexMarker || bytes.IndexByte(symbols, '=') >= 0:
		if !v.inertMarkedHex(string(view), depth) {
			return false
		}
	case hexDigits%2 == 0:
		values, _ := v.inertValues(symbols, inertHex, depth)
		dst := v.scratch[depth].view[:]
		if !v.inertDecoded(dst[:packSymbols(dst, values, 4)], true, inertHexGroup, depth) {
			return false
		}
	}
	for codec := inertBase64Std; codec <= inertBase32Hex; codec++ {
		if codec == inertBase64URL && !triggers.plusSlash && !triggers.dashUnder ||
			codec == inertBase64Mixed && (!triggers.plusSlash || !triggers.dashUnder) {
			continue
		}
		values, interior := v.inertValues(symbols, codec, depth)
		if !v.inertToken(codec, values, interior, depth) {
			return false
		}
	}
	return true
}

// inertMarkedHex proves the hex decode of a view that may have radix prefixes. They
// change which digits survive, so it asks the normalizer.
func (v *inertViewScan) inertMarkedHex(view string, depth int) bool {
	token := normalizeHex(view)
	if token == "" {
		return true
	}
	decoded, err := hex.DecodeString(token)
	return err == nil && len(decoded) <= inertViewMaxBytes && v.inertDecoded(decoded, true, inertHexGroup, depth)
}

// inertCodec is one separator-stripped token alphabet.
type inertCodec uint8

const (
	inertHex inertCodec = iota
	inertBase64Std
	inertBase64URL
	inertBase64Mixed
	inertBase32Std
	inertBase32Hex
	inertCodecs
)

// The bytes of one group of symbols, the least that a padded decoder emits
// (RFC 4648 sections 4, 6 and 8).
const (
	inertHexGroup    = 1
	inertBase64Group = 3
	inertBase32Group = 5
)

// inertCodecValues maps bytes to symbol values, with -1 for stripped bytes.
var inertCodecValues = func() (tables [inertCodecs][256]int16) {
	for codec, source := range map[inertCodec]int{inertHex: 0, inertBase64Std: 1, inertBase64URL: 2, inertBase64Mixed: 1, inertBase32Std: 3, inertBase32Hex: 4} {
		tables[codec] = reassemblyCodecs[source].values
	}
	tables[inertBase64Mixed]['-'] = tables[inertBase64Mixed]['+']
	tables[inertBase64Mixed]['_'] = tables[inertBase64Mixed]['/']
	return tables
}()

// inertValues returns the token's data before its first '=' and whether data
// follows it. Decoders stop at interior padding.
func (v *inertViewScan) inertValues(symbols []byte, codec inertCodec, depth int) (values []byte, interior bool) {
	table := &inertCodecValues[codec]
	values = v.scratch[depth].values[:0]
	padded := false
	for _, b := range symbols {
		if b == '=' {
			padded = true
		} else if value := table[b]; value >= 0 {
			if padded {
				return values, true
			}
			values = append(values, byte(value&0xff))
		}
	}
	return values, false
}

// packSymbols packs width-bit symbols and returns how many complete bytes they
// hold, including those of a final group a decoder would reject.
func packSymbols(dst, values []byte, width uint) int {
	var acc uint32
	var held uint
	n := 0
	for _, value := range values {
		acc = acc<<width | uint32(value)
		held += width
		if held >= 8 {
			held -= 8
			dst[n] = byte(acc >> held & 0xff)
			n++
		}
	}
	return n
}

// inertToken proves every output the decoders can produce from one stripped
// token. values are the symbols before any '=' and interior reports data after
// it. A raw carrier can fail earlier than the token does; inside a view
// inertCarriers keeps that too short to recover from, and wholeTokenWalk proves
// it for a whole combination.
func (v *inertViewScan) inertToken(codec inertCodec, values []byte, interior bool, depth int) bool {
	dst := v.scratch[depth].view[:]
	if len(values) > inertTokenMaxSymbols {
		return false
	}
	switch codec {
	case inertBase64Std, inertBase64URL, inertBase64Mixed:
		// A final group of one symbol is an error in every mode, and so is data
		// after padding; known-value recovery can still use the bytes before
		// either.
		n := packSymbols(dst, values, 6)
		return v.inertDecoded(dst[:n], !interior && len(values)%4 != 1, inertBase64Group, depth)
	case inertBase32Std:
		if !v.inertBase32(values, depth) {
			return false
		}
		return v.inertBase32AsHex(values, depth)
	case inertBase32Hex:
		// The ordinary decoder reads this token only when the whole view is in
		// its alphabet; proving it always is a superset.
		return v.inertBase32(values, depth)
	default:
		return false
	}
}

// recovers reports whether known-value recovery can use this many symbols.
func (v *inertViewScan) recovers(codec inertCodec, symbols int) bool {
	width := 6
	if codec == inertBase32Std || codec == inertBase32Hex {
		width = 5
	}
	return v.hasSecrets && symbols*width/8 >= v.knownMin
}

// inertBase32 proves both outputs of a base32 token. The raw decoder drops an
// incomplete final group and reports success, so its output is a prefix of the
// packed bytes.
func (v *inertViewScan) inertBase32(values []byte, depth int) bool {
	dst := v.scratch[depth].view[:]
	n := packSymbols(dst, values, 5)
	complete := len(values)/8*5 + [8]int{0, 0, 1, 0, 2, 3, 0, 4}[len(values)%8]
	if complete < n && (!v.hasSecrets || complete < v.knownMin) && !v.inertDecoded(dst[:complete], true, inertBase32Group, depth) {
		return false // else it is one of the views recovery reads, proved below
	}
	return v.inertDecoded(dst[:n], complete == n, inertBase32Group, depth)
}

// inertBase32AsHex proves a standard base32 token read with the extended-hex
// alphabet, which decoding also tries. The ordinary decoder needs every symbol
// in that alphabet; recovery stops at the first that is not.
func (v *inertViewScan) inertBase32AsHex(values []byte, depth int) bool {
	hexValues := v.scratch[depth].hexValues[:0]
	for _, value := range values {
		symbol := reassemblyCodecs[3].alphabet[value]
		hexValue := inertCodecValues[inertBase32Hex][symbol]
		if hexValue < 0 {
			dst := v.scratch[depth].view[:]
			return v.inertDecoded(dst[:packSymbols(dst, hexValues, 5)], false, inertBase32Group, depth)
		}
		hexValues = append(hexValues, byte(hexValue&0xff))
	}
	return v.inertBase32(hexValues, depth)
}

// inertTinyBytes bounds a view inertTiny settles for every pattern.
const inertTinyBytes = 6

// inertTiny proves the shortest views without scanning them. No pattern
// matches fewer than minMatchRunes characters, and a view without a three- or
// four-byte rune normalizes to at most three characters for every two bytes.
// TestInertTinyRuneBound checks that over all of Unicode. A decode of four
// symbols or fewer has at most three bytes, too few for the magic of any
// wrapper but zlib and for any content behind a zlib header.
func (v *inertViewScan) inertTiny(view []byte) bool {
	n, fewest := len(view), v.plan.minMatchRunes
	if v.cardsOnly {
		fewest = carddlp.MinDigits
	}
	if n+n/2 >= fewest || n > inertTinyBytes && !v.cardsOnly || v.hasSecrets && v.knownMin <= inertTinyBytes || decodedViewIsWrapper(view) {
		return false
	}
	symbols := uint8(0)
	for i, b := range view {
		count := &inertCounts[b]
		symbols += count.symbol
		if count.special != 0 && (b < utf8.RuneSelf || b >= 0xe0 && i+1 < n && view[i+1]&0xc0 == 0x80) {
			return false // an escape or a longer rune
		}
	}
	if symbols > 4 {
		return false
	}
	v.views++
	v.bytes += n
	if symbols > 1 { // each codec, padded and unpadded
		v.views += 2 * int(inertCodecs)
		v.bytes += 2 * int(inertCodecs) * 3
	}
	return v.views <= inertViewMaxViews
}

// inertDecoded proves one packed codec output. ordinary reports whether the
// pattern decoder can emit it. Known-value recovery (recoverKnownValuePrefixInto)
// emits it regardless once it has knownMin bytes. From a carrier that fails
// after r symbols, the raw decoder recovers the complete bytes those r symbols
// hold, and the padded one only whole groups of group bytes. Known values are
// ASCII, as compileReceiptSecretPhase0Plan requires, so inert rules them out by
// refusing knownMin consecutive ASCII bytes.
func (v *inertViewScan) inertDecoded(decoded []byte, ordinary bool, group, depth int) bool {
	recovered := v.hasSecrets && len(decoded) >= v.knownMin
	if recovered {
		v.views += inertRecoveredViews
		v.bytes += inertRecoveredViews * len(decoded)
	}
	if !ordinary && !recovered {
		return true
	}
	screened := v.decodeScreened(decoded, depth, true)
	if !screened && !v.decodeConcrete(decoded, depth) {
		return false
	}
	whole := len(decoded) - len(decoded)%group
	if !recovered || whole == len(decoded) || whole < v.knownMin {
		return true
	}
	// The shorter view needs a proof of its own. A carrier, an escape or the digits
	// of a hex token can be complete there and not in the longer view. Without a codec
	// symbol in the bytes between them, both have the same decodes, which this screen
	// has then proved. The scan itself has not: it opens no file in a view that is not
	// valid UTF-8, as only the longer one may be.
	decodes := !screened || segmentHasSymbol(decoded[whole:])
	return v.decodeScreened(decoded[:whole], depth, decodes) || v.decodeConcrete(decoded[:whole], depth)
}

// decodeScreened proves one decode, and its own binary decodes only if asked.
func (v *inertViewScan) decodeScreened(decoded []byte, depth int, decodes bool) bool {
	return v.inertTiny(decoded) || v.textInert(decoded, depth+1, decodes)
}

// decodeConcrete proves a first decode with the scan's own decoder, if allowed.
func (v *inertViewScan) decodeConcrete(decoded []byte, depth int) bool {
	return depth == 0 && v.concrete != nil && v.concrete(string(decoded))
}
