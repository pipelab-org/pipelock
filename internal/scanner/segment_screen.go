// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// A large text has tens of thousands of segments, and almost none of them
// decodes to anything. segmentScreen proves that for one segment in a pass per
// codec, without the maps, strings and recursion of the general screen.
//
// Contract: when proves returns true, inertVerdicts.inert is true for the same
// segment: decoding it, however deeply and with or without known-value
// recovery, gives no view that a detector could match, and terminal reassembly
// of it finds nothing. When it returns false nothing is known and the caller
// asks inert, which stays the authority. TestSegmentScreenMatchesScan holds it
// to that.
//
// It follows inertViewScan step by step: the same codecs, padding forms and
// recovery modes, and the same reasons to decline. What it adds:
//
//   - Reassembly lanes are the packed symbols read from every bit offset, and
//     every match in a view or lane has a run of a few printable bytes that
//     holds its literal (newSegmentPlan proves this from the patterns). So
//     one word-parallel search for such runs covers a codec's lanes, and only
//     the few runs found are read.
//   - A run long enough for a pattern without a literal is settled with the
//     automata of those patterns instead of declined.
//   - '+' is common in base64. Form decoding reads it as a space, which gives
//     one more text to match and one more token per codec that has '+'. Both
//     are proved here.
//   - A decode the general screen only considers for recovery is skipped when
//     no known value is loaded.
//
// Encoded text is close to random, so the loops over its bytes avoid branches
// on their values and use tables and word masks instead.
type segmentScreen struct {
	p     *segmentPlan
	runes *[0x800]uint8
	pairs *[256][4]uint64
	lazy  lazyDFAs

	walked     int  // views read for this segment
	normalized bool // normalizedInert has proved the view being read
	text       segmentBuffer
	levels     [segmentMaxDepth + 1]segmentLevel
}

// segmentBuffer has room behind the longest content for whole-word reads and
// writes, and a size that an index of segmentTallyMask stays inside.
type segmentBuffer [segmentTallyMask + 1]byte

// segmentLevel is one nesting level's storage.
type segmentLevel struct {
	view    segmentBuffer // decoded bytes, set by the level above
	size    int           // how many
	symbols segmentBuffer // its codec symbols, with '='
	token   segmentBuffer // those of one alphabet
	masks   [segmentMaxBytes/64 + 2]segmentMask
}

// segmentMask describes 64 bytes of a view, the first in the lowest bit.
type segmentMask struct {
	printable uint64 // 0x20 to 0x7f; DEL is sorted out later
	high      uint64 // outside ASCII
	lead      uint64 // starts a rune of two or more bytes
	wide      uint64 // starts one of three or more
	across    uint64 // does not end a printable run
	short     uint64 // starts a complete rune of two bytes
	long      uint64 // starts what may be one of three or more
}

const (
	// segmentMaxBytes bounds a segment, and so every buffer. The scan joins the
	// symbols of a whole text into one token up to maxReassembledTokenLen, which
	// is a little more.
	segmentMaxBytes = segmentTallyMask + 1 - 2*segmentSlack
	segmentMaxDepth = 8
	// segmentMaxViews bounds the decodes behind a proof, whose number grows with
	// the length of a text. Those of a segment stay far below it.
	segmentMaxViews = maxDecodeCandidates
	// segmentDeadSymbols is the most symbols whose decodes need no look: three
	// bytes, which hold at most a zlib header with nothing behind it, or one
	// rune, and no rune normalizes to segmentRun printable characters, or to fewer
	// that matter (TestSegmentRuneBounds).
	segmentDeadSymbols = 5
	// segmentShortRuneRoom and segmentRuneRoom bound the printable characters a
	// rune of two bytes, or of more, normalizes to (TestSegmentRuneBounds).
	segmentShortRuneRoom = 2
	segmentRuneRoom      = 5
	// segmentCodeGaps is how many gaps the fewest character codes have.
	segmentCodeGaps = minDecimalCodeRun - 1
	// segmentWrapperBytes is where a wrapper's magic may lie past its start.
	segmentWrapperBytes = 512

	// segmentSlack is how far behind a view whole-word reads go.
	segmentSlack = 32

	segmentOnes = 0x0101010101010101
	segmentTops = 0x8080808080808080
)

func newSegmentScreen(p *segmentPlan) *segmentScreen {
	return &segmentScreen{p: p, runes: segmentRunes(), pairs: segmentCarriers()}
}

// segmentScreen returns a screen for this scanner's patterns, or nil when they
// break an assumption of newSegmentPlan. Give it back with segments.Put.
func (c *inertSegments) segmentScreen() *segmentScreen {
	c.segmentsOnce.Do(func() { c.segmentPlan = newSegmentPlan(c) })
	if c.segmentPlan == nil {
		return nil
	}
	if q, _ := c.segments.Get().(*segmentScreen); q != nil {
		return q
	}
	return newSegmentScreen(c.segmentPlan)
}

// segmentGather moves the top bit of each byte to the low eight bits, the first
// byte's to the lowest. word is little-endian and holds top bits only.
func segmentGather(word uint64) uint64 { return word * 0x0002040810204081 >> 56 }

func segmentTally(tally uint64, field int) int { return int(tally >> field & segmentTallyMask) }

// proves reports that segment is inert.
func (q *segmentScreen) proves(segment string) bool {
	n := len(segment)
	if q == nil || n < 2 || n > segmentMaxBytes {
		return false
	}
	q.walked = 0
	symbols := &q.levels[0].symbols
	tally, seen, before, escaped := uint64(0), uint32(0), uint32(0), false
	for i := range n {
		b := segment[i]
		class := segmentClasses[b]
		if before&(class>>segPairFinish)&segPairMask != 0 && !segmentPairInert(segment, i) {
			escaped = true
		}
		before = class
		seen |= class
		symbols[tally&segmentTallyMask] = b
		tally += segmentTallies[b]
	}
	if (fileinspect.PrefixPossible(segment[0], segment[1]) || n >= segmentWrapperBytes) && decodedViewIsWrapper([]byte(segment)) ||
		seen&segHigh != 0 && normalize.ContainsTags(segment) {
		return false
	}
	coded := segmentMayHoldCodes(segment, tally)
	if (escaped || coded && (hasUniformByteGlueRun(segment) || hasTextEncoding(segment))) && !q.escapesInert(segment, 0) {
		return false
	}
	count := segmentTally(tally, segmentTallySymbols)
	carries := q.mayCarry(segment, count == n && seen&segEqual == 0)
	if carries && !carriesNoWrapper(segment) || seen&segPlus != 0 && !q.spacedInert(segment, tally, seen, coded, carries) ||
		q.p.hasSecrets && !q.leadingInert(segment) {
		return false
	}
	if seen&(segMarker|segEqual) != 0 {
		q.levels[0].size = copy(q.levels[0].view[:], segment) // for normalizeHex
	}
	return q.decodesInert(symbols[:count], seen, tally, 0)
}

// provesDecodes reports that nothing the binary codecs make of a text, however
// deeply, could be matched, and that its terminal reassembly finds nothing. The
// text may be longer than a segment as long as its symbols are not. What its own
// escapes and compressed files hold is the caller's.
func (q *segmentScreen) provesDecodes(text string, count int) bool {
	if q == nil || count > segmentMaxBytes {
		return false
	}
	q.walked = 0
	symbols := &q.levels[0].symbols
	tally, seen := uint64(0), uint32(0)
	for i := range len(text) {
		b := text[i]
		seen |= segmentClasses[b]
		symbols[tally&segmentTallyMask] = b
		tally += segmentTallies[b]
	}
	if seen&(segMarker|segEqual) != 0 && seen&segHexLetter == 0 {
		if len(text) > segmentMaxBytes {
			return false
		}
		q.levels[0].size = copy(q.levels[0].view[:], text) // for normalizeHex
	}
	return q.decodesInert(symbols[:segmentTally(tally, segmentTallySymbols)], seen, tally, 0)
}

// escapesInert proves the texts the scanner's own decoders make of the escapes
// in text, which is at depth. Known-value recovery uses the same decoders, and
// known values are also matched where '+' stays as it is.
func (q *segmentScreen) escapesInert(text string, depth int) bool {
	if strings.Contains(text, textURLTokenSeparator) {
		return false
	}
	entities, converged := decodeHTMLEntitiesChecked(text)
	form := IterativeDecode(text)
	if !converged || normalize.QueryUnescapePartial(form) != form {
		return false
	}
	inert := func(decoded string) bool {
		return decoded == text || q.textViewInert(decoded, depth+1)
	}
	for _, d := range textEncodingViews(text) {
		if !inert(d.text) {
			return false
		}
	}
	return inert(entities) && inert(form) && inert(normalize.DecodeJSONUnicodeEscapes(text)) &&
		(!q.p.hasSecrets || inert(iterativePercentDecode(text)))
}

// textViewInert is viewInert for a text the scanner's own code produced.
func (q *segmentScreen) textViewInert(text string, depth int) bool {
	if len(text) > segmentMaxBytes {
		return false
	}
	view := &q.levels[depth].view
	clear(view[copy(view[:], text):][:segmentSlack])
	return q.viewInert(view, len(text), depth, false)
}

// segmentPairInert reports that the pair ending at i starts no escape.
func segmentPairInert[T ~string | ~[]byte](text T, i int) bool {
	b := text[i]
	hexNext := i+1 < len(text) && isHexDigitByte(text[i+1])
	switch text[i-1] {
	case '%':
		return !hexNext
	case '=':
		return b != '\r' && b != '\n' && !hexNext
	case ':':
		return i+1 >= len(text) || text[i+1] != '/'
	case '&':
		return htmlUnchanged(string(text))
	default:
		return false
	}
}

// segmentMayHoldCodes reports whether text, or text with '+' read as a space,
// may be a list of character codes. That takes minDecimalCodeRun numbers with a
// gap between each two: separators, or for glued codes one other byte.
func segmentMayHoldCodes(text string, tally uint64) bool {
	if segmentTally(tally, segmentTallyDigits) < minDecimalCodeRun {
		return false
	}
	recent, single, separators := uint32(0), uint32(0), uint32(0)
	for i := range len(text) {
		class := segmentClasses[text[i]]
		separators += class / segSeparator
		recent = recent<<1 | class/segDigit&1
		single += 0b100000 >> (recent & 7) & 1 // digit, other, digit
	}
	return single >= segmentCodeGaps || separators >= segmentCodeGaps
}

// mayCarry reports whether an encoded run of the segment may open as a wrapper,
// judged by its first two characters. solid means the segment is one run.
func (q *segmentScreen) mayCarry(segment string, solid bool) bool {
	if solid {
		return len(segment) >= inertCarrierRun && q.startsCarrier(segment[0], segment[1])
	}
	start := 0
	for i := range len(segment) + 1 {
		if i < len(segment) && segmentMembers[segment[i]]&(1<<segmentUnpadded) != 0 {
			continue
		}
		if i < len(segment) && segment[i] == '=' {
			return true // padding can extend a run
		}
		if i-start >= inertCarrierRun && q.startsCarrier(segment[start], segment[start+1]) {
			return true
		}
		start = i + 1
	}
	return false
}

func (q *segmentScreen) startsCarrier(first, second byte) bool {
	return q.pairs[first][second/64]>>(second%64)&1 != 0
}

// spacedInert proves the segment read as form data, where '+' is a space: its
// own text, and the encoded runs that now start after a space. decodesInert
// proves its other decodes.
func (q *segmentScreen) spacedInert(segment string, tally uint64, seen uint32, coded, carries bool) bool {
	if seen&segOther != 0 {
		return false // the text to match is another one
	}
	const plusToSpace = '+' - ' ' // the bits that differ: all of a space's are in '+'
	n, buffer := len(segment), &q.text
	copy(buffer[:], segment)
	clear(buffer[n : n+8])
	phrase, account := 0, uint64(0)
	var lastLetters, lastDigits, lastWords uint64
	for base := 0; base < n; base += 64 {
		var digits, letters, spaces uint64
		for at := base; at < min(base+64, n); at += 8 {
			word := binary.LittleEndian.Uint64(buffer[at:])
			// Every byte is ASCII, so none of the sums below carries.
			plus := word ^ '+'*segmentOnes
			space := ^(plus + 0x7f*segmentOnes) & segmentTops
			word ^= space >> 7 * plusToSpace
			binary.LittleEndian.PutUint64(buffer[at:], word)
			digit := ^((word ^ '0'*segmentOnes) + 0x76*segmentOnes) & segmentTops
			folded := (word | 0x20*segmentOnes) ^ 0x60*segmentOnes
			letter := (folded + 0x7f*segmentOnes) &^ (folded + 0x65*segmentOnes) & segmentTops
			shift := at - base
			spaces |= segmentGather(space) << shift
			digits |= segmentGather(digit) << shift
			letters |= segmentGather(letter) << shift
		}
		if valid := n - base; valid < 64 {
			spaces &= 1<<valid - 1 // zeros behind the text are neither
		}
		for ; spaces != 0; spaces &= spaces - 1 {
			start := base + bits.TrailingZeros64(spaces) + 1
			carries = carries || n-start >= inertCarrierRun && q.startsCarrier(buffer[start], buffer[start+1])
		}
		// A word of a phrase is a whole field, so it has a run of three letters
		// to itself: count the ends of such runs.
		before := letters<<1 | lastLetters>>63
		words := letters & before & (letters<<2 | lastLetters>>62)
		phrase += bits.OnesCount64(words &^ (words<<1 | lastWords>>63))
		// An account number starts a word with two letters and two digits. Mark
		// the second digit. Taking '_' for the end of a word marks a few more.
		account |= digits & (digits<<1 | lastDigits>>63) & (letters<<2 | lastLetters>>62) & (letters<<3 | lastLetters>>61) &^
			((letters|digits)<<4 | (lastLetters|lastDigits)>>60)
		lastLetters, lastDigits, lastWords = letters, digits, words
	}
	text, c := buffer[:n], q.p.c
	digits := segmentTally(tally, segmentTallyDigits)
	if fileinspect.PrefixPossible(text[0], text[1]) && decodedViewIsWrapper(text) ||
		coded && hasTextEncoding(string(text)) || carries && !carriesNoWrapper(string(text)) ||
		q.p.spells(text) && !c.plan.cleanPatterns(string(text), &q.lazy) ||
		digits >= carddlp.MinDigits && segmentLongestDigits(text) >= carddlp.MinDigits && !c.cleanCardRuns(string(text)) {
		return false
	}
	if account != 0 && c.plan.checkIBAN && !cleanIBAN(string(text)) || !q.settled(text, digits, segmentTally(tally, segmentTallyHex), seen) {
		return false
	}
	if c.s.seedEnabled && phrase >= inertSeedWords && c.s.textRunsHaveSeed(string(text)) {
		return false
	}
	return !q.p.hasSecrets || c.plan.secretPlan.cleanText(string(text)) && q.leadingInert(string(text)) &&
		(digits < minDecimalCodeRun || c.plan.canaries.codesClean(string(text)))
}

// segmentSpaced is a view as form decoding reads it.
func segmentSpaced(view []byte) string {
	return string(bytes.ReplaceAll(view, []byte{'+'}, []byte{' '}))
}

// leadingInert proves what known-value recovery reads from the segment before
// its first byte outside each codec's alphabet, as leadingRunsInert does. A
// segment that is one whole token is proved by decodesInert.
func (q *segmentScreen) leadingInert(segment string) bool {
	for member := segmentHex; member <= segmentUnpadded; member++ {
		codec := member
		switch member {
		case segmentStd64Spaced, segmentMixedSpaced:
			continue
		case segmentUnpadded: // both base64 alphabets
			codec = segmentStd64
		}
		run := 0
		for run < len(segment) && segmentMembers[segment[run]]>>member&1 != 0 {
			run++
		}
		size := run * reassemblyCodecs[codec].width / 8
		if size < q.p.knownMin || run == len(segment) && (codec != segmentHex || run%2 == 0) {
			continue
		}
		token := &q.levels[0].token
		copy(token[:], segment[:run])
		packSegment(&q.levels[1].view, token[:run], codec)
		if !q.recoveredInert(&q.levels[1].view, size, segmentGroups[codec&7], 1, false) {
			return false
		}
	}
	return true
}

// recoveredInert proves both views that known-value recovery reads of a decode
// of size bytes: all of it, and what a padded decoder leaves, which is whole
// groups. The shorter one needs a proof of its own. A carrier, an escape or the
// digits of a hex token can be complete there and not in the longer view. Without
// a codec symbol in the bytes between them, both have the same decodes.
func (q *segmentScreen) recoveredInert(view *segmentBuffer, size, group, depth int, laned bool) bool {
	if !q.viewInert(view, size, depth, laned) {
		return false
	}
	whole := size - size%group
	if whole == size || whole < q.p.knownMin {
		return true
	}
	return q.viewTextInert(view, whole, depth, laned, segmentHasSymbol(view[whole:size]))
}

func segmentHasSymbol(view []byte) bool {
	for _, b := range view {
		if segmentTallies[b]&1 != 0 {
			return true
		}
	}
	return false
}

// viewInert proves one decoded view of n bytes and everything derived from it.
// laned means that lanesInert has read the token behind the view.
func (q *segmentScreen) viewInert(view *segmentBuffer, n, depth int, laned bool) bool {
	return q.viewTextInert(view, n, depth, laned, true)
}

// viewTextInert proves a view, and its binary decodes only if asked.
func (q *segmentScreen) viewTextInert(view *segmentBuffer, n, depth int, laned, decodes bool) bool {
	if n < 2 {
		return true
	}
	if q.walked++; q.walked > segmentMaxViews || depth >= segmentMaxDepth {
		return false
	}
	if n <= q.p.pairBytes && q.p.pairKnownFree(n) && segmentPairQuiet(binary.BigEndian.Uint64(view[:]), binary.BigEndian.Uint64(view[8:]), n, q.p.run) {
		return true
	}
	if (fileinspect.PrefixPossible(view[0], view[1]) || n >= segmentWrapperBytes) && decodedViewIsWrapper(view[:n]) {
		return false
	}
	level := &q.levels[depth]
	level.size = n
	blocks := segmentMasks(level, view, n)
	masks, symbols := &level.masks, &level.symbols
	tally, seen, escaped := uint64(0), uint32(0), false
	for block := range blocks {
		// Every symbol, and every character that starts an escape, is printable.
		for left := masks[block].printable; left != 0; left &= left - 1 {
			i := (block*64 + bits.TrailingZeros64(left)) & segmentTallyMask
			b := view[i]
			class := segmentClasses[b]
			if class&(segmentClasses[view[(i+1)&segmentTallyMask]]>>segPairFinish)&segPairMask != 0 && i+1 < n && !segmentPairInert(view[:n], i+1) {
				escaped = true
			}
			seen |= class
			symbols[tally&segmentTallyMask] = b
			tally += segmentTallies[b]
		}
	}
	if escaped && !q.escapesInert(string(view[:n]), depth) {
		return false
	}
	short, long, dense := 0, 0, uint64(0)
	for block := range blocks {
		mask, next := &masks[block], &masks[block+1]
		short += bits.OnesCount64(mask.short)
		long += bits.OnesCount64(mask.long)
		// Six printable bytes in a row may be an encoded run.
		pairs, nextPairs := mask.printable&(mask.printable>>1|next.printable<<63), next.printable&(next.printable>>1)
		dense |= pairs & (pairs>>2 | nextPairs<<62) & (pairs>>4 | nextPairs<<60)
	}
	if long != 0 {
		var tagged bool
		if long, tagged = segmentKeepLong(view[:n], masks[:blocks]); tagged {
			return false
		}
	}
	if !q.runsInert(view, n, masks, blocks, long != 0, laned) && !q.matchesNothing(view[:n], seen) {
		return false
	}
	if dense != 0 && segmentHasCarrierRun(view[:n]) &&
		(!carriesNoWrapper(string(view[:n])) || seen&segPlus != 0 && !carriesNoWrapper(segmentSpaced(view[:n]))) {
		return false
	}
	if q.p.hasSecrets && n >= q.p.knownMin && !q.knownFree(view[:n], seen) {
		return false
	}
	digits, letters := segmentTally(tally, segmentTallyDigits), segmentTally(tally, segmentTallyLetters)
	count := segmentTally(tally, segmentTallySymbols)
	roomDigits := segmentShortRuneRoom*short + segmentRuneRoom*long
	roomLetters := inertRuneSeedRoom(2)*short + inertRuneSeedRoom(utf8.UTFMax)*long
	if (digits >= minDecimalCodeRun || digits+roomDigits >= carddlp.MinDigits || letters+roomLetters >= inertSeedWords*inertSeedWordLetters) &&
		!q.countsInert(view[:n], symbols[:count], seen, digits, roomDigits, letters+roomLetters) {
		return false
	}
	return !decodes || q.decodesInert(symbols[:count], seen, tally, depth)
}

// segmentMasks classifies the bytes of a view, with one empty mask behind them,
// and returns the number of blocks.
func segmentMasks(level *segmentLevel, view *segmentBuffer, n int) int {
	blocks := (n + 63) / 64
	masks := &level.masks
	for block := range blocks {
		var printable, high, lead, wide uint64
		base := block * 64
		for at := 0; at < 64 && base+at < n; at += 8 {
			word := binary.LittleEndian.Uint64(view[base+at:])
			second, third := word<<1, word<<2
			top := word & segmentTops
			printable |= segmentGather(^word&(second|third)&segmentTops) << at
			high |= segmentGather(top) << at
			lead |= segmentGather(top&second) << at
			wide |= segmentGather(top&second&third) << at
		}
		valid := ^uint64(0)
		if rest := n - base; rest < 64 {
			valid = 1<<rest - 1
		}
		masks[block] = segmentMask{printable: printable & valid, high: high & valid, lead: lead & valid, wide: wide & valid, across: ^high & valid}
	}
	masks[blocks] = segmentMask{}
	for block := range blocks {
		mask, next := &masks[block], &masks[block+1]
		follow, nextFollow := mask.high&^mask.lead, next.high&^next.lead
		second := follow>>1 | nextFollow<<63
		mask.short = mask.lead &^ mask.wide & second
		mask.long = mask.wide & second & (follow>>2 | nextFollow<<62)
		// The bytes of a complete rune do not end the run by themselves, up to
		// the fourth. Behind a rune of three it is a stray one, and runInert
		// ends the run there.
		mask.across |= mask.short | mask.short<<1 | mask.long | mask.long<<1 | mask.long<<2 | mask.long<<3&follow
		next.across |= mask.short>>63 | mask.long>>63 | mask.long>>62 | mask.long>>61&nextFollow
	}
	masks[blocks].across = 0
	return blocks
}

// segmentKeepLong drops the runes of three bytes or more that end a run like any
// other byte outside ASCII, and returns how many are left. tagged reports a
// possible Unicode tag.
func segmentKeepLong(view []byte, masks []segmentMask) (kept int, tagged bool) {
	for block := range masks {
		mask := &masks[block]
		for left := mask.long; left != 0; left &= left - 1 {
			at := bits.TrailingZeros64(left)
			i := block*64 + at
			if view[i] == 0xf3 && view[i+1] == 0xa0 {
				return kept, true // whole or truncated
			}
			if r, size := utf8.DecodeRune(view[i:]); size == 1 || segmentWideBreaks(r) {
				mask.across &^= 1 << at // its other bytes give nothing
				mask.long &^= 1 << at
			} else {
				kept++
			}
		}
	}
	return kept, false
}

// runsInert checks the printable runs of a view as ForDLP leaves them: control
// bytes go and join their neighbours, a byte outside ASCII ends the run unless
// it belongs to a rune that is removed or gives printable characters. A run of
// printable bytes alone is also one of the first lane, which laned says is done.
func (q *segmentScreen) runsInert(view *segmentBuffer, n int, masks *[segmentMaxBytes/64 + 2]segmentMask, blocks int, long, laned bool) bool {
	last := uint64(0)
	q.normalized = false
	for block := range blocks {
		if q.normalized {
			return true
		}
		mask, next := &masks[block], masks[block+1].across
		across := mask.across
		// Four bytes can give segmentRun characters only with a rune of three. Three
		// bytes give no run that matters (segmentRuneTexts).
		starts := across &^ (across<<1 | last>>63) & (across>>1 | next<<63) & (across>>2 | next<<62) & (across>>3 | next<<61)
		if !long && q.p.run == segmentRun {
			starts &= across>>4 | next<<60
		}
		last = across
		for ; starts != 0; starts &= starts - 1 {
			at := bits.TrailingZeros64(starts)
			// Count what the run may give, to its end or to the end of the block.
			run := across >> at
			length := bits.TrailingZeros64(^run)
			low, high := block*64+at, block*64+at+length
			if plain := segmentPart(at, length); laned && length < 64-at && mask.printable&plain == plain && bytes.IndexByte(view[low:high], 0x7f) < 0 {
				continue
			}
			gives := segmentGives(mask, at, length)
			for next := block + 1; high == next*64 && next < blocks; next++ {
				length = bits.TrailingZeros64(^masks[next].across)
				gives += segmentGives(&masks[next], 0, length)
				high += length
			}
			if gives >= q.p.run && !q.runInert(view, low, high, n) {
				return false
			}
		}
	}
	return true
}

// segmentPart selects length bytes of a block from at on.
func segmentPart(at, length int) uint64 { return ^uint64(0) >> (64 - length) << at }

// segmentGives bounds the printable characters some bytes of a block give.
func segmentGives(mask *segmentMask, at, length int) int {
	part := segmentPart(at, length)
	return bits.OnesCount64(mask.printable&part) + segmentShortRuneRoom*bits.OnesCount64(mask.short&part) + segmentRuneRoom*bits.OnesCount64(mask.long&part)
}

// runInert normalizes the run of view between low and high and proves it. Some
// runes may change their neighbours or give more than one character. Their run
// is only normalized for real when it could be long enough with all of them.
func (q *segmentScreen) runInert(view *segmentBuffer, low, high, n int) bool {
	size, extra, unsure := 0, 0, false
	for i := low; i < high; {
		b := view[i]
		if b < utf8.RuneSelf {
			q.text[size&segmentTallyMask] = b
			size += int(segmentClasses[b] / segPrintable & 1)
			i++
			continue
		}
		if b < 0xc0 {
			i++ // left over from a rune that ends the run
		} else if b >= 0xe0 {
			r, width := utf8.DecodeRune(view[i:n])
			i += width
			if width > 1 && !segmentWideBreaks(r) {
				extra, unsure = extra+segmentWideGives(r), true
				continue
			}
		} else {
			index := int(b&0x1f)<<6 | int(view[i+1]&0x3f)
			i += 2
			switch q.runes[index] {
			case segmentRuneGone:
				continue
			case segmentRuneText:
				size += copy(q.text[size:], inertTwoByteRunes()[index].ascii)
				continue
			case segmentRuneMark:
				unsure = true
				continue
			case segmentRuneFull:
				extra, unsure = extra+segmentShortRuneRoom, true
				continue
			}
		}
		if size+extra >= q.p.run {
			if unsure {
				return q.normalizedInert(view[:n])
			}
			if !q.textInert(q.text[:size]) {
				return false
			}
		}
		size, extra, unsure = 0, 0, false
	}
	if size+extra < q.p.run {
		return true
	}
	if unsure {
		return q.normalizedInert(view[:n])
	}
	return q.textInert(q.text[:size])
}

// matchesNothing runs the exact automata of every pattern on a view, for one
// that spells a literal. Cards are countsInert's.
func (q *segmentScreen) matchesNothing(view []byte, seen uint32) bool {
	normalized := normalize.ForDLP(string(view))
	if !onlyReplaced(normalized) || !q.p.c.plan.matchesNothing(normalized, &q.lazy) {
		return false
	}
	return seen&segPlus == 0 || q.p.c.plan.matchesNothing(strings.ReplaceAll(normalized, "+", " "), &q.lazy)
}

// normalizedInert proves every printable run of a view's actual ForDLP output. That
// is all of runsInert's work, so once is enough for a view.
func (q *segmentScreen) normalizedInert(view []byte) bool {
	if q.normalized {
		return true
	}
	normalized := []byte(normalize.ForDLP(string(view)))
	start := 0
	for i := range len(normalized) + 1 {
		if i < len(normalized) && segmentClasses[normalized[i]]&segPrintable != 0 {
			continue
		}
		if i-start >= q.p.run && !q.textInert(normalized[start:i]) {
			return false
		}
		start = i + 1
	}
	q.normalized = true
	return true
}

// textInert proves that no match lies in one whole printable run, wherever in it a
// view starts or ends, or, for a pattern with a literal, touches it. A pattern
// without one matches printable characters only, so all of a match is in the run.
// Cards are the caller's.
func (q *segmentScreen) textInert(run []byte) bool {
	if q.p.spells(run) {
		return false
	}
	if len(run) < q.p.solo {
		return true
	}
	tally, seen := uint64(0), uint32(0)
	for _, b := range run {
		tally += segmentTallies[b]
		seen |= segmentClasses[b]
	}
	digits, hexDigits := segmentTally(tally, segmentTallyDigits), segmentTally(tally, segmentTallyHex)
	// An account number has no '+', so reading one as a space adds none.
	if q.p.c.plan.checkIBAN && digits >= 2 && segmentHasAccount(run) || !q.settled(run, digits, hexDigits, seen) {
		return false
	}
	return seen&segPlus == 0 || q.settled([]byte(segmentSpaced(run)), digits, hexDigits, seen)
}

// segmentHasAccount reports a country code, two digits and as many letters and
// digits as that country's account numbers have, wherever they stand.
func segmentHasAccount(text []byte) bool {
	word := 0 // letters and digits in a row, from the end
	for i := len(text) - 1; i >= 0; i-- {
		if !isASCIIAlphanumeric(text[i]) {
			word = 0
			continue
		}
		if word++; word < 4 || !isASCIIAlphaByte(text[i]) || !isASCIIAlphaByte(text[i+1]) || segmentClasses[text[i+2]]&segmentClasses[text[i+3]]&segDigit == 0 {
			continue
		}
		country := [2]byte{asciiUpperByte(text[i]), asciiUpperByte(text[i+1])}
		if length, known := ibanCountryLengths[string(country[:])]; known && word >= length {
			return true
		}
	}
	return false
}

// spells reports whether text may hold a pattern's literal. The first three
// characters of one lead to it; from there the automaton stays off its root
// until the literal ends.
func (p *segmentPlan) spells(text []byte) bool {
	var triple uint32
	for i, b := range text {
		triple = triple<<8&0xffffff | uint32(segmentLiteralValues[b]&0x7f)
		if slot := segmentTriple(triple); p.triples[slot/64%segmentTripleWords]>>(slot%64)&1 == 0 || i < 2 {
			continue
		}
		state := uint32(0)
		for _, b := range text[i-2:] {
			if state = p.literals.step(state, segmentLiteralValues[b]&0x7f); state&literalAutomatonOutBit != 0 {
				return true
			}
			if state == 0 {
				break
			}
		}
	}
	return false
}

// settled reports that no pattern without a literal matches any part of printable
// text, apart from cards and account numbers. The counts may be too high.
func (q *segmentScreen) settled(text []byte, digits, hexDigits int, seen uint32) bool {
	have := [segmentSets]int{segmentDigits: digits}
	if seen&segDash != 0 {
		have[segmentDashes] = len(text)
	}
	if seen&segDot != 0 {
		have[segmentDots] = len(text)
	}
	run := -1
	for i := range q.p.needs {
		need := &q.p.needs[i]
		if len(text) < need.length || hexDigits < need.hexRun || have[segmentDigits] < need.count[segmentDigits] ||
			have[segmentDashes] < need.count[segmentDashes] || have[segmentDots] < need.count[segmentDots] {
			continue
		}
		if need.hexRun > 0 {
			if run < 0 {
				run = segmentLongestHex(text)
			}
			if run < need.hexRun {
				continue
			}
		}
		dfas := need.loose.automata()
		if len(dfas) == 0 {
			return false
		}
		for i := range dfas {
			if !dfas[i].rejects(string(text), &q.lazy) {
				return false
			}
		}
	}
	return len(q.p.c.plan.wifPatterns) == 0 || !segmentHasBase58(text, bitcoinWIFMinLen)
}

// segmentLongestHex returns the longest run of hex digits.
func segmentLongestHex(text []byte) int {
	run, longest := 0, 0
	for _, b := range text {
		run = (run + 1) * int(segmentMembers[b]>>segmentHex&1)
		longest = max(longest, run)
	}
	return longest
}

// segmentHasBase58 reports a run of at least length base58 characters. It reads
// each window from its end: one other character rules out every run across it.
func segmentHasBase58(text []byte, length int) bool {
	for start := 0; start+length <= len(text); {
		at := start + length - 1
		for at >= start && receiptBase58Byte[text[at]] {
			at--
		}
		if at < start {
			return true
		}
		start = at + 1
	}
	return false
}

// segmentHasCarrierRun reports a run of encoded text long enough for the
// compression walk.
func segmentHasCarrierRun(view []byte) bool {
	run, longest := 0, uint64(0)
	for _, b := range view {
		run = (run + 1) * int(segmentTallies[b]&1)
		longest = max(longest, uint64(run))
	}
	return longest >= inertCarrierRun
}

// knownFree reports that a view holds no known value and none that recovery
// could read from an encoded run that fails later. Known values are ASCII, so
// only that many ASCII bytes in a row can hold one. Decoders skip line breaks.
func (q *segmentScreen) knownFree(view []byte, seen uint32) bool {
	run, longest, encoded, most := 0, 0, 0, 0
	for _, b := range view {
		run = (run + 1) * int(1-b>>7)
		longest = max(longest, run)
		symbol := int(segmentTallies[b] & 1)
		if b == '\r' || b == '\n' {
			continue
		}
		encoded = (encoded + 1) * symbol
		most = max(most, encoded)
	}
	if most*6/8 >= q.p.knownMin || q.p.c.plan.canaries != nil && canaryFolds(string(view)) {
		return false
	}
	known := q.p.c.plan.secretPlan
	return longest < q.p.knownMin || known.cleanText(string(view)) && (seen&segPlus == 0 || known.cleanText(segmentSpaced(view)))
}

// countsInert rules out what needs many digits or letters: character codes,
// cards and seed phrases. Digits and letters are all codec symbols, and the
// rooms bound what the view's other runes add.
func (q *segmentScreen) countsInert(view, symbols []byte, seen uint32, digits, roomDigits, letters int) bool {
	if digits >= minDecimalCodeRun {
		text := string(view)
		if hasUniformByteGlueRun(text) || hasCharacterCodeRun(text) || seen&segPlus != 0 && hasCharacterCodeRun(segmentSpaced(view)) {
			return false
		}
		if canaries := q.p.c.plan.canaries; !canaries.codesClean(text) || seen&segPlus != 0 && !canaries.codesClean(segmentSpaced(view)) {
			return false
		}
	}
	if digits+roomDigits >= carddlp.MinDigits {
		if segmentLongestDigits(symbols)+roomDigits >= carddlp.MinDigits && !segmentCardFree(view) {
			return false
		}
	}
	// The scan reads each text run of a quoted-printable view on its own too, so
	// that a stray byte cannot hide the first or last word. Do so for any view.
	s := q.p.c.s
	return !s.seedEnabled || letters < inertSeedWords*inertSeedWordLetters ||
		!s.textRunsHaveSeed(string(view)) && (seen&segPlus == 0 || !s.textRunsHaveSeed(segmentSpaced(view)))
}

// segmentLongestDigits returns the most digits without a letter between them. No
// card spans a letter.
func segmentLongestDigits(text []byte) int {
	run, longest := 0, 0
	for _, b := range text {
		class := segmentClasses[b]
		run = (run + int(class/segDigit&1)) * int(1-class/segLetter&1)
		longest = max(longest, run)
	}
	return longest
}

// segmentCardFree counts the digits between letters with those each rune really
// gives, and reports that no card can have enough.
func segmentCardFree(view []byte) bool {
	digits := 0
	for i := 0; i < len(view); {
		b := view[i]
		if b < utf8.RuneSelf {
			class := segmentClasses[b]
			digits = (digits + int(class/segDigit&1)) * int(1-class/segLetter&1)
			i++
		} else {
			r, size := utf8.DecodeRune(view[i:])
			if i += size; size == 2 || size > 2 && !segmentWideBreaks(r) {
				out := normalize.ForDLP(string(r))
				for j := range len(out) {
					digits += int(segmentClasses[out[j]] / segDigit & 1)
				}
			}
		}
		if digits >= carddlp.MinDigits {
			return false
		}
	}
	return true
}

// segmentPairQuiet settles most views of up to pairBytes bytes, given in
// two words, the first byte on top. It reports that the view
//
//   - starts no wrapper;
//   - has no character that starts an escape;
//   - has no rune of three bytes or more, and no run of bytes that could give
//     run printable characters, so that nothing matches it;
//   - has at most segmentDeadSymbols printable bytes, so that no decode of it
//     matters, and too few digits and letters for cards, codes and phrases.
//
// Reading '+' as a space changes none of this: no wrapper has a space among its
// first two bytes.
func segmentPairQuiet(first, second uint64, n, run int) bool {
	if n <= 8 {
		first, second = first&(^uint64(0)<<(64-8*n)), 0
	} else {
		second &= ^uint64(0) << (128 - 8*n)
	}
	if fileinspect.PrefixPossible(byte(first>>56), byte(first>>48&0xff)) {
		return false
	}
	// Each byte speaks through its top bit.
	high1, high2 := first&segmentTops, second&segmentTops
	lead1, lead2 := high1&(first<<1), high2&(second<<1)
	wide1, wide2 := lead1&(first<<2), lead2&(second<<2)
	follow1, follow2 := high1&^(first<<1), high2&^(second<<1)
	next1, next2 := follow1<<8|follow2>>56, follow2<<8
	long := wide1&next1&(next1<<8|next2>>56) | wide2&next2&(next2<<8)
	short1, short2 := lead1&^wide1&next1, lead2&^wide2&next2
	printable := bits.OnesCount64(^first&(first<<1|first<<2)&segmentTops) + bits.OnesCount64(^second&(second<<1|second<<2)&segmentTops)
	if long != 0 || printable > segmentDeadSymbols {
		return false
	}
	if printable+segmentShortRuneRoom*(bits.OnesCount64(short1)+bits.OnesCount64(short2)) >= run {
		across1 := ^high1&segmentTops | short1 | short1>>8
		across2 := ^high2&segmentTops | short2 | short2>>8 | short1<<56
		if segmentRuns(across1, across2, run) != 0 {
			return false
		}
	}
	if (segmentEscapes(first)|segmentEscapes(second))&segmentTops != 0 {
		return false
	}
	// Every refused text of segmentDead has an 'I' or an '8' among its symbols.
	if printable < 4 || (segmentZeros((first|0x20*segmentOnes)^'i'*segmentOnes)|segmentZeros((second|0x20*segmentOnes)^'i'*segmentOnes)|
		segmentZeros(first^'8'*segmentOnes)|segmentZeros(second^'8'*segmentOnes))&segmentTops == 0 {
		return true
	}
	var view [16]byte
	binary.BigEndian.PutUint64(view[:], first)
	binary.BigEndian.PutUint64(view[8:], second)
	kept := 0
	for _, b := range view[:n] {
		view[kept] = b
		kept += int(segmentMembers[b] >> segmentUnpadded & 1)
	}
	return segmentDead(view[:kept])
}

// segmentZeros has the top bit of a byte set if that byte, or one that a zero
// byte below it borrows from, is zero. Other bits mean nothing.
func segmentZeros(word uint64) uint64 { return (word - segmentOnes) &^ word }

func segmentEscapes(word uint64) uint64 {
	return segmentZeros(word^'%'*segmentOnes) | segmentZeros(word^'&'*segmentOnes) | segmentZeros(word^'='*segmentOnes) |
		segmentZeros(word^'\\'*segmentOnes) | segmentZeros(word^':'*segmentOnes)
}

// pairKnownFree reports that n bytes are too few for a known value.
func (p *segmentPlan) pairKnownFree(n int) bool { return !p.hasSecrets || n < p.knownMin }

// pairInert is segmentPairQuiet for the size bytes a short token packs to,
// without storing them. With lanes it proves the token's lanes first: all are
// quiet when none has a long enough run or a folded character (lanesInert, which
// has the reasons).
func (q *segmentScreen) pairInert(token []byte, codec, size int, lanes bool) bool {
	if len(token)*segmentWidths[codec&7] > 8*q.p.pairBytes+7 || !q.p.pairKnownFree(size) {
		return false
	}
	q.walked++
	width, values := uint(segmentWidths[codec&7]), &segmentValues[codec]
	fit := min(int(64/width), len(token))
	var first, second uint64
	for _, b := range token[:fit] {
		first = first<<width | uint64(values[b])
	}
	for _, b := range token[fit:] {
		second = second<<width | uint64(values[b])
	}
	held := width * uint(fit)
	first <<= 64 - held
	second <<= 64 - width*uint(len(token)-fit)
	first, second = first|second>>held, second<<(64-held)
	if lanes {
		starts := laneStarts[codec]
		members, following := segmentRunBytes(first, second)&starts, segmentRunBytes(second, 0)&starts
		if segmentRuns(members, following, q.p.run)|segmentFolds(first, second, 0)|segmentFolds(second, 0, 0) != 0 {
			return false
		}
	}
	return segmentPairQuiet(first, second, size, q.p.run)
}

// segmentWidths has the bits of a codec's symbols, segmentGroups the bytes of a
// group of them.
var (
	segmentWidths = [8]int{4, 6, 6, 5, 5}
	segmentGroups = [8]int{inertHexGroup, inertBase64Group, inertBase64Group, inertBase32Group, inertBase32Group, 1, 1, 1}
)

// segmentDead reports that no decode of so few symbols matters: three bytes at
// most, of which the general proof refuses only "://" and the start of a Unicode
// tag. Five symbols hold at most one that a base64 alphabet leaves out.
func segmentDead(symbols []byte) bool {
	if len(symbols) < 4 {
		return true
	}
	marks := uint16(0)
	for _, b := range symbols {
		marks |= segmentDeadMarks[b]
	}
	for _, refused := range segmentRefused {
		if marks&refused.marks == refused.marks && refused.spelled(symbols) {
			return false
		}
	}
	return true
}

// segmentRefusedText is how one codec spells the first bits of a refused text.
type segmentRefusedText struct {
	symbols string
	base32  bool
	marks   uint16
}

func (r segmentRefusedText) spelled(symbols []byte) bool {
	if r.base32 { // three bytes take all five symbols, in either case
		return len(symbols) > 4 && strings.EqualFold(string(symbols[:4]), r.symbols)
	}
	matched := 0
	for _, b := range symbols {
		if matched < len(r.symbols) && b == r.symbols[matched] {
			matched++
		}
	}
	return matched == len(r.symbols)
}

var segmentRefused, segmentDeadMarks = func() (refused []segmentRefusedText, marks [256]uint16) {
	for _, r := range []segmentRefusedText{
		{symbols: "Oi8v"}, {symbols: "HIXS", base32: true}, {symbols: "78NI", base32: true}, // "://"
		{symbols: "86C"}, {symbols: "6OQI", base32: true}, {symbols: "UEG8", base32: true}, // F3 A0 80 and F3 A0 81
	} {
		for i := range len(r.symbols) {
			upper := asciiUpperByte(r.symbols[i])
			if marks[upper] == 0 {
				marks[upper] = 1 << segmentCountMarks(&marks)
				marks[asciiLowerByte(upper)] = marks[upper]
			}
			r.marks |= marks[upper]
		}
		refused = append(refused, r)
	}
	return refused, marks
}()

func segmentCountMarks(marks *[256]uint16) int {
	all := uint16(0)
	for _, mark := range marks {
		all |= mark
	}
	return bits.OnesCount16(all)
}

// decodesInert proves every codec output of a text, given its codec symbols in
// order with '=' kept as padding, and its reassembly lanes. seen has the class
// bits of all its bytes, tally their counts, and depth is its own; its decodes
// go one deeper.
func (q *segmentScreen) decodesInert(symbols []byte, seen uint32, tally uint64, depth int) bool {
	if len(symbols) <= segmentDeadSymbols {
		return segmentDead(symbols)
	}
	level, hexDigits := &q.levels[depth], segmentTally(tally, segmentTallyHex)
	// normalizeHex refuses any other letter and an odd digit count. A radix
	// prefix changes which digits it keeps, so ask it about those.
	if hexDigits >= 2 && seen&segHexLetter == 0 {
		if seen&(segMarker|segEqual) != 0 {
			decoded, err := hex.DecodeString(normalizeHex(string(level.view[:level.size])))
			if err != nil || !q.textViewInert(string(decoded), depth+1) {
				return false
			}
		} else if hexDigits%2 == 0 {
			view := &q.levels[depth+1].view
			packSegment(view, segmentToken(level, symbols, segmentHex), segmentHex)
			if !q.viewInert(view, hexDigits/2, depth+1, false) {
				return false
			}
		}
	}
	lanes := len(symbols) >= q.p.laneSymbols
	if lanes && hexDigits >= 2*q.p.laneBytes && !q.laneInert(segmentToken(level, symbols, segmentHex), segmentHex, depth) {
		return false
	}
	var after uint8 // members behind the padding
	if seen&segEqual != 0 {
		if lanes {
			for codec := segmentStd64; codec <= segmentHex32; codec++ {
				if !q.laneInert(segmentToken(level, symbols, codec), codec, depth) {
					return false
				}
			}
			lanes = false
		}
		// Decoders stop at interior padding; lanes read on behind it.
		padding := bytes.IndexByte(symbols, '=')
		for _, b := range symbols[padding+1:] {
			after |= segmentMembers[b]
		}
		symbols, seen = symbols[:padding], 0
		for _, b := range symbols {
			seen |= segmentClasses[b]
		}
	}
	// Base64: the standard token, the URL-safe one, and both alphabets mixed,
	// where they differ. Each may be read again without '+'.
	marks := seen & (segPlus | segSlash | segDash)
	// Alphabets that read the same token can still differ in what they skip behind
	// the padding. The token fails only if each of them finds data there.
	standard, safe, mixed := uint8(1<<segmentStd64), uint8(1<<segmentURL64), uint8(1<<segmentUnpadded)
	if marks&segPlus == 0 {
		standard, mixed = standard|1<<segmentStd64Spaced, mixed|1<<segmentMixedSpaced
	} else if marks == segPlus {
		safe |= 1 << segmentStd64Spaced
	}
	fails := func(alphabets uint8) bool { return after&alphabets == alphabets }
	if marks == 0 {
		return q.base64Inert(symbols, fails(standard|safe), lanes, segmentStd64, depth) && q.base32Inert(symbols, seen, segmentTally(tally, segmentTallyHex32), lanes, depth)
	}
	token := symbols
	if marks&segDash != 0 {
		token = segmentToken(level, symbols, segmentStd64)
	}
	if !q.base64Inert(token, fails(standard), lanes, segmentStd64, depth) {
		return false
	}
	token = symbols
	if marks&(segPlus|segSlash) != 0 {
		token = segmentToken(level, symbols, segmentURL64)
	}
	if !q.base64Inert(token, fails(safe), lanes, segmentURL64, depth) {
		return false
	}
	if marks&(segPlus|segSlash) != 0 && marks&segDash != 0 && !q.base64Inert(symbols, fails(mixed), false, segmentStd64, depth) {
		return false
	}
	if marks&segPlus != 0 && marks != segPlus {
		if !q.base64Inert(segmentToken(level, symbols, segmentStd64Spaced), fails(1<<segmentStd64Spaced), lanes, segmentStd64, depth) {
			return false
		}
		if marks == segPlus|segSlash|segDash &&
			!q.base64Inert(segmentToken(level, symbols, segmentMixedSpaced), fails(1<<segmentMixedSpaced), false, segmentStd64, depth) {
			return false
		}
	}
	return q.base32Inert(symbols, seen, segmentTally(tally, segmentTallyHex32), lanes, depth)
}

// segmentToken copies the symbols of one alphabet.
func segmentToken(level *segmentLevel, symbols []byte, member int) []byte {
	kept := 0
	for _, b := range symbols {
		level.token[kept&segmentTallyMask] = b
		kept += int(segmentMembers[b] >> (member & 7) & 1)
	}
	return level.token[:kept]
}

// base64Inert proves one token's decode and, if asked, the lanes of codec.
// interior reports data behind its padding.
func (q *segmentScreen) base64Inert(token []byte, interior, lanes bool, codec, depth int) bool {
	size := len(token) * 6 / 8
	// A final group of one symbol is an error in every mode, and so is data
	// behind padding; recovery can still use the bytes before either.
	ordinary := !interior && len(token)%4 != 1
	recovered := q.p.hasSecrets && size >= q.p.knownMin
	lanes = lanes && size >= q.p.laneBytes
	if len(token) <= segmentDeadSymbols {
		return segmentDead(token)
	}
	if !ordinary && !recovered && !lanes {
		return true
	}
	if ordinary && size <= q.p.pairBytes && q.pairInert(token, codec, size, lanes) {
		return true
	}
	view := &q.levels[depth+1].view
	packSegment(view, token, codec)
	if lanes && !q.lanesInert(view, len(token)*6, laneStarts[codec]) {
		return false
	}
	if recovered {
		return q.recoveredInert(view, size, segmentGroups[codec&7], depth+1, lanes)
	}
	return !ordinary || q.viewInert(view, size, depth+1, lanes)
}

// base32Inert proves the base32 decodes. Unlike base64, the decoder accepts a
// padded group and ignores what follows it. The standard token is also read in
// the extended-hex alphabet, up to its first symbol outside it, which fails the
// ordinary decoder. The extended-hex token is decoded ordinarily only when
// nothing had to be removed from the text; recovery always tries it.
func (q *segmentScreen) base32Inert(symbols []byte, seen uint32, hex32 int, lanes bool, depth int) bool {
	level := &q.levels[depth]
	token := symbols
	if seen&segNotStd32 != 0 {
		token = segmentToken(level, symbols, segmentStd32)
	}
	if !q.token32Inert(token, segmentStd32, false, lanes, depth) {
		return false
	}
	shared := len(token)
	if seen&segNotHex32 != 0 {
		shared = 0
		for shared < len(token) && segmentMembers[token[shared]]>>segmentHex32&1 != 0 {
			shared++
		}
	}
	if (shared == len(token) || q.p.hasSecrets) && !q.token32Inert(token[:shared], segmentHex32, shared < len(token), false, depth) {
		return false
	}
	if (!lanes || hex32*5/8 < q.p.laneBytes) && seen&segNotHex32 != 0 && !q.p.hasSecrets {
		return true
	}
	token = symbols
	if seen&segNotHex32 != 0 {
		token = segmentToken(level, symbols, segmentHex32)
	}
	return q.token32Inert(token, segmentHex32, seen&segNotHex32 != 0, lanes, depth)
}

// token32Inert proves one base32 token's decodes. The raw decoder drops an
// incomplete final group and reports success; recovery keeps its bytes.
func (q *segmentScreen) token32Inert(token []byte, codec int, failed, lanes bool, depth int) bool {
	size := len(token) * 5 / 8
	complete := len(token)/8*5 + [8]int{0, 0, 1, 0, 2, 3, 0, 4}[len(token)%8]
	recovered := q.p.hasSecrets && size >= q.p.knownMin
	lanes = lanes && size >= q.p.laneBytes
	if len(token) <= segmentDeadSymbols {
		return segmentDead(token)
	}
	if failed && !recovered && !lanes {
		return true
	}
	if !failed && !recovered && size <= q.p.pairBytes && q.pairInert(token, codec, complete, lanes) {
		return true
	}
	view := &q.levels[depth+1].view
	packSegment(view, token, codec)
	if lanes && !q.lanesInert(view, len(token)*5, laneStarts[codec]) {
		return false
	}
	if !failed && (!recovered || complete < q.p.knownMin) && !q.viewInert(view, complete, depth+1, lanes) {
		return false // else complete is one of the views recovery reads
	}
	return !recovered || q.recoveredInert(view, size, segmentGroups[codec&7], depth+1, lanes)
}

// packSegment packs symbols, most significant bit first, and clears what lies
// behind them. Bits short of a last byte stay in it, for the lanes.
func packSegment(dst *segmentBuffer, token []byte, codec int) {
	size, i := 0, 0
	values := &segmentValues[codec]
	switch codec {
	case segmentStd64, segmentURL64:
		for ; i+4 <= len(token); i += 4 {
			group := token[i : i+4 : i+4]
			word := uint32(values[group[0]])<<26 | uint32(values[group[1]])<<20 | uint32(values[group[2]])<<14 | uint32(values[group[3]])<<8
			binary.BigEndian.PutUint32(dst[size:], word)
			size += 3
		}
	case segmentStd32, segmentHex32:
		for ; i+8 <= len(token); i += 8 {
			group := token[i : i+8 : i+8]
			word := uint64(values[group[0]])<<59 | uint64(values[group[1]])<<54 | uint64(values[group[2]])<<49 | uint64(values[group[3]])<<44 |
				uint64(values[group[4]])<<39 | uint64(values[group[5]])<<34 | uint64(values[group[6]])<<29 | uint64(values[group[7]])<<24
			binary.BigEndian.PutUint64(dst[size:], word)
			size += 5
		}
	default:
		for ; i+8 <= len(token); i += 8 {
			group := token[i : i+8 : i+8]
			word := uint32(values[group[0]])<<28 | uint32(values[group[1]])<<24 | uint32(values[group[2]])<<20 | uint32(values[group[3]])<<16 |
				uint32(values[group[4]])<<12 | uint32(values[group[5]])<<8 | uint32(values[group[6]])<<4 | uint32(values[group[7]])
			binary.BigEndian.PutUint32(dst[size:], word)
			size += 4
		}
	}
	word, held, width := uint64(0), uint(0), uint(reassemblyCodecs[codec].width&7)
	for ; i < len(token); i++ { // fewer than eight
		word = word<<width | uint64(values[token[i]])
		held += width
	}
	binary.BigEndian.PutUint64(dst[size:], word<<(64-held))
	clear(dst[size+8 : size+segmentSlack])
}

// laneInert proves one codec's lanes of a text given its token, and for hex the
// lanes of the bytes it spells.
func (q *segmentScreen) laneInert(token []byte, codec, depth int) bool {
	total := len(token) * reassemblyCodecs[codec].width
	if total/8 < q.p.laneBytes {
		return true
	}
	view := &q.levels[depth+1].view
	packSegment(view, token, codec)
	if !q.lanesInert(view, total, laneStarts[codec]) {
		return false
	}
	return codec != segmentHex || !q.p.c.s.reassemblyPlan.assembled.nestedHex || q.outerInert(token, view, depth)
}

// outerInert proves the lanes behind an outer hex layer, whose two alignments
// spell one text each (assembledNestedHexAdmitted). An inner lane needs
// laneSymbols symbols, and undoing an HTML or JSON escape adds none.
func (q *segmentScreen) outerInert(token []byte, view *segmentBuffer, depth int) bool {
	for phase := range 2 {
		size := (len(token) - phase) / 2
		if size < q.p.laneSymbols {
			return true
		}
		if phase == 1 {
			packSegment(view, token[1:], segmentHex)
		}
		inner := &q.levels[depth+1]
		tally, before := uint64(0), uint32(0)
		for i, b := range view[:size] {
			class := segmentClasses[b]
			if before&(class>>segPairFinish)&(segPairJSON|segPairEntity) != 0 && !segmentPairInert(view[:size], i) {
				return false
			}
			before = class
			inner.symbols[tally&segmentTallyMask] = b
			tally += segmentTallies[b]
		}
		count := segmentTally(tally, segmentTallySymbols)
		if count < q.p.laneSymbols {
			continue
		}
		if depth+2 > segmentMaxDepth {
			return false
		}
		packed := &q.levels[depth+2].view
		for codec := range reassemblyCodecs {
			token := segmentToken(inner, inner.symbols[:count], codec)
			total := len(token) * reassemblyCodecs[codec].width
			if total/8 < q.p.laneBytes {
				continue
			}
			packSegment(packed, token, codec)
			if !q.lanesInert(packed, total, laneStarts[codec]) {
				return false
			}
		}
	}
	return true
}

// lanesInert proves the lanes that start at the given bit offsets of a packed
// token. Every match has a run of q.p.run bytes, unless one of its characters is
// U+017F or U+212A, which (?i) folds to 's' and 'k'.
//
// Bit i of each word below speaks for the byte that starts at bit i.
func (q *segmentScreen) lanesInert(packed *segmentBuffer, total int, starts uint64) bool {
	word, next := binary.BigEndian.Uint64(packed[0:]), binary.BigEndian.Uint64(packed[8:])
	members := segmentRunBytes(word, next) & starts
	before := uint64(0)
	for at := 0; at < total; at += 64 {
		last := binary.BigEndian.Uint64(packed[at/8+16:])
		following := segmentRunBytes(next, last) & starts
		// Keep the first byte of each run.
		for runs := segmentRuns(members, following, q.p.run) &^ (members>>8 | before<<56); runs != 0; runs &= runs - 1 {
			if !q.laneRunInert(packed, at+bits.LeadingZeros64(runs&-runs), total) {
				return false
			}
		}
		for folds := segmentFolds(word, next, last); folds != 0; folds &= folds - 1 {
			bit := at + bits.LeadingZeros64(folds&-folds)
			if bit > 0 && segmentWindow(packed, bit-1)>>40 == segmentKelvin {
				bit--
			} else if segmentWindow(packed, bit)>>48 != segmentLongS {
				continue
			}
			if starts>>(63-bit%64)&1 != 0 && !q.foldInert(packed, bit, total) {
				return false
			}
		}
		before, members, word, next = members, following, next, last
	}
	return true
}

// segmentRuns marks the bytes that start as many members of a run as run says,
// which is segmentRun or one less, given the members in one word and the next.
func segmentRuns(members, following uint64, run int) uint64 {
	runs := members & (members<<8 | following>>56) & (members<<16 | following>>48) & (members<<24 | following>>40)
	if run == segmentRun {
		runs &= members<<32 | following>>32
	}
	return runs
}

// segmentFolds marks every bit of word that may belong to the start of U+017F
// or U+212A. The first is C5 BF. The second is E2 84 AA, which has C5 one bit
// in. next and last are the words behind.
func segmentFolds(word, next, last uint64) uint64 {
	second, nextSecond := word<<1|next>>63, next<<1|last>>63
	falling, rising := ^(word | second), ^word&second // bits 00 and 01
	nextFalling, nextRising := ^(next | nextSecond), ^next&nextSecond
	return word & second & (falling<<2 | nextFalling>>62) & (rising<<4 | nextRising>>60) & (rising<<6 | nextRising>>58)
}

// segmentLongS and segmentKelvin are U+017F and U+212A in UTF-8.
const (
	segmentLongS  = 0xc5bf
	segmentKelvin = 0xe284aa
)

// foldInert proves that no match includes the folded character at bit: with it
// read as the letter it folds to, the printable run around it is too short, or
// has no literal and is too short for a pattern without one.
func (q *segmentScreen) foldInert(packed *segmentBuffer, bit, total int) bool {
	read := func(bit int) (letter byte, width int) {
		window := segmentWindow(packed, bit)
		if b := byte(window >> 56); segmentRunByte[b] {
			return b, 8
		}
		if window>>48 == segmentLongS {
			return 's', 16
		}
		if window>>40 == segmentKelvin {
			return 'k', 24
		}
		return 0, 0
	}
	first := bit
	for size := 0; ; size++ { // back to the start of the run
		if size == q.p.solo {
			return false
		}
		before := -1
		for _, width := range [...]int{8, 16, 24} {
			if at := first - width; at >= 0 {
				if _, got := read(at); got == width {
					before = at
					break
				}
			}
		}
		if before < 0 {
			break
		}
		first = before
	}
	size := 0
	for at := first; at+8 <= total; size++ {
		letter, width := read(at)
		if width == 0 {
			break
		}
		if size == q.p.solo {
			return false
		}
		q.text[size] = letter
		at += width
	}
	return size < q.p.run || !q.p.spells(q.text[:size])
}

// segmentRunBytes marks the bytes 0x20 to 0x7f, whose first bit is clear and whose
// second or third is set, and 0x08 to 0x0f, whose fifth is the first one set.
// These include every segmentRunByte, and segmentRunSplits says which others.
func segmentRunBytes(word, next uint64) uint64 {
	return ^word & (word<<1 | next>>63 | word<<2 | next>>62 | ^(word<<3|next>>61)&(word<<4|next>>60))
}

// segmentWindow returns the bits from bit on, at least 57 of them.
func segmentWindow(packed *segmentBuffer, bit int) uint64 {
	return binary.BigEndian.Uint64(packed[bit/8:]) << (bit % 8)
}

// segmentRunSplits reports a byte that segmentRunBytes marks though it ends a run.
func segmentRunSplits(b byte) bool {
	return !segmentRunByte[b] && (b >= 0x20 && b <= 0x7f || b >= 0x08 && b <= 0x0f)
}

// laneRunInert reads the run whose first byte starts at bit, and those behind it
// that the masks do not tell from it.
func (q *segmentScreen) laneRunInert(packed *segmentBuffer, bit, total int) bool {
	for size, more := 0, true; more; bit += 8 {
		b := byte(0)
		if bit+8 <= total {
			b = byte(segmentWindow(packed, bit) >> 56)
		}
		if segmentRunByte[b] {
			q.text[size&segmentTallyMask] = b
			size++
			continue
		}
		text := q.text[:size]
		if size >= q.p.run && (!q.textInert(text) || size >= q.p.cardRun && q.p.hasCardRun(text)) {
			return false
		}
		size, more = 0, segmentRunSplits(b)
	}
	return true
}

// hasCardRun reports the characters that admit a lane to the card search.
func (p *segmentPlan) hasCardRun(text []byte) bool {
	run := 0
	for _, b := range text {
		if run++; !p.cardByte[b] {
			run = 0
		}
		if run >= p.cardRun {
			return true
		}
	}
	return false
}

// segmentShared recognizes the segments of a whitespace-joined text that are
// segments of the text it was joined from. It moves through both at once.
type segmentShared struct {
	source         string
	at, sourceFrom int // an offset in the joined text and the matching one in source
}

// has reports that piece, which starts at start in the joined text, stands
// between two delimiters in source. That is compared, not assumed: whitespace
// outside ASCII or a repaired byte only makes has miss segments. So does asking
// about an offset behind an earlier one.
func (r *segmentShared) has(piece string, start int) bool {
	if start < r.at || r.source == "" {
		return false
	}
	from, left := r.sourceFrom, start-r.at
	for ; from < len(r.source); from++ {
		if b := r.source[from]; b == ' ' || b >= '\t' && b <= '\r' {
			continue
		}
		if left == 0 {
			break
		}
		left--
	}
	r.at, r.sourceFrom = start, from
	end := from + len(piece)
	return end <= len(r.source) && len(piece) != len(r.source) && r.source[from:end] == piece &&
		(from == 0 || encodingDelimiters[r.source[from-1]]) && (end == len(r.source) || encodingDelimiters[r.source[end]])
}
