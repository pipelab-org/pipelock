// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"math/bits"
	"slices"
	"unicode/utf8"
)

// laneScreen decides quickly that terminal reassembly admits no lane of a
// short text.
//
// A lane reads the text's codec symbols as bytes from one starting symbol, so a
// codec's lanes are its packed symbols read at every bit offset its width
// reaches. assembledLayer admits a lane when it spells a raw literal cue or
// when a shape's member bytes run long enough. In printable ASCII either needs
// a printable run: of the shortest cue's length, or of the shortest shape's.
// The screen finds printable runs at all offsets with word operations and looks
// for cues in the few that are long enough. It declines on the only other bytes a cue or
// shape accepts, the case folds of 's' and 'k' outside ASCII.
type laneScreen struct {
	cues     *literalAutomaton[int] // nil for the card class, which has only shapes
	shortest int                    // printable bytes in the shortest cue
	run      int                    // printable bytes that may hold a shape or an eligible short cue
}

const (
	laneScreenMaxBytes = inertViewMaxBytes
	// laneWords holds the symbols of a text of that size, six bits each, and
	// one word of zeros to shift in.
	laneWords = laneScreenMaxBytes*6/64 + 2
)

// laneFoldedBytes are the UTF-8 bytes of U+017F and U+212A.
var laneFoldedBytes = [...]byte{0xc5, 0xbf, 0xe2, 0x84, 0xaa}

// newLaneScreen returns nil when the plan holds a cue or shape that the
// printable-run argument does not cover.
func newLaneScreen(a *assembledPlan) *laneScreen {
	cues := newLiteralAutomaton[int](128)
	l := &laneScreen{cues: &cues, shortest: 8, run: maxReassembledTokenLen}
	for _, cue := range a.cues {
		// The printable start of a cue that holds whitespace is still
		// necessary for it.
		for i := range len(cue) {
			if cue[i] < 0x20 || cue[i] > 0x7e {
				cue = cue[:i]
				break
			}
		}
		if len(cue) < 2 {
			return nil
		}
		l.cues.add(cue, &receiptLowerASCIIValues, 1)
		l.shortest = min(l.shortest, len(cue))
	}
	if len(a.cues) == 0 {
		return nil
	}
	l.cues.build()
	for _, shape := range a.shapes {
		for b, member := range shape.members {
			if member && (b < 0x20 || b > 0x7e) && !slices.Contains(laneFoldedBytes[:], byte(b&0xff)) {
				return nil
			}
		}
		l.run = min(l.run, shape.minimum)
	}
	// Discord and Twilio cues are too short to admit alone; the runs of 23 and
	// 32 bytes they also need bound them.
	l.run = min(l.run, 23)
	if l.run <= l.shortest {
		return nil
	}
	return l
}

// newCardLaneScreen screens for the card class alone, or returns nil when the
// plan gives that class anything but digit shapes.
func newCardLaneScreen(p *reassemblyPlan, a *assembledPlan) *laneScreen {
	l := &laneScreen{run: maxReassembledTokenLen}
	for codec := range a.raw {
		if a.hasRaw[textDLPCardPatterns][0][codec] {
			return nil
		}
	}
	for _, shape := range a.shapes {
		if !p.patterns[shape.id].genericCard {
			continue
		}
		for b, member := range shape.members {
			if member && (b < 0x20 || b > 0x7e) {
				return nil
			}
		}
		l.run = min(l.run, shape.minimum)
	}
	if l.run > 32 {
		return nil // no card shape
	}
	l.shortest = l.run
	return l
}

// quiet reports that no codec lane of text is admitted. The outer hex layer has
// its own check, assembledOuterAdmits.
func (l *laneScreen) quiet(text string) bool { return laneQuiet(l, text) }

func laneQuiet[T ~string | ~[]byte](l *laneScreen, text T) bool {
	if l == nil || len(text) > laneScreenMaxBytes {
		return false
	}
	for codec := range reassemblyCodecs {
		if !laneQuietCodec(l, codec, text) {
			return false
		}
	}
	return true
}

// laneBits is a codec's symbols as one bit string, first bit in the top bit of
// the first word.
type laneBits [laneWords]uint64

// at returns the 64 bits that start k bits after word w does, with k below 64.
func (b *laneBits) at(w int, k uint) uint64 { return b[w]<<k | b[w+1]>>(64-k) }

func (b *laneBits) byteAt(bit int) byte { return byte(b.at(bit>>6, uint(bit&63)) >> 56) }

// laneStarts marks the bit positions a codec's lanes read bytes from: every
// position for five-bit symbols, every second for six and every fourth for four.
var laneStarts = [len(reassemblyCodecs)]uint64{0x8888888888888888, 0xaaaaaaaaaaaaaaaa, 0xaaaaaaaaaaaaaaaa, ^uint64(0), ^uint64(0)}

func laneQuietCodec[T ~string | ~[]byte](l *laneScreen, codec int, text T) bool {
	c := &reassemblyCodecs[codec]
	width := uint(c.width)
	var stream laneBits
	var acc uint64
	size, held := 0, uint(0)
	for i := range len(text) {
		value := c.values[text[i]]
		if value < 0 {
			continue
		}
		held += width
		if held < 64 {
			acc = acc<<width | uint64(value)
			continue
		}
		held -= 64
		stream[size] = acc<<(width-held) | uint64(value)>>held
		size++
		acc = uint64(value)
	}
	total := size*64 + int(held)
	if held > 0 {
		stream[size] = acc << (64 - held)
		size++
	}
	return l.quietBits(&stream, size, total, laneStarts[codec])
}

// quietBits screens the bytes at every bit position in starts at once: bit i of
// each word below speaks for the byte that starts at bit i. A byte is 0x20 to
// 0x7f when its first bit is clear and its second or third is set.
func (l *laneScreen) quietBits(stream *laneBits, size, total int, starts uint64) bool {
	var printable laneBits
	for w := range size {
		printable[w] = ^stream[w] & (stream.at(w, 1) | stream.at(w, 2)) & starts
	}
	before := uint64(0) // the printable word before this one
	for w := range size {
		runs := printable[w]
		for k := 1; k < l.shortest && runs != 0; k++ {
			at := w + k>>3
			if at+1 >= laneWords {
				runs = 0
				break
			}
			runs &= printable.at(at, uint(k&7)*8)
		}
		// Keep the first byte of each run.
		runs &^= printable[w]>>8 | before<<56
		before = printable[w]
		for ; runs != 0; runs &= runs - 1 {
			if !l.quietRun(stream, w<<6+bits.LeadingZeros64(runs&-runs), total) {
				return false
			}
		}
		if l.cues == nil {
			continue
		}
		b0, b1, b2, b3 := stream[w], stream.at(w, 1), stream.at(w, 2), stream.at(w, 3)
		b4, b5, b6, b7 := stream.at(w, 4), stream.at(w, 5), stream.at(w, 6), stream.at(w, 7)
		folds := b0 & b1 &^ (b3 | b4) & starts
		for folds &= ^b2&b5&^b6&b7 | b2&^b5&b6&^b7; folds != 0; folds &= folds - 1 { // 0xc5 or 0xe2
			bit := w<<6 + bits.LeadingZeros64(folds&-folds)
			if bit+16 > total {
				continue
			}
			if next := stream.byteAt(bit + 8); next == 0xbf || next == 0x84 {
				return false
			}
		}
	}
	return true
}

// quietRun reads the printable run whose first byte starts at bit.
func (l *laneScreen) quietRun(stream *laneBits, bit, total int) bool {
	if l.cues == nil {
		return bit+8*l.run > total // the run itself is long enough
	}
	state := uint32(0)
	for n := 1; bit+8 <= total; bit, n = bit+8, n+1 {
		b := stream.byteAt(bit)
		if b < 0x20 || b >= utf8.RuneSelf {
			return true
		}
		if n >= l.run {
			return false
		}
		if state = l.cues.step(state, receiptLowerASCIIValues[b]); state&literalAutomatonOutBit != 0 {
			return false
		}
	}
	return true
}

// terminalQuiet proves that terminal reassembly of a short text finds nothing:
// no lane is admitted, and neither is any lane of the bytes its hex digits
// spell, which assembledNestedHexAdmitted inspects after undoing HTML and JSON
// escapes in them. Unlike admitsAssembledView it does not say that the text
// charges no work, only that a few hundred bytes would be charged.
func (p *reassemblyPlan) terminalQuiet(text string, patterns textDLPPatternSet) bool {
	screen := p.assembled.laneScreenFor(patterns)
	if !screen.quiet(text) {
		return false
	}
	if !p.assembled.nestedHex || !assembledOuterAdmits(p, text) {
		return true
	}
	var nibbles [laneScreenMaxBytes]byte
	n := 0
	for i := range len(text) {
		if value := reassemblyCodecs[0].values[text[i]]; value >= 0 {
			nibbles[n] = byte(value & 0xf)
			n++
		}
	}
	for phase := range 2 {
		var outer [laneScreenMaxBytes / 2]byte
		size := 0
		for i := phase; i+1 < n; i += 2 {
			outer[size] = nibbles[i]<<4 | nibbles[i+1]
			size++
		}
		view := outer[:size]
		if bytes.IndexByte(view, '&') >= 0 && !htmlUnchanged(string(view)) || bytes.Contains(view, []byte(`\u`)) || !laneQuiet(screen, view) {
			return false
		}
	}
	return true
}
