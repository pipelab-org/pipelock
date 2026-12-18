// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0
package scanner

import (
	"bytes"
	"fmt"
	"math"
	"math/bits"
	"regexp"
	"regexp/syntax"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
)

// Each byte lane counts consecutive compatible raw symbols for one phase.
// RFC 4648 packs most-significant bits first. For a symbol segment overlapping
// a byte, compatibility requires that some member supplies exactly those bits.
// Separate byte segments may choose different members, a conservative superset.
// The high bit marks the regex-derived minimum run.
type assembledShape struct {
	id           int
	minimum      int
	window       int
	minDigits    uint8
	minDigitRun  int
	local        *regexp.Regexp
	validate     *compiledPattern
	validateRule bool
	// glued admits a window whose only candidate has one glued rune before
	// it. The bounded local grammar rejects that candidate; searchLane
	// accepts it, so the screen must not refuse its lane.
	glued    *compiledPattern
	segments [8][9][4]uint64
	members  [256]bool
	masks    [5][8][64]uint64
	bias     [5]uint64
}

const (
	shapeOnes uint64 = 0x0101010101010101
	shapeHigh uint64 = 0x8080808080808080
)

func newAssembledShape(id int, expr string) (*assembledShape, error) {
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil, err
	}
	s := &assembledShape{id: id, minimum: shapeMinLen(tree)}
	// A finite grammar bounds the bytes of any match, including folded runes.
	if n := reassemblyMaxBytes(tree); n > 0 && n <= maxReassembledTokenLen {
		s.window = n
		s.minDigits = regexpTreeMinASCIIDigits(tree)
		s.minDigitRun = regexpTreeMinDigitRun(tree)
		s.local = mustCompileScannerRegexp(tree.String())
	}
	// Derive the tightest sound contiguous sub-expression screen. Every match
	// of tree contains a contiguous match of any top-level concat slice, so
	// screening on a strictly tighter mandatory sub-slice preserves 100% of
	// genuine matches while keeping s.window and s.local bound to the full tree.
	s.minimum, s.members = selectAssembledScreenSubtree(tree, s.minimum)
	fillShapeSegments(&s.segments, &s.members)
	for codec, c := range reassemblyCodecs {
		// Any interval of minimum*8 bits contains at least this many complete
		// symbols. Reserve one additional symbol so a cue's final pair can
		// lie entirely inside the match; partial edge symbols stay optional.
		threshold := s.minimum*8/c.width - 2
		if threshold < 1 {
			return nil, fmt.Errorf("regex has no positive correlated run bound for %s", c.name)
		}
		threshold = min(128, threshold)
		for phase := range c.quantum {
			s.bias[codec] |= uint64(128-threshold) << uint(phase*8)
		}
		for position := range c.quantum {
			for value := 0; value < 1<<c.width; value++ {
				for phase := range c.quantum {
					offset := ((position-phase)*c.width%8 + 8) % 8
					if s.compatible(offset, c.width, value) {
						s.masks[codec][position][value] |= uint64(255) << uint(phase*8)
					}
				}
			}
		}
	}
	return s, nil
}

func shapePhase(hit uint64) int { return bits.TrailingZeros64(hit) / 8 }

func shapeMembersFromTree(tree *syntax.Regexp) [256]bool {
	var members [256]bool
	gate := analyzeRegexShape(tree)
	if gate == nil {
		for i := range members {
			members[i] = true
		}
		return members
	}
	for b := 0; b < 128; b++ {
		if gate.class.has(byte(b)) {
			members[b] = true
		}
	}
	// A matched non-ASCII rune contributes its exact UTF-8 bytes. Taking
	// their union is conservative: incompatible byte combinations may
	// admit work, but every genuine rune still satisfies the run screen.
	for _, r := range gate.nonASCII {
		for _, b := range []byte(string(r)) {
			members[b] = true
		}
	}
	return members
}

func fillShapeSegments(segments *[8][9][4]uint64, members *[256]bool) {
	for offset := range 8 {
		for n := 1; n <= 8-offset; n++ {
			for value, member := range members {
				if member {
					segment := (value >> uint(8-offset-n)) & ((1 << uint(n)) - 1)
					segments[offset][n][segment/64] |= uint64(1) << uint(segment%64)
				}
			}
		}
	}
}

func shapeSegmentsCompatible(segments *[8][9][4]uint64, offset, width, value int) bool {
	consumed := 0
	for consumed < width {
		n := min(width-consumed, 8-offset)
		segment := (value >> uint(width-consumed-n)) & ((1 << uint(n)) - 1)
		if segments[offset][n][segment/64]&(uint64(1)<<uint(segment%64)) == 0 {
			return false
		}
		consumed += n
		offset = 0
	}
	return true
}

// shapeScreenScore estimates the per-symbol false-cue rate in base64 (the
// widest 6-bit RFC 4648 alphabet) so sub-expression screening chooses the
// contiguous mandatory sub-slice that minimizes false step hits.
func shapeScreenScore(members *[256]bool, minLen int) float64 {
	threshold := minLen*8/6 - 2
	if threshold < 1 {
		return math.Inf(1)
	}
	threshold = min(128, threshold)
	var segments [8][9][4]uint64
	fillShapeSegments(&segments, members)
	compat := 0
	for pos := range 4 {
		offset := (pos * 6) % 8
		for value := range 64 {
			if shapeSegmentsCompatible(&segments, offset, 6, value) {
				compat++
			}
		}
	}
	symFrac := float64(compat) / 256.0
	return math.Pow(symFrac, float64(threshold))
}

func selectAssembledScreenSubtree(tree *syntax.Regexp, fullMin int) (int, [256]bool) {
	bestMin := fullMin
	bestMembers := shapeMembersFromTree(tree)
	bestScore := shapeScreenScore(&bestMembers, bestMin)

	core := tree
	for core.Op == syntax.OpCapture && len(core.Sub) == 1 {
		core = core.Sub[0]
	}
	if core.Op != syntax.OpConcat || len(core.Sub) <= 1 {
		return bestMin, bestMembers
	}
	for a := range len(core.Sub) {
		for b := a + 1; b <= len(core.Sub); b++ {
			if a == 0 && b == len(core.Sub) {
				continue
			}
			var sub *syntax.Regexp
			if b == a+1 {
				sub = core.Sub[a]
			} else {
				sub = &syntax.Regexp{Op: syntax.OpConcat, Flags: core.Flags, Sub: core.Sub[a:b]}
			}
			subMin := shapeMinLen(sub)
			if subMin*8/6-2 < 1 {
				continue
			}
			subMembers := shapeMembersFromTree(sub)
			score := shapeScreenScore(&subMembers, subMin)
			if score < bestScore*0.5 {
				bestMin = subMin
				bestMembers = subMembers
				bestScore = score
			}
		}
	}
	return bestMin, bestMembers
}

// Shapes live with their immutable owning plan, including across reloads.
func getAssembledShape(id int, expr string) (*assembledShape, error) {
	return newAssembledShape(id, expr)
}

// Preserve correlation only at a run cue. The extra complete-symbol margin
// ensures a true interval has a cue whose last two symbols lie inside it.
func (s *assembledShape) pair(codec, phase, symbols int, previous, current int16) bool {
	c := &reassemblyCodecs[codec]
	offset := ((symbols-2-phase)*c.width%8 + 8) % 8
	return s.compatible(offset, 2*c.width, int(previous)<<uint(c.width)|int(current))
}

func (s *assembledShape) compatible(offset, width, value int) bool {
	consumed := 0
	for consumed < width {
		n := min(width-consumed, 8-offset)
		segment := (value >> uint(width-consumed-n)) & ((1 << uint(n)) - 1)
		if s.segments[offset][n][segment/64]&(uint64(1)<<uint(segment%64)) == 0 {
			return false
		}
		consumed += n
		offset = 0
	}
	return true
}

// maxAssembledPredecodeBytes bounds the raw view length for lazy per-(codec, phase)
// lane pre-decoding during shape screening. Receipt fragments and short segments
// fall well inside this bound; longer inputs retain the streaming origin cursor.
const maxAssembledPredecodeBytes = 65535 // lane digit counts are uint16; a lane is never longer than its text

// disableAssembledPredecodeForTest forces the legacy streaming path for differential tests.
var disableAssembledPredecodeForTest bool

// phaseTape packs accepted symbols once per codec. Every phase is a bit
// offset in this same sequence, including phases starting mid-byte. Only
// complete class runs need a contiguous grammar window.
type phaseTape struct {
	data, window []byte
	bits         int
}

func (t *phaseTape) pack(text string, codec int) {
	c := &reassemblyCodecs[codec]
	size := len(text)*c.width/8 + 1
	if cap(t.data) < size {
		t.data = make([]byte, 0, size)
	}
	data := t.data[:0]
	var acc uint16
	n := 0
	for i := range len(text) {
		v := c.values[text[i]]
		if v < 0 {
			continue
		}
		acc = acc<<c.width | uint16(v&63)
		n += c.width
		if n >= 8 {
			n -= 8
			data = append(data, byte((acc>>n)&255))
		}
	}
	t.bits = len(data)*8 + n
	// One trailing byte holds leftover bits or a zero for aligned reads.
	t.data = append(data, byte((acc<<(8-n))&255))
}

func (t *phaseTape) at(bit int) byte {
	i := bit / 8
	pair := uint16(t.data[i])<<8 | uint16(t.data[i+1])
	return byte((pair >> (8 - (bit & 7))) & 255)
}

func (s *assembledShape) runPredecoded(t *phaseTape, position assembledPosition, cache *assembledGrammarCache) bool {
	width := reassemblyCodecs[position.codec].width
	offset := position.phase * width
	length := (t.bits - offset) / 8
	count := (position.symbols - position.phase) * width / 8
	if count <= 0 || count > length {
		return false
	}
	required := min(s.minimum, maxReassembledTokenLen)
	consecutive := 0
	for p := count - 1; p >= max(0, count-required); p-- {
		if !s.members[t.at(offset+p*8)] {
			break
		}
		consecutive++
	}
	if consecutive == 0 {
		return false
	}
	for p := count; consecutive < required; p++ {
		if p >= length || !s.members[t.at(offset+p*8)] {
			return false
		}
		consecutive++
	}
	if s.local == nil {
		return true
	}
	window := s.window + utf8.UTFMax
	lo := max(0, count-window)
	hi := min(length, lo+2*window)
	if cap(t.window) < hi-lo {
		t.window = make([]byte, hi-lo)
	}
	data := t.window[:hi-lo]
	for i := range data {
		data[i] = t.at(offset + (lo+i)*8)
	}
	// The old whole-lane digit floor is implied by this narrower floor.
	if s.validate == nil && s.glued == nil {
		if !hasMinimumASCIIDigits(data, s.minDigits) || !hasASCIIDigitRun(data, s.minDigitRun) {
			return false
		}
		if cache.receipt == nil {
			return s.local.Match(data)
		}
	}
	return cache.receipt.receiptGrammarMatch(s, data)
}

// The symbol screen is a conservative bit projection. Confirm a complete
// class run around its last complete phase byte before admitting a lane. A
// genuine match contains a minimum-length class run and supplies an interior
// paired cue. Both sides of that byte matter when a compatible prefix has
// already advanced the raw counter. The existing normalizer unit bounds local
// work; longer grammars retain a weaker necessary condition, never a refusal.
func (s *assembledShape) run(text string, codec, phase, symbols, end int, cache *assembledGrammarCache) bool {
	position := assembledPosition{codec, phase, symbols, end}
	return s.classRun(text, position, cache) && s.grammarNear(text, position, cache)
}

type assembledGrammarEntry struct {
	previous []byte
	scratch  []byte
	valid    bool
	result   bool
	raw      string
	rawSkip  uint8
	rawFull  bool
}

type assembledGrammarKey struct {
	shape    *assembledShape
	codec    int
	phase    int
	position int
}

type assembledGrammarCache struct {
	entries map[assembledGrammarKey]*assembledGrammarEntry
	origins map[assembledOriginKey]assembledOriginEntry
	receipt *sharedDecodes
}

// A cue that confirms a genuine match lies inside it, so its last complete
// byte belongs to the match and every match byte lies within window bytes of
// it. Complete neighboring runes preserve the assertion context of every
// genuine match around that cue. Existence decides admission.
func (s *assembledShape) grammarNear(text string, position assembledPosition, cache *assembledGrammarCache) bool {
	if s.local == nil {
		return true
	}
	// utf8.UTFMax supplies complete neighboring runes for empty-width
	// assertions. Every match byte lies within window of the interior cue;
	// anchored genuine matches also include their actual lane edge.
	window := s.window + utf8.UTFMax
	ref := cachedAssembledOrigin(text, position, window, cache)
	if cache.entries == nil {
		cache.entries = make(map[assembledGrammarKey]*assembledGrammarEntry)
	}
	key := assembledGrammarKey{s, position.codec, position.phase, position.symbols % reassemblyCodecs[position.codec].quantum}
	entry := cache.entries[key]
	if entry == nil {
		entry = &assembledGrammarEntry{}
		cache.entries[key] = entry
	}
	// Identical raw input and bit alignment reproduce the same decoded window.
	// A short window is reusable only at EOF; otherwise later bytes could extend it.
	rawEnd := ref.raw + len(entry.raw)
	if entry.valid && ref.skip == entry.rawSkip && rawEnd <= len(text) &&
		(entry.rawFull || rawEnd == len(text)) && text[ref.raw:rawEnd] == entry.raw {
		return entry.result
	}
	data := entry.scratch[:0]
	if cap(data) < 2*window {
		data = make([]byte, 0, 2*window)
	}
	end := ref.raw
	assembledReplay(text, position.codec, ref.raw, len(text), ref.skip, func(b byte, rawEnd int) bool {
		data = append(data, b)
		end = rawEnd
		return len(data) < 2*window
	})
	full := len(data) == 2*window
	if !full {
		end = len(text)
	}
	entry.raw, entry.rawSkip, entry.rawFull = text[ref.raw:end], ref.skip, full
	if entry.valid && bytes.Equal(entry.previous, data) {
		entry.scratch = data
		return entry.result
	}
	result := cache.receipt.receiptGrammarMatch(s, data)
	entry.previous, entry.scratch = data, entry.previous[:0]
	entry.valid, entry.result = true, result
	return result
}

func (s *assembledShape) matchGrammar(data []byte) bool {
	var result bool
	switch {
	case s.validate != nil && s.validate.cardPrefixRetry:
		// An accepted ordinary or glued card span passes the same checksum.
		// Keep the bounded grammar screen, and also admit underscore-flanked
		// canonical candidates that RE2's \b treats as mid-word.
		windowText := string(data)
		result = jsonnumber.HasShippedCardCandidate(windowText, s.validate.validate) &&
			(s.local.Match(data) || (s.glued != nil && s.gluedNear(windowText)) ||
				carddlp.Visit(windowText, false, func(c carddlp.Candidate) bool { return s.validate.validate(windowText[c.Start:c.End]) }))
	case s.validate != nil:
		windowText := string(data)
		_, _, result = s.validate.firstAcceptedSpan(windowText, nil)
		if !result && s.glued != nil {
			result = s.gluedNear(windowText)
		}
	default:
		// The digit floor is for this exact grammar and decoded window.
		// The separate glued grammar has its own matching requirements.
		// Every match holds minDigitRun consecutive ASCII digits, so a window
		// without that run cannot match the local grammar.
		result = hasMinimumASCIIDigits(data, s.minDigits) && hasASCIIDigitRun(data, s.minDigitRun) && s.local.Match(data)
		if !result && s.glued != nil {
			result = s.gluedNear(string(data))
		}
	}
	return result
}

func (s *assembledShape) gluedNear(view string) bool {
	if s.glued == nil {
		return false
	}
	for _, loc := range s.glued.providerCandidateSpans(view) {
		if _, _, ok := s.glued.gluedCandidateSpan(view, loc); ok {
			return true
		}
	}
	return false
}

func (s *assembledShape) classRun(text string, position assembledPosition, cache *assembledGrammarCache) bool {
	codec := position.codec
	required := min(s.minimum, maxReassembledTokenLen)
	ref := cachedAssembledOrigin(text, position, required, cache)
	consecutive := 0
	assembledReplay(text, codec, ref.raw, position.end, ref.skip, func(b byte, _ int) bool {
		if s.members[b] {
			consecutive++
		} else {
			consecutive = 0
		}
		return true
	})
	if consecutive == 0 {
		return false
	}
	if consecutive >= required {
		return true
	}
	// Start at the next complete phase byte, preserving pending symbol bits.
	ref = cachedAssembledOrigin(text, position, 0, cache)
	cursor := assembledForwardCursor{text: text, codec: codec, raw: ref.raw, skip: int(ref.skip)}
	for consecutive < required {
		b, ok := cursor.nextByte()
		if !ok || !s.members[b] {
			return false
		}
		consecutive++
	}
	return true
}
