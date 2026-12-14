// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0
package scanner

import (
	"bytes"
	"fmt"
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
	// Join the existing regex-derived shape analysis. A rune-length lower
	// bound is also a byte-length lower bound, including folded UTF-8 runes.
	gate := analyzeRegexShape(tree)
	if gate == nil {
		for i := range s.members {
			s.members[i] = true
		}
	} else {
		for b := 0; b < 128; b++ {
			s.members[b] = gate.class.has(byte(b))
		}
		// A matched non-ASCII rune contributes its exact UTF-8 bytes. Taking
		// their union is conservative: incompatible byte combinations may
		// admit work, but every genuine rune still satisfies the run screen.
		for _, r := range gate.nonASCII {
			for _, b := range []byte(string(r)) {
				s.members[b] = true
			}
		}
	}
	for offset := range 8 {
		for n := 1; n <= 8-offset; n++ {
			for value, member := range s.members {
				if member {
					segment := (value >> uint(8-offset-n)) & ((1 << uint(n)) - 1)
					s.segments[offset][n][segment/64] |= uint64(1) << uint(segment%64)
				}
			}
		}
	}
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

type assembledPredecodedLane struct {
	ready       bool
	data        []byte
	digitPrefix []uint16
	heapData    []byte
	heapPrefix  []uint16
	dataBuf     [256]byte
	prefixBuf   [257]uint16
}

func (l *assembledPredecodedLane) init(text string, codec, phase int) {
	if l.ready {
		return
	}
	l.ready = true
	c := &reassemblyCodecs[codec]
	maxOut := (len(text)*c.width + 7) / 8
	var data []byte
	var prefix []uint16
	if maxOut <= len(l.dataBuf) {
		data = l.dataBuf[:0]
		prefix = l.prefixBuf[:1]
		prefix[0] = 0
	} else {
		if cap(l.heapData) < maxOut {
			l.heapData = make([]byte, 0, maxOut)
		}
		if cap(l.heapPrefix) < maxOut+1 {
			l.heapPrefix = make([]uint16, 1, maxOut+1)
		}
		data = l.heapData[:0]
		prefix = l.heapPrefix[:1]
		prefix[0] = 0
	}
	var bits uint32
	nbits, drop := 0, phase*c.width
	var digits uint16
	for i := 0; i < len(text); i++ {
		value := c.values[text[i]]
		if value < 0 {
			continue
		}
		if drop >= c.width {
			drop -= c.width
			continue
		}
		n := c.width - drop
		drop = 0
		bits = bits<<uint(n) | uint32(value)&uint32((1<<n)-1)
		nbits += n
		if nbits >= 8 {
			nbits -= 8
			b := byte(bits >> uint(nbits) & 255)
			data = append(data, b)
			if b >= '0' && b <= '9' {
				digits++
			}
			prefix = append(prefix, digits)
		}
	}
	l.data = data
	l.digitPrefix = prefix
}

func (s *assembledShape) runPredecoded(lane *assembledPredecodedLane, position assembledPosition, cache *assembledGrammarCache) (matched, laneDead bool) {
	// Fast exact digit floor over the entire decoded lane: if the whole lane has
	// fewer ASCII digits than s.minDigits, no sub-window can satisfy local.Match.
	if s.local != nil && s.validate == nil && s.glued == nil && int(lane.digitPrefix[len(lane.data)]) < int(s.minDigits) {
		return false, true
	}
	c := &reassemblyCodecs[position.codec]
	count := (position.symbols - position.phase) * c.width / 8
	if count <= 0 || count > len(lane.data) {
		return false, false
	}
	// Exact classRun over predecoded bytes.
	required := min(s.minimum, maxReassembledTokenLen)
	startByte := max(0, count-required)
	consecutive := 0
	for p := count - 1; p >= startByte; p-- {
		if !s.members[lane.data[p]] {
			break
		}
		consecutive++
	}
	if consecutive == 0 {
		return false, false
	}
	for p := count; consecutive < required; p++ {
		if p >= len(lane.data) || !s.members[lane.data[p]] {
			return false, false
		}
		consecutive++
	}
	// Exact grammarNear over predecoded bytes.
	if s.local == nil {
		return true, false
	}
	window := s.window + utf8.UTFMax
	lo := max(0, count-window)
	hi := min(len(lane.data), lo+2*window)
	if s.validate == nil && s.glued == nil && int(lane.digitPrefix[hi]-lane.digitPrefix[lo]) < int(s.minDigits) {
		return false, false
	}
	return cache.receipt.receiptGrammarMatch(s, lane.data[lo:hi]), false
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
			(s.local.Match(data) || s.gluedNear(windowText) ||
				carddlp.Visit(windowText, false, func(c carddlp.Candidate) bool { return s.validate.validate(windowText[c.Start:c.End]) }))
	case s.validate != nil:
		_, _, result = s.validate.firstAcceptedSpan(string(data), nil)
		result = result || s.gluedNear(string(data))
	default:
		// The digit floor is for this exact grammar and decoded window.
		// The separate glued grammar has its own matching requirements.
		// Every match holds minDigitRun consecutive ASCII digits, so a window
		// without that run cannot match the local grammar.
		result = (hasMinimumASCIIDigits(data, s.minDigits) && hasASCIIDigitRun(data, s.minDigitRun) && s.local.Match(data)) || s.gluedNear(string(data))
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
