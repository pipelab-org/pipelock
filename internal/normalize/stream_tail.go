// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"errors"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// StreamTailMaxBytes bounds one retained tail and the backward walk that
// sizes it. Content that needs more raw bytes than this to keep its
// matchable window keeps its newest StreamTailMaxBytes instead: text with
// few countable bytes, such as prose in a non-Latin script, would otherwise
// lose every long conversation to the bound.
const StreamTailMaxBytes = 64 * 1024

// StreamTailConnectionMaxBytes bounds the retained tail bytes, plus a
// per-entry estimate, of every tail one connection or stream holds in both
// directions.
const StreamTailConnectionMaxBytes = 2 * 1024 * 1024

// StreamTailEntryBytes estimates the bookkeeping of one non-empty retained
// tail (string header, allocation rounding and its owner's fields).
const StreamTailEntryBytes = 64

// ErrStreamTailLimit means the requested matchable window is not between 1
// and StreamTailMaxBytes.
var ErrStreamTailLimit = errors.New("cross-message inspection incomplete: tail retention limit exceeded")

// ErrStreamTailBudget means the connection's retained tails would exceed
// their shared StreamTailBudget.
var ErrStreamTailBudget = errors.New("cross-message inspection incomplete: connection tail budget exceeded")

// StreamTailAlphabet names an encoding whose decoders delete bytes outside
// their alphabet before decoding. A run of such bytes therefore joins the
// two halves of an encoded value, so it cannot count toward that view's
// retained window. An alphabet holds only the bytes that every decoder of
// its encoding keeps: the token decoders keep the "=" pad but the
// reassembly codecs delete it, so "=" counts for none. The base32 alphabets
// are case-folded, the way the scanner folds base32 input. The scanner
// package tests these tables byte for byte against both decoder families.
type StreamTailAlphabet uint8

const (
	// StreamTailBase64Std is RFC 4648 base64: A-Z a-z 0-9 + /.
	StreamTailBase64Std StreamTailAlphabet = iota
	// StreamTailBase64URL is RFC 4648 base64url: A-Z a-z 0-9 - _.
	StreamTailBase64URL
	// StreamTailBase32Folded is RFC 4648 base32 after ASCII uppercase
	// folding: A-Z a-z 2-7.
	StreamTailBase32Folded
	// StreamTailBase32HexFolded is RFC 4648 base32hex after ASCII
	// uppercase folding: 0-9 A-V a-v.
	StreamTailBase32HexFolded
	// StreamTailHex is the hex digit alphabet the hex decoders keep:
	// 0-9 a-f A-F. The reassembly codec deletes every other byte, letters
	// included, so a run of g-z joins two hex halves just as spaces do and
	// must not end the hex window. The token normalizer refuses such a
	// run; that is not a view every hex decoder shares.
	StreamTailHex
	// StreamTailAlphabets is the number of alphabets.
	StreamTailAlphabets
)

// streamTailAlphabetBits holds, for every byte, one bit per alphabet that
// keeps it.
var streamTailAlphabetBits = func() (set [256]uint8) {
	for c := range 256 {
		b := byte(c)
		upper := b
		if b >= 'a' && b <= 'z' {
			upper = b - ('a' - 'A')
		}
		letter := upper >= 'A' && upper <= 'Z'
		digit := b >= '0' && b <= '9'
		if letter || digit || b == '+' || b == '/' {
			set[c] |= 1 << StreamTailBase64Std
		}
		if letter || digit || b == '-' || b == '_' {
			set[c] |= 1 << StreamTailBase64URL
		}
		if letter || b >= '2' && b <= '7' {
			set[c] |= 1 << StreamTailBase32Folded
		}
		if upper >= 'A' && upper <= 'V' || digit {
			set[c] |= 1 << StreamTailBase32HexFolded
		}
		if upper >= 'A' && upper <= 'F' || digit {
			set[c] |= 1 << StreamTailHex
		}
	}
	return set
}()

// Class counter layout for RetainStreamTail: the plain class and the
// first two alphabets in one word, the other three alphabets in the next.
const (
	streamTailCounterBits     = 21
	streamTailCounterFull     = 1 << (streamTailCounterBits - 1)
	streamTailCounterOnes     = 1 | 1<<streamTailCounterBits | 1<<(2*streamTailCounterBits)
	streamTailCounterFullMask = streamTailCounterFull * streamTailCounterOnes
)

// streamTailASCIICounts is what one ASCII byte adds to the class counters.
var streamTailASCIICounts = func() (out [utf8.RuneSelf][2]uint64) {
	for c := range utf8.RuneSelf {
		if streamTailSubstantive(rune(c)) {
			out[c][0] |= 1
		}
		for a := range StreamTailAlphabets {
			if a.Contains(byte(c)) {
				class := int(a) + 1
				out[c][class/3] |= 1 << (streamTailCounterBits * (class % 3))
			}
		}
	}
	return out
}()

// Contains reports whether alphabet a keeps byte c.
func (a StreamTailAlphabet) Contains(c byte) bool {
	return a < StreamTailAlphabets && streamTailAlphabetBits[c]&(1<<a) != 0
}

// RetainStreamTail retains the shortest raw suffix of tail, separator and
// value in which every view class has at least matchableBytes bytes, or the
// entire input if it is shorter. The classes are the plain text the DLP and
// injection matchers read, and each StreamTailAlphabet.
//
// Plain text does not count invisible characters, combining marks,
// whitespace or dots: one or more matcher views remove them. Unicode
// survivors count as one byte, a conservative lower bound on their
// normalized size. An alphabet counts only its own bytes, because its
// decoder deletes everything else. Raw bytes are always preserved, so
// spans, match ordering, Unicode Tags, quoted-printable soft breaks and
// combining sequences read the same retained text as the original.
//
// When the suffix would exceed StreamTailMaxBytes it is cut to the newest
// rune-aligned StreamTailMaxBytes. A matchableBytes outside 1 to
// StreamTailMaxBytes returns ErrStreamTailLimit and "". Work is O(min(input bytes,
// StreamTailMaxBytes)) with at most utf8.UTFMax bytes of lookbehind per
// rune. Inputs are not concatenated before bounding, and the returned
// string owns its storage, so a small suffix cannot pin a large event.
func RetainStreamTail(tail, value, separator string, matchableBytes int) (string, error) {
	if matchableBytes <= 0 || matchableBytes > StreamTailMaxBytes {
		return "", ErrStreamTailLimit
	}
	w := newStreamTailWalk(tail, value, separator)
	w.retain(uint64(matchableBytes))
	return w.suffix(), nil
}

func (w *streamTailWalk) retain(matchableBytes uint64) (hexCount uint64, hexKnown bool) {
	// Each class counter is a 21-bit field that starts at 2^20 - window,
	// so its bit 20 is set exactly when the class holds a full window. A
	// count never exceeds StreamTailMaxBytes, so a field cannot carry into
	// its neighbour, and a full window stays full.
	start := streamTailCounterFull - matchableBytes
	counts := [2]uint64{start * streamTailCounterOnes, start * streamTailCounterOnes}
	const hexShift = 2 * streamTailCounterBits
	full := func() bool {
		return counts[0]&streamTailCounterFullMask == streamTailCounterFullMask &&
			counts[1]&streamTailCounterFullMask == streamTailCounterFullMask
	}
	floor := max(0, w.total-StreamTailMaxBytes)
	for w.start > 0 && !full() {
		// ASCII runs, the common case, are read straight from their part.
		part, base := w.partAt(w.start - 1)
		for w.start > max(base, floor) {
			c := part[w.start-1-base]
			if c >= utf8.RuneSelf {
				break
			}
			w.start--
			counts[0] += streamTailASCIICounts[c][0]
			counts[1] += streamTailASCIICounts[c][1]
			if full() {
				return 0, false
			}
		}
		if w.start == 0 {
			break
		}
		r, size := w.lastRune()
		if w.total-w.start+size > StreamTailMaxBytes {
			return counts[1]>>hexShift - start, true
		}
		w.start -= size
		if r >= 0 && r < utf8.RuneSelf {
			counts[0] += streamTailASCIICounts[r][0]
			counts[1] += streamTailASCIICounts[r][1]
		} else if streamTailSubstantive(r) {
			counts[0]++
		}
	}
	// Growing tails can also use the count when we saw the entire input.
	// This avoids walking the same text on every append before the byte
	// cap is reached.
	return counts[1]>>hexShift - start, w.start == 0
}

// RetainStreamTailRaw retains the shortest rune-aligned raw suffix of at
// least maxBytes bytes, or the entire input if it is shorter. It is the
// fixed raw window callers keep when the connection budget refuses, and it never retains less than that window did.
func RetainStreamTailRaw(tail, value, separator string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	w := newStreamTailWalk(tail, value, separator)
	for w.start > 0 && w.total-w.start < maxBytes {
		_, size := w.lastRune()
		w.start -= size
	}
	return w.suffix()
}

// FixedWindowSuffix returns the trailing window bytes of text.
// An empty result means text is already within window, so the caller does
// not scan it twice. A cross-message scan of a longer retained tail also
// scans this suffix: a decoder that rejects an over-long alphabet run would
// otherwise miss a value this window still joins.
func FixedWindowSuffix(text string, window int) string {
	if window <= 0 || len(text) <= window {
		return ""
	}
	return text[len(text)-window:]
}

// JoinedFixedWindows returns tail, separator and value joined, and the same
// join with tail cut to window when tail is longer than that.
func JoinedFixedWindows(tail, separator, value string, window int) []string {
	joined := value
	if tail != "" {
		joined = tail + separator + value
	}
	raw := FixedWindowSuffix(tail, window)
	if raw == "" {
		return []string{joined}
	}
	// The fixed window has exactly the same separator and current bytes.
	// Keep the original byte boundary even if it falls inside a rune.
	return []string{joined, joined[len(tail)-len(raw):]}
}

func streamTailHexCount(text string) uint64 {
	var count uint64
	for i := 0; i < len(text); i++ {
		count += uint64(streamTailAlphabetBits[text[i]] >> StreamTailHex)
	}
	return count
}

// capStart finds the first suffix byte without cutting a valid UTF-8 rune.
// Invalid bytes each act as one RuneError, as in the backward walk.
func (w *streamTailWalk) capStart() int {
	floor := w.total - StreamTailMaxBytes
	if utf8.RuneStart(w.at(floor)) {
		return floor
	}
	var buf [utf8.UTFMax]byte
	for start := floor - 1; start >= max(0, floor-utf8.UTFMax+1); start-- {
		if !utf8.RuneStart(w.at(start)) {
			continue
		}
		n := min(len(buf), w.total-start)
		for i := range n {
			buf[i] = w.at(start + i)
		}
		_, size := utf8.DecodeRune(buf[:n])
		return max(floor, start+size)
	}
	return floor
}

// streamTailWalk addresses tail, separator and value as one sequence
// without concatenating them.
type streamTailWalk struct {
	parts [3]string
	ends  [3]int
	total int
	start int
}

func newStreamTailWalk(tail, value, separator string) streamTailWalk {
	if tail == "" {
		separator = ""
	}
	w := streamTailWalk{parts: [3]string{tail, separator, value}}
	w.ends = [3]int{len(tail), len(tail) + len(separator), len(tail) + len(separator) + len(value)}
	w.total = w.ends[2]
	w.start = w.total
	return w
}

func (w *streamTailWalk) at(i int) byte {
	if i < w.ends[0] {
		return w.parts[0][i]
	}
	if i < w.ends[1] {
		return w.parts[1][i-w.ends[0]]
	}
	return w.parts[2][i-w.ends[1]]
}

// partAt returns the part holding byte i and that part's first index.
func (w *streamTailWalk) partAt(i int) (string, int) {
	if i < w.ends[0] {
		return w.parts[0], 0
	}
	if i < w.ends[1] {
		return w.parts[1], w.ends[0]
	}
	return w.parts[2], w.ends[1]
}

// lastRune decodes the rune that ends at w.start. Invalid UTF-8 decodes as
// one byte of utf8.RuneError, which no alphabet keeps.
func (w *streamTailWalk) lastRune() (rune, int) {
	if c := w.at(w.start - 1); c < utf8.RuneSelf {
		return rune(c), 1
	}
	var buf [utf8.UTFMax]byte
	n := min(w.start, utf8.UTFMax)
	for i := range n {
		buf[i] = w.at(w.start - n + i)
	}
	return utf8.DecodeLastRune(buf[:n])
}

func (w *streamTailWalk) suffix() string {
	var out strings.Builder
	out.Grow(w.total - w.start)
	begin := 0
	for i, part := range w.parts {
		if w.start < w.ends[i] {
			out.WriteString(part[max(0, w.start-begin):])
		}
		begin = w.ends[i]
	}
	return out.String()
}

func streamTailSubstantive(r rune) bool {
	if r < utf8.RuneSelf {
		return r > ' ' && r != '.' && r != 0x7f
	}
	if streamTailDiscarded(r) {
		return false
	}
	// The matchers use these same compatibility, confusable and mark tables.
	// NFKD exposes the base before mark stripping without allocating a string
	// per rune. Composition cannot increase the lower-bound weight of one.
	var buf [utf8.UTFMax]byte
	n := utf8.EncodeRune(buf[:], r)
	decomposition := norm.NFKD.Properties(buf[:n]).Decomposition()
	if len(decomposition) == 0 {
		return streamTailVisible(r)
	}
	for len(decomposition) > 0 {
		next, size := utf8.DecodeRune(decomposition)
		if streamTailVisible(next) {
			return true
		}
		decomposition = decomposition[size:]
	}
	return false
}

func streamTailVisible(r rune) bool {
	if mapped, ok := confusableMap[r]; ok {
		r = mapped
	}
	return !streamTailDiscarded(r) && r != '.' && !unicode.IsSpace(r)
}

func streamTailDiscarded(r rune) bool {
	return isDLPControl(r) || isExoticWhitespace(r) || unicode.Is(unicode.Mn, r)
}

// StreamTailBudget accounts the retained tails of one connection or stream
// across every tail, field path and direction it holds. Methods are safe for
// concurrent use, since a WebSocket relay retains tails in two goroutines.
// A nil budget has no limit.
type StreamTailBudget struct {
	mu    sync.Mutex
	limit int
	used  int
}

// NewStreamTailBudget returns a budget of limit bytes. A limit of zero or
// less selects StreamTailConnectionMaxBytes.
func NewStreamTailBudget(limit int) *StreamTailBudget {
	if limit <= 0 {
		limit = StreamTailConnectionMaxBytes
	}
	return &StreamTailBudget{limit: limit}
}

// Used returns the bytes currently charged.
func (b *StreamTailBudget) Used() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// Limit returns the budget's limit, or 0 for a nil budget.
func (b *StreamTailBudget) Limit() int {
	if b == nil {
		return 0
	}
	return b.limit
}

// Adjust charges delta bytes. A positive delta that would exceed the limit
// is refused and leaves the charge unchanged; a release always succeeds.
func (b *StreamTailBudget) Adjust(delta int) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if delta > 0 && delta > b.limit-b.used {
		return false
	}
	b.used += delta
	return true
}

// Reserve charges delta bytes even when that exceeds the limit. It accounts
// the state a stream kept before its tails were budgeted: one fixed raw
// window per tail and one entry per tracked field path. That state is
// bounded by the number of tails and paths, not by the limit, so a refused
// budget can cost the longer window and never the join the fixed window
// already made.
func (b *StreamTailBudget) Reserve(delta int) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used += delta
}

// StreamTailCost is the budget charge of one retained tail.
func StreamTailCost(text string) int {
	if text == "" {
		return 0
	}
	return len(text) + StreamTailEntryBytes
}

// StreamTail is one retained cross-message tail charged to a budget. Every
// change goes through its methods, so the budget always equals the sum of
// the costs of the tails it holds. The zero value is an empty tail with no
// budget. A StreamTail is not safe for concurrent use.
type StreamTail struct {
	text     string
	budget   *StreamTailBudget
	hexCount uint64
	hexKnown bool // hexCount is exact for the retained text
}

// NewStreamTail returns an empty tail charged to budget, which may be nil.
func NewStreamTail(budget *StreamTailBudget) StreamTail {
	return StreamTail{budget: budget}
}

// String returns the retained text.
func (t *StreamTail) String() string { return t.text }

// Len returns the retained text length in bytes.
func (t *StreamTail) Len() int { return len(t.text) }

// Retain appends separator and value and keeps the RetainStreamTail
// suffix. When the budget cannot hold that suffix, the tail keeps the
// RetainStreamTailRaw window, reserved past the limit if need be, and
// Retain returns ErrStreamTailBudget: the next message is still joined with
// the fixed raw window, but not with everything a single message would
// have shown the matchers.
func (t *StreamTail) Retain(value, separator string, matchableBytes int) error {
	if matchableBytes <= 0 || matchableBytes > StreamTailMaxBytes {
		return ErrStreamTailLimit
	}
	w := newStreamTailWalk(t.text, value, separator)
	hexCount, hexKnown := t.retainWindow(&w, uint64(matchableBytes))
	if t.set(w.suffix()) {
		t.hexCount, t.hexKnown = hexCount, hexKnown
		return nil
	}
	raw := RetainStreamTailRaw(t.text, value, separator, matchableBytes)
	if len(raw) > StreamTailMaxBytes {
		cut := len(raw) - StreamTailMaxBytes
		for cut < len(raw) && !utf8.RuneStart(raw[cut]) {
			cut++
		}
		raw = strings.Clone(raw[cut:])
	}
	t.budget.Reserve(StreamTailCost(raw) - StreamTailCost(t.text))
	t.text, t.hexCount, t.hexKnown = raw, 0, false
	return ErrStreamTailBudget
}

func (t *StreamTail) retainWindow(w *streamTailWalk, matchableBytes uint64) (hexCount uint64, hexKnown bool) {
	if t.hexKnown {
		start := 0
		if w.total > StreamTailMaxBytes {
			start = w.capStart()
		}
		if start < len(t.text) {
			// A deficient class proves the entire available suffix is needed.
			// UTF-8 repair across a join cannot change the ASCII hex count,
			// and the count of a removed prefix is subtracted exactly.
			count := t.hexCount - streamTailHexCount(t.text[:start]) +
				streamTailHexCount(w.parts[1]) + streamTailHexCount(w.parts[2])
			if count < matchableBytes {
				w.start = start
				return count, true
			}
		}
	}
	return w.retain(matchableBytes)
}

// Replace discards the retained text and retains value alone, as Reset
// followed by Retain.
func (t *StreamTail) Replace(value, separator string, matchableBytes int) error {
	t.Reset()
	return t.Retain(value, separator, matchableBytes)
}

// Reset discards the retained text and releases its charge.
func (t *StreamTail) Reset() { t.set("") }

func (t *StreamTail) set(text string) bool {
	if !t.budget.Adjust(StreamTailCost(text) - StreamTailCost(t.text)) {
		return false
	}
	t.text, t.hexCount, t.hexKnown = text, 0, false
	return true
}
