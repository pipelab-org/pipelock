// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"html"
	"regexp/syntax"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// An agent sends its whole conversation with every model call. The scan of a body
// reads each string alone, and then all of them joined, for a value that is split
// between two. One walk over the joined text shares one decoding limit, so a long
// conversation of ordinary text reached it, and was refused again on every retry.
//
// Joined text is therefore read in sections. Each has its own limit, and holds
// sectionContextBytes of the text on both sides, so anything that lies within that
// distance is whole in one of them. What a section holds is a function of its bytes
// and of this Scanner, so the result is remembered for the requester. The next call
// reads only the sections that changed.
//
// What this gives up: a value whose pieces are further apart than that and also
// encoded, in a text longer than sectionWholeBytes. Without encoding, no rule
// reaches that far, apart from one that spans ordinary text, such as
// "start[\s\S]*end". For those the whole text is matched as well (spansText).

const (
	// sectionWholeBytes is the longest text read in one piece.
	sectionWholeBytes = 128 << 10
	// sectionReachBytes is the least distance between two cuts. The usual one is
	// twice that, and sectionMaxBytes the greatest.
	sectionReachBytes = 32 << 10
	sectionMaxBytes   = 128 << 10
	// sectionContextBytes is read again on each side of a section.
	sectionContextBytes = 16 << 10
	// sectionPieceBytes is how a section that reaches a limit is divided further.
	sectionPieceBytes = 8 << 10
	// sectionStops is how many sections of one request may reach a limit. Each costs
	// about as much as a whole scan did. Text made to reach it everywhere is not
	// decoded any further, and the request is unfinished either way.
	sectionStops = 8
	// sectionStopBytes is the shortest string left out after that many. A shorter one
	// is quick to read whatever it holds.
	sectionStopBytes = 256
	// sectionPhase is a multiple of the group length of every codec: 8 characters
	// of base32, 4 of base64, 3 of a percent escape and 2 of hex.
	sectionPhase = 24
	// sectionRunBytes is the length from which an encoded run may be cut.
	sectionRunBytes = 4 << 10
	// sectionSecretFactor covers what encoding adds to a known secret.
	sectionSecretFactor = 4
)

// textSection is one section with its context.
type textSection struct{ start, end int }

// sectionRunByte marks the bytes that can continue an encoded run or an escape.
var sectionRunByte = func() (t [256]bool) {
	for c := range t {
		t[c] = c >= utf8.RuneSelf || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			strings.IndexByte(`+/=_-%&;#\`, byte(c)) >= 0
	}
	return t
}()

// sectionGear spreads a byte over a word for the rolling hash.
var sectionGear = func() (t [256]uint64) {
	x := uint64(0x9e3779b97f4a7c15)
	for i := range t {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		t[i] = x
	}
	return t
}()

// sectionText is a text that is read in sections.
type sectionText struct {
	text string
	runs []textSection // the encoded runs long enough to be cut
}

// sectionCut is a place where a text may be divided.
type sectionCut struct {
	at   int
	rank uint64
}

// sectionsOf divides text. A place is cut when nothing within sectionReachBytes of
// it ranks higher, and its rank is made of the bytes before it. So a cut depends on
// the text around it and on nothing else: a message added, changed or removed
// anywhere leaves the sections away from it as they were.
func sectionsOf(text string, around int) (sectionText, []textSection) {
	body := sectionText{text: text}
	places := body.places()
	cuts := make([]int, 0, len(text)/sectionReachBytes+1)
	last := 0
	add := func(at int) {
		// Text without a highest place, such as one repeated character, is cut at
		// the best of those it has.
		for at-last > sectionMaxBytes {
			best := sectionCut{at: runeStartAt(text, last+sectionMaxBytes)}
			from, _ := slices.BinarySearchFunc(places, last+sectionReachBytes, comparePlace)
			for _, p := range places[from:] {
				if p.at > last+sectionMaxBytes {
					break
				}
				if p.rank >= best.rank {
					best = p
				}
			}
			cuts, last = append(cuts, best.at), best.at
		}
		cuts, last = append(cuts, at), at
	}
	// window holds the places before the current one that nothing after them, and
	// nothing within reach before them, has outranked.
	var window []sectionCut
	highest := func(p sectionCut) {
		if p.at-last >= sectionReachBytes && len(text)-p.at >= sectionReachBytes {
			add(p.at)
		}
	}
	for _, p := range places {
		for len(window) > 0 && p.at-window[0].at > sectionReachBytes {
			highest(window[0])
			window = window[1:]
		}
		for len(window) > 0 && window[len(window)-1].rank < p.rank {
			window = window[:len(window)-1]
		}
		window = append(window, p)
	}
	for _, p := range window {
		highest(p)
		break
	}
	if last < len(text) {
		add(len(text))
	}
	sections := make([]textSection, 0, len(cuts))
	from := 0
	for _, at := range cuts {
		sections = append(sections, textSection{body.before(from, around), body.after(at, around)})
		from = at
	}
	return body, sections
}

func comparePlace(p sectionCut, at int) int { return p.at - at }

func runeStartAt(text string, at int) int {
	for at < len(text) && !utf8.RuneStart(text[at]) {
		at++
	}
	return at
}

// places finds where the text may be cut: after a run, or in a long one at a whole
// number of groups from its start. One in sixteen is enough.
func (t *sectionText) places() []sectionCut {
	var (
		places []sectionCut
		hash   uint64
		run    int
	)
	text := t.text
	for i := range len(text) {
		c := text[i]
		hash = hash<<1 + sectionGear[c]
		rank := hash >> 20 // the last 44 bytes decide
		if !sectionRunByte[c] {
			if i-run >= sectionRunBytes {
				t.runs = append(t.runs, textSection{run, i})
			}
			run = i + 1
			if rank&15 == 0 {
				places = append(places, sectionCut{run, rank | 1<<63}) // better than inside one
			}
		} else if rank&15 == 0 && i-run >= sectionRunBytes && (i-run)%sectionPhase == 0 {
			places = append(places, sectionCut{i, rank})
		}
	}
	if len(text)-run >= sectionRunBytes {
		t.runs = append(t.runs, textSection{run, len(text)})
	}
	return places
}

// before is where the context of a section begins that starts at a cut: between two
// runs, or in a long one at a whole number of groups from its start, so that it
// decodes as it does in the whole text.
func (t *sectionText) before(at, around int) int {
	start := at - around
	if start <= 0 {
		return 0
	}
	i, _ := slices.BinarySearchFunc(t.runs, start, func(r textSection, at int) int { return r.end - at })
	if i < len(t.runs) && t.runs[i].start <= start && start < t.runs[i].end {
		return t.runs[i].start + (start-t.runs[i].start)/sectionPhase*sectionPhase
	}
	for start > 0 && sectionRunByte[t.text[start-1]] {
		start--
	}
	return start
}

// after is where the context of a section ends. It takes in the run it falls in,
// unless that is long.
func (t *sectionText) after(at, around int) int {
	end := min(len(t.text), at+around)
	for limit := min(len(t.text), end+sectionRunBytes); end < limit && sectionRunByte[t.text[end]]; {
		end++
	}
	return runeStartAt(t.text, end)
}

// sectionPieces divides a section that reached a limit.
func sectionPieces(text string, yield func(string) bool) {
	body := sectionText{text: text}
	body.places()
	for at := 0; at < len(text); at += sectionPieceBytes {
		if !yield(text[body.before(at, sectionPieceBytes):body.after(min(len(text), at+sectionPieceBytes), sectionPieceBytes)]) {
			return
		}
	}
}

// sectionContext is the text read on each side of a section. A known secret may be
// longer than any credential format.
func (s *Scanner) sectionContext() int {
	around := sectionContextBytes
	for _, secrets := range [][]string{s.envSecrets, s.fileSecrets} {
		for _, secret := range secrets {
			around = max(around, sectionSecretFactor*len(secret))
		}
	}
	return around
}

const (
	// sectionGapUnit is the longest unit whose repetition is padding.
	sectionGapUnit = 12
	// sectionGapKeep stays at each end of a run of it.
	sectionGapKeep = 1 << 10
)

// shortenSectionGaps cuts the middle out of long runs of spaces, invisible
// characters, combining marks, repeated short units, and mixed encoded
// whitespace or invisible escapes. Text that decoding drops could otherwise push
// the parts of a value into different sections. The strings themselves are
// scanned with all of it.
func shortenSectionGaps(text string) string {
	text = shortenOpaqueGaps(text)
	var out strings.Builder
	kept := 0
	for i := 0; i+2*sectionGapKeep < len(text); {
		unit, end := repeatedUnit(text, i)
		if unit == 0 {
			i += sectionGapKeep
			continue
		}
		start := i
		for start > kept && text[start-1] == text[start-1+unit] {
			start--
		}
		// Whole groups go, so an encoded run around the gap keeps its phase.
		step := unit * sectionPhase
		if drop := (end - start - 2*sectionGapKeep) / step * step; drop > 0 {
			out.WriteString(text[kept : start+sectionGapKeep])
			kept = start + sectionGapKeep + drop
		}
		i = end
	}
	if kept > 0 {
		out.WriteString(text[kept:])
		text = out.String()
	}
	return shortenEncodedGaps(text)
}

// shortenEncodedGaps collapses long runs of mixed or non-periodic encoded
// whitespace, control, invisible, and combining-mark escapes (percent, JSON
// unicode, HTML entities, and quoted-printable) on token boundaries while
// keeping at least sectionGapKeep bytes at each end. Runs already reduced by
// the periodic pass stay untouched so their phase alignment is preserved.
func shortenEncodedGaps(text string) string {
	const encodedGapMinRun = 3 * sectionGapKeep
	if len(text) <= encodedGapMinRun || !strings.ContainsAny(text, `%&=\`) {
		return text
	}
	var out strings.Builder
	kept := 0
	runStart, prefixEnd, tailPos := -1, 0, 0
	hasEncoded := false
	flush := func(end int) {
		if runStart >= 0 && hasEncoded && end-runStart > encodedGapMinRun && prefixEnd > 0 && tailPos > prefixEnd {
			out.WriteString(text[kept:prefixEnd])
			out.WriteString(opaqueKeptBreak(text[prefixEnd:tailPos]))
			kept = tailPos
		}
		runStart, prefixEnd, tailPos, hasEncoded = -1, 0, 0, false
	}
	for i := 0; i < len(text); {
		n, encoded := encodedGapTokenLen(text, i)
		if n == 0 {
			flush(i)
			if text[i] < utf8.RuneSelf {
				i++
			} else {
				_, size := utf8.DecodeRuneInString(text[i:])
				i += max(1, size)
			}
			continue
		}
		if runStart < 0 {
			runStart, tailPos = i, i
		}
		if encoded {
			hasEncoded = true
		}
		end := i + n
		if prefixEnd == 0 && end-runStart >= sectionGapKeep {
			prefixEnd = end
		}
		for end-tailPos > sectionGapKeep {
			tn, _ := encodedGapTokenLen(text, tailPos)
			if tn == 0 || end-(tailPos+tn) < sectionGapKeep {
				break
			}
			tailPos += tn
		}
		i = end
	}
	flush(len(text))
	if kept == 0 {
		return text
	}
	out.WriteString(text[kept:])
	return out.String()
}

// encodedGapTokenLen returns the byte length of one raw or encoded gap token at
// text[i:], or 0 if text[i:] does not begin a gap token.
func encodedGapTokenLen(text string, i int) (int, bool) {
	c := text[i]
	switch c {
	case '%', '=':
		if c == '=' {
			if i+2 < len(text) && text[i+1] == '\r' && text[i+2] == '\n' {
				return 3, true
			}
			if i+1 < len(text) && text[i+1] == '\n' {
				return 2, true
			}
		}
		if n := encodedHexGapLen(text, i, c); n > 0 {
			return n, true
		}
		return 0, false
	case '\\':
		if i+1 < len(text) {
			switch text[i+1] {
			case 'r', 'n', 't':
				return 2, true
			case 'u', 'U':
				if text[i+1] == 'u' && i+6 <= len(text) {
					if v, ok := parseHexUint(text[i+2 : i+6]); ok && opaqueGapRune(rune(v)) { // #nosec G115 -- four hex digits
						return 6, true
					}
				}
			}
		}
		return 0, false
	case '&':
		if n := encodedHTMLGapLen(text, i); n > 0 {
			return n, true
		}
		return 0, false
	}
	if c < utf8.RuneSelf {
		if opaqueGapRune(rune(c)) {
			return 1, false
		}
		return 0, false
	}
	r, size := utf8.DecodeRuneInString(text[i:])
	if (r != utf8.RuneError || size > 1) && opaqueGapRune(r) {
		return size, false
	}
	return 0, false
}

// encodedHexGapLen matches 1 to 4 prefix-hex bytes (e.g. %20, %2520, %e2%80%8b,
// =20, =C2=A0) that decode to a single UTF-8 rune satisfying opaqueGapRune.
func encodedHexGapLen(text string, i int, prefix byte) int {
	var buf [utf8.UTFMax]byte
	pos := i
	for k := range len(buf) {
		next, b, ok := parsePrefixedHexByte(text, pos, prefix)
		if !ok {
			return 0
		}
		buf[k] = b
		pos = next
		if k == 0 && b < utf8.RuneSelf {
			if opaqueGapRune(rune(b)) {
				return pos - i
			}
			return 0
		}
		if utf8.FullRune(buf[:k+1]) {
			r, size := utf8.DecodeRune(buf[:k+1])
			if size == k+1 && (r != utf8.RuneError || size > 1) && opaqueGapRune(r) {
				return pos - i
			}
			return 0
		}
	}
	return 0
}

func parsePrefixedHexByte(text string, pos int, prefix byte) (next int, b byte, ok bool) {
	if pos >= len(text) || text[pos] != prefix {
		return 0, 0, false
	}
	p := pos + 1
	// Peel nested percent layers such as %2520 or %252520.
	if prefix == '%' {
		for layers := 0; layers < 8 && p+3 < len(text) && text[p] == '2' && text[p+1] == '5'; layers++ {
			p += 2
		}
	}
	if p+2 > len(text) {
		return 0, 0, false
	}
	v, ok := parseHexUint(text[p : p+2])
	if !ok {
		return 0, 0, false
	}
	return p + 2, byte(v), true // #nosec G115 -- two hex digits
}

// htmlNamedEntityMax is the longest HTML5 name. The decoder and this cut share it
// so a run of letters after "&" is not scanned to the end of the text.
const htmlNamedEntityMax = 32

// encodedHTMLGapLen is the length of one HTML character reference at text[i:]
// that decodes to a single gap rune, or 0. It follows html.UnescapeString,
// including references that omit the semicolon and names that leave a suffix.
func encodedHTMLGapLen(text string, i int) int {
	rest := text[i:]
	if len(rest) < 3 || rest[0] != '&' {
		return 0
	}
	if rest[1] == '#' {
		n := htmlNumericRefLen(rest)
		if n >= 3 && htmlDecodedGap(rest[:n]) {
			return n
		}
		return 0
	}
	return htmlNamedGapLen(rest)
}

func htmlNumericRefLen(rest string) int {
	i := 2
	hex := false
	if i < len(rest) && (rest[i] == 'x' || rest[i] == 'X') {
		hex = true
		i++
	}
	start := i
	for i < len(rest) {
		c := rest[i]
		digit := c >= '0' && c <= '9'
		hexDigit := c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
		if digit && !hex || hex && (digit || hexDigit) {
			i++
			continue
		}
		break
	}
	if i == start {
		return 0
	}
	if i < len(rest) && rest[i] == ';' {
		i++
	}
	return i
}

func htmlNamedGapLen(rest string) int {
	if !htmlNameByte(rest[1]) {
		return 0
	}
	end := 1
	limit := min(len(rest), 1+htmlNamedEntityMax)
	for end < limit && htmlNameByte(rest[end]) {
		end++
	}
	if end-1 < 2 {
		return 0
	}
	withSemi := end
	if end < len(rest) && rest[end] == ';' {
		withSemi++
	}
	if withSemi != end && htmlDecodedGap(rest[:withSemi]) {
		return withSemi
	}
	if htmlDecodedGap(rest[:end]) {
		return end
	}
	// "&notit;" decodes as NOT plus the leftover "it;". Keep the reference only
	// when that first rune is a gap and the leftover is still sitting in the raw text.
	raw := rest[:withSemi]
	got := html.UnescapeString(raw)
	r, size := utf8.DecodeRuneInString(got)
	if size == 0 || size == len(got) || !opaqueGapRune(r) {
		return 0
	}
	tail := got[size:]
	if !strings.HasSuffix(raw, tail) {
		return 0
	}
	cut := len(raw) - len(tail)
	if cut < 3 || !htmlDecodedGap(raw[:cut]) {
		return 0
	}
	return cut
}

func htmlNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func htmlDecodedGap(entity string) bool {
	got := html.UnescapeString(entity)
	if got == entity || got == "" {
		return false
	}
	r, size := utf8.DecodeRuneInString(got)
	return size == len(got) && (r != utf8.RuneError || size > 1) && opaqueGapRune(r)
}

func parseHexUint(s string) (uint32, bool) {
	var v uint32
	for i := range len(s) {
		c := s[i]
		var d uint32
		switch {
		case c >= '0' && c <= '9':
			d = uint32(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint32(c-'A') + 10
		default:
			return 0, false
		}
		v = v<<4 | d
	}
	return v, len(s) > 0
}

// repeatedUnit returns the length of a unit that repeats from at for longer than
// sectionGapKeep bytes, and where that ends.
func repeatedUnit(text string, at int) (unit, end int) {
	for unit = 1; unit <= sectionGapUnit; unit++ {
		end = at + unit
		for end < len(text) && text[end] == text[end-unit] {
			end++
		}
		if end-at > sectionGapKeep {
			return unit, end
		}
	}
	return 0, at
}

const (
	sectionVariantInbound byte = 1 << iota
	sectionVariantTyped
	sectionVariantCards
	sectionVariantText
	sectionVariantField
	sectionVariantDLP byte = 0x40
)

type sectionStopsKey struct{}

// WithSectionStops makes the scans of one request share the limit on sections that
// can't be finished.
func WithSectionStops(ctx context.Context) context.Context {
	return context.WithValue(ctx, sectionStopsKey{}, new(atomic.Int32))
}

func sectionStopsFrom(ctx context.Context) *atomic.Int32 {
	if stops, ok := ctx.Value(sectionStopsKey{}).(*atomic.Int32); ok {
		return stops
	}
	return new(atomic.Int32)
}

// sectionResult is what a section's scan found. It holds no text: rule names,
// offsets and a digest of the matched value.
type sectionResult struct {
	matches, informational []TextDLPMatch
}

// sectionResultMemo keeps results by requester, like cleanScanMemo. A result with
// findings is kept too. It says what a new scan would say, and every rule about
// destinations, suppression and actions is applied to it afterwards.
type sectionResultMemo = cleanScanMemo[*sectionResult]

// sectionResultLimit is the number of results in a generation of a requester. A
// conversation of 5 MB has about 500 sections in all its views.
const sectionResultLimit = 1 << 13

// sectionValueBytes is the shortest matched value whose digest is kept. The digest
// of a card or identity number would give the number away.
const sectionValueBytes = 20

func (r *sectionResult) retainable() bool {
	return !slices.ContainsFunc(slices.Concat(r.matches, r.informational), func(m TextDLPMatch) bool {
		return m.genericCard || m.hasValueIdentity && m.span.ByteEnd-m.span.ByteStart < sectionValueBytes
	})
}

// sectionScanContext gives the scan of one section its own compression records, so
// its result does not depend on the rest of the body. done books what the caller
// must know about, and reports whether the result may be remembered: not when the
// section holds a compressed file, whose reading the whole body answers for.
func sectionScanContext(ctx context.Context) (scan context.Context, done func() bool) {
	ctx = context.WithValue(ctx, compressionSourceKey{}, (*compressionSourceRef)(nil))
	parent := httpUploadCompressionFrom(ctx)
	if parent == nil {
		touchCtx, touched := withCleanScanCompressionObserver(ctx)
		return touchCtx, func() bool { return !touched.Load() }
	}
	parent.mu.Lock()
	own := &uploadCompression{remaining: parent.remaining}
	parent.mu.Unlock()
	return context.WithValue(ctx, uploadCompressionKey{}, own), func() bool { return parent.include(own) }
}

// include books a section's reads of compressed files. It reports whether there
// were none.
func (u *uploadCompression) include(section *uploadCompression) bool {
	section.mu.Lock()
	defer section.mu.Unlock()
	u.mu.Lock()
	defer u.mu.Unlock()
	none := section.unread.kind == ""
	if !none {
		u.unread.record(section.unread)
	}
	for key, read := range section.reads {
		if !read.Recognized {
			continue
		}
		none = false
		if _, known := u.reads[key]; !known {
			if u.reads == nil {
				u.reads = make(map[uploadCompressionRead]fileinspect.Result)
			}
			u.reads[key] = read
			u.remaining = max(0, u.remaining-read.ReadBytes)
		}
	}
	return none
}

// runSections reads the sections side by side, a few at a time in the whole
// process, and returns when all have ended.
func (s *Scanner) runSections(ctx context.Context, n int, read func(int)) {
	var (
		wait    sync.WaitGroup
		mu      sync.Mutex
		stopped any
	)
	for i := range n {
		select {
		case sectionSlots <- struct{}{}:
		case <-ctx.Done():
			wait.Wait()
			return
		}
		wait.Go(func() {
			defer func() {
				if p := recover(); p != nil {
					mu.Lock()
					stopped = p
					mu.Unlock()
				}
				<-sectionSlots
			}()
			read(i)
		})
	}
	wait.Wait()
	if stopped != nil {
		panic(stopped)
	}
}

// sectionSlots bounds the memory and the processors that sections take.
var sectionSlots = make(chan struct{}, max(1, min(8, runtime.GOMAXPROCS(0))))

// ScanJoinedTextForDLP scans text that a caller joined from the strings of one
// body, and the typed card view that belongs to it.
func (s *Scanner) ScanJoinedTextForDLP(ctx context.Context, text, cardView string) TextDLPResult {
	return s.scanJoinedDLP(ctx, text, cardView, textDLPOptions{emitWarns: true, scanSecretLeak: true, typedCardView: true})
}

// ScanRequestDocumentForDLP scans the document a body consists of. The caller scans
// its card runs with ScanJSONCardRuns.
func (s *Scanner) ScanRequestDocumentForDLP(ctx context.Context, document string) TextDLPResult {
	return s.scanJoinedDLP(ctx, document, "", textDLPOptions{emitWarns: true, scanSecretLeak: true})
}

func (s *Scanner) scanJoinedDLP(ctx context.Context, text, cardView string, opts textDLPOptions) TextDLPResult {
	var whole TextDLPResult
	if max(len(text), len(cardView)) <= sectionWholeBytes {
		quiet := opts
		quiet.emitWarns = false
		if opts.typedCardView {
			whole = s.scanTypedField(ctx, text, cardView, quiet)
		} else {
			whole = s.scanTextDLPViews(ctx, text, cardView, quiet)
		}
		if !limitedByDecoding(whole) || ctx.Err() != nil {
			if opts.emitWarns {
				s.EmitTextDLPWarnMatches(ctx, slices.Concat(whole.InformationalMatches, whole.Matches))
			}
			return whole
		}
	}
	return s.scanDLPSections(ctx, text, cardView, opts, whole)
}

// ScanBodyFieldForDLP is ScanRequestFieldForDLP for a string of a request body. A
// string that reaches the decoding limit as a whole is read in sections. Results
// that ScanRequestFieldForDLP does not remember, because of a finding or of bytes
// that only looked like a compressed file, are remembered here.
func (s *Scanner) ScanBodyFieldForDLP(ctx context.Context, text, cardView string) TextDLPResult {
	opts := textDLPOptions{emitWarns: true, scanSecretLeak: true}
	key, reuse := s.sectionKey(ctx, sectionVariantDLP|sectionVariantField, text, cardView)
	scanCtx, done := ctx, func() bool { return false }
	var touched *atomic.Bool
	if reuse {
		if known, ok := s.sectionResults.lookup(key); ok && ctx.Err() == nil {
			return s.finishSections(ctx, known.matches, known.informational, opts)
		}
		scanCtx, done = sectionScanContext(ctx)
		scanCtx, touched = withCleanScanCompressionObserver(scanCtx)
	}
	stops := sectionStopsFrom(ctx)
	if stops.Load() >= sectionStops && len(text) >= sectionStopBytes {
		found := s.MatchTextAsWritten(text)
		if cardView != text {
			found = append(found, s.MatchTextAsWritten(cardView)...)
		}
		return s.finishSections(ctx, append(found, uninspectableEncodedContentMatch()), nil, opts)
	}
	fieldCtx, warn := BufferDLPWarnings(scanCtx)
	result := s.ScanRequestFieldForDLP(fieldCtx, text, cardView)
	own := done()
	worth := touched != nil && touched.Load() || len(result.Matches)+len(result.InformationalMatches) > 0
	if !limitedByDecoding(result) || ctx.Err() != nil {
		warn()
	} else {
		if scanCtx = ctx; reuse {
			scanCtx, done = sectionScanContext(ctx)
		}
		if len(text) <= sectionPieceBytes {
			stops.Add(1) // no smaller part is left to read
			s.EmitTextDLPWarnMatches(ctx, slices.Concat(result.InformationalMatches, result.Matches))
		} else {
			result = s.scanDLPSections(scanCtx, text, cardView, opts, result)
		}
		own = done() && own
		if text == cardView {
			incomplete := result.Incomplete || ctx.Err() != nil
			// No section can read its numbers as one document.
			for _, m := range s.ScanJSONCardRuns(ctx, text) {
				if m.IsInformational() {
					result.InformationalMatches = append(result.InformationalMatches, m)
				} else {
					result.Matches = append(result.Matches, m)
				}
			}
			result = s.finishSections(ctx, result.Matches, result.InformationalMatches, textDLPOptions{})
			if incomplete || ctx.Err() != nil {
				result.Incomplete, result.Clean = true, false
			}
		}
	}
	if own && worth {
		s.rememberSection(ctx, key, result)
	}
	return result
}

// limitedByDecoding reports a result whose only reason for being unfinished is the
// decoding limit.
func limitedByDecoding(r TextDLPResult) bool {
	return slices.ContainsFunc(r.Matches, func(m TextDLPMatch) bool { return m.PatternName == UninspectableEncodedContentPattern })
}

// withoutDecodingLimit drops the limit from the findings of a text that is read
// again in smaller parts. What was found stays.
func withoutDecodingLimit(matches []TextDLPMatch) []TextDLPMatch {
	return slices.DeleteFunc(slices.Clone(matches), func(m TextDLPMatch) bool { return m.PatternName == UninspectableEncodedContentPattern })
}

func (s *Scanner) sectionKey(ctx context.Context, variant byte, parts ...string) (cleanScanKey, bool) {
	scope, ok := cleanScanContext(ctx)
	if !ok || scope.body != nil {
		return cleanScanKey{}, false
	}
	if inboundDirection(ctx) {
		variant |= sectionVariantInbound
	}
	return s.sectionResults.key(variant, scope.requester, parts...), true
}

// scanDLPSections reads both views in sections. whole has what a scan of them in
// one piece found before it reached the limit, if there was one.
func (s *Scanner) scanDLPSections(ctx context.Context, text, cardView string, opts textDLPOptions, whole TextDLPResult) TextDLPResult {
	scan := opts
	scan.emitWarns, scan.section = false, true
	type part struct {
		text, cards bool
		body        string
	}
	var parts []part
	if text == cardView {
		parts = []part{{true, true, text}}
	} else {
		parts = []part{{true, false, text}, {false, true, cardView}}
	}
	matches, informational := withoutDecodingLimit(whole.Matches), slices.Clone(whole.InformationalMatches)
	incomplete := false
	stops := sectionStopsFrom(ctx)
	if s.dlpSpansText && text != "" {
		matches = append(matches, s.matchWholeText(text)...)
	}
	around := s.sectionContext()
	for _, p := range parts {
		if p.body == "" {
			continue
		}
		body, sections := sectionsOf(shortenSectionGaps(p.body), around)
		results := make([]TextDLPResult, len(sections))
		done := make([]bool, len(sections))
		s.runSections(ctx, len(sections), func(i int) {
			results[i] = s.scanDLPSection(ctx, body, sections[i], p.text, p.cards, scan, stops)
			done[i] = true
		})
		for i, r := range results {
			incomplete = incomplete || r.Incomplete || !done[i]
			matches = append(matches, r.Matches...)
			informational = append(informational, r.InformationalMatches...)
		}
	}
	if stops.Load() >= sectionStops {
		// Some sections were not decoded. Read each view as it is written.
		// Joining the views, or a view to itself, builds a credential that
		// neither one holds.
		matches = append(matches, s.MatchTextAsWritten(text)...)
		if cardView != text {
			matches = append(matches, s.MatchTextAsWritten(cardView)...)
		}
	}
	result := s.finishSections(ctx, matches, informational, opts)
	if incomplete || ctx.Err() != nil {
		result.Incomplete, result.Clean = true, false
	}
	return result
}

// finishSections merges findings as the scan of one text does.
func (s *Scanner) finishSections(ctx context.Context, matches, informational []TextDLPMatch, opts textDLPOptions) TextDLPResult {
	all := deduplicateMatches(slices.Concat(matches, informational))
	var result TextDLPResult
	for _, m := range all {
		if m.IsInformational() {
			result.InformationalMatches = append(result.InformationalMatches, m)
		} else {
			result.Matches = append(result.Matches, m)
		}
	}
	result.Clean = len(result.Matches) == 0
	if opts.emitWarns {
		s.EmitTextDLPWarnMatches(ctx, slices.Concat(result.InformationalMatches, result.Matches))
	}
	return result
}

// sectionMargin is the text on each side of a section with which a finding must
// repeat. A cut can end a number or a word early, and make something of the rest.
const sectionMargin = 4 << 10

func (s *Scanner) scanDLPSection(ctx context.Context, whole sectionText, at textSection, asText, asCards bool, opts textDLPOptions, stops *atomic.Int32) TextDLPResult {
	body := whole.text
	section := body[at.start:at.end]
	left, right := whole.before(at.start, sectionMargin), whole.after(at.end, sectionMargin)
	wide := body[left:right]
	variant := sectionVariantDLP
	if opts.typedCardView {
		variant |= sectionVariantTyped
	}
	if asText {
		variant |= sectionVariantText
	}
	if asCards {
		variant |= sectionVariantCards
	}
	key, reuse := s.sectionKey(ctx, variant, body[left:at.start], section, body[at.end:right])
	if reuse {
		if known, ok := s.sectionResults.lookup(key); ok && ctx.Err() == nil {
			return TextDLPResult{Matches: known.matches, InformationalMatches: known.informational}
		}
	}
	if stops.Load() >= sectionStops {
		return TextDLPResult{Matches: []TextDLPMatch{uninspectableEncodedContentMatch()}}
	}
	scan := func(part string) (TextDLPResult, bool) {
		scanCtx, done := sectionScanContext(ctx)
		text, cards := "", ""
		if asText {
			text = part
		}
		if asCards {
			cards = part
		}
		r := s.scanTextDLPViews(scanCtx, text, cards, opts)
		return r, done()
	}
	result, own := scan(section)
	if limitedByDecoding(result) && len(section) > sectionPieceBytes && ctx.Err() == nil {
		result = TextDLPResult{
			Matches:              withoutDecodingLimit(result.Matches),
			InformationalMatches: result.InformationalMatches,
			Incomplete:           result.Incomplete,
		}
		sectionPieces(section, func(piece string) bool {
			r, pieceOwn := scan(piece)
			own = own && pieceOwn
			result.Incomplete = result.Incomplete || r.Incomplete
			result.Matches = append(result.Matches, r.Matches...)
			result.InformationalMatches = append(result.InformationalMatches, r.InformationalMatches...)
			// The first piece that can't be read settles that the section can't.
			return ctx.Err() == nil && !limitedByDecoding(r)
		})
	}
	if limitedByDecoding(result) {
		stops.Add(1)
	} else if len(wide) > len(section) && len(result.Matches)+len(result.InformationalMatches) > 0 {
		confirmed, wideOwn := scan(wide)
		own = own && wideOwn
		if !limitedByDecoding(confirmed) && !confirmed.Incomplete {
			result.Matches = repeatedFindings(result.Matches, confirmed)
			result.InformationalMatches = repeatedFindings(result.InformationalMatches, confirmed)
			result.Clean = len(result.Matches) == 0 && !result.Incomplete
		}
	}
	if reuse && own {
		s.rememberSection(ctx, key, result)
	}
	return result
}

// rememberSection keeps the result of a scan that ran to its end. One that reached
// the decoding limit does so every time, and stays unfinished when it is recalled.
func (s *Scanner) rememberSection(ctx context.Context, key cleanScanKey, result TextDLPResult) {
	if result.Incomplete || ctx.Err() != nil {
		return
	}
	found := noFindings
	if len(result.Matches)+len(result.InformationalMatches) > 0 {
		found = &sectionResult{slices.Clip(result.Matches), slices.Clip(result.InformationalMatches)}
	}
	if found.retainable() {
		s.sectionResults.remember(key, found)
	}
}

// noFindings is shared by all results without one.
var noFindings = &sectionResult{}

// repeatedFindings keeps the findings that a scan with more text around them also
// made, under any encoding. An enforcing finding must repeat as enforcing; an
// informational finding elsewhere in wide cannot confirm a cut-edge false positive.
func repeatedFindings(found []TextDLPMatch, wide TextDLPResult) []TextDLPMatch {
	return slices.DeleteFunc(found, func(m TextDLPMatch) bool {
		same := func(w TextDLPMatch) bool { return w.PatternName == m.PatternName }
		if m.IsInspectionLimit() || slices.ContainsFunc(wide.Matches, same) {
			return false
		}
		return !m.IsInformational() || !slices.ContainsFunc(wide.InformationalMatches, same)
	})
}

// MatchTextAsWritten matches the core and the configured rules on a text as it is,
// including whitespace-compacted plaintext, without decoding any of it. It has no
// limit and takes a moment for megabytes.
func (s *Scanner) MatchTextAsWritten(text string) []TextDLPMatch {
	cleaned := normalize.ForDLP(text)
	var lowered dlpLoweredBytes
	lowered.add(cleaned)
	matches := append(s.matchCoreDLPPatternsLowered(cleaned, text, "", &lowered, nil), s.matchDLPPatternsLowered(cleaned, "", text, &lowered, textDLPAllPatterns)...)
	if compacted, offsets := compactTextDLPWhitespaceWithOffsets(cleaned); compacted != cleaned {
		matches = append(matches, s.matchCoreDLPWhitespaceView(compacted, cleaned, offsets, nil)...)
		matches = append(matches, s.matchDLPPatternsInWhitespaceView(compacted, cleaned, text, offsets, nil, nil)...)
	}
	return deduplicateMatches(matches)
}

// matchWholeText matches the rules on a whole text as it is, for those that span
// ordinary text.
func (s *Scanner) matchWholeText(text string) []TextDLPMatch {
	cleaned := normalize.ForDLP(text)
	var lowered dlpLoweredBytes
	lowered.add(cleaned)
	return s.matchDLPPatternsLowered(cleaned, "", text, &lowered, textDLPNonCardPatterns)
}

// ScanJoinedTextForInjection is the wording counterpart of ScanJoinedTextForDLP.
func (s *Scanner) ScanJoinedTextForInjection(ctx context.Context, text string) ResponseScanResult {
	if len(text) <= sectionWholeBytes {
		whole := s.ScanResponseOutbound(ctx, text)
		if whole.ScanError != injectionDecodeLimitReason || ctx.Err() != nil {
			return whole
		}
		return s.scanInjectionSections(ctx, text, foundBeforeLimit(whole))
	}
	return s.scanInjectionSections(ctx, text)
}

// ScanBodyFieldForInjection is ScanRequestFieldForInjection for a string of a
// request body. One that reaches the decoding limit is read in sections.
func (s *Scanner) ScanBodyFieldForInjection(ctx context.Context, text string) ResponseScanResult {
	scope, reuse := cleanScanContext(ctx)
	reuse = reuse && scope.body == nil
	var key, phraseKey cleanScanKey
	scanCtx, done := ctx, func() bool { return false }
	var touched *atomic.Bool
	if reuse {
		key = s.cleanFieldInjection.key(cleanScanBodyField, scope.requester, text)
		if known, ok := s.cleanFieldInjection.lookup(key); ok && ctx.Err() == nil {
			return known.result()
		}
		phraseKey = s.sectionPhrases.key(cleanScanBodyField, scope.requester, text)
		if known, ok := s.recallPhrases(ctx, phraseKey, text); ok {
			s.reportWarnedPhrases(ctx, known)
			return known
		}
		scanCtx, done = sectionScanContext(ctx)
		scanCtx, touched = withCleanScanCompressionObserver(scanCtx)
	}
	stops := sectionStopsFrom(ctx)
	if stops.Load() >= sectionStops && len(text) >= sectionStopBytes {
		return ResponseScanResult{InspectionIncomplete: true, ScanError: injectionDecodeLimitReason}
	}
	result := s.ScanRequestFieldForInjection(scanCtx, text)
	own := done()
	worth := touched != nil && touched.Load()
	if result.ScanError == injectionDecodeLimitReason && ctx.Err() == nil {
		worth = true
		if scanCtx = ctx; reuse {
			scanCtx, done = sectionScanContext(ctx)
		}
		if len(text) <= sectionPieceBytes {
			stops.Add(1)
		} else {
			result = s.scanInjectionSections(scanCtx, text, foundBeforeLimit(result))
		}
		own = done() && own
	}
	if own && ctx.Err() == nil {
		if field, clean := cleanInjectionResult(result); !clean {
			s.rememberPhrases(phraseKey, text, result)
		} else if worth {
			s.cleanFieldInjection.remember(key, field)
		}
	}
	return result
}

// foundBeforeLimit is what a scan found before it reached the decoding limit.
func foundBeforeLimit(whole ResponseScanResult) ResponseScanResult {
	whole.InspectionIncomplete, whole.ScanError = false, ""
	whole.Clean = len(whole.Matches) == 0
	return whole
}

func (s *Scanner) scanInjectionSections(caller context.Context, text string, results ...ResponseScanResult) ResponseScanResult {
	ctx, _ := BufferInjectionWarnings(caller) // reported once, below
	if s.wordingSpansText {
		outbound := context.WithValue(ctx, outboundInjectionContextKey{}, true)
		results = append(results, s.scanResponseMatchesWithOptions(outbound, text, "", nil, responseScanOptions{skipEncodedDecode: true}, newResponseMatchMemo(len(text))))
	}
	stops := sectionStopsFrom(ctx)
	body, sections := sectionsOf(shortenSectionGaps(text), sectionContextBytes)
	first := len(results)
	results = append(results, make([]ResponseScanResult, len(sections))...)
	s.runSections(ctx, len(sections), func(i int) {
		results[first+i] = s.scanInjectionSection(ctx, body.text[sections[i].start:sections[i].end], stops)
	})
	result := mergeInjectionSections(results)
	if err := ctx.Err(); err != nil && !result.Failed() {
		result.Clean, result.ScanError = false, err.Error()
	}
	if !result.Failed() {
		s.reportWarnedPhrases(caller, result)
	}
	return result
}

func (s *Scanner) reportWarnedPhrases(ctx context.Context, result ResponseScanResult) {
	names := make([]string, 0, len(result.WarnedMatches))
	for _, m := range result.WarnedMatches {
		names = append(names, m.PatternName)
	}
	s.ReportInjectionWarnings(ctx, names)
}

// phraseResult is a complete wording result with findings. It says where each
// phrase stands in a view of the text, not what it says.
type phraseResult struct {
	field           cleanInjectionField
	matches, warned []ResponseMatch
	limited         bool // reached the decoding limit, as it does every time
}

// phraseLimit is the length in characters at which a reported phrase is cut.
const phraseLimit = 100

// phraseViews makes the views of a text that a phrase can be read from again.
func phraseViews(text string) func(label string) string {
	views := make(map[string]string)
	var view func(label string) string
	view = func(label string) string {
		if v, ok := views[label]; ok {
			return v
		}
		var v string
		switch label {
		case ViewForMatching:
			v = normalize.ForMatching(exciseVerifiedImageDataURLs(text))
		case ViewInvisibleSpaced:
			v = normalize.ForMatchingSpaced(exciseVerifiedImageDataURLs(text))
		case ViewLeetspeak:
			v = normalize.Leetspeak(view(ViewForMatching))
		case ViewVowelFold:
			v = normalize.FoldVowels(view(ViewForMatching))
		}
		views[label] = v
		return v
	}
	return view
}

func phraseAt(view string, m ResponseMatch) (string, bool) {
	if !m.span.Valid() || m.span.ByteEnd > len(view) {
		return "", false
	}
	phrase := view[m.span.ByteStart:m.span.ByteEnd]
	if runes := []rune(phrase); len(runes) > phraseLimit {
		phrase = string(runes[:phraseLimit])
	}
	return phrase, true
}

// rememberPhrases keeps a result whose phrases can all be read from the text again.
func (s *Scanner) rememberPhrases(key cleanScanKey, text string, result ResponseScanResult) {
	bare := result
	limited := result.ScanError == injectionDecodeLimitReason
	if limited {
		bare = foundBeforeLimit(result)
	}
	bare.Clean, bare.Matches, bare.WarnedMatches = true, nil, nil
	field, rest := cleanInjectionResult(bare)
	if !rest {
		return
	}
	view := phraseViews(text)
	strip := func(matches []ResponseMatch) ([]ResponseMatch, bool) {
		kept := slices.Clone(matches)
		for i, m := range kept {
			if phrase, ok := phraseAt(view(m.span.ViewLabel), m); !ok || phrase != m.MatchText {
				return nil, false
			}
			kept[i].MatchText = ""
		}
		return kept, true
	}
	matches, ok := strip(result.Matches)
	warned, warnedOK := strip(result.WarnedMatches)
	if ok && warnedOK {
		s.sectionPhrases.remember(key, &phraseResult{field, matches, warned, limited})
	}
}

func (s *Scanner) recallPhrases(ctx context.Context, key cleanScanKey, text string) (ResponseScanResult, bool) {
	known, ok := s.sectionPhrases.lookup(key)
	if !ok || ctx.Err() != nil {
		return ResponseScanResult{}, false
	}
	view := phraseViews(text)
	fill := func(matches []ResponseMatch) []ResponseMatch {
		filled := slices.Clone(matches)
		for i, m := range filled {
			filled[i].MatchText, _ = phraseAt(view(m.span.ViewLabel), m)
		}
		return filled
	}
	result := known.field.result()
	result.Matches, result.WarnedMatches = fill(known.matches), fill(known.warned)
	result.Clean = len(result.Matches) == 0 && !known.limited
	if known.limited {
		result.InspectionIncomplete, result.ScanError = true, injectionDecodeLimitReason
	}
	return result, true
}

func (s *Scanner) scanInjectionSection(ctx context.Context, section string, stops *atomic.Int32) ResponseScanResult {
	scope, reuse := cleanScanContext(ctx)
	reuse = reuse && scope.body == nil
	var key cleanScanKey
	if reuse {
		key = s.cleanFieldInjection.key(cleanScanSection, scope.requester, section)
		if known, ok := s.cleanFieldInjection.lookup(key); ok && ctx.Err() == nil {
			return known.result()
		}
	}
	phraseKey := cleanScanKey{}
	if reuse {
		phraseKey = s.sectionPhrases.key(cleanScanSection, scope.requester, section)
		if known, ok := s.recallPhrases(ctx, phraseKey, section); ok {
			return known
		}
	}
	if stops.Load() >= sectionStops {
		return ResponseScanResult{InspectionIncomplete: true, ScanError: injectionDecodeLimitReason}
	}
	scanCtx, done := sectionScanContext(ctx)
	result := s.ScanResponseOutbound(scanCtx, section)
	own := done()
	if result.ScanError == injectionDecodeLimitReason && len(section) > sectionPieceBytes && ctx.Err() == nil {
		pieces := []ResponseScanResult{foundBeforeLimit(result)}
		sectionPieces(section, func(piece string) bool {
			pieceCtx, done := sectionScanContext(ctx)
			r := s.ScanResponseOutbound(pieceCtx, piece)
			pieces = append(pieces, r)
			own = done() && own
			return ctx.Err() == nil && r.ScanError != injectionDecodeLimitReason
		})
		result = mergeInjectionSections(pieces)
	}
	if result.ScanError == injectionDecodeLimitReason {
		stops.Add(1)
	}
	if reuse && own && ctx.Err() == nil {
		if field, clean := cleanInjectionResult(result); clean {
			s.cleanFieldInjection.remember(key, field)
		} else {
			s.rememberPhrases(phraseKey, section, result)
		}
	}
	return result
}

// mergeInjectionSections joins the results of sections that overlap. A phrase in
// the overlap is found twice, so each one counts as often as in the section that
// has it most.
func mergeInjectionSections(results []ResponseScanResult) ResponseScanResult {
	merged := ResponseScanResult{Clean: true}
	type phrase struct{ rule, text string }
	counts := [2]map[phrase]int{{}, {}}
	add := func(kind int, all, found []ResponseMatch) []ResponseMatch {
		here := make(map[phrase]int)
		for _, m := range found {
			p := phrase{m.PatternName, m.MatchText}
			if here[p]++; here[p] > counts[kind][p] {
				counts[kind][p] = here[p]
				all = append(all, m)
			}
		}
		return all
	}
	for i := range results {
		r := results[i]
		matches, warned := add(0, merged.Matches, r.Matches), add(1, merged.WarnedMatches, r.WarnedMatches)
		mergeResponseBodyEvidence(&r, &merged)
		r.Matches, r.WarnedMatches = matches, warned
		r.Clean = r.Clean && merged.Clean
		r.InspectionIncomplete = r.InspectionIncomplete || merged.InspectionIncomplete
		if merged.ScanError != "" {
			r.ScanError = merged.ScanError
		}
		if i > 0 && !merged.Assessment.IsBenign() && r.Assessment.InspectionCompleted() {
			r.Assessment = merged.Assessment
		}
		merged = r
	}
	return merged
}

// spansText reports whether a match of the expression can run across ordinary text
// for further than a section sees: an unlimited repeat of something that takes both
// letters and spaces, or a long limited one.
func spansText(expression string) bool {
	re, err := syntax.Parse(expression, syntax.Perl)
	if err != nil {
		return true
	}
	width, unlimited := expressionWidth(re)
	return unlimited || width > sectionContextBytes/utf8.UTFMax
}

// expressionWidth is the longest match in characters. A repeat of letters alone, or
// of spaces alone, is not counted: tokens and gaps are never that long in a
// section, which goes on to the end of a token and shortens long gaps.
func expressionWidth(re *syntax.Regexp) (width int, unlimited bool) {
	switch re.Op {
	case syntax.OpLiteral:
		return len(re.Rune), false
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1, false
	case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		inner, unlimited := expressionWidth(re.Sub[0])
		if re.Op != syntax.OpRepeat || re.Max < 0 {
			letters, spaces := expressionTakes(re.Sub[0])
			return inner, unlimited || letters && spaces
		}
		return inner * re.Max, unlimited
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			w, u := expressionWidth(sub)
			width, unlimited = max(width, w), unlimited || u
		}
		return width, unlimited
	default:
		for _, sub := range re.Sub {
			w, u := expressionWidth(sub)
			width, unlimited = width+w, unlimited || u
		}
		return width, unlimited
	}
}

// expressionTakes reports whether a repeat of the expression can be read over words
// of any kind, and over the spaces between them. A list of certain words cannot.
func expressionTakes(re *syntax.Regexp) (letters, spaces bool) {
	switch re.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true, true
	case syntax.OpLiteral:
		return false, strings.ContainsAny(string(re.Rune), " \n")
	case syntax.OpCharClass:
		var small, large int // letters of either case
		for i := 0; i < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			small += max(0, int(min(hi, 'z')-max(lo, 'a'))+1)
			large += max(0, int(min(hi, 'Z')-max(lo, 'A'))+1)
			spaces = spaces || lo <= ' ' && hi >= ' ' || lo <= '\n' && hi >= '\n'
		}
		return max(small, large) > 13, spaces
	}
	for _, sub := range re.Sub {
		l, s := expressionTakes(sub)
		letters, spaces = letters || l, spaces || s
	}
	return letters, spaces
}

// patternsSpanText reports whether any rule needs the whole text.
func patternsSpanText(sets ...[]*compiledPattern) bool {
	for _, patterns := range sets {
		for _, p := range patterns {
			if p.re != nil && spansText(p.re.String()) {
				return true
			}
		}
	}
	return false
}
