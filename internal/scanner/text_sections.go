// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"math"
	"regexp/syntax"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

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
// The same is done with a decoded copy of the text (text_copies.go). A section that
// reaches its limit is read in pieces (text_pieces.go).
//
// The rules are also matched on the whole text as it is written, since a match can be
// longer than a section. What this gives up is a value whose pieces are encoded and
// have more real text than the context between them, in a text longer than
// sectionWholeBytes.

const (
	// sectionWholeBytes is the longest text read in one piece.
	sectionWholeBytes = 128 << 10
	// sectionReachBytes is the least distance between two cuts. The usual one is
	// twice that, and sectionMaxBytes the greatest.
	sectionReachBytes = 32 << 10
	sectionMaxBytes   = 128 << 10
	// sectionContextBytes is read again on each side of a section.
	sectionContextBytes = 16 << 10
	// sectionStops is how many sections of one request may reach a limit. Each costs
	// about as much as a whole scan did. Text made to reach it everywhere is not
	// decoded any further, and the request is unfinished either way.
	sectionStops = 8
	// sectionStopBytes is the shortest string left out after that many. A shorter one
	// is quick to read whatever it holds.
	sectionStopBytes = 256
	// sectionPhase is a multiple of the group length of every codec through nested
	// layers: 4^3 for three layers of base64, 8^2 for two layers of base32, 2^4 for
	// four layers of hex, and 3 for percent escapes (LCM = 192).
	sectionPhase = 192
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
	// carriers is set for a text whose parts are scanned.
	carriers *textCarriers
	// syntheticDecoded marks a decoded copy produced by a transform that can damage
	// an unrelated compressed carrier (such as form '+' -> ' ' or synthetic QP).
	syntheticDecoded bool
	// copied is how many copies of copies led to this one.
	copied int
	// confirms marks a text that is scanned a second time. Its results aren't kept.
	confirms bool
	// uncut returns this text with its gaps as long as they were, and whether it
	// could be decoded to the end. It is nil when no gap was shortened.
	uncut func() (string, bool)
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
	body := sectionText{text: text, carriers: new(textCarriers)}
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
		inUTF8 bool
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
			inUTF8 = false
			if rank&15 == 0 {
				places = append(places, sectionCut{run, rank | 1<<63}) // better than inside one
			}
		} else {
			isUTF8 := c >= utf8.RuneSelf
			if i > run && isUTF8 != inUTF8 {
				if i-run >= sectionRunBytes {
					t.runs = append(t.runs, textSection{run, i})
				}
				run = i
			}
			inUTF8 = isUTF8
			if i-run >= sectionRunBytes && (i-run)%sectionPhase == 0 && utf8.RuneStart(text[i]) {
				places = append(places, sectionCut{i, rank})
			}
		}
	}
	if len(text)-run >= sectionRunBytes {
		t.runs = append(t.runs, textSection{run, len(text)})
	}
	return places
}

// before is where the context of a section begins that starts at a cut: between two
// runs, or in a long one at a whole number of groups from its start, so that it
// decodes as it does in the whole text. Runs that end where one of another kind
// begins can follow each other through a whole text, so it goes back no further than
// the longest run that is never cut.
func (t *sectionText) before(at, around int) int {
	start := at - around
	if start <= 0 {
		return 0
	}
	i, _ := slices.BinarySearchFunc(t.runs, start, func(r textSection, at int) int { return r.end - at })
	if i < len(t.runs) && t.runs[i].start <= start && start < t.runs[i].end {
		p := t.runs[i].start + (start-t.runs[i].start)/sectionPhase*sectionPhase
		for p > 0 && !utf8.RuneStart(t.text[p]) {
			p--
		}
		return p
	}
	for limit := max(0, start-sectionRunBytes); start > limit && sectionRunByte[t.text[start-1]]; {
		start--
	}
	for start > 0 && !utf8.RuneStart(t.text[start]) {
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
// characters, combining marks and repeated short units, such as %20. They could
// otherwise push the parts of a value into different sections. It removes nothing
// that needs decoding to be recognized, because a wrong guess about that can delete
// a value. The strings themselves are scanned with all of it.
func shortenSectionGaps(text string) string {
	text = shortenOpaqueGaps(text)
	var out strings.Builder
	files := carrierRunCheck{text: text}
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
		if files.holds(start) {
			i = end
			continue
		}
		// Whole groups go, so an encoded run around the gap keeps its phase.
		step := unit * sectionPhase
		if drop := (end - start - 2*sectionGapKeep) / step * step; drop > 0 {
			out.WriteString(text[kept : start+sectionGapKeep])
			kept = start + sectionGapKeep + drop
		}
		i = end
	}
	if kept == 0 {
		return text
	}
	out.WriteString(text[kept:])
	return out.String()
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

// dropShortenedDLP drops findings that only a shortened gap made: a rule can allow
// fewer repeats than the text has, or a normalized view can shrink or erase a
// shortened gap. A view that can't be finished keeps its findings.
func dropShortenedDLP(r TextDLPResult, held map[string]bool, uncut func() (string, bool), view func(string) TextDLPResult) TextDLPResult {
	drop := func(m TextDLPMatch) bool {
		if held[m.PatternName] || m.IsInspectionLimit() {
			return false
		}
		text, settled := uncut()
		if !settled {
			return false
		}
		full := view(text)
		return !full.Incomplete && !HasInspectionLimit(full.Matches) && len(repeatedFindings([]TextDLPMatch{m}, full)) == 0
	}
	r.Matches = slices.DeleteFunc(slices.Clone(r.Matches), drop)
	r.InformationalMatches = slices.DeleteFunc(slices.Clone(r.InformationalMatches), drop)
	r.Clean = len(r.Matches) == 0 && !r.Incomplete
	return r
}

// dropShortenedWording is dropShortenedDLP for wording rules.
func (s *Scanner) dropShortenedWording(r ResponseScanResult, held map[string]bool, uncut func() (string, bool), view func(string) ResponseScanResult) ResponseScanResult {
	drop := func(m ResponseMatch) bool {
		if held[m.PatternName] {
			return false
		}
		text, settled := uncut()
		if !settled {
			return false
		}
		full := view(text)
		same := func(w ResponseMatch) bool { return w.PatternName == m.PatternName }
		return !full.Failed() && !full.InspectionIncomplete && !slices.ContainsFunc(full.Matches, same) && !slices.ContainsFunc(full.WarnedMatches, same)
	}
	found := len(r.Matches)
	r.Matches = slices.DeleteFunc(slices.Clone(r.Matches), drop)
	r.WarnedMatches = slices.DeleteFunc(slices.Clone(r.WarnedMatches), drop)
	if found > 0 && len(r.Matches) == 0 && !r.Failed() && !r.InspectionIncomplete {
		r.Clean = true
	}
	s.setInjectionAssessment(&r, r.Assessment.Status != AssessmentNotAssessed)
	return r
}

// WithSectionStops makes the scans of one request share the limit on sections that
// can't be finished.
func WithSectionStops(ctx context.Context) context.Context {
	return context.WithValue(ctx, sectionStopsKey{}, new(sectionCounts))
}

func sectionStopsFrom(ctx context.Context) *sectionCounts {
	if stops, ok := ctx.Value(sectionStopsKey{}).(*sectionCounts); ok {
		return stops
	}
	return new(sectionCounts)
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
// its result does not depend on the rest of the body. Files are still read against what
// the whole request has left (see uploadCompression.draw). done books what the caller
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
	own := &uploadCompression{parent: parent, remaining: parent.remaining}
	parent.mu.Unlock()
	return context.WithValue(ctx, uploadCompressionKey{}, own), func() bool { return parent.include(own) }
}

// syntheticSectionScanContext isolates a synthetic decoded copy's compression
// reads from the request budget. The copy stays bounded by the remaining
// allowance and never caches compression-dependent results, while damaged copies
// neither mark the request unread nor spend the upload budget reserved for real
// files.
func syntheticSectionScanContext(ctx context.Context) (scan context.Context, done func() bool) {
	ctx = context.WithValue(ctx, compressionSourceKey{}, (*compressionSourceRef)(nil))
	parent := httpUploadCompressionFrom(ctx)
	if parent == nil {
		touchCtx, touched := withCleanScanCompressionObserver(ctx)
		return touchCtx, func() bool { return !touched.Load() }
	}
	parent.mu.Lock()
	own := &uploadCompression{parent: parent, remaining: parent.remaining, isolated: true}
	parent.mu.Unlock()
	return context.WithValue(ctx, uploadCompressionKey{}, own), own.hasNoReads
}

func (u *uploadCompression) hasNoReads() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.unread.kind != "" {
		return false
	}
	for _, read := range u.reads {
		if read.Recognized {
			return false
		}
	}
	return true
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
		if read.Recognized {
			none = false
			u.bookLocked(key, read)
		}
	}
	return none
}

// bookLocked takes a section's reading of a file out of what is left. A file is paid
// for once.
func (u *uploadCompression) bookLocked(key uploadCompressionRead, read uploadRead) {
	known, ok := u.reads[key]
	if ok && !read.replaces(known) {
		return
	}
	if u.reads == nil {
		u.reads = make(map[uploadCompressionRead]uploadRead)
	}
	u.reads[key] = read
	u.remaining = max(0, u.remaining+known.ReadBytes-read.ReadBytes)
}

// draw lets one section of a request read a file at a time and returns what the
// request has left. book passes the reading on before the next one starts, so
// sections side by side can't each spend the same bytes. It comes before u.mu,
// because book takes the locks of the texts around the section.
func (u *uploadCompression) draw() (left int, book func(uploadCompressionRead, uploadRead), done func()) {
	owner := u
	for owner.parent != nil && !owner.isolated {
		owner = owner.parent
	}
	owner.reading.Lock()
	if owner == u {
		return math.MaxInt, func(uploadCompressionRead, uploadRead) {}, owner.reading.Unlock
	}
	owner.mu.Lock()
	left = owner.remaining
	owner.mu.Unlock()
	return left, func(key uploadCompressionRead, read uploadRead) {
		for p := u; p != owner; {
			p = p.parent
			p.mu.Lock()
			p.bookLocked(key, read)
			p.mu.Unlock()
		}
	}, owner.reading.Unlock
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
		result = s.scanDLPSections(scanCtx, text, cardView, opts, result)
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
	if own && worth && (!limitedByDecoding(result) || !stops.spent()) {
		s.rememberSection(ctx, key, result)
	}
	return result
}

// limitedByDecoding reports a result that is unfinished because of the decoding
// limit. A compressed file that can't be read is no reason to read the text around
// it again.
func limitedByDecoding(r TextDLPResult) bool { return slices.ContainsFunc(r.Matches, isDecodingLimit) }

func isDecodingLimit(m TextDLPMatch) bool {
	return m.PatternName == UninspectableEncodedContentPattern && (m.inspectionCompression.kind == "" || m.inspectionCompression.limited && m.inspectionCompression.starved)
}

func isInjectionDecodingLimit(r ResponseScanResult) bool {
	return r.ScanError == injectionDecodeLimitReason || r.ScanError == injectionInspectionPrefix+compressionLimitReason && r.compressionStarved
}

// withoutDecodingLimit drops the limit from the findings of a text that is read
// again in smaller parts. What was found stays.
func withoutDecodingLimit(matches []TextDLPMatch) []TextDLPMatch {
	return slices.DeleteFunc(slices.Clone(matches), isDecodingLimit)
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
	held := make(map[string]bool) // rules that match in the whole text
	if text != "" {
		written := s.matchWholeText(text)
		matches = append(matches, written...)
		for _, m := range written {
			held[m.PatternName] = true
		}
	}
	around := s.sectionContext()
	for _, p := range parts {
		if p.body == "" {
			continue
		}
		bodies, sections, settled := sectionsWithCopies(ctx, p.body, around, false)
		if !settled {
			matches = append(matches, uninspectableEncodedContentMatch())
		}
		results := make([]TextDLPResult, len(sections))
		done := make([]bool, len(sections))
		var known *TextDLPResult
		if len(sections) == 1 && bodies[0].text == p.body && limitedByDecoding(whole) {
			known = &whole
		}
		s.runSections(ctx, len(sections), func(i int) {
			results[i] = s.scanDLPSection(ctx, bodies[i], sections[i], p.text, p.cards, scan, stops, known)
			done[i] = true
		})
		var found, noted []TextDLPMatch
		confirms := new(sectionCounts)
		scanView := func(body string) TextDLPResult {
			confirmCtx, _ := syntheticSectionScanContext(ctx)
			text, cards := "", ""
			if p.text {
				text = body
			}
			if p.cards {
				cards = body
			}
			return s.scanTextDLPViews(confirmCtx, text, cards, scan)
		}
		confirmView, uncutView := viewConfirmation(scanView), viewConfirmation(scanView)
		for i, r := range results {
			incomplete = incomplete || r.Incomplete || !done[i]
			if bodies[i].uncut != nil {
				r = dropShortenedDLP(r, held, bodies[i].uncut, uncutView)
			}
			if sections[i] == (textSection{0, len(bodies[i].text)}) {
				found, noted = append(found, r.Matches...), append(noted, r.InformationalMatches...)
				continue // nothing was cut
			}
			r = s.dropCutDLPAnchors(r, held, func() TextDLPResult { return confirmView(bodies[i].text) }, func(marker string) TextDLPResult {
				confirmCtx, _ := syntheticSectionScanContext(ctx)
				part, cut := bodies[i].splitCutCarriers(bodies[i].text[sections[i].start:sections[i].end], sections[i].start, sections[i].end)
				body := bodies[i].marked(sections[i], part, marker)
				res := s.scanDLPSection(confirmCtx, body, textSection{0, len(body.text)}, p.text, p.cards, scan, confirms, nil)
				return mergeCutCarrierDLP(res, bodies[i].text, cut, func(c *textCarrier, full string) TextDLPResult {
					return c.scanDLP(confirmCtx, s, full, p.text, p.cards, scan)
				})
			})
			found = append(found, r.Matches...)
			noted = append(noted, r.InformationalMatches...)
		}
		matches, informational = append(matches, found...), append(informational, noted...)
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

// limited is what a scan of the section found that has just reached the limit, if
// there was one.
func (s *Scanner) scanDLPSection(ctx context.Context, whole sectionText, at textSection, asText, asCards bool, opts textDLPOptions, stops *sectionCounts, limited *TextDLPResult) TextDLPResult {
	res, _ := s.scanDLPSectionOwn(ctx, whole, at, asText, asCards, opts, stops, limited)
	return res
}

func (s *Scanner) scanDLPSectionOwn(ctx context.Context, whole sectionText, at textSection, asText, asCards bool, opts textDLPOptions, stops *sectionCounts, limited *TextDLPResult) (TextDLPResult, bool) {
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
	var key cleanScanKey
	reuse := false
	if whole.copied == 0 && !whole.confirms {
		key, reuse = s.sectionKey(ctx, variant, body[left:at.start], section, body[at.end:right])
		if reuse {
			if known, ok := s.sectionResults.lookup(key); ok && ctx.Err() == nil {
				return TextDLPResult{Matches: known.matches, InformationalMatches: known.informational}, true
			}
		}
	}
	if stops.Load() >= sectionStops {
		return TextDLPResult{Matches: []TextDLPMatch{uninspectableEncodedContentMatch()}}, false
	}
	var scan func(ctx context.Context, part string, partStart, partEnd int) (TextDLPResult, bool)
	scan = func(ctx context.Context, part string, partStart, partEnd int) (TextDLPResult, bool) {
		if !whole.syntheticDecoded && whole.mayHaveCutCarrier(partStart, partEnd) {
			if rest, cut := whole.cutCarriersIn(partStart, partEnd); len(cut) > 0 {
				var r TextDLPResult
				for _, c := range cut {
					cr := c.scanDLP(ctx, s, whole.text[c.start:c.end], asText, asCards, opts)
					r.Incomplete = r.Incomplete || cr.Incomplete
					r.Matches = append(r.Matches, cr.Matches...)
					r.InformationalMatches = append(slices.Clip(r.InformationalMatches), cr.InformationalMatches...)
				}
				more, _ := scan(ctx, rest, -1, -1)
				r.Incomplete = r.Incomplete || more.Incomplete
				r.Matches = append(r.Matches, more.Matches...)
				r.InformationalMatches = append(slices.Clip(r.InformationalMatches), more.InformationalMatches...)
				r.Clean = len(r.Matches) == 0 && !r.Incomplete
				return r, false // the whole text answers for the cut carrier
			}
		}
		var scanCtx context.Context
		var done func() bool
		if whole.syntheticDecoded {
			scanCtx, done = syntheticSectionScanContext(ctx)
		} else {
			scanCtx, done = sectionScanContext(ctx)
		}
		text, cards := "", ""
		if asText {
			text = part
		}
		if asCards {
			cards = part
		}
		r := s.scanTextDLPViews(scanCtx, text, cards, opts)
		own := done()
		if whole.syntheticDecoded && slices.ContainsFunc(r.Matches, isUnreadableFile) {
			r.Matches = slices.DeleteFunc(slices.Clone(r.Matches), isUnreadableFile)
			r.Clean = len(r.Matches) == 0 && !r.Incomplete
			own = false
		}
		return r, own
	}
	var result TextDLPResult
	own := true
	if limited != nil {
		result = *limited
	} else {
		result, own = scan(context.WithValue(ctx, decodeCandidatesKey{}, sectionCandidates), section, at.start, at.end)
	}
	inPieces := limitedByDecoding(result) && ctx.Err() == nil
	if inPieces {
		result.Matches, result.InformationalMatches = withoutDecodingLimit(result.Matches), slices.Clip(result.InformationalMatches)
		cutPiece := sectionText{text: section}
		mergedFiles := make(map[*textCarrier]bool)
		finished := readInPieces(ctx, section, stops, func(ctx context.Context, p sectionPiece) bool {
			pStart, pEnd := -1, -1
			if p.start >= 0 {
				pStart, pEnd = at.start+p.start, at.start+p.end
			}
			// A file the piece cuts is scanned whole, on its own. Its findings
			// are not matches of this piece, so the piece-edge check must not
			// see them. They are merged back after that check.
			part, cut := whole.splitCutCarriers(p.text, pStart, pEnd)
			scanStart, scanEnd := pStart, pEnd
			if len(cut) > 0 {
				scanStart, scanEnd = -1, -1
			}
			r, pieceOwn := scan(ctx, part, scanStart, scanEnd)
			own = own && pieceOwn && len(cut) == 0
			r = s.dropCutDLPAnchors(r, nil, nil, func(marker string) TextDLPResult {
				confirmCtx, _ := syntheticSectionScanContext(ctx)
				marked := cutPiece.marked(textSection{p.start, p.end}, part, marker)
				text, cards := "", ""
				if asText {
					text = marked.text
				}
				if asCards {
					cards = marked.text
				}
				return s.scanTextDLPViews(confirmCtx, text, cards, opts)
			})
			// A piece is its own string, so an absolute start or end can match
			// in the middle of the section. The marker cannot stop a class that
			// consumes it, and this section is not cut again when it is the
			// whole text. Line anchors stay with the marker check.
			r = s.dropDisplacedAbsoluteDLP(r, p.start, p.end, len(section))
			if !limitedByDecoding(r) && len(p.wide) > len(p.text) && len(r.Matches)+len(r.InformationalMatches) > 0 {
				wStart, wEnd := -1, -1
				if p.wideStart >= 0 {
					wStart, wEnd = at.start+p.wideStart, at.start+p.wideEnd
				}
				confirmed, wideOwn := scan(ctx, p.wide, wStart, wEnd)
				own = own && wideOwn
				r.Matches, r.InformationalMatches = confirmFindings(r, confirmed)
			}
			pieceLimited := limitedByDecoding(r)
			result.Incomplete = result.Incomplete || r.Incomplete
			result.Matches = append(result.Matches, withoutDecodingLimit(r.Matches)...)
			result.InformationalMatches = append(result.InformationalMatches, r.InformationalMatches...)
			if fresh := unmergedFiles(cut, mergedFiles); len(fresh) > 0 {
				result = mergeCutCarrierDLP(result, whole.text, fresh, func(c *textCarrier, full string) TextDLPResult {
					return c.scanDLP(ctx, s, full, asText, asCards, opts)
				})
			}
			return ctx.Err() == nil && !pieceLimited
		})
		if !finished {
			result.Matches = append(result.Matches, uninspectableEncodedContentMatch())
			own = own && !stops.spent()
		} else {
			sectionForDecode := section
			if !whole.syntheticDecoded {
				if rest, cut := whole.cutCarriersIn(at.start, at.end); len(cut) > 0 {
					sectionForDecode = rest
					own = false
					for _, c := range unmergedFiles(cut, mergedFiles) {
						cr := c.scanDLP(ctx, s, whole.text[c.start:c.end], asText, asCards, opts)
						result.Incomplete = result.Incomplete || cr.Incomplete
						result.Matches = append(result.Matches, cr.Matches...)
						result.InformationalMatches = append(result.InformationalMatches, cr.InformationalMatches...)
					}
				}
			}
			copies, settled := whole.copiesOf(ctx, sectionForDecode, false)
			for _, body := range copies {
				r, copyOwn := s.scanDLPSectionOwn(ctx, body, textSection{0, len(body.text)}, asText, asCards, opts, stops, nil)
				own = own && copyOwn
				result.Incomplete = result.Incomplete || r.Incomplete
				result.Matches = append(result.Matches, r.Matches...)
				result.InformationalMatches = append(result.InformationalMatches, r.InformationalMatches...)
			}
			own = own && (!limitedByDecoding(result) || !stops.spent())
			if !settled && !limitedByDecoding(result) {
				result.Matches = append(result.Matches, uninspectableEncodedContentMatch())
			}
		}
		result.Clean = len(result.Matches) == 0 && !result.Incomplete
	}
	if limitedByDecoding(result) {
		stops.Add(1)
	} else if !inPieces && len(wide) > len(section) && len(result.Matches)+len(result.InformationalMatches) > 0 {
		confirmed, wideOwn := scan(ctx, wide, left, right)
		own = own && wideOwn
		result.Matches, result.InformationalMatches = confirmFindings(result, confirmed)
		result.Clean = len(result.Matches) == 0 && !result.Incomplete
	}
	if reuse && own {
		s.rememberSection(ctx, key, result)
	}
	return result, own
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

// tokenViews are the parts of the view labels of text that was decoded from a token or
// a file. Its start is one whatever stands around the token.
var tokenViews = []string{
	encodingBase64, encodingBase32, encodingHex, encodingCompressed, encodingUnicodeTags, encodingDecimal, encodingOctal, encodingBinary,
}

// maybeCut reports whether a match can owe its anchor to a cut in the text.
func (s *Scanner) maybeCut(rule string, span MatchSpan) bool {
	_, anchored := s.anchoredRules[rule]
	return anchored && !slices.ContainsFunc(tokenViews, func(view string) bool { return strings.Contains(span.ViewLabel, view) })
}

// An unbounded expression can consume any finite cut marker. Confirm surviving
// anchor matches against the complete view before accepting them. Sections of
// each view are consecutive, so only the most recent result needs to be kept.
// Pieces are checked by their enclosing section, outside the section cache.
func viewConfirmation[T any](scan func(string) T) func(string) T {
	var last string
	var valid bool
	var result T
	return func(text string) T {
		if !valid || last != text {
			result = scan(text)
			last, valid = text, true
		}
		return result
	}
}

// A part of a text is scanned again with its cut ends marked if it names a rule that
// uses an anchor. What matches only without the marks owes it to the cut. A match at
// a true start or end lies inside a part around it as well, and is found there. The
// second scan only confirms: it is not remembered, and what it says of files that the
// marks or the cut damaged is ignored.

func (s *Scanner) dropCutDLPAnchors(r TextDLPResult, held map[string]bool, complete func() TextDLPResult, again func(string) TextDLPResult) TextDLPResult {
	suspect := func(m TextDLPMatch) bool { return !held[m.PatternName] && s.maybeCut(m.PatternName, m.span) }
	width := -1
	for _, m := range r.Matches {
		if suspect(m) {
			width = max(width, s.anchoredRules[m.PatternName])
		}
	}
	for _, m := range r.InformationalMatches {
		if suspect(m) {
			width = max(width, s.anchoredRules[m.PatternName])
		}
	}
	if width < 0 {
		return r
	}
	marked := again(cutMarker(width))
	// A part that reached the limit both times is divided further.
	if marked.Incomplete || limitedByDecoding(marked) && !limitedByDecoding(r) {
		return r
	}
	drop := func(m TextDLPMatch) bool {
		if !suspect(m) {
			return false
		}
		if len(repeatedFindings([]TextDLPMatch{m}, marked)) == 0 {
			return true
		}
		if complete == nil {
			return false
		}
		view := complete()
		return !view.Incomplete && !HasInspectionLimit(view.Matches) && len(repeatedFindings([]TextDLPMatch{m}, view)) == 0
	}
	r.Matches = slices.DeleteFunc(slices.Clone(r.Matches), drop)
	r.InformationalMatches = slices.DeleteFunc(slices.Clone(r.InformationalMatches), drop)
	r.Clean = len(r.Matches) == 0 && !r.Incomplete
	return r
}

func (s *Scanner) dropCutWordingAnchors(r ResponseScanResult, held map[string]bool, complete func() ResponseScanResult, again func(string) ResponseScanResult) ResponseScanResult {
	suspect := func(m ResponseMatch) bool { return !held[m.PatternName] && s.maybeCut(m.PatternName, m.span) }
	width := -1
	for _, m := range r.Matches {
		if suspect(m) {
			width = max(width, s.anchoredRules[m.PatternName])
		}
	}
	for _, m := range r.WarnedMatches {
		if suspect(m) {
			width = max(width, s.anchoredRules[m.PatternName])
		}
	}
	if width < 0 {
		return r
	}
	marked := again(cutMarker(width))
	if marked.Failed() && (!isInjectionDecodingLimit(marked) || !isInjectionDecodingLimit(r)) {
		return r
	}
	drop := func(m ResponseMatch) bool {
		if !suspect(m) {
			return false
		}
		same := func(w ResponseMatch) bool { return w.PatternName == m.PatternName }
		if !slices.ContainsFunc(marked.Matches, same) && !slices.ContainsFunc(marked.WarnedMatches, same) {
			return true
		}
		if complete == nil {
			return false
		}
		view := complete()
		return !view.Failed() && !view.InspectionIncomplete && !slices.ContainsFunc(view.Matches, same) && !slices.ContainsFunc(view.WarnedMatches, same)
	}
	found := len(r.Matches)
	r.Matches = slices.DeleteFunc(slices.Clone(r.Matches), drop)
	r.WarnedMatches = slices.DeleteFunc(slices.Clone(r.WarnedMatches), drop)
	if found > 0 && len(r.Matches) == 0 && !r.Failed() {
		r.Clean = true
	}
	s.setInjectionAssessment(&r, r.Assessment.Status != AssessmentNotAssessed)
	return r
}

// marked returns the part of t between two places with its cut ends marked, as a text
// of its own. Places below zero are cuts.
func (t *sectionText) marked(at textSection, part, marker string) sectionText {
	if at.start != 0 {
		part = marker + "~" + part
	}
	if at.end != len(t.text) {
		part += "~" + marker
	}
	body := sectionText{text: part, carriers: new(textCarriers), syntheticDecoded: t.syntheticDecoded, copied: t.copied, confirms: true}
	body.places()
	return body
}

// A single file can span many pieces. Merge its whole-file result once
// per section without changing the shared carrier index.
func unmergedFiles(files []*textCarrier, merged map[*textCarrier]bool) []*textCarrier {
	var fresh []*textCarrier
	for _, file := range files {
		if !merged[file] {
			merged[file] = true
			fresh = append(fresh, file)
		}
	}
	return fresh
}

// splitCutCarriers returns part with any cut compressed carriers from t replaced
// by spaces, along with those full carriers. Intact carrier findings never owe an
// anchor to a section or piece boundary, and leaving a truncated carrier slice in
// a marked rescan both drops real anchored DLP findings and fails wording rescans.
func (t *sectionText) splitCutCarriers(part string, start, end int) (string, []*textCarrier) {
	if !t.syntheticDecoded && t.mayHaveCutCarrier(start, end) {
		if rest, cut := t.cutCarriersIn(start, end); len(cut) > 0 {
			return rest, cut
		}
	}
	return part, nil
}

func mergeCutCarrierDLP(res TextDLPResult, fullText string, cut []*textCarrier, scan func(*textCarrier, string) TextDLPResult) TextDLPResult {
	if len(cut) == 0 {
		return res
	}
	res.Matches = slices.Clip(res.Matches)
	res.InformationalMatches = slices.Clip(res.InformationalMatches)
	for _, c := range cut {
		cr := scan(c, fullText[c.start:c.end])
		res.Incomplete = res.Incomplete || cr.Incomplete
		res.Matches = append(res.Matches, cr.Matches...)
		res.InformationalMatches = append(res.InformationalMatches, cr.InformationalMatches...)
	}
	res.Clean = len(res.Matches) == 0 && !res.Incomplete
	return res
}

func (s *Scanner) mergeCutCarrierInjection(ctx context.Context, res ResponseScanResult, fullText string, cut []*textCarrier) ResponseScanResult {
	if len(cut) == 0 {
		return res
	}
	parts := make([]ResponseScanResult, 0, len(cut)+1)
	for _, c := range cut {
		parts = append(parts, c.scanInjection(ctx, s, fullText[c.start:c.end]))
	}
	parts = append(parts, res)
	return mergeInjectionSections(parts)
}

// matchWholeWording matches the wording rules on a whole text as it is.
func (s *Scanner) matchWholeWording(ctx context.Context, text string) ResponseScanResult {
	outbound := context.WithValue(ctx, outboundInjectionContextKey{}, true)
	return s.scanResponseMatchesWithOptions(outbound, text, "", nil, responseScanOptions{skipEncodedDecode: true}, newResponseMatchMemo(len(text)))
}

// expressionUsesAnchor reports whether any branch of re matches the start or
// end of the text or of a line. Even when another branch matches without an
// anchor (such as `(?:^|[.!?:]\s+)`), a section or piece cut can still supply
// a synthetic boundary that triggers the anchored branch.
func expressionUsesAnchor(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginText, syntax.OpEndText, syntax.OpBeginLine, syntax.OpEndLine:
		return true
	}
	return slices.ContainsFunc(re.Sub, expressionUsesAnchor)
}

// A piece can only rule out a match when every way to match requires
// the same missing document edge. Line boundaries can occur inside a piece.
type anchorEdge uint8

const (
	needsStart anchorEdge = 1 << iota
	needsEnd
)

func requiredEdges(re *syntax.Regexp) anchorEdge {
	switch re.Op {
	case syntax.OpBeginText:
		return needsStart
	case syntax.OpEndText:
		return needsEnd
	case syntax.OpCapture, syntax.OpPlus, syntax.OpConcat:
		var edges anchorEdge
		for _, child := range re.Sub {
			edges |= requiredEdges(child)
		}
		return edges
	case syntax.OpAlternate:
		edges := needsStart | needsEnd
		for _, child := range re.Sub {
			edges &= requiredEdges(child)
		}
		return edges
	case syntax.OpRepeat:
		if re.Min > 0 {
			return requiredEdges(re.Sub[0])
		}
	}
	return 0
}

// anchoredRuleWidths maps each rule that uses a start/end anchor to the bounded
// ASCII width needed for its cut marker. Sizing per rule keeps unrelated wide
// rules from bloating rescans for narrow ones.
func anchoredRuleWidths(sets ...[]*compiledPattern) (map[string]int, map[string]anchorEdge) {
	var widths map[string]int
	edges := make(map[string]anchorEdge)
	var unbounded func(*syntax.Regexp) (responseWindowWidth, bool)
	unbounded = func(sub *syntax.Regexp) (responseWindowWidth, bool) {
		return responseRegexpWidthWith(sub, 1, unbounded)
	}
	for _, p := range slices.Concat(sets...) {
		if p.re == nil {
			continue
		}
		tree, err := syntax.Parse(p.re.String(), syntax.Perl)
		if err != nil {
			edges[p.name] = 0
			continue
		}
		// Different compiled forms and rules may share the same display name.
		required := requiredEdges(tree)
		if previous, ok := edges[p.name]; ok {
			required &= previous
		}
		edges[p.name] = required
		if !expressionUsesAnchor(tree) {
			continue
		}
		if widths == nil {
			widths = make(map[string]int)
		}
		// Count bounded parts on either side of, and inside, unbounded repeats.
		// A trailing .*, leading .*, or +/{min,} wrapper must not discard a
		// bounded prefix or suffix. The marker is ASCII, so each character costs
		// one byte.
		w, ok := responseRegexpWidthWith(tree, 1, unbounded)
		ruleWidth := w.fixed
		if !ok {
			ruleWidth = responseWindowMaxWidth
		}
		if prev, exists := widths[p.name]; !exists || ruleWidth > prev {
			widths[p.name] = ruleWidth
		}
	}
	return widths, edges
}

// absoluteAnchorMiss reports that a match of name can only have used an
// absolute text edge that this piece does not include. A line anchor can still
// be real, so those rules stay.
func (s *Scanner) absoluteAnchorMiss(name string, span MatchSpan, missesStart, missesEnd bool) bool {
	edge := s.anchorEdges[name]
	return (missesStart && edge&needsStart != 0 || missesEnd && edge&needsEnd != 0) && s.maybeCut(name, span)
}

func (s *Scanner) dropDisplacedAbsoluteDLP(r TextDLPResult, start, end, docLen int) TextDLPResult {
	missesStart := start > 0
	missesEnd := end >= 0 && end < docLen
	if !missesStart && !missesEnd {
		return r
	}
	drop := func(m TextDLPMatch) bool { return s.absoluteAnchorMiss(m.PatternName, m.span, missesStart, missesEnd) }
	r.Matches = slices.DeleteFunc(slices.Clone(r.Matches), drop)
	r.InformationalMatches = slices.DeleteFunc(slices.Clone(r.InformationalMatches), drop)
	r.Clean = len(r.Matches) == 0 && !r.Incomplete
	return r
}

func (s *Scanner) dropDisplacedAbsoluteWording(r ResponseScanResult, start, end, docLen int) ResponseScanResult {
	missesStart := start > 0
	missesEnd := end >= 0 && end < docLen
	if !missesStart && !missesEnd {
		return r
	}
	drop := func(m ResponseMatch) bool { return s.absoluteAnchorMiss(m.PatternName, m.span, missesStart, missesEnd) }
	found := len(r.Matches)
	r.Matches = slices.DeleteFunc(slices.Clone(r.Matches), drop)
	r.WarnedMatches = slices.DeleteFunc(slices.Clone(r.WarnedMatches), drop)
	if found > 0 && len(r.Matches) == 0 && !r.Failed() {
		r.Clean = true
	}
	s.setInjectionAssessment(&r, r.Assessment.Status != AssessmentNotAssessed)
	return r
}

// cutMarker builds a marker that bounded rules up to width characters cannot
// cross from a false line boundary. Alternating word, space, and non-word
// punctuation defeats unbounded \w, \W, \s, and \S runs; each "x ~" unit
// contributes two non-space bytes, and marked places "~" adjacent to the part.
func cutMarker(width int) string {
	return strings.Repeat("x ~", max(1, width/2)) + "x"
}

// noFindings is shared by all results without one.
var noFindings = &sectionResult{}

// confirmFindings returns the findings of a scan that repeat in one with more text
// around it, or all of them if that one did not finish.
func confirmFindings(found, wide TextDLPResult) (matches, informational []TextDLPMatch) {
	if limitedByDecoding(wide) || wide.Incomplete {
		return found.Matches, found.InformationalMatches
	}
	return repeatedFindings(found.Matches, wide), repeatedFindings(found.InformationalMatches, wide)
}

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

// prepareWrittenDLPText applies the same verified-image and official AWS doc
// example preprocessing that scanTextForDLPDetectorsInner runs before pattern
// matching, so whole-text passes neither false-block benign inputs nor miss
// credentials split around a verified image data URL.
func prepareWrittenDLPText(text string) string {
	return redactOfficialAWSExampleCredentialsForDocs(exciseImagesRetainingDecodedForDLP(text))
}

// MatchTextAsWritten matches the core and the configured rules on a text as it is,
// including whitespace-compacted plaintext, without decoding any of it. It has no
// limit and takes a moment for megabytes.
func (s *Scanner) MatchTextAsWritten(text string) []TextDLPMatch {
	text = prepareWrittenDLPText(text)
	cleaned := normalize.ForDLP(text)
	var lowered dlpLoweredBytes
	lowered.add(cleaned)
	matches := append(s.matchCoreDLPPatternsLowered(cleaned, text, "", &lowered, nil), s.matchDLPPatternsLowered(cleaned, "", text, &lowered, textDLPAllPatterns)...)
	if strings.Contains(cleaned, ".") {
		if dotless := removeHostnameDots(cleaned); dotless != cleaned {
			var dotLowered dlpLoweredBytes
			dotLowered.add(dotless)
			matches = append(matches, s.matchCoreDLPPatternsLowered(dotless, text, "subdomain", &dotLowered, nil)...)
			matches = append(matches, s.matchDLPPatternsLowered(dotless, "subdomain", cleaned, &dotLowered, textDLPNonCardPatterns)...)
		}
	}
	if compacted, offsets := compactTextDLPWhitespaceWithOffsets(cleaned); compacted != cleaned {
		matches = append(matches, s.matchCoreDLPWhitespaceView(compacted, cleaned, offsets, nil)...)
		matches = append(matches, s.matchDLPPatternsInWhitespaceView(compacted, cleaned, text, offsets, nil, nil)...)
	}
	return deduplicateMatches(matches)
}

// matchWholeText matches the non-card core and configured rules on a whole text
// as it is written, including dot-collapsed and whitespace-compacted views. A
// match can be longer than a section, or cross a JSON join dot or verified image.
func (s *Scanner) matchWholeText(text string) []TextDLPMatch {
	text = prepareWrittenDLPText(text)
	cleaned := normalize.ForDLP(text)
	var lowered dlpLoweredBytes
	lowered.add(cleaned)
	matches := append(
		s.matchCoreDLPPatternsLowered(cleaned, text, "", &lowered, nil),
		s.matchDLPPatternsLowered(cleaned, "", text, &lowered, textDLPNonCardPatterns)...,
	)
	if strings.Contains(cleaned, ".") {
		if dotless := removeHostnameDots(cleaned); dotless != cleaned {
			var dotLowered dlpLoweredBytes
			dotLowered.add(dotless)
			matches = append(matches, s.matchCoreDLPPatternsLowered(dotless, text, "subdomain", &dotLowered, nil)...)
			matches = append(matches, s.matchDLPPatternsLowered(dotless, "subdomain", cleaned, &dotLowered, textDLPNonCardPatterns)...)
		}
	}
	if compacted, offsets := compactTextDLPWhitespaceWithOffsets(cleaned); compacted != cleaned {
		matches = append(matches, s.matchCoreDLPWhitespaceView(compacted, cleaned, offsets, nil)...)
		matches = append(matches, s.matchDLPPatternsInWhitespaceView(compacted, cleaned, text, offsets, nil, nil)...)
	}
	return matches
}

// ScanJoinedTextForInjection is the wording counterpart of ScanJoinedTextForDLP.
func (s *Scanner) ScanJoinedTextForInjection(ctx context.Context, text string) ResponseScanResult {
	if len(text) <= sectionWholeBytes {
		whole := s.ScanResponseOutbound(ctx, text)
		if !isInjectionDecodingLimit(whole) || ctx.Err() != nil {
			return whole
		}
		return s.scanInjectionSections(ctx, text, s.foundBeforeLimit(whole))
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
		return ResponseScanResult{InspectionIncomplete: true, ScanError: injectionDecodeLimitReason, Assessment: unfinishedAssessment}
	}
	result := s.ScanRequestFieldForInjection(scanCtx, text)
	own := done()
	worth := touched != nil && touched.Load()
	if isInjectionDecodingLimit(result) && ctx.Err() == nil {
		worth = true
		if scanCtx = ctx; reuse {
			scanCtx, done = sectionScanContext(ctx)
		}
		result = s.scanInjectionSections(scanCtx, text, s.foundBeforeLimit(result))
		own = done() && own
	}
	if own && ctx.Err() == nil && (!isInjectionDecodingLimit(result) || !stops.spent()) {
		if field, clean := cleanInjectionResult(result); !clean {
			s.rememberPhrases(phraseKey, text, result)
		} else if worth {
			s.cleanFieldInjection.remember(key, field)
		}
	}
	return result
}

// foundBeforeLimit is what a scan found before it reached the decoding limit.
// Its findings keep AssessmentFinding; a limit with no findings leaves no
// assessment of its own so the completed pieces or sections supply it.
func (s *Scanner) foundBeforeLimit(whole ResponseScanResult) ResponseScanResult {
	whole.InspectionIncomplete, whole.ScanError, whole.compressionStarved = false, "", false
	whole.Clean = len(whole.Matches) == 0
	if len(whole.Matches)+len(whole.WarnedMatches)+len(whole.ObservedCoreMatches)+len(whole.SuppressedMatches) > 0 || whole.StegoDetected {
		s.setInjectionAssessment(&whole, false)
	} else {
		whole.Assessment = InjectionAssessment{}
	}
	return whole
}

func (s *Scanner) scanInjectionSections(caller context.Context, text string, results ...ResponseScanResult) ResponseScanResult {
	ctx, _ := BufferInjectionWarnings(caller) // reported once, below
	known := len(results) > 0
	written := s.matchWholeWording(ctx, text)
	results = append(results, written)
	held := make(map[string]bool) // rules that match in the whole text
	for _, m := range slices.Concat(written.Matches, written.WarnedMatches) {
		held[m.PatternName] = true
	}
	stops := sectionStopsFrom(ctx)
	bodies, sections, settled := sectionsWithCopies(ctx, text, sectionContextBytes, true)
	if !settled {
		results = append(results, ResponseScanResult{InspectionIncomplete: true, ScanError: injectionDecodeLimitReason})
	}
	// Text that is one section has just reached the limit.
	limited := known && len(sections) == 1 && bodies[0].text == text
	first := len(results)
	results = append(results, make([]ResponseScanResult, len(sections))...)
	s.runSections(ctx, len(sections), func(i int) {
		results[first+i] = s.scanInjectionSection(ctx, bodies[i], sections[i], stops, limited)
	})
	confirms := new(sectionCounts)
	scanView := func(body string) ResponseScanResult {
		confirmCtx, _ := syntheticSectionScanContext(ctx)
		return s.ScanResponseOutbound(confirmCtx, body)
	}
	confirmView, uncutView := viewConfirmation(scanView), viewConfirmation(scanView)
	for i, at := range sections {
		if bodies[i].uncut != nil {
			results[first+i] = s.dropShortenedWording(results[first+i], held, bodies[i].uncut, uncutView)
		}
		if at == (textSection{0, len(bodies[i].text)}) {
			continue // nothing was cut
		}
		results[first+i] = s.dropCutWordingAnchors(results[first+i], held, func() ResponseScanResult { return confirmView(bodies[i].text) }, func(marker string) ResponseScanResult {
			confirmCtx, _ := syntheticSectionScanContext(ctx)
			part, cut := bodies[i].splitCutCarriers(bodies[i].text[at.start:at.end], at.start, at.end)
			body := bodies[i].marked(at, part, marker)
			res := s.scanInjectionSection(confirmCtx, body, textSection{0, len(body.text)}, confirms, false)
			return s.mergeCutCarrierInjection(confirmCtx, res, bodies[i].text, cut)
		})
	}
	result := mergeInjectionSections(results)
	if err := ctx.Err(); err != nil && !result.Failed() {
		result.Clean, result.ScanError, result.Assessment = false, err.Error(), unfinishedAssessment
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
		bare = s.foundBeforeLimit(result)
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
		s.setInjectionAssessment(&result, false)
	}
	return result, true
}

func (s *Scanner) scanInjectionSection(ctx context.Context, whole sectionText, at textSection, stops *sectionCounts, limited bool) ResponseScanResult {
	res, _ := s.scanInjectionSectionOwn(ctx, whole, at, stops, limited)
	return res
}

func (s *Scanner) scanInjectionSectionOwn(ctx context.Context, whole sectionText, at textSection, stops *sectionCounts, limited bool) (ResponseScanResult, bool) {
	section := whole.text[at.start:at.end]
	scope, reuse := cleanScanContext(ctx)
	reuse = reuse && scope.body == nil && whole.copied == 0 && !whole.confirms
	var key cleanScanKey
	if reuse {
		key = s.cleanFieldInjection.key(cleanScanSection, scope.requester, section)
		if known, ok := s.cleanFieldInjection.lookup(key); ok && ctx.Err() == nil {
			return known.result(), true
		}
	}
	phraseKey := cleanScanKey{}
	if reuse {
		phraseKey = s.sectionPhrases.key(cleanScanSection, scope.requester, section)
		if known, ok := s.recallPhrases(ctx, phraseKey, section); ok {
			return known, true
		}
	}
	if stops.Load() >= sectionStops {
		return ResponseScanResult{InspectionIncomplete: true, ScanError: injectionDecodeLimitReason}, false
	}
	var scan func(ctx context.Context, part string, partStart, partEnd int) (ResponseScanResult, bool)
	scan = func(ctx context.Context, part string, partStart, partEnd int) (ResponseScanResult, bool) {
		if !whole.syntheticDecoded && whole.mayHaveCutCarrier(partStart, partEnd) {
			if rest, cut := whole.cutCarriersIn(partStart, partEnd); len(cut) > 0 {
				parts := make([]ResponseScanResult, 0, len(cut)+1)
				for _, c := range cut {
					parts = append(parts, c.scanInjection(ctx, s, whole.text[c.start:c.end]))
				}
				more, _ := scan(ctx, rest, -1, -1)
				parts = append(parts, more)
				return mergeInjectionSections(parts), false
			}
		}
		var scanCtx context.Context
		var done func() bool
		if whole.syntheticDecoded {
			scanCtx, done = syntheticSectionScanContext(ctx)
		} else {
			scanCtx, done = sectionScanContext(ctx)
		}
		r := s.ScanResponseOutbound(scanCtx, part)
		own := done()
		if whole.syntheticDecoded && isUnreadableFileError(r) {
			r, own = s.foundBeforeLimit(r), false
			s.setInjectionAssessment(&r, !IsBlankInjectionView(part))
		}
		return r, own
	}
	result, own := ResponseScanResult{Clean: true, InspectionIncomplete: true, ScanError: injectionDecodeLimitReason}, true
	if !limited {
		result, own = scan(context.WithValue(ctx, decodeCandidatesKey{}, sectionCandidates), section, at.start, at.end)
	}
	if isInjectionDecodingLimit(result) && ctx.Err() == nil {
		pieces := []ResponseScanResult{s.foundBeforeLimit(result)}
		cutPiece := sectionText{text: section}
		mergedFiles := make(map[*textCarrier]bool)
		finished := readInPieces(ctx, section, stops, func(ctx context.Context, p sectionPiece) bool {
			pStart, pEnd := -1, -1
			if p.start >= 0 {
				pStart, pEnd = at.start+p.start, at.start+p.end
			}
			// Same as the DLP piece loop: a file this piece cuts is scanned whole.
			// Piece-edge filtering applies only to the piece text.
			part, cut := whole.splitCutCarriers(p.text, pStart, pEnd)
			scanStart, scanEnd := pStart, pEnd
			if len(cut) > 0 {
				scanStart, scanEnd = -1, -1
			}
			r, pieceOwn := scan(ctx, part, scanStart, scanEnd)
			own = own && pieceOwn && len(cut) == 0
			r = s.dropCutWordingAnchors(r, nil, nil, func(marker string) ResponseScanResult {
				confirmCtx, _ := syntheticSectionScanContext(ctx)
				marked := cutPiece.marked(textSection{p.start, p.end}, part, marker)
				return s.ScanResponseOutbound(confirmCtx, marked.text)
			})
			r = s.dropDisplacedAbsoluteWording(r, p.start, p.end, len(section))
			limited := isInjectionDecodingLimit(r)
			if limited {
				r = s.foundBeforeLimit(r)
			}
			pieces = append(pieces, r)
			for _, c := range unmergedFiles(cut, mergedFiles) {
				pieces = append(pieces, c.scanInjection(ctx, s, whole.text[c.start:c.end]))
			}
			return ctx.Err() == nil && !limited
		})
		if !finished {
			pieces = append(pieces, ResponseScanResult{InspectionIncomplete: true, ScanError: injectionDecodeLimitReason})
			own = own && !stops.spent()
		} else {
			sectionForDecode := section
			if !whole.syntheticDecoded {
				if rest, cut := whole.cutCarriersIn(at.start, at.end); len(cut) > 0 {
					sectionForDecode = rest
					own = false
					for _, c := range unmergedFiles(cut, mergedFiles) {
						pieces = append(pieces, c.scanInjection(ctx, s, whole.text[c.start:c.end]))
					}
				}
			}
			copies, settled := whole.copiesOf(ctx, sectionForDecode, true)
			decodedLimited := false
			for _, body := range copies {
				r, copyOwn := s.scanInjectionSectionOwn(ctx, body, textSection{0, len(body.text)}, stops, false)
				own = own && copyOwn
				decodedLimited = decodedLimited || isInjectionDecodingLimit(r)
				pieces = append(pieces, r)
			}
			own = own && (!decodedLimited || !stops.spent())
			if !settled && !decodedLimited {
				pieces = append(pieces, ResponseScanResult{InspectionIncomplete: true, ScanError: injectionDecodeLimitReason})
			}
		}
		result = mergeInjectionSections(pieces)
	}
	if isInjectionDecodingLimit(result) {
		stops.Add(1)
	}
	if reuse && own && ctx.Err() == nil {
		if field, clean := cleanInjectionResult(result); clean {
			s.cleanFieldInjection.remember(key, field)
		} else {
			s.rememberPhrases(phraseKey, section, result)
		}
	}
	return result, own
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
			r.compressionStarved = merged.compressionStarved
		}
		if i > 0 {
			if r.Assessment.Checker == "" {
				r.Assessment = merged.Assessment
			} else if merged.Assessment.Checker != "" && !merged.Assessment.IsBenign() && r.Assessment.InspectionCompleted() {
				r.Assessment = merged.Assessment
			}
		}
		merged = r
	}
	// A part that was read says nothing about one that was not.
	if merged.Failed() || merged.InspectionIncomplete {
		merged.Assessment = unfinishedAssessment
	}
	return merged
}

var unfinishedAssessment = InjectionAssessment{Checker: InjectionCheckerBasic, Status: AssessmentIncomplete}
