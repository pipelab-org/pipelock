// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/binary"
	"slices"
	"strings"
	"unicode/utf8"
	"unsafe"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/seedprotect"
)

// One request body reaches the scanner many times: field by field, joined in two
// orders, as the document itself, and each of those again for every escape
// decoder that changes a few bytes of it. These texts consist of the same
// stretches. So largeText reads a view stretch by stretch, and keeps what it
// learned about each for the next view that has it.
//
// A stretch ends only where nothing that a check follows can go on:
//
//	a letter and a quote, or a letter, punctuation and a space
//
// Either ends a segment, a URL, a Base58 token, a word and an encoded run with
// its padding. Without its spaces the text still has the quote or punctuation. No
// card number goes on past a letter, and a stretch is read together with the
// bytes since the letter before it. These characters are inert in normalization
// (normalize.segmentTable), so the normalized text is what its stretches
// normalize to. TestStretchCuts checks each of these properties.
//
// Four things do go on: a literal or expression read halfway, a known value,
// whose encoded form may have anything in between, a canary token, which is also
// read without separators and from character codes, and a phrase of seed words.
// Their automata are resumed. What is kept about a stretch therefore belongs to
// the state it was entered in, and says in what state it was left.
//
// Where a check cannot rule something out, the stretch says so and the check
// decides over the whole view, as it does without stretches.

// stretchReading is a form of the normalized text that patterns are matched on.
type stretchReading int

const (
	readPlain   stretchReading = iota
	readDotless                // without the dots between hostname labels
	readCompact                // without whitespace
	stretchReadings
)

type stretchState struct {
	patterns [stretchReadings]screenState
	known    [2]knownValueState // in the normalized text and in the text itself
	canary   uint32             // in the text without separators
	codes    uint32             // and in what its character codes spell
	seeds    uint8              // neighbouring seed words read so far, or stretchSeeds
}

// stretchSeeds is more seed words than any phrase needs. A stretch that has enough of
// them for one is left with it, so the next stretch says whether they go on.
const stretchSeeds = 0x7f

// stretchText is a stretch as it is read.
type stretchText struct {
	text string // with its context
	skip uint8  // length of the context, which was read with the stretch before
}

// stretchReads are the readings of one stretch, by the checks that were made and
// the state they were entered in.
type stretchReads map[stretchText][]stretchRead

type stretchRead struct {
	role  largeRole
	in    stretchState
	facts *stretchFacts
}

type stretchOpen uint16

const (
	openPlainIBAN stretchOpen = 1 << iota // one bit for each reading
	openDotlessIBAN
	openCompactIBAN
	openCards
	openBreaks
	openURL
	openWIF
	openSeeds
	openPieces
	openWrapper
)

// stretchFacts is what one stretch adds to a view. Its strings and slices are
// never changed.
type stretchFacts struct {
	out     stretchState
	hits    [stretchReadings][]screenHit // from the start of the stretch
	size    [stretchReadings]int
	differs [stretchReadings]bool // from the plain reading
	open    stretchOpen           // checks left to the whole view
	census  textCensus
}

// hitBytes bounds what the hits take up.
func (f *stretchFacts) hitBytes() int {
	size := 0
	for _, hits := range f.hits {
		size += cap(hits) * int(unsafe.Sizeof(screenHit{}))
	}
	return size
}

const (
	// stretchReach is how far a cut looks on both sides for a better one, which
	// sets the usual length of a stretch.
	stretchReach = 384
	// stretchMinBytes keeps the bookkeeping small next to the reading.
	stretchMinBytes = 128
)

// largeTextDenseCuts makes every possible cut, for tests.
var largeTextDenseCuts bool

// stretchBytes marks the bytes a stretch can end with, stretchPunctuation those
// that can stand between a letter and a space there.
var stretchBytes, stretchPunctuation = [256]bool{' ': true, '"': true, '\'': true},
	[256]bool{',': true, ';': true, ':': true, '(': true, ')': true, '[': true, ']': true, '{': true, '}': true, '"': true, '\'': true}

// stretchCuts finds where the stretches of a text end. Each possible cut has a
// rank, made from the bytes before it, and one is taken when none within
// stretchReach ranks lower. So where a text is cut depends on nothing but the text
// around the cut: two texts that share a passage share its stretches, wherever it
// stands, and even one with little variety is cut regularly.
type stretchCuts struct {
	cuts []int
	open []stretchCandidate // none ranks below the ones before it
}

type stretchCandidate struct {
	at, rank int
	lower    int // the last lower-ranked cut before this one
}

// of returns the ends of the stretches of text, in order. The result is good until
// the next call.
func (c *stretchCuts) of(text string) []int {
	c.cuts, c.open = c.cuts[:0], c.open[:0]
	for at := 9; at < len(text); at++ {
		if !stretchBytes[text[at-1]] || !isASCIIAlphaByte(text[at-stretchContext(text, at)]) ||
			text[at-1] == ' ' && !stretchPunctuation[text[at-2]] {
			continue
		}
		if largeTextDenseCuts {
			c.cuts = append(c.cuts, at)
			continue
		}
		before := binary.LittleEndian.Uint64([]byte(text[at-8 : at]))
		next := stretchCandidate{at: at, rank: int(before * 0x9e3779b97f4a7c15 >> 40), lower: -stretchReach}
		for len(c.open) > 0 {
			last := c.open[len(c.open)-1]
			if last.rank <= next.rank {
				if next.lower = last.at; last.rank == next.rank {
					next.lower = last.lower
				}
				break
			}
			c.take(last, at)
			c.open = c.open[:len(c.open)-1]
		}
		c.open = append(c.open, next)
	}
	for _, last := range c.open {
		c.take(last, len(text)+stretchReach)
	}
	slices.Sort(c.cuts)
	kept, from := c.cuts[:0], 0
	for _, at := range c.cuts {
		if at-from >= stretchMinBytes || largeTextDenseCuts {
			kept, from = append(kept, at), at
		}
	}
	c.cuts = append(kept, len(text))
	return c.cuts
}

// take keeps a cut when the nearest lower-ranked ones are far enough away. next is
// the one behind it.
func (c *stretchCuts) take(cut stretchCandidate, next int) {
	if cut.at-cut.lower >= stretchReach && next-cut.at >= stretchReach {
		c.cuts = append(c.cuts, cut.at)
	}
}

// stretchContext returns the length of the bytes before from, a stretch's end,
// that the next one is read with.
func stretchContext(text string, from int) int {
	switch {
	case from == 0:
		return 0
	case text[from-1] == ' ':
		return 3
	}
	return 2
}

// textCensus counts the bytes of a text by what the decoders care about.
type textCensus struct {
	flags   byteFlags
	symbols [encodedTokenKinds]int // of each alphabet, with padding
	kept    int                    // of any of them
}

type byteFlags uint8

const (
	byteForeign byteFlags = 1 << iota // outside ASCII
	byteControl
	byteBackslash
	byteAmpersand
	bytePercent
	bytePlus
	byteOther // neither a symbol nor a line break
)

const censusBits = 12 // of one count in censusCounts

var censusCounts, censusFlags = func() (counts [256]uint64, flags [256]byteFlags) {
	for i := range 256 {
		b := byte(i)
		symbol := isBase64DataByte(b) || b == '='
		if symbol {
			counts[i] = 1 << (censusBits * int(encodedTokenKinds))
		} else if b != '\r' && b != '\n' {
			flags[i] |= byteOther
		}
		for kind := range encodedTokenKinds {
			if encodedTokenBytes[kind][b] {
				counts[i] |= 1 << (censusBits * int(kind))
			}
		}
		switch {
		case b >= utf8.RuneSelf:
			flags[i] |= byteForeign
		case b < 0x20 || b == 0x7f:
			flags[i] |= byteControl
		}
		flags[i] |= map[byte]byteFlags{'\\': byteBackslash, '&': byteAmpersand, '%': bytePercent, '+': bytePlus}[b]
	}
	return counts, flags
}()

func (c *textCensus) read(text string) {
	const most = 1<<censusBits - 1
	for text != "" {
		block := text[:min(len(text), most)]
		text = text[len(block):]
		counts := uint64(0)
		for i := range len(block) {
			counts += censusCounts[block[i]]
			c.flags |= censusFlags[block[i]]
		}
		for kind := range encodedTokenKinds {
			c.symbols[kind] += int(counts >> (censusBits * int(kind)) & most)
		}
		c.kept += int(counts >> (censusBits * int(encodedTokenKinds)) & most)
	}
}

func (c *textCensus) add(other *textCensus) {
	c.flags |= other.flags
	c.kept += other.kept
	for kind := range c.symbols {
		c.symbols[kind] += other.symbols[kind]
	}
}

// joins reports whether some codec's symbols are few enough for the scan to join
// them into one token.
func (c *textCensus) joins() bool {
	return c.kept <= maxReassembledTokenLen || slices.ContainsFunc(c.symbols[:], func(n int) bool { return n <= maxReassembledTokenLen })
}

// stretchedView is a view after all of its stretches were read.
type stretchedView struct {
	stretchFacts
	seeds []textByteSpan // where the view may hold a seed phrase
}

// screened reports that the patterns of a text can be read in stretches.
func (t *largeText) screened(role largeRole) bool {
	return !t.cardsOnly && !role.unmatched() && t.c.plan.screen != nil
}

// readStretches runs the checks that can be made piecewise. It reports false when
// one of them found something that no reading of the whole view would undo.
func (t *largeText) readStretches(text string, role largeRole) (stretchedView, bool) {
	role &^= largeReadable // what is known about a stretch does not depend on it
	var view stretchedView
	if t.screened(role) {
		view.out.patterns[readPlain] = t.c.plan.screen.start()
		if role&largeRoot != 0 {
			view.out.patterns[readDotless] = view.out.patterns[readPlain]
			view.out.patterns[readCompact] = view.out.patterns[readPlain]
		}
	}
	from, words, phrase := 0, 0, false // words is where the current run of seed words began, or before
	for _, end := range t.cuts.of(text) {
		if view.out.seeds == 0 {
			words = from
		}
		context := stretchContext(text, from)
		facts := t.stretch(stretchText{text[from-context : end], uint8(context & 3)}, role, view.out, end-from == len(text))
		if facts == nil || t.ctx.Err() != nil {
			return view, false
		}
		// Facts may come from a reading with more checks than this view needs.
		for reading := range role.readings() {
			for _, hit := range facts.hits[reading] {
				view.hits[reading] = append(view.hits[reading], screenHit{view.size[reading] + hit.end, hit.needle})
			}
			view.size[reading] += facts.size[reading]
			view.differs[reading] = view.differs[reading] || facts.differs[reading]
		}
		view.out, view.open = role.reads(facts.out), view.open|facts.open
		view.census.add(&facts.census)
		found := facts.open&openSeeds != 0
		switch {
		case phrase: // it may go on, and end in this stretch
			if view.seeds[len(view.seeds)-1].end = end; !found {
				words = from
			}
		case found:
			view.seeds = append(view.seeds, textByteSpan{words, end})
		}
		phrase, from = found, end
	}
	return view, true
}

// unmatched reports a text whose own bytes are not matched, only what comes from
// them.
func (r largeRole) unmatched() bool { return r&largeRaw != 0 && r&largeRoot == 0 }

// readings returns how many readings patterns are matched on.
func (r largeRole) readings() stretchReading {
	switch {
	case r&largeCards != 0 || r.unmatched():
		return readPlain
	case r&largeRoot == 0:
		return readPlain + 1
	}
	return stretchReadings
}

// reads returns the part of state that the checks of r depend on. The card class
// has nothing that goes on from one stretch to the next.
func (r largeRole) reads(state stretchState) stretchState {
	if r&largeCards != 0 {
		return stretchState{}
	}
	for reading := r.readings(); reading < stretchReadings; reading++ {
		state.patterns[reading] = screenState{}
	}
	if r.unmatched() {
		state.known[0], state.canary, state.codes = knownValueState{}, 0, 0
	}
	return state
}

// covers reports that a stretch read with the checks of r needs no further reading
// for those of want.
func (r stretchRead) covers(want largeRole, in stretchState) bool {
	const kinds = largeSegments | largeRoot | largeRaw
	return r.role&want&kinds == want&kinds && (want.unmatched() || !r.role.unmatched()) &&
		(r.role&largeCards == 0 || want&largeCards != 0) && want.reads(r.in) == in
}

// requesterStretches is one bound requester's part of Scanner.cleanStretches. See
// cleanScanMemo for whom it answers and for how long. It holds salted digests of
// stretches, not their text.
type requesterStretches struct {
	memo      *cleanScanMemo[*stretchFacts]
	requester string
	policy    cleanTextPolicy
}

// requesterStretchLimit is how many stretches one generation holds, about three
// megabytes of text.
const requesterStretchLimit = 1 << 12

// historyStretchLimit covers a history of the default size in all its views.
const historyStretchLimit = 1 << 10

// requesterStretchHitBytes bounds the hits of each, which would otherwise grow with
// the length of the stretch. Text rarely has more than ten in one.
const requesterStretchHitBytes = 1 << 10

func (r *requesterStretches) key(text stretchText, role largeRole, in stretchState) cleanScanKey {
	state := make([]byte, 0, 160)
	state = append(state, text.skip, byte(role), in.seeds)
	if r.policy.inbound {
		state[2] |= 0x80
	}
	for _, reading := range in.patterns {
		state = binary.LittleEndian.AppendUint32(state, reading.literals)
		for _, at := range reading.loose {
			state = binary.LittleEndian.AppendUint32(state, at)
		}
	}
	for _, known := range in.known {
		for _, at := range known {
			state = binary.LittleEndian.AppendUint32(state, at)
		}
	}
	state = binary.LittleEndian.AppendUint32(state, in.canary)
	state = binary.LittleEndian.AppendUint32(state, in.codes)
	return r.memo.key(cleanScanStretch, r.requester, text.text, string(state))
}

func (r *requesterStretches) recall(text stretchText, role largeRole, in stretchState) *stretchFacts {
	facts, _ := r.memo.lookup(r.key(text, role, in))
	return facts
}

func (r *requesterStretches) remember(text stretchText, read stretchRead) {
	if r != nil && read.facts.hitBytes() <= requesterStretchHitBytes {
		r.memo.remember(r.key(text, read.role, read.in), read.facts)
	}
}

func (s stretchReads) find(text stretchText, role largeRole, in stretchState) *stretchFacts {
	for _, read := range s[text] {
		if read.covers(role, in) {
			return read.facts
		}
	}
	return nil
}

// stretch returns what is known about one stretch, reading it when nothing is. A
// view that is a single stretch is remembered as a view.
func (t *largeText) stretch(text stretchText, role largeRole, in stretchState, whole bool) *stretchFacts {
	if whole {
		return t.readStretch(text, role, in, true)
	}
	if facts := t.stretches.find(text, role, in); facts != nil {
		return facts
	}
	if facts := t.facts.stretch(text, role, in); facts != nil {
		return facts
	}
	// A stretch can lead to texts that are proved later. Until then what it says
	// holds for this proof alone.
	before, kept := t.pending, true
	t.pending = false
	if t.passing { // text is part of a view that is let go of
		if cost := len(text.text) + largeStreamReadCost; t.copied+cost <= largeCopiedBytes {
			t.copied += cost
			text.text = strings.Clone(text.text)
		} else {
			kept = false
		}
	}
	facts := t.readStretch(text, role, in, false)
	alone := !t.pending
	t.pending = t.pending || before
	if facts == nil || !kept {
		return facts
	}
	if t.stretches == nil {
		t.stretches = make(stretchReads)
	}
	read := stretchRead{role, in, facts}
	t.stretches[text] = append(t.stretches[text], read)
	if alone && t.caller.Err() == nil { // a check may have stopped early
		t.facts.learnStretch(text, read)
	}
	return facts
}

func (t *largeText) readStretch(stretch stretchText, role largeRole, in stretchState, whole bool) *stretchFacts {
	c, text, skip := t.c, stretch.text, int(stretch.skip)
	facts := &stretchFacts{out: in}
	facts.census.read(text[skip:])
	flags := facts.census.flags
	plain, compact := text, ""
	if !role.unmatched() {
		// Patterns, cards and URLs are matched on normalized text. Escapes can
		// spell bytes normalization changes, so match what it makes of them.
		if flags&(byteForeign|byteControl) != 0 {
			if hasTags(text) {
				t.decline("tags")
				return nil
			}
			plain = normalize.ForDLP(text)
		}
		if !c.plan.foreignAlike && !onlyReplaced(plain) {
			t.decline("other scripts")
			return nil
		}
		if role&largeRoot != 0 {
			compact = compactTextDLPWhitespace(plain)
		}
		if t.screened(role) {
			t.matchStretch(facts, plain, compact, skip, role&largeRoot != 0)
		}
		if !c.cleanTrafficCards(plain) {
			facts.open |= openCards
		}
		if !t.cleanURLs(plain) {
			facts.open |= openURL
		}
	}
	if strings.ContainsAny(text, "\t\r\n") {
		// These end a number and a URL, and ForDLP removes them.
		projected := normalize.ForCardText(text)
		if !c.cleanTrafficCards(projected) {
			facts.open |= openBreaks
		}
		if !t.cleanURLs(projected) {
			facts.open |= openURL
		}
	}
	if !t.cardsOnly {
		if c.hasSecrets && !t.readKnown(&facts.out, plain[skip:], text[skip:], role) {
			t.decline("known value")
			return nil
		}
		if c.s.seedEnabled {
			words, possible := seedprotect.Resume(text[skip:], c.s.seedMinWords, int(in.seeds))
			if facts.out.seeds = uint8(min(words, stretchSeeds)); possible { //nolint:gosec // G115: at most stretchSeeds
				facts.out.seeds = stretchSeeds
				facts.open |= openSeeds
			}
		}
		if role&largeRaw != 0 && !t.cleanSeedPieces(text, whole) {
			t.decline("split hex or encoded seed phrase")
			return nil
		}
	}
	if role&largeSegments != 0 && !t.pieceStretch(facts, text, plain, compact, whole) {
		return nil
	}
	if !carriesNoWrapper(text) {
		facts.open |= openWrapper
	}
	return facts
}

// readKnown reads known values on both spellings of a stretch, or once where they
// are the same, and canary tokens. The scan looks for those in the text it derived,
// which it normalizes at the root only.
func (t *largeText) readKnown(out *stretchState, plain, text string, role largeRole) bool {
	in, secrets, canaries := *out, t.c.plan.secretPlan, t.c.plan.canaries
	if !secrets.resume(&out.known[1], text) {
		return false
	}
	if role.unmatched() {
		return true
	}
	if canaries != nil && (!canaries.resume(&out.canary, text) || !canaries.resumeCodes(&out.codes, text)) {
		return false
	}
	if plain == text && in.known[0] == in.known[1] {
		out.known[0] = out.known[1]
		return true
	}
	return secrets.resume(&out.known[0], plain)
}

// matchStretch reads the patterns on every reading of a stretch.
func (t *largeText) matchStretch(facts *stretchFacts, plain, compact string, skip int, root bool) {
	plan, in := t.c.plan, facts.out.patterns
	read := func(reading stretchReading, text string, skip int) {
		facts.hits[reading] = plan.screen.read(text[skip:], &facts.out.patterns[reading])
		facts.size[reading] = len(text) - skip
		if plan.checkIBAN && !cleanIBAN(text) {
			facts.open |= openPlainIBAN << reading
		}
		if !plan.cleanWIF(text) {
			facts.open |= openWIF
		}
	}
	read(readPlain, plain, skip)
	if !root {
		return
	}
	same := func(reading stretchReading) {
		facts.hits[reading], facts.size[reading] = facts.hits[readPlain], facts.size[readPlain]
		facts.out.patterns[reading] = facts.out.patterns[readPlain]
		facts.open |= facts.open & openPlainIBAN << reading
	}
	dotless := removeHostnameDots(plain)
	facts.differs[readDotless] = dotless != plain
	if dotless == plain && in[readDotless] == in[readPlain] {
		same(readDotless)
	} else {
		read(readDotless, dotless, skip) // no context has a dot
	}
	// The space of a context is gone from the compact text.
	joined := min(skip, 2)
	facts.differs[readCompact] = compact[joined:] != plain[skip:]
	if compact[joined:] == plain[skip:] && in[readCompact] == in[readPlain] {
		same(readCompact)
		return
	}
	read(readCompact, compact, joined)
}

// pieceStretch proves the segments of a stretch, with and without the whitespace
// between them.
func (t *largeText) pieceStretch(facts *stretchFacts, text, plain, compact string, whole bool) bool {
	if facts.census.flags&byteForeign != 0 && !utf8.ValidString(text) {
		// Joining repairs malformed text only where there is a space to remove.
		facts.open |= openPieces
		return true
	}
	// cleanWhole decodes a text that is one segment. The scan decodes the joined
	// text as a segment too, and nothing else here does.
	except := -1
	if whole {
		except = len(text)
	}
	if !t.cleanPieces(text, "", except) {
		return t.decline("segment")
	}
	if compact == "" || plain != text {
		compact = compactTextDLPWhitespace(text)
	}
	return compact == text || t.cleanPieces(compact, text, -1) || t.decline("joined segment")
}

// settleStretches decides over the whole view what its stretches left open.
func (t *largeText) settleStretches(text string, role largeRole, view *stretchedView) bool {
	if !t.settled(role) {
		if check := t.stretchesFinding(text, role, view); check != "" && !t.finds(role, check) {
			return false
		}
	}
	for _, span := range view.seeds {
		if !t.cardsOnly && t.c.s.textRunsHaveSeed(text[span.start:span.end]) {
			return t.decline("seed phrase")
		}
	}
	if view.open&openPieces != 0 && role&largeSegments != 0 {
		if !t.cleanPieces(text, "", len(text)) {
			return t.decline("segment")
		}
		if compact := compactTextDLPWhitespace(text); compact != text && !t.cleanPieces(compact, text, -1) {
			return t.decline("joined segment")
		}
	}
	return true
}

// stretchesFinding names the check that fails on the text of the view itself.
func (t *largeText) stretchesFinding(text string, role largeRole, view *stretchedView) string {
	switch {
	case view.open&openURL != 0:
		return "URL"
	case view.open&openWIF != 0:
		return "pattern"
	}
	if !role.unmatched() {
		if check := t.readingsFinding(text, role, view); check != "" {
			return check
		}
	}
	if view.open&openBreaks != 0 {
		return t.breaksFinding(text)
	}
	return ""
}

func (t *largeText) readingsFinding(text string, role largeRole, view *stretchedView) string {
	plain := ""
	normalized := func() string {
		if plain == "" {
			plain = normalize.ForDLP(text)
		}
		return plain
	}
	if view.open&openCards != 0 && !t.matchesNoCard(normalized()) {
		return "card digits"
	}
	if t.cardsOnly {
		return ""
	}
	for reading, name := range [...]string{"pattern", "pattern without dots", "pattern without spaces"} {
		if reading != int(readPlain) && role&largeRoot == 0 {
			break
		}
		spelled := func() (string, string) {
			switch stretchReading(reading) {
			case readDotless:
				return removeHostnameDots(normalized()), ""
			case readCompact:
				return compactTextDLPWhitespace(normalized()), normalized()
			}
			return normalized(), ""
		}
		if !t.screened(role) {
			if form, source := spelled(); (reading == int(readPlain) || form != normalized()) && !t.cleanPatterns(form, source) {
				return name
			}
			continue
		}
		if reading != int(readPlain) && !view.differs[reading] {
			continue
		}
		screen := t.c.plan.screen
		loose := screen.accepted(&view.out.patterns[reading])
		iban := view.open&(openPlainIBAN<<reading) != 0
		if len(view.hits[reading]) == 0 && !slices.Contains(loose[:], true) && !iban {
			continue
		}
		form, source := spelled()
		if !t.settleFound(form, source, view.hits[reading], loose, iban) {
			return name
		}
	}
	return ""
}
