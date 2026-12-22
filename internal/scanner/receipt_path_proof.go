// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/seedprotect"
)

// The fragment graph proves every combination at once, but only for pieces
// whose escapes it need not follow. Request URLs hold percent escapes, plus
// signs and values such as "page=12" that read as quoted-printable bytes.
// pathProof covers those: it proves the search one combination at a time, with
// the clean-text proof, and shares what combinations have in common.
//
// A combination is a sequence of a few pieces out of a small set. Most checks of
// cleanView read a text from left to right and remember little: automaton
// states, the open segment, a digit count. Such a check is written here as a
// pathCheck, and its effect on a piece is computed once for every state it
// meets the piece in. The views that escapes produce are sequences of decoded
// pieces, so they go through the same tables. Only what depends on the whole
// text, the stripped decodes and the embedded URLs, runs per combination.
//
// TestPathProofMatchesScan compares every combination with the scan.
type pathProof struct {
	ctx    context.Context
	v      *inertVerdicts
	policy cleanTextPolicy
	screen *inertViewScan
	lazy   *lazyDFAs
	resets int // lazy.resets at the start; the checks hold its states

	pieces []string
	facts  []pieceFacts
	ids    map[string]uint16
	mapped [pieceMaps][]uint16 // piece to mapped piece, id plus one

	patterns, dotless, compact pathCheck[pathPatternState]
	cards                      pathCheck[uint8]
	secrets                    pathCheck[[5]uint32]
	seeds                      pathCheck[pathSeedState]
	splitHex                   pathCheck[pathHexState]
	entities                   pathCheck[string]
	segments, runs             pathCheck[string]
	leading                    pathCheck[pathLeadingState]
	lanes                      [len(reassemblyCodecs)]pathCheck[string]

	hitBits map[*receiptPatternProof]uint8
	hits    []*receiptPatternProof

	proven map[piecePath]struct{}
}

// piecePath is a text as a sequence of up to four pieces, by id plus one.
type piecePath [receiptProofOrderedPieces]uint16

// pieceFacts says which checks and views a text with this piece needs.
type pieceFacts struct {
	dot, space, amp, equals, percent, plus, colon, slash, backslash bool
	unmatched                                                       bool // ForDLP changes it
	folded                                                          bool // holds a rune outside ASCII other than U+FFFD
	letter                                                          bool // rules out a text of hex digits
}

type pieceMap uint8

const (
	pieceDotless pieceMap = iota
	pieceCompact
	pieceNormal
	pieceForm
	piecePercent
	piecePrintable
	pieceMaps
)

// pathCheck is one left-to-right check with its transitions memoized by state
// and piece. step returns false when the text can no longer be proved.
type pathCheck[S comparable] struct {
	states []S
	ids    map[S]uint32
	next   [][]uint32 // by piece, then state: 0 unknown, 1 refused, state plus 2
	step   func(state S, piece string) (S, bool)
}

func (c *pathCheck[S]) run(p *pathProof, path piecePath) (S, bool) {
	if c.states == nil {
		var start S
		c.states, c.ids = []S{start}, map[S]uint32{start: 0}
	}
	state := uint32(0)
	for _, ref := range path {
		if ref == 0 {
			break
		}
		piece := int(ref - 1)
		for len(c.next) <= piece {
			c.next = append(c.next, nil)
		}
		row := c.next[piece]
		if int(state) >= len(row) {
			row = append(row, make([]uint32, len(c.states)-len(row))...)
			c.next[piece] = row
		}
		to := row[state]
		if to == 0 {
			after, ok := c.step(c.states[state], p.pieces[piece])
			to = 1
			if ok {
				id, known := c.ids[after]
				if !known {
					id = uint32(len(c.states) & 0xffffffff)
					c.ids[after] = id
					c.states = append(c.states, after)
				}
				to = id + 2
			}
			row[state] = to
		}
		if to == 1 {
			var none S
			return none, false
		}
		state = to - 2
	}
	return c.states[state], true
}

// provePaths proves every combination of the search. It returns false when one
// is not clean, or when the search is too large to walk.
func (s *Scanner) provePaths(ctx context.Context, in ReceiptFragmentProofInput) bool {
	g, ok := buildReceiptPieceGraph(in)
	if !ok {
		return false
	}
	verdicts := s.newInertVerdicts("", true, nil)
	if verdicts == nil || verdicts.c.plan.minNormalizedMatchLen <= 0 ||
		verdicts.c.hasSecrets && (verdicts.c.knownMin <= 0 || verdicts.c.plan.secretPlan == nil) {
		return false
	}
	verdicts.near = make(map[inertVerdictKey]bool)
	p := newPathProof(ctx, verdicts)
	defer p.release()
	refs := make([]uint16, len(g.chunks))
	for i, chunk := range g.chunks {
		if !isPrintableASCIIText(chunk) {
			return false
		}
		refs[i] = p.piece(chunk)
	}
	paths := 0
	chunks := make([]uint16, 0, receiptProofOrderedPieces)
	var walk func(node int, path piecePath) bool
	walk = func(node int, path piecePath) bool {
		if g.final[node] {
			if paths++; paths > receiptProofMaxTokenPaths || ctx.Err() != nil {
				return false
			}
			if !p.proves(path) && !s.scansClean(ctx, p.text(path)) {
				return false
			}
		}
		for _, e := range g.edges[node] {
			chunks = append(chunks, e.chunk)
			ok := true
			if g.searches(chunks) {
				next := path
				next[len(chunks)-1] = refs[e.chunk]
				ok = walk(int(e.to), next)
			}
			chunks = chunks[:len(chunks)-1]
			if !ok {
				return false
			}
		}
		return true
	}
	return walk(0, piecePath{}) && ctx.Err() == nil
}

func (s *Scanner) scansClean(ctx context.Context, text string) bool {
	result := s.ScanTextForReceiptDLP(ctx, text)
	return result.Clean && !result.Incomplete && len(result.Matches) == 0 && len(result.InformationalMatches) == 0
}

func isPrintableASCIIText(text string) bool {
	for i := range len(text) {
		if text[i] < 0x20 || text[i] > 0x7e {
			return false
		}
	}
	return true
}

func newPathProof(ctx context.Context, v *inertVerdicts) *pathProof {
	c := v.c
	p := &pathProof{
		ctx: ctx, v: v, policy: cleanTextPolicy{receipt: true},
		ids: make(map[string]uint16), hitBits: make(map[*receiptPatternProof]uint8),
		proven: make(map[piecePath]struct{}),
	}
	p.screen, _ = c.screens.Get().(*inertViewScan)
	p.screen.uncharged = true
	p.screen.concrete = func(decoded string) bool {
		_, _, _, clean := c.s.verifySingleDecodedViewClean(ctx, c.plan, decoded, "", c.hasSecrets, c.knownMin, c.s.seedEnabled)
		return clean
	}
	if p.lazy, _ = c.lazy.Get().(*lazyDFAs); p.lazy == nil {
		p.lazy = &lazyDFAs{}
	}
	p.restartPatterns()
	p.cards.step = stepCardDigits
	p.secrets.step = p.stepSecrets
	p.seeds.step = p.stepSeeds
	p.splitHex.step = stepSplitHex
	p.entities.step = stepEntities
	p.segments.step = p.stepSegments
	p.runs.step = p.stepRuns
	p.leading.step = p.stepLeading
	for codec := range p.lanes {
		p.lanes[codec].step = p.laneStep(codec)
	}
	return p
}

// restartPatterns drops the memoized checks that hold automaton states. Those
// numbers mean nothing once an automaton has filled up and started over.
func (p *pathProof) restartPatterns() {
	p.resets = p.lazy.resets
	for _, check := range []*pathCheck[pathPatternState]{&p.patterns, &p.dotless, &p.compact} {
		*check = pathCheck[pathPatternState]{step: p.stepPatterns}
	}
}

func (p *pathProof) release() {
	p.screen.concrete, p.screen.uncharged = nil, false
	p.v.c.screens.Put(p.screen)
	p.v.c.lazy.Put(p.lazy)
}

// piece interns text and returns its id plus one.
func (p *pathProof) piece(text string) uint16 {
	if id, known := p.ids[text]; known {
		return id
	}
	var f pieceFacts
	for i, r := range text {
		switch {
		case r >= utf8.RuneSelf:
			if r != utf8.RuneError {
				f.folded = true
			} else if !strings.HasPrefix(text[i:], "\uFFFD") {
				f.unmatched = true
			}
			continue
		case r < 0x20 || r == 0x7f:
			f.unmatched = true
			f.space = f.space || r == '\t' || r == '\n' || r == '\v' || r == '\f' || r == '\r'
		}
		f.letter = f.letter || inertByteClass[byte(r&0x7f)]&inertHexLetter != 0
		switch r {
		case '.':
			f.dot = true
		case ' ':
			f.space = true
		case '&':
			f.amp = true
		case '=':
			f.equals = true
		case '%':
			f.percent = true
		case '+':
			f.plus = true
		case ':':
			f.colon = true
		case '/':
			f.slash = true
		case '\\':
			f.backslash = true
		}
	}
	p.pieces = append(p.pieces, text)
	p.facts = append(p.facts, f)
	id := uint16(len(p.pieces) & 0xffff)
	p.ids[text] = id
	return id
}

// apply maps every piece of path with one transform.
func (p *pathProof) apply(kind pieceMap, path piecePath) piecePath {
	for i, ref := range path {
		if ref == 0 {
			break
		}
		for len(p.mapped[kind]) < int(ref) {
			p.mapped[kind] = append(p.mapped[kind], 0)
		}
		to := p.mapped[kind][ref-1]
		if to == 0 {
			text := p.pieces[ref-1]
			switch kind {
			case pieceDotless:
				text = removeHostnameDots(text)
			case pieceCompact:
				text = compactTextDLPWhitespace(text)
			case pieceNormal:
				text = normalize.ForDLP(text)
			case pieceForm:
				text = normalize.QueryUnescapePartial(text)
			case piecePercent:
				text = normalize.PercentUnescapePartial(text)
			case piecePrintable:
				text, _ = decodeQuotedPrintable(text, false)
			case pieceMaps:
			}
			to = p.piece(text)
			p.mapped[kind][ref-1] = to
		}
		path[i] = to
	}
	return path
}

func (p *pathProof) text(path piecePath) string {
	switch {
	case path[0] == 0:
		return ""
	case path[1] == 0:
		return p.pieces[path[0]-1]
	case path[2] == 0:
		return p.pieces[path[0]-1] + p.pieces[path[1]-1]
	case path[3] == 0:
		return p.pieces[path[0]-1] + p.pieces[path[1]-1] + p.pieces[path[2]-1]
	default:
		return p.pieces[path[0]-1] + p.pieces[path[1]-1] + p.pieces[path[2]-1] + p.pieces[path[3]-1]
	}
}

// proves reports that scanning the text of path is clean. False means unknown.
func (p *pathProof) proves(path piecePath) bool {
	if len(p.pieces) > 1<<15 {
		return false
	}
	if p.lazy.resets != p.resets {
		p.restartPatterns()
	}
	var stored [cleanTextMaxViews]piecePath
	views := append(stored[:0], path)
	add := func(view piecePath) bool {
		text := p.text(view)
		if slices.ContainsFunc(views, func(listed piecePath) bool { return listed == view || p.text(listed) == text }) {
			return true
		}
		if len(views) == cleanTextMaxViews {
			return false
		}
		views = append(views, view)
		return true
	}
	if !p.v.c.cleanNumberRuns(p.text(path)) {
		return false
	}
	for i := 0; i < len(views); i++ {
		if _, done := p.proven[views[i]]; done {
			// Its derived views were proved with it.
			continue
		}
		if p.ctx.Err() != nil || !p.provesView(views[i], add) {
			return false
		}
	}
	if p.lazy.resets != p.resets {
		return false
	}
	for _, view := range views {
		p.proven[view] = struct{}{}
	}
	return true
}

// provesView is cleanView over a sequence of pieces. The comments there explain
// each step.
func (p *pathProof) provesView(path piecePath, add func(piecePath) bool) bool {
	text := p.text(path)
	if len(text) > inertViewMaxBytes {
		return false
	}
	c := p.v.c
	var f pieceFacts
	last := byte(0) // of the pieces before; a piece can decode to nothing
	for _, ref := range path {
		if ref == 0 {
			break
		}
		pf := &p.facts[ref-1]
		f.dot, f.space, f.amp = f.dot || pf.dot, f.space || pf.space, f.amp || pf.amp
		f.equals, f.percent, f.plus = f.equals || pf.equals, f.percent || pf.percent, f.plus || pf.plus
		f.colon, f.slash, f.backslash = f.colon || pf.colon, f.slash || pf.slash, f.backslash || pf.backslash
		f.unmatched, f.folded, f.letter = f.unmatched || pf.unmatched, f.folded || pf.folded, f.letter || pf.letter
		// Two malformed ends can meet in a valid rune.
		if piece := p.pieces[ref-1]; piece != "" {
			if f.unmatched && last >= utf8.RuneSelf && piece[0] >= utf8.RuneSelf {
				return false
			}
			last = piece[len(piece)-1]
		}
	}
	// A text of hex digits decodes as one, which the checks here do not model.
	if f.folded || f.backslash || !f.letter {
		return false
	}
	matched := !f.unmatched
	compacted := path
	if f.space {
		compacted = p.apply(pieceCompact, path)
	}
	if !matched {
		if normal := p.apply(pieceNormal, path); normal == path || !add(normal) {
			return false
		}
	}
	if matched {
		if !p.cleanPatterns(&p.patterns, path) || f.dot && !p.cleanPatterns(&p.dotless, p.apply(pieceDotless, path)) ||
			f.space && !p.cleanPatterns(&p.compact, compacted) {
			return false
		}
		if _, ok := p.cards.run(p, path); !ok {
			return false
		}
		for codec := range p.lanes {
			if _, ok := p.lanes[codec].run(p, path); !ok {
				return false
			}
		}
	}
	// Raw base64 recovery skips line breaks, unlike leadingRunsInert.
	if !matched && c.hasSecrets && strings.ContainsAny(text, "\r\n") {
		return false
	}
	if c.hasSecrets {
		if _, ok := p.secrets.run(p, path); !ok {
			return false
		}
		if _, ok := p.leading.run(p, path); !ok {
			return false
		}
	}
	if c.s.seedEnabled {
		if state, ok := p.seeds.run(p, path); !ok || !state.flush(c.s.seedMinWords) {
			return false
		}
	}
	if state, ok := p.splitHex.run(p, path); !ok || !state.flush() {
		return false
	}
	if f.amp {
		if tail, ok := p.entities.run(p, path); !ok || tail != "" && !htmlUnchanged(tail) {
			return false
		}
	}
	if !p.cleanSpans(&p.segments, path, p.cleanSegment) || !p.cleanSpans(&p.runs, path, p.cleanRun) ||
		f.space && (!p.cleanSpans(&p.segments, compacted, p.cleanSegment) || !p.cleanSpans(&p.runs, compacted, p.cleanRun)) {
		return false
	}
	if (f.percent || f.plus) && !p.addUnescaped(path, add) {
		return false
	}
	if hasMinimumASCIIDigits(text, minDecimalCodeRun) && (hasUniformByteGlueRun(text) || hasCharacterCodeRun(text)) {
		return false
	}
	if f.equals && hasQuotedPrintable(text) && !p.addPrintable(path, text, add) {
		return false
	}
	raw := []byte(text)
	if decodedViewIsWrapper(raw) {
		return false
	}
	if !matched {
		return true
	}
	if assembledOuterAdmits(c.s.reassemblyPlan, text) && !c.s.reassemblyPlan.terminalQuiet(text, textDLPAllPatterns) {
		return false
	}
	return p.screen.provesSymbols(raw) && (!f.colon || !strings.Contains(text, textURLTokenSeparator) || p.v.cleanURLs(p.ctx, text, p.policy))
}

// provesSymbols proves the stripped decodes of a whole text.
func (v *inertViewScan) provesSymbols(raw []byte) bool {
	v.reset()
	symbols := v.scratch[inertViewMaxDepth-1].symbols[:0]
	var triggers inertTriggers
	for i, b := range raw {
		class := inertByteClass[b]
		if class&inertSymbol != 0 {
			symbols = append(symbols, b)
		}
		triggers.hexLetter = triggers.hexLetter || class&inertHexLetter != 0
		if class&inertTrigger != 0 {
			_ = triggers.note(raw, i)
		}
	}
	return v.inertSymbols(raw, symbols, triggers, 0)
}

// joinEscapes moves an escape cut by the end of a piece into the next piece, so
// that every piece decodes on its own. incomplete returns the length of such an
// end.
func (p *pathProof) joinEscapes(path piecePath, incomplete func(string) int) piecePath {
	for i := range len(path) - 1 {
		if path[i] == 0 || path[i+1] == 0 {
			break
		}
		text := p.pieces[path[i]-1]
		if n := incomplete(text); n > 0 {
			path[i] = p.piece(text[:len(text)-n])
			path[i+1] = p.piece(text[len(text)-n:] + p.pieces[path[i+1]-1])
		}
	}
	return path
}

func incompleteEscape(text string, lead byte) int {
	n := len(text)
	if n >= 1 && text[n-1] == lead {
		return 1
	}
	if n >= 2 && text[n-2] == lead && isHexDigitByte(text[n-1]) {
		return 2
	}
	return 0
}

func incompletePercent(text string) int { return incompleteEscape(text, '%') }

// incompletePrintable also keeps a soft line break together.
func incompletePrintable(text string) int {
	if strings.HasSuffix(text, "=\r") {
		return 2
	}
	return incompleteEscape(text, '=')
}

// addUnescaped adds the form- and percent-decoded views. Text with a malformed
// escape has more views and is left alone.
func (p *pathProof) addUnescaped(path piecePath, add func(piecePath) bool) bool {
	for _, kind := range []pieceMap{pieceForm, piecePercent} {
		view, stable := path, false
		for round := 0; round <= maxDecodeRounds; round++ {
			joined := p.joinEscapes(view, incompletePercent)
			for _, ref := range joined {
				if ref != 0 && p.facts[ref-1].percent && hasInvalidPercent(p.pieces[ref-1]) {
					return false
				}
			}
			next := p.apply(kind, joined)
			if p.text(next) == p.text(joined) {
				stable = true
				break
			}
			view = next
		}
		if !stable || view != path && !add(view) {
			return false
		}
	}
	return true
}

func hasInvalidPercent(text string) bool {
	for i := range len(text) {
		if text[i] == '%' && (i+2 >= len(text) || !isHexDigitByte(text[i+1]) || !isHexDigitByte(text[i+2])) {
			return true
		}
	}
	return false
}

// addPrintable adds the views textEncodingViews reports for quoted-printable
// text: the whole decode, or its text runs when it is mostly not text.
func (p *pathProof) addPrintable(path piecePath, text string, add func(piecePath) bool) bool {
	decoded := p.apply(piecePrintable, p.joinEscapes(path, incompletePrintable))
	want := p.text(decoded)
	views := textEncodingViews(text)
	if len(views) == 1 && views[0].text == want {
		return add(decoded)
	}
	// Each run is a stretch of the decoded text; cut the pieces to match it.
	from := 0
	for _, view := range views {
		at := strings.Index(want[from:], view.text)
		if at < 0 {
			return false
		}
		from += at
		var run piecePath
		start, end, offset, n := from, from+len(view.text), 0, 0
		for _, ref := range decoded {
			if ref == 0 {
				break
			}
			piece := p.pieces[ref-1]
			if lo, hi := max(start-offset, 0), min(end-offset, len(piece)); lo < hi {
				run[n] = p.piece(piece[lo:hi])
				n++
			}
			offset += len(piece)
		}
		from = end
		if p.text(run) != view.text || !add(run) {
			return false
		}
	}
	return true
}

// pathPatternState follows every pattern outside the card class.
type pathPatternState struct {
	literals uint32    // the prefix automaton
	hits     [2]uint64 // patterns whose literal occurred, checked on the text
	base58   uint8     // length of the open Base58 run
	token    uint8     // length of the open word token, up to 35
	country  [2]byte   // its first two bytes, uppercased
	automata [pathPatternAutomata]uint16
}

const pathPatternAutomata = 12

func (p *pathProof) stepPatterns(state pathPatternState, piece string) (pathPatternState, bool) {
	plan := p.v.c.plan
	n := 0
	for i := range plan.alwaysDFAs {
		dfa := &plan.alwaysDFAs[i]
		if dfa.card {
			continue // the cards check covers the class
		}
		if n == pathPatternAutomata {
			return state, false
		}
		at := state.automata[n]
		if at == 0 {
			at = receiptDFAStart
		}
		if len(dfa.states) != 0 {
			for j := 0; j < len(piece); j++ {
				column := int(piece[j])
				if column >= utf8.RuneSelf {
					column = receiptDFAReplace
					j += len("\uFFFD") - 1
				}
				if at = dfa.states[at][column]; at == receiptDFAMaybe {
					return state, false
				}
			}
		} else {
			var ok bool
			if at, ok = p.lazy.advance(dfa.prog, at, piece); !ok {
				return state, false
			}
		}
		state.automata[n] = at
		n++
	}
	for i := range len(piece) {
		b := piece[i]
		if value := receiptLowerASCIIValues[b]; value < 0 {
			state.literals = 0
		} else if plan.hasPrefixAC {
			state.literals = plan.prefixAC.step(state.literals, value)
			if state.literals&literalAutomatonOutBit != 0 && !p.noteHits(&state) {
				return state, false
			}
		}
		if receiptBase58Byte[b] {
			if state.base58++; int(state.base58) >= bitcoinWIFMinLen && len(plan.wifPatterns) > 0 {
				return state, false
			}
		} else {
			state.base58 = 0
		}
		if isASCIIAlphanumeric(b) || b == '_' {
			if state.token < 2 {
				state.country[state.token] = asciiUpperByte(b)
			}
			state.token = min(state.token+1, 35)
		} else {
			if plan.checkIBAN && !state.cleanToken() {
				return state, false
			}
			state.token, state.country = 0, [2]byte{}
		}
	}
	return state, true
}

func (st *pathPatternState) cleanToken() bool {
	length, known := ibanCountryLengths[string(st.country[:])]
	return !known || int(st.token) != length
}

func (p *pathProof) noteHits(state *pathPatternState) bool {
	plan := p.v.c.plan
	for _, id := range plan.prefixAC.out[state.literals&literalAutomatonStateMask] {
		patterns := plan.prefixProofs[id].patterns
		if len(patterns) == 0 {
			return false
		}
		for _, proof := range patterns {
			bit, known := p.hitBits[proof]
			if !known {
				if len(p.hits) == 128 {
					return false
				}
				bit = uint8(len(p.hits) & 0x7f)
				p.hitBits[proof] = bit
				p.hits = append(p.hits, proof)
			}
			state.hits[bit>>6] |= 1 << (bit & 63)
		}
	}
	return true
}

func (p *pathProof) cleanPatterns(check *pathCheck[pathPatternState], path piecePath) bool {
	if p.lazy.resets != p.resets {
		return false // an earlier check of this text started an automaton over
	}
	state, ok := check.run(p, path)
	if !ok {
		return false
	}
	plan := p.v.c.plan
	if plan.checkIBAN && !state.cleanToken() {
		return false
	}
	n := 0
	for i := range plan.alwaysDFAs {
		dfa := &plan.alwaysDFAs[i]
		if dfa.card {
			continue
		}
		at := state.automata[n]
		n++
		if at == 0 { // an empty text
			at = receiptDFAStart
		}
		if len(dfa.states) != 0 {
			if dfa.states[at][receiptDFAEnd] == receiptDFAMaybe {
				return false
			}
		} else if !p.lazy.ends(dfa.prog, at) {
			return false
		}
	}
	if state.hits == [2]uint64{} {
		return true
	}
	text := p.text(path)
	for bit, proof := range p.hits {
		if state.hits[bit>>6]>>(bit&63)&1 == 0 {
			continue
		}
		dfas := proof.automata()
		if len(dfas) == 0 {
			return false
		}
		for i := range dfas {
			if !dfas[i].rejects(text, p.lazy) {
				return false
			}
		}
	}
	return true
}

func stepCardDigits(digits uint8, piece string) (uint8, bool) {
	for i := range len(piece) {
		if b := piece[i]; b >= '0' && b <= '9' {
			if digits++; digits >= carddlp.MinDigits {
				return digits, false
			}
		} else if isASCIIAlphaByte(b) {
			digits = 0
		}
	}
	return digits, true
}

func (p *pathProof) stepSecrets(states [5]uint32, piece string) ([5]uint32, bool) {
	sp := p.v.c.plan.secretPlan
	for i, check := range [5]struct {
		used   bool
		ac     *literalAutomaton[int]
		values *[256]int16
		keep   *[256]bool
	}{
		{sp.hasDirect, &sp.directAC, &receiptLowerASCIIValues, nil},
		{sp.hasStd64, &sp.std64AC, &receiptExactASCIIValues, &encodedTokenBytes[encodedTokenBase64Std]},
		{sp.hasURL64, &sp.url64AC, &receiptExactASCIIValues, &encodedTokenBytes[encodedTokenBase64URL]},
		{sp.hasStd32, &sp.std32AC, &receiptExactASCIIValues, &encodedTokenBytes[encodedTokenBase32]},
		{sp.hasHex, &sp.hexNoZeroAC, &receiptLowerASCIIValues, &receiptHexNoZeroBytes},
	} {
		if !check.used {
			continue
		}
		for j := range len(piece) {
			b := piece[j]
			if check.keep != nil && !check.keep[b] || check.values[b] < 0 {
				continue
			}
			if states[i] = check.ac.step(states[i], check.values[b]); states[i]&literalAutomatonOutBit != 0 {
				return states, false
			}
		}
	}
	return states, true
}

// pathSeedState counts consecutive seed words, as provePlaintextSeedAbsent does.
type pathSeedState struct {
	word [8]byte
	size uint8 // 9 once the open run of letters starts no seed word
	run  uint8
}

func (st *pathSeedState) flush(minWords int) bool {
	if st.size == 0 {
		return true
	}
	if st.size >= 3 && st.size <= 8 && seedprotect.IsWord(string(st.word[:st.size])) {
		if st.run++; int(st.run) >= minWords {
			return false
		}
	} else {
		st.run = 0
	}
	st.word, st.size = [8]byte{}, 0
	return true
}

func (p *pathProof) stepSeeds(st pathSeedState, piece string) (pathSeedState, bool) {
	minWords := p.v.c.s.seedMinWords
	if minWords <= 1 {
		return st, false
	}
	for i := range len(piece) {
		b := piece[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b < 'a' || b > 'z' {
			if !st.flush(minWords) {
				return st, false
			}
			continue
		}
		if st.size < 8 {
			st.word[st.size] = b
			if st.size++; seedprotect.IsWordPrefix(string(st.word[:st.size])) {
				continue
			}
		}
		st.word, st.size, st.run = [8]byte{}, 9, 0
	}
	return st, true
}

// pathHexState follows cleanSplitHex.
type pathHexState struct {
	fields, joined, length uint8 // capped where only a bound matters
	mixed                  bool  // the open field holds another byte
}

func (st *pathHexState) flush() bool {
	if st.length == 0 {
		return true
	}
	if st.mixed {
		*st = pathHexState{}
		return true
	}
	st.fields = min(st.fields+1, 2)
	st.joined = min(st.joined+st.length, 10)
	st.length = 0
	return st.fields < 2 || st.joined < 10
}

func stepSplitHex(st pathHexState, piece string) (pathHexState, bool) {
	for i := range len(piece) {
		b := piece[i]
		if encodingDelimiters[b] || b == '#' {
			if !st.flush() {
				return st, false
			}
			continue
		}
		st.length = min(st.length+1, 10)
		st.mixed = st.mixed || !isHexDigitByte(b)
	}
	return st, true
}

// stepEntities keeps the text after an open ampersand and requires that no
// entity it starts changes the text.
func stepEntities(open, piece string) (string, bool) {
	const longestEntity = 48 // above every HTML5 name, as in proveSmallGraphTextEncodingsAbsent
	for i := range len(piece) {
		b := piece[i]
		if open == "" {
			if b == '&' {
				open = "&"
			}
			continue
		}
		open += piece[i : i+1]
		if b < utf8.RuneSelf && (isASCIIAlphanumeric(b) || b == '#') && len(open) < longestEntity {
			continue
		}
		if !htmlUnchanged(open) {
			return open, false
		}
		open = ""
		if b == '&' {
			open = "&"
		}
	}
	return open, true
}

// stepSegments keeps the open segment and checks each that a delimiter ends.
func (p *pathProof) stepSegments(open, piece string) (string, bool) {
	return stepSpans(open, piece, &encodingDelimiters, p.cleanSegment)
}

// encodedRunBreaks are the bytes that no encoded run holds or reads across.
var encodedRunBreaks = func() (breaks [256]bool) {
	for i := range breaks {
		b := byte(i & 0xff)
		breaks[i] = !isBase64DataByte(b) && b != '=' && b != '\r' && b != '\n'
	}
	return breaks
}()

func (p *pathProof) stepRuns(open, piece string) (string, bool) {
	return stepSpans(open, piece, &encodedRunBreaks, p.cleanRun)
}

func stepSpans(open, piece string, breaks *[256]bool, clean func(string) bool) (string, bool) {
	start := 0
	for i := range len(piece) {
		if !breaks[piece[i]] {
			continue
		}
		if !clean(open + piece[start:i]) {
			return "", false
		}
		open, start = "", i+1
	}
	return open + piece[start:], true
}

func (p *pathProof) cleanSpans(check *pathCheck[string], path piecePath, clean func(string) bool) bool {
	open, ok := check.run(p, path)
	return ok && clean(open)
}

// cleanSegment proves the decodes of one segment, and of the pieces a number
// sign divides it into.
func (p *pathProof) cleanSegment(segment string) bool {
	if len(segment) < dlpMinSegmentLen && len(segment) < p.v.c.s.minEnvSecretLen {
		return true
	}
	if !p.v.inert(p.ctx, segment) {
		return false
	}
	if strings.IndexByte(segment, '#') >= 0 {
		for piece := range strings.SplitSeq(segment, "#") {
			if piece != segment && (len(piece) >= dlpMinSegmentLen || len(piece) >= p.v.c.s.minEnvSecretLen) && !p.v.inert(p.ctx, piece) {
				return false
			}
		}
	}
	return true
}

// cleanRun covers one maximal run of base64 bytes: no part of it carries a
// compressed file, and the runs with a slash decode to nothing.
func (p *pathProof) cleanRun(run string) bool {
	if len(run) < inertCarrierRun {
		return true
	}
	if !p.screen.carriesNoWrapper(run) {
		return false
	}
	if strings.IndexByte(run, '/') < 0 {
		return true
	}
	for _, span := range extractEncodedRunSpans(run, minSegmentDecodeLen) {
		if strings.IndexByte(span.text, '/') >= 0 && !p.v.inert(p.ctx, span.text) {
			return false
		}
	}
	return true
}

// pathLeadingState holds the text up to its first byte outside every codec,
// which is all a raw decoder recovers known values from.
type pathLeadingState struct {
	done bool
	text string
}

func (p *pathProof) stepLeading(st pathLeadingState, piece string) (pathLeadingState, bool) {
	if st.done {
		return st, true
	}
	for i := range len(piece) {
		if !isBase64DataByte(piece[i]) {
			lead := st.text + piece[:i+1]
			return pathLeadingState{done: true}, len(lead) <= inertViewMaxBytes &&
				p.screen.leadingRunsInert(lead, inertTriggers{plusSlash: true, dashUnder: true})
		}
	}
	return pathLeadingState{text: st.text + piece}, true
}

// laneWindow is how many of each codec's symbols can touch one run of
// laneScreen.run bytes, less one.
var laneWindow = [len(reassemblyCodecs)]int{23, 16, 16, 19, 19}

// laneStep keeps the codec's last symbols and screens each window of them with
// the next piece's. A lane is admitted for a cue or a printable run no longer
// than the window, or refused for a longer run.
func (p *pathProof) laneStep(codec int) func(string, string) (string, bool) {
	screen := p.v.c.s.reassemblyPlan.assembled.quiet
	values := &reassemblyCodecs[codec].values
	return func(tail, piece string) (string, bool) {
		if screen == nil || screen.run > 11 {
			return "", false
		}
		symbols := append(make([]byte, 0, len(tail)+len(piece)), tail...)
		for i := range len(piece) {
			if values[piece[i]] >= 0 {
				symbols = append(symbols, piece[i])
			}
		}
		if len(symbols) > laneScreenMaxBytes || !laneQuietCodec(screen, codec, symbols) {
			return "", false
		}
		return string(symbols[max(0, len(symbols)-laneWindow[codec]):]), true
	}
}
