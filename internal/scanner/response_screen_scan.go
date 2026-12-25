// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// responseScreenCacheSets bounds the pattern sets whose automata stay warm
// across scanner rebuilds. A scanner in use keeps its own set alive.
const responseScreenCacheSets = 2

// Automata depend on pattern syntax only, so scanners with the same patterns
// share them. Nothing derived from a text decides a result here: a state says
// which instructions some text reached, and every text still walks them all.
//
// Which states exist does depend on the texts scanned so far, whoever sent them,
// as it does for regexscreen.Screen. Unusual text takes longer the first time. That
// tells that some text reached the same states, not which one, and unlike a
// remembered verdict it never answers a scan (see cleanScanMemo).
var responseScreenCache struct {
	sync.Mutex
	sets []responseScreenCached // most recently used first
}

type responseScreenCached struct {
	key    [sha256.Size]byte
	screen *responseScreen
}

func cachedResponseScreen(sets responseScreenSets) *responseScreen {
	h := sha256.New()
	for set, patterns := range sets {
		writeCacheField(h, string(rune('0'+set)))
		for _, p := range patterns {
			expressions, ok := responseScreenExpressions(p)
			if !ok {
				return nil
			}
			writeCacheField(h, p.name)
			for _, expression := range append(expressions, p.requiredLiteralsAny...) {
				writeCacheField(h, expression)
			}
			writeCacheField(h, "")
		}
	}
	key := [sha256.Size]byte(h.Sum(nil))
	cache := &responseScreenCache
	cache.Lock()
	defer cache.Unlock()
	at := slices.IndexFunc(cache.sets, func(c responseScreenCached) bool { return c.key == key })
	if at < 0 {
		cache.sets = append(cache.sets, responseScreenCached{key, newResponseScreen(sets)})
		at = len(cache.sets) - 1
	}
	found := cache.sets[at]
	copy(cache.sets[1:at+1], cache.sets[:at])
	cache.sets[0] = found
	if len(cache.sets) > responseScreenCacheSets {
		clear(cache.sets[responseScreenCacheSets:])
		cache.sets = cache.sets[:responseScreenCacheSets]
	}
	return found.screen
}

// responseScreenHandle binds a scanner to the screen of its patterns. The
// screen is built by the first scan, and again if the patterns were replaced.
type responseScreenHandle struct {
	bound atomic.Pointer[responseScreenBinding]
	// off decodes every view in full and sends it to the ordinary matcher, for
	// comparison in tests.
	off bool
}

type responseScreenBinding struct {
	patterns []responseScreenBound
	screen   *responseScreen
}

type responseScreenBound struct {
	set     int
	pattern *compiledPattern
	re      any
}

func (b *responseScreenBinding) covers(sets *responseScreenSets) bool {
	at := 0
	for set, patterns := range sets {
		for _, p := range patterns {
			if at == len(b.patterns) || b.patterns[at] != (responseScreenBound{set, p, p.re}) {
				return false
			}
			at++
		}
	}
	return at == len(b.patterns)
}

func (s *Scanner) boundResponseScreen() *responseScreen {
	handle := &s.responseVerdicts.screen
	if handle.off {
		return nil
	}
	sets := s.responseScreenSets()
	if bound := handle.bound.Load(); bound != nil && bound.covers(&sets) {
		return bound.screen
	}
	bound := &responseScreenBinding{screen: cachedResponseScreen(sets)}
	for set, patterns := range sets {
		for _, p := range patterns {
			bound.patterns = append(bound.patterns, responseScreenBound{set, p, p.re})
		}
	}
	handle.bound.Store(bound)
	return bound.screen
}

// newResponseScreenWork starts the screening of one response scan. Its work
// proves nothing when the scanner's patterns cannot be screened.
func (s *Scanner) newResponseScreenWork() *responseScreenWork {
	if s.PromptInjectionMode() == config.ActionAllow {
		return &responseScreenWork{} // no text is matched
	}
	return &responseScreenWork{screen: s.boundResponseScreen(), steps: responseScreenBaseSteps}
}

// responseScreenVerdict is what the screen proved about one text.
type responseScreenVerdict struct {
	screen *responseScreen // nil when nothing was proven
	// source is the text as the matching passes receive it.
	source string
	// normalized is the normalized source once a pass asked for it.
	normalized string
	ready      bool
	// open lists the entries that may match in some pass.
	open []uint16
}

func (v *responseScreenVerdict) clean() bool { return v.screen != nil && len(v.open) == 0 }

func (v *responseScreenVerdict) primary() string {
	if !v.ready {
		v.normalized, v.ready = normalize.ForMatching(v.source), true
	}
	return v.normalized
}

// verdict screens text for every matching pass. The passes read the normalized
// text, the form with invisible characters spaced instead of removed, and the
// leetspeak and vowel-folded forms, which the automata read off the first.
// The caller keeps text alive for the rest of the scan when lasting is set.
func (w *responseScreenWork) verdict(text string, lasting bool) responseScreenVerdict {
	if w.screen == nil {
		return responseScreenVerdict{}
	}
	w.steps += len(text) / responseScreenBytesPerStep
	chunks := w.memo.split(text, lasting)
	defer clear(chunks) // the memory of the scan must not keep the text alive
	run := responseScreenRun{walk: w.walk()}
	for _, chunk := range chunks {
		if !w.chunk(&run, chunk) {
			return responseScreenVerdict{}
		}
	}
	if !run.walk.end(&run.report) || run.apart && !run.spaced.end(&run.report) {
		return responseScreenVerdict{}
	}
	verdict := responseScreenVerdict{screen: w.screen, source: text}
	for _, id := range run.report.entries[:run.report.count] {
		if !w.exactlyEmpty(id, chunks, run.differs) {
			verdict.open = append(verdict.open, id)
		}
	}
	return verdict
}

// responseScreenRun is the progress of one text through the relaxed automata.
type responseScreenRun struct {
	walk responseScreenWalk
	// The two normalized forms only differ around invisible characters. The
	// spaced form has its own walk from such a place until both are in the
	// same state again.
	spaced responseScreenWalk
	apart  bool
	// differs records that the forms differed anywhere.
	differs bool
	report  responseScreenReport
}

// feed walks text, whose forms are independent of the text around it.
func (r *responseScreenRun) feed(text string) bool {
	return eachResponsePiece(text, func(primary, spaced string) bool {
		if primary == spaced {
			for r.apart && primary != "" {
				n := min(len(primary), responseScreenMeetBytes)
				for n < len(primary) && !utf8.RuneStart(primary[n]) {
					n++
				}
				if !r.walk.feed(primary[:n], &r.report) || !r.spaced.feed(primary[:n], &r.report) {
					return false
				}
				primary, r.apart = primary[n:], !r.walk.meets(&r.spaced)
			}
			return r.walk.feed(primary, &r.report)
		}
		if !r.apart {
			r.spaced, r.apart, r.differs = r.walk, true, true
		}
		if !r.walk.feed(primary, &r.report) || !r.spaced.feed(spaced, &r.report) {
			return false
		}
		r.apart = !r.walk.meets(&r.spaced)
		return true
	})
}

// responseScreenMeetBytes is how much text two walks take between checks for
// having reached the same state.
const responseScreenMeetBytes = 64

// Decoded views of one text mostly repeat it. An automaton takes a chunk of
// text from a state to a state whatever surrounds the chunk, so a scan
// remembers that step and a later view walks only the chunks that changed.
// A key names the exact bytes of the chunk and the state of every lane. The
// memory belongs to one scan, like its other scratch.
//
// A chunk nearly always starts in the state it started in before, so one step is
// kept for each chunk and for each entry in a chunk.
type responseChunkMemo struct {
	ids    map[string]uint32 // each distinct chunk is kept once
	states [responseScreenLanes]*responseScreenStates
	steps  []responseChunkStep // by chunk
	bytes  int
	exact  map[responseExactKey]*responseExactSteps
	places int             // the length of all exact steps together
	parts  []responseChunk // scratch
}

// responseChunk is a chunk of the text being screened.
type responseChunk struct {
	text string
	id   uint32
	// known reports that the chunk has an id. Without one nothing is remembered.
	known bool
}

type responseChunkStep struct {
	from, to responseScreenPosition
	known    bool
	// same reports that the two normalized forms of the chunk are one text.
	same    bool
	differs bool
	report  responseScreenReport
}

// responseScreenPosition is where a run stands within one generation of
// states. The spaced rows are zero unless the two forms are apart.
type responseScreenPosition struct {
	rows, spaced [responseScreenLanes]uint32
	apart        bool
}

// position returns where the run stands. It reports false when its walks use
// different generations of states, whose rows do not compare.
func (r *responseScreenRun) position() (at responseScreenPosition, ok bool) {
	at.rows = r.walk.rows
	if r.apart {
		at.spaced, at.apart = r.spaced.rows, true
	}
	return at, !r.apart || r.spaced.states == r.walk.states
}

func (r *responseScreenRun) move(to responseScreenPosition) {
	r.walk.rows, r.apart = to.rows, to.apart
	if to.apart {
		r.spaced = r.walk
		r.spaced.rows = to.spaced
	}
}

// The walks of an entry through the spaced form of a text are kept apart from
// those through the primary one, except in chunks whose forms are the same.
type responseExactKey struct {
	entry  uint16
	spaced bool
}

// responseExactSteps holds where the walks of one entry went, by chunk, in one
// generation of its lane. Steps of an earlier one would keep it alive, and a long
// text may fill a lane many times.
type responseExactSteps struct {
	states *responseScreenStates
	steps  []responseExactStep
}

type responseExactStep struct {
	from, to uint32
	known    bool
}

const (
	responseChunkMinText  = 4096
	responseChunkMin      = 1024
	responseChunkMax      = 8192
	responseChunkCost     = 512 // its place in the maps, for a few entries
	responseChunkMemoSize = 6 << 20
	// responseExactPlaces bounds the exact steps of all entries, 3 MiB of them.
	responseExactPlaces = 1 << 18
)

// responseChunkEnd returns where the first chunk of text ends. A chunk ends
// before a byte normalization cannot join to the text before it. The place
// follows from the bytes around it, not from its offset, so chunks of two
// texts line up again after a difference.
func responseChunkEnd(text string) int {
	for at := responseChunkMin; at < len(text); at++ {
		if !matchingASCIIByte(text[at]) {
			continue
		}
		before := text[at-1]
		if before == '\n' || at >= responseChunkMax || (uint(before)*167+uint(text[at])*59)&0xff == 0x5a {
			return at
		}
	}
	return len(text)
}

// split cuts text into chunks. The result is valid until the next call.
func (m *responseChunkMemo) split(text string, lasting bool) []responseChunk {
	m.parts = m.parts[:0]
	if len(text) < responseChunkMinText {
		return append(m.parts, responseChunk{text: text})
	}
	for rest := text; rest != ""; {
		chunk := responseChunk{text: rest[:responseChunkEnd(rest)]}
		chunk.id, chunk.known = m.id(chunk.text, lasting)
		m.parts = append(m.parts, chunk)
		rest = rest[len(chunk.text):]
	}
	return m.parts
}

// id names a chunk by its bytes. It reports false when the chunk is new and
// the scan's memory is used up.
func (m *responseChunkMemo) id(text string, lasting bool) (uint32, bool) {
	if id, ok := m.ids[text]; ok {
		return id, true
	}
	size := responseChunkCost
	if !lasting {
		size += len(text)
	}
	if size > responseChunkMemoSize-m.bytes {
		return 0, false
	}
	m.bytes += size
	if !lasting {
		text = strings.Clone(text) // a key must not keep a whole view alive
	}
	if m.ids == nil {
		m.ids = make(map[string]uint32)
	}
	id := uint32(len(m.ids)) // #nosec G115 -- bounded by responseChunkMemoSize.
	m.ids[text] = id
	m.steps = append(m.steps, responseChunkStep{})
	return id, true
}

func (w *responseScreenWork) chunk(run *responseScreenRun, chunk responseChunk) bool {
	from, ok := run.position()
	if !chunk.known || !ok {
		w.read += len(chunk.text)
		return run.feed(chunk.text)
	}
	memo := &w.memo
	if run.walk.states != memo.states {
		clear(memo.steps)
		memo.states = run.walk.states
	}
	step := &memo.steps[chunk.id]
	if step.known && step.from == from {
		run.move(step.to)
		run.differs = run.differs || step.differs
		return run.report.merge(&step.report)
	}
	w.read += len(chunk.text)
	part := responseScreenRun{walk: run.walk, spaced: run.spaced, apart: run.apart}
	if !part.feed(chunk.text) {
		return false
	}
	if to, ok := part.position(); ok && part.walk.states == memo.states {
		*step = responseChunkStep{
			from: from, to: to, known: true, differs: part.differs, report: part.report,
			same: step.same || !from.apart && !part.differs,
		}
	}
	run.walk, run.spaced, run.apart = part.walk, part.spaced, part.apart
	run.differs = run.differs || part.differs
	return run.report.merge(&part.report)
}

// exactlyEmpty walks a text through the automaton of an entry's unrelaxed
// expressions and reports whether that proves them absent from its normalized
// form and, where the forms differ, from the spaced one.
func (w *responseScreenWork) exactlyEmpty(entry uint16, chunks []responseChunk, differs bool) bool {
	lane := w.screen.exactLane(entry)
	if lane == nil {
		return false
	}
	primary := responseScreenLaneWalk{lane: lane, work: w, states: lane.states()}
	// The spaced form has its own walk only where that can make a difference.
	spaced, apart := primary, false
	for _, chunk := range chunks {
		same := !differs || chunk.known && w.memo.steps[chunk.id].same
		before := primary
		if !w.exactChunk(&primary, chunk, responseExactKey{entry: entry}) {
			return false
		}
		switch {
		case same && (!apart || spaced == before):
			spaced, apart = primary, false
			continue
		case !apart:
			spaced = before
		}
		if !w.exactChunk(&spaced, chunk, responseExactKey{entry: entry, spaced: !same}) {
			return false
		}
		apart = spaced != primary
	}
	return primary.end() && (!apart || spaced.end())
}

// exactChunk takes a walk of one entry through a chunk.
func (w *responseScreenWork) exactChunk(walk *responseScreenLaneWalk, chunk responseChunk, key responseExactKey) bool {
	if !chunk.known {
		w.read += len(chunk.text)
		return walk.normalized(chunk.text, key.spaced)
	}
	memo := &w.memo
	known := memo.exact[key]
	if known == nil {
		known = &responseExactSteps{}
		if memo.exact == nil {
			memo.exact = make(map[responseExactKey]*responseExactSteps)
		}
		memo.exact[key] = known
	}
	if known.states != walk.states {
		clear(known.steps)
		known.states = walk.states
	}
	if missing := len(memo.steps) - len(known.steps); missing > 0 && missing <= responseExactPlaces-memo.places {
		known.steps = append(known.steps, make([]responseExactStep, missing)...)
		memo.places += missing
	}
	if int(chunk.id) >= len(known.steps) {
		w.read += len(chunk.text)
		return walk.normalized(chunk.text, key.spaced)
	}
	step := &known.steps[chunk.id]
	if step.known && step.from == walk.row {
		walk.row = step.to
		return true
	}
	w.read += len(chunk.text)
	from, states := walk.row, walk.states
	if !walk.normalized(chunk.text, key.spaced) {
		return false
	}
	if walk.states == states {
		*step = responseExactStep{from: from, to: walk.row, known: true}
	}
	return true
}

// apply returns the memo a screened text is scanned with. The passes of a
// proven text find it unchanged and every pattern already excluded.
func (v *responseScreenVerdict) apply(memo *responseMatchMemo) *responseMatchMemo {
	switch {
	case v.screen == nil:
		return memo
	case v.clean() && memo == nil:
		memo = &responseMatchMemo{}
	case memo == nil:
		return nil // the memo is what carries a partial proof
	}
	memo.screened = v
	if v.clean() {
		for _, kind := range [...]matchingTransform{matchingPrimary, matchingSpaced, matchingLeet} {
			memo.deltaProof[kind] = v.screen.negatives[responseScreenPlain]
		}
		memo.deltaProof[matchingVowel] = v.screen.negatives[responseScreenFolded]
	}
	return memo
}

// screenedText reports whether this scan already proved every pattern absent
// from text in every form a pass derives from it.
func (m *responseMatchMemo) screenedText(text string) bool {
	return m != nil && m.screened != nil && m.screened.clean() && (text == m.screened.source || m.screened.ready && text == m.screened.normalized)
}

// seedScreened records the patterns the screen excluded as negatives of the
// exact text a pass is about to match, so only the open ones run.
func (m *responseMatchMemo) seedScreened(kind matchingTransform, content string) {
	v := m.screened
	if v == nil || v.screen == nil || len(content) < m.memoMinBytes() || len(content) > responseMemoMaxBytes {
		return
	}
	if _, known := m.views[content]; known {
		return
	}
	form := responseScreenPlain
	switch kind {
	case matchingPrimary:
		if content != v.primary() {
			return
		}
	case matchingVowel:
		form = responseScreenFolded
		fallthrough
	case matchingLeet:
		if view := &m.normalized[kind]; !view.ready || view.source != v.primary() || view.text != content {
			return
		}
	default:
		return
	}
	proven := v.screen.provenKeys(form, v.open)
	if len(proven) == 0 || len(m.views) >= responseMemoMaxViews || m.bytes+len(content) > responseMemoMaxBytes || m.entries+len(proven) > responseMemoMaxEntries {
		return
	}
	if m.sharedViews == nil {
		m.sharedViews = make(map[string]bool)
	}
	m.views[content], m.sharedViews[content] = proven, true
	m.bytes += len(content)
	m.entries += len(proven)
}
