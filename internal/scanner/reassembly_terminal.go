// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"fmt"
	"math"
	"math/bits"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

// RFC 4648 sections 4-8 define the symbol bits. Aho and Corasick (1975)
// supplies raw literal search. Regex bounds come from regexp/syntax.
// Inputs are raw bytes; non-alphabet bytes do not advance the symbol index.
// This terminal handles one RFC layer, with no sparse or escape transducer.
type assembledPlan struct {
	nestedHex         bool
	nestedMinimum     int
	shapeGroups       [textDLPCardPatterns + 1][2][5][]assembledShapeGroup
	shapeFlatMasks    [textDLPCardPatterns + 1][2][5][]uint64
	shapeBiases       [textDLPCardPatterns + 1][2][5][8]uint64
	hasRaw            [textDLPCardPatterns + 1][2][5]bool
	shapes            []*assembledShape
	unscreened        []int // Named residuals; these retain only historical scanner coverage.
	admitted          []*regexp.Regexp
	active            []bool
	decoderAllowed    []bool
	raw               [5]literalAutomaton[reassemblyNeedle]
	cues              []string // raw's literals that admit a view on their own
	quiet, quietCards *laneScreen
	verify            []*regexp.Regexp
	literalBytes      []int
	patternMaxBytes   []int
	cueMargin         [5]int
	zeroCueBackSyms   [5]int
	zeroAdmitBackSyms [5]int
}

func compileAssembledPlan(p *reassemblyPlan) (*assembledPlan, error) {
	a := &assembledPlan{
		verify:          make([]*regexp.Regexp, len(p.patterns)),
		literalBytes:    make([]int, len(p.patterns)),
		patternMaxBytes: make([]int, len(p.patterns)),
	}
	for i := range a.patternMaxBytes {
		a.patternMaxBytes[i] = -1
	}
	a.active = make([]bool, len(p.patterns))
	a.decoderAllowed = make([]bool, len(p.patterns))
	a.admitted = make([]*regexp.Regexp, len(p.patterns))
	a.nestedHex = true
	canonical := make(map[string]string)
	for _, d := range config.DefaultDLPPatterns() {
		canonical[d.Name] = "(?i)" + d.Regex
	}
	minimum := math.MaxInt
	for _, pattern := range p.patterns {
		tree, err := syntax.Parse(pattern.re.String(), syntax.Perl)
		if err != nil {
			return nil, err
		}
		if canonical[pattern.name] != pattern.re.String() {
			tree, _ = assembledAdmittedTree(tree)
			if tree == nil {
				continue
			}
		}
		minimum = min(minimum, shapeMinLen(tree))
	}
	a.nestedHex = minimum != math.MaxInt
	if minimum != math.MaxInt {
		// RFC 4648's widest alphabet carries six bits per symbol. A match
		// consuming at least m bytes needs at least ceil(8m/6) inner symbols.
		a.nestedMinimum = (minimum*8 + 5) / 6
	}
	for codec := range a.raw {
		a.raw[codec] = newLiteralAutomaton[reassemblyNeedle](1 << reassemblyCodecs[codec].width)
	}

	for id, pattern := range p.patterns {
		literals := p.required[id]
		tree, err := syntax.Parse(pattern.re.String(), syntax.Perl)
		if err != nil {
			return nil, err
		}
		// newReassemblyPlan derived the cue set from this tree.
		anchors, err := syntax.Parse(strings.TrimPrefix(pattern.re.String(), "(?i)"), syntax.Perl)
		if err != nil {
			return nil, err
		}
		if canonical[pattern.name] != pattern.re.String() {
			selected, residual := assembledAdmittedTree(tree)
			if residual {
				a.unscreened = append(a.unscreened, id)
			}
			if selected == nil {
				continue
			}
			if residual {
				tree = selected
				anchors = selected
				a.admitted[id] = assembledAdmissionRegexp(tree)
				literals = assembledAdmissionLiterals(tree)
			}
		}
		a.active[id] = true
		a.decoderAllowed[id] = canonical[pattern.name] == pattern.re.String() || assembledRawAdmits(tree)
		a.patternMaxBytes[id] = reassemblyMaxBytes(tree)
		kind := 0
		if canonical[pattern.name] == pattern.re.String() {
			switch pattern.name {
			case "Social Security Number", "Credit Card Number", "IBAN", "Bitcoin WIF Private Key", "Ethereum Private Key":
				shape, err := getAssembledShape(id, pattern.re.String())
				if err != nil {
					return nil, err
				}
				shape.validateRule = pattern.name == "IBAN" || pattern.name == "Bitcoin WIF Private Key"
				a.shapes = append(a.shapes, shape)
			}
		}
		if canonical[pattern.name] == pattern.re.String() {
			switch pattern.name {
			case "Discord Bot Token":
				literals = []string{".", "mfa."}
				kind = 1
			case "Twilio API Key":
				literals = []string{"SK"}
				kind = 2
			}
		}
		// The admission unit is the existing normalizer cap. Under independent
		// folded ASCII bytes, sum assembledEmissionRatio*(2/256)^length over the literal set.
		// One expected cue per cap-sized raw region gives a three-byte minimum.
		literalCueRate := func(lits []string) float64 {
			r := 0.0
			for _, lit := range lits {
				r += assembledEmissionRatio * math.Pow(1.0/128, float64(len(lit)))
			}
			return r
		}
		rate := literalCueRate(literals)
		if kind == 0 && (len(literals) == 0 || rate > 1.0/float64(maxReassembledTokenLen)) && !slices.ContainsFunc(a.shapes, func(shape *assembledShape) bool { return shape.id == id }) {
			if extended := reassemblyExtendedLeadingLiterals(anchors); len(extended) > 0 && !slices.ContainsFunc(extended, func(lit string) bool { return strings.ContainsRune(lit, utf8.RuneError) }) {
				if extRate := literalCueRate(extended); extRate <= 1.0/float64(maxReassembledTokenLen) && (len(literals) == 0 || extRate < rate) {
					literals = extended
					rate = extRate
				}
			}
		}
		// A finite grammar without an admitted raw literal can join the
		// paired screen when its syntax supplies a positive run bound.
		// Unsupported grammars keep their existing scanner paths.
		if (len(literals) == 0 || kind == 0 && rate > 1.0/float64(maxReassembledTokenLen) || slices.ContainsFunc(literals, func(literal string) bool { return strings.ContainsRune(literal, utf8.RuneError) })) && !slices.ContainsFunc(a.shapes, func(shape *assembledShape) bool { return shape.id == id }) {
			for _, branch := range assembledShapeBranches(tree) {
				// The correlated-pair proof needs floor(8*m/6)-2 >= 1
				// even for RFC 4648's widest alphabet. Declined configured
				// branches retain only their historical scanner paths.
				if reassemblyMaxBytes(branch) < 0 || shapeMinLen(branch)*8/6-2 < 1 {
					if !slices.Contains(a.unscreened, id) {
						a.unscreened = append(a.unscreened, id)
					}
					continue
				}
				shape, err := getAssembledShape(id, branch.String())
				if err != nil {
					return nil, fmt.Errorf("compile reassembly screen: %w", err)
				}
				a.shapes = append(a.shapes, shape)
			}
		}
		if kind == 0 && rate > 1.0/float64(maxReassembledTokenLen) {
			continue
		}
		var quoted []string
		for _, literal := range literals {
			quoted = append(quoted, assembledLiteralExpr(tree, literal))
			a.literalBytes[id] = max(a.literalBytes[id], len(literal)*utf8.UTFMax)
			if kindForLiteral(kind, literal) == 0 {
				a.cues = append(a.cues, literal)
			}
			for _, v := range reassemblyVariants(literal) {
				for codec := range a.raw {
					for pad := range 8 {
						core, delta := reassemblyCore(v, codec, pad)
						if len(core) > 0 {
							a.raw[codec].add(string(core), &reassemblyCodecs[codec].values, reassemblyNeedle{pattern: id, length: len(core), delta: delta, kind: kindForLiteral(kind, literal)})
							continue
						}
						// A one-rune literal can have no complete interior RFC symbol.
						// Enumerate the unknown edge bits, retaining the known literal bits.
						for _, edge := range assembledEdges(v, codec, pad) {
							a.raw[codec].add(string(edge), &reassemblyCodecs[codec].values, reassemblyNeedle{pattern: id, length: len(edge), delta: pad*8/reassemblyCodecs[codec].width*reassemblyCodecs[codec].width - pad*8, kind: kindForLiteral(kind, literal)})
						}
					}
				}
			}
		}
		if len(quoted) > 0 {
			a.verify[id] = mustCompileScannerRegexp("^(?:" + strings.Join(quoted, "|") + ")")
			prefix, size := assembledCueVerifier(tree, anchors, literals)
			if prefix != nil {
				a.verify[id] = prefix
				a.literalBytes[id] = max(a.literalBytes[id], size)
			}
		}
	}
	for codec := range a.raw {
		a.raw[codec].build()
	}
	a.computeCueMargins()
	a.quiet = newLaneScreen(a)
	return a, nil
}

// Preserve exact-case anchors from the compiled syntax tree. Composite
// anchors retain a conservative folded verifier if no single node owns them.
// This verifier only admits replay; the complete regex still accepts findings.
func assembledLiteralExpr(tree *syntax.Regexp, literal string) string {
	var expressions []string
	wanted := []rune(literal)
	var visit func(*syntax.Regexp)
	add := func(value string, fold bool) {
		expr := regexp.QuoteMeta(value)
		if fold {
			expr = "(?i:" + expr + ")"
		}
		if !slices.Contains(expressions, expr) {
			expressions = append(expressions, expr)
		}
	}
	visit = func(r *syntax.Regexp) {
		if r.Op == syntax.OpLiteral && strings.EqualFold(string(r.Rune), literal) {
			add(string(r.Rune), r.Flags&syntax.FoldCase != 0)
		}
		if r.Op == syntax.OpCharClass && len(wanted) == 1 {
			if values, ok := smallCharClassAlternatives(r.Rune); ok {
				for _, value := range values {
					if strings.EqualFold(value, literal) {
						add(value, r.Flags&syntax.FoldCase != 0)
					}
				}
			}
		}
		for _, sub := range r.Sub {
			visit(sub)
		}
	}
	visit(tree)
	if len(expressions) == 0 {
		return "(?i:" + regexp.QuoteMeta(literal) + ")"
	}
	return "(?:" + strings.Join(expressions, "|") + ")"
}

func assembledEdges(value string, codec, pad int) [][]byte {
	c := reassemblyCodecs[codec]
	first, last := pad*8/c.width, ((pad+len(value))*8+c.width-1)/c.width
	out := [][]byte{{}}
	for symbol := first; symbol < last; symbol++ {
		var next [][]byte
		for v := 0; v < 1<<c.width; v++ {
			good := true
			for bit := range c.width {
				at := symbol*c.width + bit - pad*8
				if at >= 0 && at < len(value)*8 && (v>>uint(c.width-1-bit))&1 != int(value[at/8]>>uint(7-at%8))&1 {
					good = false
					break
				}
			}
			if good {
				for _, prefix := range out {
					next = append(next, append(slices.Clone(prefix), c.alphabet[v]))
				}
			}
		}
		out = next
	}
	return out
}

type assembledIdentity struct {
	pattern int
	value   [32]byte
}

type (
	assembledBudget struct {
		memo            *decodingMemo
		patterns        textDLPPatternSet
		decoderOnly     bool
		charged         map[string]*assembledCharges
		registry        *assembledChargeRegistry
		firstText       string
		firstCharges    *assembledCharges
		delta           *assembledDeltaRegistry
		used            int
		incomplete      bool
		produced        map[assembledIdentity]struct{}
		admitted        bool
		nestedEscape    bool // A changed escape view needs a charge beyond outer hex.
		admissionOnly   bool
		recheckMask     uint8
		keywordAdmitted bool
		// stopped ends later terminal work because the caller context ended.
		// It does not mean the decoded-byte allowance was exhausted.
		stopped bool
	}
	assembledScan struct {
		p         *reassemblyPlan
		text      string
		result    reassemblyResult
		budget    *assembledBudget
		charges   *assembledCharges
		lanes     [5][8]*assembledLane
		checked   [5][]uint8
		encoding  string
		viewLabel string
	}
)

// Recover the last n decoded bytes by counting only RFC symbols backwards.
// Coordinates use the true phase origin, so an under-cap prefix cannot shift it.
type assembledPosition struct{ codec, phase, symbols, end int }

type assembledOriginKey struct{ codec, phase, n int }

type assembledOriginEntry struct {
	text   string
	symbol int
	raw    int
}

// Reuse the prior symbol position only within this scan and for the same
// input. Advancing visits each intervening raw byte; a backward request uses
// the original walk and resets the cursor.
func cachedAssembledOrigin(text string, position assembledPosition, n int, cache *assembledGrammarCache) reassemblyRef {
	c := reassemblyCodecs[position.codec]
	count := max(0, (position.symbols-position.phase)*c.width/8)
	bit := position.phase*c.width + max(0, count-n)*8
	target := bit / c.width
	key := assembledOriginKey{position.codec, position.phase, n}
	if cache.origins == nil {
		cache.origins = make(map[assembledOriginKey]assembledOriginEntry)
	}
	prev, ok := cache.origins[key]
	// Sparse cues can be far apart. Walk from the previous origin only
	// when it is closer in symbols than the current end. Otherwise use
	// the exact backwards walk below, including its dense-input shortcut.
	if ok && prev.text == text && target >= prev.symbol && target-prev.symbol < position.symbols-target && prev.raw <= position.end {
		raw := prev.raw
		remaining := target - prev.symbol
		for remaining > 0 && raw < position.end {
			if c.values[text[raw]] >= 0 {
				remaining--
			}
			raw++
		}
		if remaining == 0 {
			if target == position.symbols {
				raw = position.end
			} else {
				for raw < position.end && c.values[text[raw]] < 0 {
					raw++
				}
			}
			cache.origins[key] = assembledOriginEntry{text, target, raw}
			return reassemblyRef{raw: raw, skip: uint8(bit % c.width & 7)}
		}
	}
	ref := assembledOrigin(text, position, n)
	if target <= position.symbols {
		cache.origins[key] = assembledOriginEntry{text, target, ref.raw}
	}
	return ref
}

func assembledOrigin(text string, position assembledPosition, n int) reassemblyRef {
	codec, phase, symbols, end := position.codec, position.phase, position.symbols, position.end
	c := reassemblyCodecs[codec]
	count := max(0, (symbols-phase)*c.width/8)
	startByte := max(0, count-n)
	bit := phase*c.width + startByte*8
	startSymbol := bit / c.width
	need := symbols - startSymbol
	// Equal counts prove that every byte before end is a codec symbol.
	if symbols == end {
		return reassemblyRef{raw: end - max(need, 0), skip: uint8(bit % c.width & 7)}
	}
	raw := end
	for need > 0 && raw > 0 {
		raw--
		if c.values[text[raw]] >= 0 {
			need--
		}
	}
	return reassemblyRef{raw: raw, skip: uint8(bit % c.width & 7)}
}

func (s *assembledScan) literal(codec, phase, symbols, end int, hit reassemblyNeedle) {
	if s.budget != nil && s.budget.stopped {
		s.result.stopped = true
		return
	}
	id := hit.pattern
	a := s.p.assembled
	c := reassemblyCodecs[codec]
	startBit := (symbols-hit.length)*c.width - hit.delta
	if startBit < phase*c.width {
		return
	}
	literalByte := (startBit - phase*c.width) / 8
	count := (symbols - phase) * c.width / 8
	ref := assembledOrigin(s.text, assembledPosition{codec, phase, symbols, end}, count-literalByte)
	data := make([]byte, 0, a.literalBytes[id])
	assembledReplay(s.text, codec, ref.raw, len(s.text), ref.skip, func(b byte, _ int) bool {
		data = append(data, b)
		return len(data) < cap(data)
	})
	loc := a.verify[id].FindIndex(data)
	if loc == nil {
		return
	}
	s.searchLane(codec, phase, id)
}

// A lane is the exact RFC-decoded view, with its true phase origin and EOF.
// Search state stays in this scan; the shared decode store remains immutable.
type assembledLane struct {
	view          string
	keyword       *keywordCandidateContext
	presence      map[*config.DLPKeywordMatcher]bool
	keywordMapped bool
	retained      bool
}

// strideCanceled reports caller cancellation at a fixed byte stride.
// A nil context, or a context that is still live, keeps the walk going.
// The flag is not an inspection limit and must not be cached as one.
// It reads Done rather than Err, like terminalCanceled: a repeated scan
// skips walks an earlier scan proved empty, so Err calls here would make
// the number of context checks differ from scan to scan. A context closes
// Done whenever Err reports an error, so cancellation is still observed.
func (b *assembledBudget) strideCanceled() bool {
	if b == nil {
		return false
	}
	// A stop already recorded holds even without a memo to re-check.
	if b.stopped {
		return true
	}
	if b.memo == nil {
		return false
	}
	if b.memo.terminalCanceled() {
		b.stopped = true
		return true
	}
	return false
}

func (s *assembledScan) searchLane(codec, phase, id int) {
	if s.budget.admissionOnly {
		s.budget.admitted = true
		return
	}
	if s.budget.stopped {
		s.result.stopped = true
		return
	}
	if s.budget.incomplete {
		s.result.incomplete = true
		return
	}
	if s.checked[codec] == nil {
		s.checked[codec] = make([]uint8, len(s.p.patterns))
	}
	phaseBit := uint8(1) << uint(phase)
	if s.checked[codec][id]&phaseBit != 0 {
		return
	}
	s.checked[codec][id] |= phaseBit
	s.budget.admitted = true
	lane := s.lanes[codec][phase]
	if lane == nil {
		if s.charges == nil {
			s.charges = s.budget.chargesFor(s.text)
		}
		data := make([]byte, 0)
		decodedByte := 0
		nextCancel := responseBodyContextCheckBytes
		replayStopped := false
		assembledReplay(s.text, codec, 0, len(s.text), uint8(phase*reassemblyCodecs[codec].width&0xff), func(b byte, rawEnd int) bool {
			if rawEnd >= nextCancel {
				nextCancel = rawEnd + responseBodyContextCheckBytes
				if s.budget.strideCanceled() {
					replayStopped = true
					return false
				}
			}
			if !s.budget.charge(s.charges, codec, phase, decodedByte) {
				return false
			}
			decodedByte++
			data = append(data, b)
			return true
		})
		if s.budget.incomplete {
			s.result.incomplete = true
			return
		}
		// A partial replay is not a screened lane and is not a verified miss.
		if replayStopped || s.budget.stopped {
			s.result.stopped = true
			return
		}
		lane = &assembledLane{view: string(data)}
		s.lanes[codec][phase] = lane
	}
	pattern := s.p.assembled.terminalPattern(id, s.p.patterns[id])
	if s.p.assembled.patternHasUnboundedSpan(id, pattern) {
		s.budget.recheckMask |= 1 << uint(codec)
	}
	if pattern.keywords != nil {
		s.budget.keywordAdmitted = true
	}
	if !pattern.admitsView(lane.view) {
		return
	}
	// firstAcceptedSpan preserves validator and canonical WIF overlap handling.
	// Unlike a sliced confirmation, this complete lane has no artificial UTF-8
	// edges: regexp sees the true phase origin, neighboring runes and EOF.
	matchPattern := pattern
	if pattern.keywords != nil {
		copyPattern := *pattern
		copyPattern.keywords = nil // Context is checked per candidate below.
		matchPattern = &copyPattern
	}
	accepted := false
	visit := func(begin, finish int) bool {
		if pattern.withoutLeftBoundary != nil && !pattern.cardPrefixRetry {
			loc := pattern.withoutLeftBoundary.FindStringIndex(lane.view[begin:finish])
			if loc == nil {
				return false
			}
			finish = begin + loc[1]
			begin += loc[0]
		}
		if pattern.keywords != nil && s.budget.produced != nil {
			key := assembledIdentity{pattern: id, value: sha256.Sum256([]byte(lane.view[begin:finish]))}
			if _, exists := s.budget.produced[key]; exists {
				return false
			}
		}
		if pattern.keywords != nil && !s.keywordPossible(pattern, lane) {
			s.rememberKeyword(lane, codec, phase, id, -1, -1)
			return true
		}
		if pattern.keywords != nil {
			s.rememberKeyword(lane, codec, phase, id, begin, finish)
			if accepted || s.budget.incomplete {
				return false
			}
		}
		if !s.keywordMatches(pattern, lane, codec, phase, begin, finish) {
			return false
		}
		s.encoding = reassemblyCodecs[codec].name
		s.viewLabel = fmt.Sprintf("reassembly:%s:phase_%d", s.encoding, phase)
		accepted = s.produce(id, lane.view, begin, finish)
		if accepted {
			s.budget.recheckMask |= 1 << uint(codec)
		}
		return accepted && pattern.keywords == nil
	}
	if pattern.cardPrefixRetry {
		carddlp.Visit(lane.view, false, func(c carddlp.Candidate) bool {
			return matchPattern.accepts(lane.view, c.Start, c.End) && visit(c.Start, c.End)
		})
		return
	}
	if _, _, stopped := matchPattern.firstAcceptedSpan(lane.view, visit); stopped || !pattern.relaxSingleGluedBoundary {
		return
	}
	// The lane is a complete decoded view, so it takes the same one-glued-rune
	// candidates matchSpanInView takes from plain text. The bounded regex
	// above never yields them.
	for _, loc := range matchPattern.providerCandidateSpans(lane.view) {
		begin, finish, ok := matchPattern.gluedCandidateSpan(lane.view, loc)
		if ok && visit(begin, finish) {
			return
		}
	}
}

func (s *assembledScan) produce(id int, view string, begin, finish int) bool {
	if s.budget.decoderOnly && !s.p.assembled.decoderAllowed[id] {
		return false
	}
	identity := sha256.Sum256([]byte(view[begin:finish]))
	key := assembledIdentity{pattern: id, value: identity}
	if s.budget.produced == nil {
		s.budget.produced = make(map[assembledIdentity]struct{})
		if s.budget.memo != nil {
			s.budget.memo.reassemblyProduced = s.budget.produced
		}
	}
	if _, exists := s.budget.produced[key]; exists {
		return false
	}
	s.budget.produced[key] = struct{}{}
	pattern := s.p.patterns[id]
	informational := pattern.isPublicExample(view, begin, finish) || pattern.publicIdentifier && s.budget.memo.receivedText()
	s.result.findings = append(s.result.findings, pattern.textDLPFinding(view, s.encoding, begin, finish, informational))
	s.result.findings[len(s.result.findings)-1].span.ViewLabel = s.viewLabel
	return !informational && !pattern.warn
}

// admitsAssembledView runs the same context-independent admission grammar as
// matching, without decoding lanes or spending their inspection allowance.
func (p *reassemblyPlan) admitsAssembledView(text string) bool {
	return p.admitsAssembledViewFor(text, textDLPAllPatterns)
}

func (a *assembledPlan) laneScreenFor(patterns textDLPPatternSet) *laneScreen {
	if patterns == textDLPCardPatterns {
		return a.quietCards
	}
	return a.quiet
}

// admitsAssembledViewFor is admitsAssembledView for one pattern partition.
func (p *reassemblyPlan) admitsAssembledViewFor(text string, patterns textDLPPatternSet) bool {
	if p.assembled.laneScreenFor(patterns).quiet(text) {
		return p.assembled.nestedHex && assembledOuterAdmits(p, text)
	}
	probe := assembledBudget{admissionOnly: true, patterns: patterns}
	assembledLayer(p, text, &probe, 0)
	return probe.admitted || p.assembled.nestedHex && assembledOuterAdmits(p, text)
}

// admitsAssembledView checks whether text can admit any lane or nested hex
// layer under m's immutable pattern-set limit, reusing StreamPhaseArena,
// laneViews, and empty-layer cache entries when available.
func (m *decodingMemo) admitsAssembledView(text string, arenaWin arenaWindowBinding, arenaOK bool) bool {
	p := m.reassemblyPlan
	patterns := m.reassemblyPatternLimit
	probe := assembledBudget{admissionOnly: true, patterns: patterns}
	if arenaOK {
		if _, handled := arenaWin.arena.AssembledLayerWindow(text, arenaWin.rawL, arenaWin.rawR, &probe, 0); handled {
			if probe.admitted {
				return true
			}
			if !p.assembled.nestedHex {
				return false
			}
			if admits, ok := arenaWin.arena.OuterHexAdmits(arenaWin.rawL, arenaWin.rawR); ok {
				return admits
			}
			return assembledOuterAdmits(p, text)
		}
	}
	cacheAllowed := m.allowEmptyCache(text, arenaOK)
	key := assembledEmptyKey{p, text, patterns, false}
	if cacheAllowed {
		if entry, ok := p.emptyEntry(key); ok {
			if entry.flags&emptyTerminalFlagNoNested != 0 {
				return false
			}
			if entry.flags&emptyTerminalFlagLayerClean != 0 {
				return p.assembled.nestedHex && assembledOuterAdmits(p, text)
			}
		}
	}
	if !arenaOK && m.shared != nil && m.arenaAllowed {
		if ref, ok := m.shared.lookupLaneView(text); ok {
			assembledLayerWithLane(p, text, &probe, 0, ref.lane, ref.bBase, ref.bEnd, ref.gen)
		} else {
			assembledLayer(p, text, &probe, 0)
		}
	} else {
		assembledLayer(p, text, &probe, 0)
	}
	if probe.admitted {
		return true
	}
	nested := p.assembled.nestedHex && assembledOuterAdmits(p, text)
	if cacheAllowed {
		flags := emptyTerminalFlagLayerClean
		if !nested {
			flags |= emptyTerminalFlagNoNested
		}
		p.rememberEmptyFlags(key, flags, 0)
	}
	return nested
}

type assembledScratch struct {
	tape        phaseTape
	shapeStates []uint64
}

var assembledScratchPool = sync.Pool{New: func() any { return &assembledScratch{} }}

func getAssembledScratch() *assembledScratch {
	sc, _ := assembledScratchPool.Get().(*assembledScratch)
	if sc == nil {
		return &assembledScratch{}
	}
	return sc
}

// assembledPhaseMasks maps (codec, (startSymbol*width - delta)&7) to the
// bitmask of phases in [0, quantum) satisfying ((startSymbol-phase)*width - delta) % 8 == 0.
var assembledPhaseMasks = func() (out [5][8]uint8) {
	for codec, c := range reassemblyCodecs {
		for rem := range 8 {
			var mask uint8
			for phase := range c.quantum {
				if (rem-phase*c.width)&7 == 0 {
					mask |= 1 << uint(phase)
				}
			}
			out[codec][rem] = mask
		}
	}
	return out
}()

func putAssembledScratch(sc *assembledScratch) {
	if cap(sc.tape.data) > maxAssembledPredecodeBytes {
		sc.tape.data = nil
	}
	assembledScratchPool.Put(sc)
}

func assembledLayer(p *reassemblyPlan, text string, budget *assembledBudget, skip uint8) reassemblyResult {
	return assembledLayerWithLane(p, text, budget, skip, nil, 0, 0, 0)
}

func assembledLayerWithLane(p *reassemblyPlan, text string, budget *assembledBudget, skip uint8, lane *physDecodedLane, bBase, bEnd int, laneGen uint64) reassemblyResult {
	patternSet := budget.patterns
	if patternSet != textDLPAllPatterns && patternSet != textDLPCardPatterns {
		patternSet = textDLPNonCardPatterns
	}
	decoderOnly := 0
	if budget.decoderOnly {
		decoderOnly = 1
	}

	// Check per-lane zero-cue rolling proof for depth-1 / nested-hex binary views.
	// Only sound when no keywords, no delta registry, and text matches [bBase:bEnd).
	useZeroCue := lane != nil && !budget.admissionOnly && len(text) >= 128 &&
		bEnd-bBase == len(text) && !budget.memo.keywordsActive() && budget.delta == nil &&
		!disableAssembledPredecodeForTest
	initialSkip := skip
	var cachedZC laneAssembledZeroCue
	zcContained := false
	zcOverlap := false
	if useZeroCue {
		lane.mu.Lock()
		if lane.gen == laneGen {
			bestOverlap := 0
			for i := range lane.zeroCue {
				e := lane.zeroCue[i]
				if e.plan == p && e.gen == laneGen && e.patternSet == uint8(patternSet) && e.decoderOnly == budget.decoderOnly && (e.zeroMask != 0 || e.zeroAdmitMask != 0) {
					if bBase >= e.prevBase && bEnd <= e.prevEnd {
						cachedZC = e
						zcContained = true
						zcOverlap = false
						break
					}
					if bBase >= e.prevBase && bBase < e.prevEnd && bEnd > e.prevEnd {
						ov := e.prevEnd - bBase
						if ov >= 64 && ov > bestOverlap {
							cachedZC = e
							zcOverlap = true
							bestOverlap = ov
						}
					}
				}
			}
		} else {
			useZeroCue = false
		}
		lane.mu.Unlock()
	}

	scan := assembledScan{p: p, text: text, budget: budget}
	var grammarCache assembledGrammarCache
	if budget.memo != nil {
		grammarCache.receipt = budget.memo.receiptDecodes
	}
	var scratch *assembledScratch
	ensureScratch := func() {
		if scratch == nil {
			scratch = getAssembledScratch()
		}
	}
	defer func() {
		if scratch != nil {
			putAssembledScratch(scratch)
		}
	}()
	usePredecode := len(text) <= maxAssembledPredecodeBytes && !disableAssembledPredecodeForTest
	var newZeroMask uint8
	var newZeroAdmitMask uint8
	newURLDiff := initialSkip&(1<<1) != 0

	// checkEdgeNoAdmit scans sub[0:stopAt] (with full context in sub) and
	// returns true iff zero cues are admitted and all shape states end at bias
	// (when requireSync is true).
	checkEdgeNoAdmit := func(codec int, sub string, stopAt int, requireSync bool) (clean bool, endPos int) {
		c := &reassemblyCodecs[codec]
		a := &p.assembled.raw[codec]
		groups := p.assembled.shapeGroups[patternSet][decoderOnly][codec]
		values := &c.values
		qMask := c.quantum - 1
		state := uint32(0)
		syms := 0
		prevV := int16(0)
		nGroups := len(groups)
		var stStack [8]uint64
		var states []uint64
		if nGroups <= len(stStack) {
			states = stStack[:nGroups]
		} else {
			states = make([]uint64, nGroups)
		}
		for j := range groups {
			states[j] = groups[j].bias
		}
		allBias := func() bool {
			for j := range groups {
				if states[j] != groups[j].bias {
					return false
				}
			}
			return true
		}
		limit := len(sub)
		if !requireSync && stopAt < limit {
			limit = stopAt
		}
		for i := 0; i < limit; i++ {
			b := sub[i]
			v := values[b]
			if v < 0 {
				continue
			}
			syms++
			rawEnd := i + 1
			state = a.step(state, v)
			pos := (syms - 1) & qMask
			vi := int(v)
			for j := range groups {
				if hits := groups[j].step(pos, vi, &states[j]); hits != 0 {
					group := &groups[j]
					for hits != 0 {
						laneIdx := shapePhase(hits)
						hits &^= uint64(128) << uint(laneIdx*8)
						entry := group.lanes[laneIdx]
						shape, phase := entry.shape, entry.phase
						if (syms-phase)*c.width >= 8 && shape.pair(codec, phase, syms, prevV, v) {
							if shape.run(sub, codec, phase, syms, rawEnd, &grammarCache) {
								return false, i
							}
						}
					}
				}
			}
			prevV = v
			if state&literalAutomatonOutBit != 0 {
				for _, hit := range a.out[state&literalAutomatonStateMask] {
					id := hit.pattern
					if id < 0 || (budget.decoderOnly && !p.assembled.decoderAllowed[id]) || !budget.patterns.includes(p.patterns[id].genericCard) {
						continue
					}
					if hit.kind == 0 {
						return false, i
					}
					startSymbol := syms - hit.length
					for phases := assembledPhaseMasks[codec][(startSymbol*c.width-hit.delta)&7]; phases != 0; phases &= phases - 1 {
						if assembledShortEligible(sub, codec, bits.TrailingZeros8(phases), syms, rawEnd, hit) {
							return false, i
						}
					}
				}
			}
			if requireSync && i+1 >= stopAt && state == 0 && allBias() {
				return true, i + 1
			}
		}
		if requireSync {
			return false, limit
		}
		return true, limit
	}

	for codec := range reassemblyCodecs {
		if budget.stopped {
			scan.result.stopped = true
			return scan.result
		}
		if skip&(1<<uint(codec)) != 0 {
			continue
		}
		c := &reassemblyCodecs[codec]
		a := &p.assembled.raw[codec]
		groups := p.assembled.shapeGroups[patternSet][decoderOnly][codec]
		hasRaw := p.assembled.hasRaw[patternSet][decoderOnly][codec]
		if !hasRaw && len(groups) == 0 {
			for chunkStart := responseBodyContextCheckBytes; chunkStart < len(text); chunkStart += responseBodyContextCheckBytes {
				if budget.strideCanceled() {
					scan.result.stopped = true
					return scan.result
				}
			}
			continue
		}
		values := &c.values
		qMask := c.quantum - 1
		trackURLDiff := codec == 1 && skip&(1<<2) == 0

		// Fast path 1: exact sub-window of a proven zero-cue window on the same lane.
		if zcContained && cachedZC.zeroMask&(1<<uint(codec)) != 0 {
			for chunkStart := responseBodyContextCheckBytes; chunkStart < len(text); chunkStart += responseBodyContextCheckBytes {
				if budget.strideCanceled() {
					scan.result.stopped = true
					return scan.result
				}
			}
			newZeroMask |= 1 << uint(codec)
			newZeroAdmitMask |= 1 << uint(codec)
			if codec == 1 {
				newURLDiff = cachedZC.urlDiff
				if trackURLDiff && !cachedZC.urlDiff {
					skip |= 1 << 2
					newZeroMask |= 1 << 2
					newZeroAdmitMask |= 1 << 2
				}
			}
			continue
		}

		// Fast path 2: overlapping right-extended window on a proven zero-cue lane.
		// Verify only the tail ending at [prevEnd:bEnd) with zeroCueBackSyms lookback.
		if zcOverlap && cachedZC.zeroMask&(1<<uint(codec)) != 0 {
			splitPos := cachedZC.prevEnd - bBase
			needBack := p.assembled.zeroCueBackSyms[codec]
			scanStart := splitPos
			for scanStart > 0 && needBack > 0 {
				scanStart--
				if values[text[scanStart]] >= 0 {
					needBack--
				}
			}
			tailState := uint32(0)
			tailSyms := 0
			nGroups := len(groups)
			var tStack [8]uint64
			var tStates []uint64
			if nGroups <= len(tStack) {
				tStates = tStack[:nGroups]
			} else {
				tStates = make([]uint64, nGroups)
			}
			for j := range groups {
				tStates[j] = groups[j].bias
			}
			tailHit := false
			suffixURLDiff := cachedZC.urlDiff
			for i := scanStart; i < len(text); i++ {
				b := text[i]
				v := values[b]
				if v < 0 {
					if trackURLDiff && !suffixURLDiff && i >= splitPos && (b == '-' || b == '_') {
						suffixURLDiff = true
					}
					continue
				}
				if trackURLDiff && !suffixURLDiff && i >= splitPos && v >= 62 {
					suffixURLDiff = true
				}
				tailSyms++
				tailState = a.step(tailState, v)
				pos := (tailSyms - 1) & qMask
				vi := int(v)
				for j := range groups {
					if groups[j].step(pos, vi, &tStates[j]) != 0 {
						tailHit = true
						break
					}
				}
				if tailHit {
					break
				}
				if tailState&literalAutomatonOutBit != 0 {
					for _, hit := range a.out[tailState&literalAutomatonStateMask] {
						id := hit.pattern
						if id >= 0 && (!budget.decoderOnly || p.assembled.decoderAllowed[id]) && budget.patterns.includes(p.patterns[id].genericCard) {
							tailHit = true
							break
						}
					}
					if tailHit {
						break
					}
				}
			}
			if !tailHit {
				for chunkStart := responseBodyContextCheckBytes; chunkStart < len(text); chunkStart += responseBodyContextCheckBytes {
					if budget.strideCanceled() {
						scan.result.stopped = true
						return scan.result
					}
				}
				newZeroMask |= 1 << uint(codec)
				newZeroAdmitMask |= 1 << uint(codec)
				if codec == 1 {
					newURLDiff = suffixURLDiff
					if trackURLDiff && !suffixURLDiff {
						skip |= 1 << 2
						newZeroMask |= 1 << 2
						newZeroAdmitMask |= 1 << 2
					}
				}
				continue
			}
		}

		// Fast path 3: zero-admit edge verification when previous window on the
		// same lane had scan.checked[codec] == nil (all short literals / shapes
		// rejected). Scan only the left edge (if front dropped) and right edge
		// (if back changed) with zeroAdmitBackSyms margin.
		if (zcContained || zcOverlap) && cachedZC.zeroAdmitMask&(1<<uint(codec)) != 0 {
			edgeSyms := p.assembled.zeroAdmitBackSyms[codec]
			leftStop := 0
			if bBase > cachedZC.prevBase {
				rem := edgeSyms
				for leftStop < len(text) && rem > 0 {
					if values[text[leftStop]] >= 0 {
						rem--
					}
					leftStop++
				}
			}
			rightStart := len(text)
			if bEnd != cachedZC.prevEnd {
				splitPos := min(cachedZC.prevEnd, bEnd) - bBase
				rightStart = splitPos
				rem := edgeSyms
				for rightStart > 0 && rem > 0 {
					rightStart--
					if values[text[rightStart]] >= 0 {
						rem--
					}
				}
			}
			if leftStop < rightStart && leftStop+(len(text)-rightStart) < (len(text)*3)/4 {
				edgesClean := true
				if leftStop > 0 {
					okL, syncEnd := checkEdgeNoAdmit(codec, text, leftStop, true)
					if !okL || syncEnd > rightStart {
						edgesClean = false
					}
				}
				if edgesClean && rightStart < len(text) {
					okR, _ := checkEdgeNoAdmit(codec, text[rightStart:], len(text)-rightStart, false)
					if !okR {
						edgesClean = false
					}
				}
				if edgesClean {
					for chunkStart := responseBodyContextCheckBytes; chunkStart < len(text); chunkStart += responseBodyContextCheckBytes {
						if budget.strideCanceled() {
							scan.result.stopped = true
							return scan.result
						}
					}
					newZeroAdmitMask |= 1 << uint(codec)
					if codec == 1 {
						suffixURLDiff := cachedZC.urlDiff
						if trackURLDiff && !suffixURLDiff && bEnd > cachedZC.prevEnd {
							splitPos := cachedZC.prevEnd - bBase
							for i := splitPos; i < len(text); i++ {
								b := text[i]
								if b == '+' || b == '/' || b == '-' || b == '_' {
									suffixURLDiff = true
									break
								}
							}
						}
						newURLDiff = suffixURLDiff
						if trackURLDiff && !suffixURLDiff {
							skip |= 1 << 2
							newZeroAdmitMask |= 1 << 2
						}
					}
					continue
				}
			}
		}

		ensureScratch()
		state := uint32(0)
		symbols, rawEnd := 0, 0
		previous := int16(0)
		if cap(scratch.shapeStates) < len(groups) {
			scratch.shapeStates = make([]uint64, len(groups))
		}
		shapeStates := scratch.shapeStates[:len(groups)]
		for i := range groups {
			shapeStates[i] = groups[i].bias
		}
		hadActiveCue := false
		cue := func(phase, id int, literal *reassemblyNeedle) {
			if id < 0 || budget.decoderOnly && !p.assembled.decoderAllowed[id] || !budget.patterns.includes(p.patterns[id].genericCard) {
				return
			}
			hadActiveCue = true
			if scan.checked[codec] != nil && scan.checked[codec][id]&(uint8(1)<<uint(phase)) != 0 {
				return
			}
			if literal != nil && literal.kind != 0 && !assembledShortEligible(text, codec, phase, symbols, rawEnd, *literal) {
				return
			}
			if literal != nil {
				scan.literal(codec, phase, symbols, rawEnd, *literal)
			} else {
				scan.searchLane(codec, phase, id)
			}
		}
		packed := false
		codecPairHits := 0
		handleShapeHits := func(j int, hits uint64, v int16) {
			hadActiveCue = true
			group := &groups[j]
			for hits != 0 {
				laneIdx := shapePhase(hits)
				hits &^= uint64(128) << uint(laneIdx*8)
				entry := group.lanes[laneIdx]
				shape, phase := entry.shape, entry.phase
				if scan.checked[codec] != nil && scan.checked[codec][shape.id]&(uint8(1)<<uint(phase)) != 0 {
					continue
				}
				if (symbols-phase)*c.width >= 8 && shape.pair(codec, phase, symbols, previous, v) {
					var matched bool
					if usePredecode && (packed || codecPairHits >= 3) {
						if !packed {
							scratch.tape.pack(text, codec)
							packed = true
						}
						matched = shape.runPredecoded(&scratch.tape, assembledPosition{codec, phase, symbols, rawEnd}, &grammarCache)
					} else {
						codecPairHits++
						matched = shape.run(text, codec, phase, symbols, rawEnd, &grammarCache)
					}
					if matched {
						cue(phase, shape.id, nil)
					}
				}
			}
		}
		hasURLDiff := false
		nGroups := len(groups)
		flat := p.assembled.shapeFlatMasks[patternSet][decoderOnly][codec]
		biases := p.assembled.shapeBiases[patternSet][decoderOnly][codec]
		width := uint(c.width)
		expectedFlatLen := c.quantum * (1 << width) * nGroups
		useFlat := nGroups >= 1 && nGroups <= 8 && len(flat) == expectedFlatLen
		var g0, g1, g2, g3, g4, g5, g6, g7 *assembledShapeGroup
		var s0, s1, s2, s3, s4, s5, s6, s7 uint64
		if nGroups >= 1 && nGroups <= 8 {
			g0, s0 = &groups[0], shapeStates[0]
			if nGroups >= 2 {
				g1, s1 = &groups[1], shapeStates[1]
			}
			if nGroups >= 3 {
				g2, s2 = &groups[2], shapeStates[2]
			}
			if nGroups >= 4 {
				g3, s3 = &groups[3], shapeStates[3]
			}
			if nGroups >= 5 {
				g4, s4 = &groups[4], shapeStates[4]
			}
			if nGroups >= 6 {
				g5, s5 = &groups[5], shapeStates[5]
			}
			if nGroups >= 7 {
				g6, s6 = &groups[6], shapeStates[6]
			}
			if nGroups == 8 {
				g7, s7 = &groups[7], shapeStates[7]
			}
		}
		for chunkStart := 0; chunkStart < len(text); chunkStart += responseBodyContextCheckBytes {
			if chunkStart > 0 && budget.strideCanceled() {
				scan.result.stopped = true
				return scan.result
			}
			chunkEnd := min(chunkStart+responseBodyContextCheckBytes, len(text))
			switch {
			case useFlat && nGroups == 1 && !trackURLDiff:
				b0 := biases[0]
				for i := chunkStart; i < chunkEnd; i++ {
					v := values[text[i]]
					if v < 0 {
						continue
					}
					symbols++
					rawEnd = i + 1
					if hasRaw {
						state = a.step(state, v)
					}
					k0 := flat[(((symbols-1)&qMask)<<width)|int(v)]
					s0 = ((s0 + shapeOnes) & k0) | (b0 &^ k0)
					if h := s0 & shapeHigh; h != 0 {
						r := (h >> 7) * 255
						s0 = (s0 &^ r) | (b0 & r)
						handleShapeHits(0, h, v)
					}
					previous = v
					if hasRaw && state&literalAutomatonOutBit != 0 {
						for _, hit := range a.out[state&literalAutomatonStateMask] {
							startSymbol := symbols - hit.length
							for phases := assembledPhaseMasks[codec][(startSymbol*c.width-hit.delta)&7]; phases != 0; phases &= phases - 1 {
								cue(bits.TrailingZeros8(phases), hit.pattern, &hit)
							}
						}
					}
					if budget.admissionOnly && budget.admitted {
						return reassemblyResult{}
					}
				}
			case useFlat && nGroups == 3 && !trackURLDiff:
				b0, b1, b2 := biases[0], biases[1], biases[2]
				for i := chunkStart; i < chunkEnd; i++ {
					v := values[text[i]]
					if v < 0 {
						continue
					}
					symbols++
					rawEnd = i + 1
					if hasRaw {
						state = a.step(state, v)
					}
					idx := ((((symbols - 1) & qMask) << width) | int(v)) * 3
					row := flat[idx : idx+3 : idx+3]
					k0, k1, k2 := row[0], row[1], row[2]
					s0 = ((s0 + shapeOnes) & k0) | (b0 &^ k0)
					s1 = ((s1 + shapeOnes) & k1) | (b1 &^ k1)
					s2 = ((s2 + shapeOnes) & k2) | (b2 &^ k2)
					if (s0|s1|s2)&shapeHigh != 0 {
						if h := s0 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s0 = (s0 &^ r) | (b0 & r)
							handleShapeHits(0, h, v)
						}
						if h := s1 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s1 = (s1 &^ r) | (b1 & r)
							handleShapeHits(1, h, v)
						}
						if h := s2 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s2 = (s2 &^ r) | (b2 & r)
							handleShapeHits(2, h, v)
						}
					}
					previous = v
					if hasRaw && state&literalAutomatonOutBit != 0 {
						for _, hit := range a.out[state&literalAutomatonStateMask] {
							startSymbol := symbols - hit.length
							for phases := assembledPhaseMasks[codec][(startSymbol*c.width-hit.delta)&7]; phases != 0; phases &= phases - 1 {
								cue(bits.TrailingZeros8(phases), hit.pattern, &hit)
							}
						}
					}
					if budget.admissionOnly && budget.admitted {
						return reassemblyResult{}
					}
				}
			case useFlat && nGroups == 3 && trackURLDiff:
				b0, b1, b2 := biases[0], biases[1], biases[2]
				for i := chunkStart; i < chunkEnd; i++ {
					b := text[i]
					v := values[b]
					if v < 0 {
						if b == '-' || b == '_' {
							hasURLDiff = true
						}
						continue
					}
					if v >= 62 {
						hasURLDiff = true
					}
					symbols++
					rawEnd = i + 1
					if hasRaw {
						state = a.step(state, v)
					}
					idx := ((((symbols - 1) & qMask) << width) | int(v)) * 3
					row := flat[idx : idx+3 : idx+3]
					k0, k1, k2 := row[0], row[1], row[2]
					s0 = ((s0 + shapeOnes) & k0) | (b0 &^ k0)
					s1 = ((s1 + shapeOnes) & k1) | (b1 &^ k1)
					s2 = ((s2 + shapeOnes) & k2) | (b2 &^ k2)
					if (s0|s1|s2)&shapeHigh != 0 {
						if h := s0 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s0 = (s0 &^ r) | (b0 & r)
							handleShapeHits(0, h, v)
						}
						if h := s1 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s1 = (s1 &^ r) | (b1 & r)
							handleShapeHits(1, h, v)
						}
						if h := s2 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s2 = (s2 &^ r) | (b2 & r)
							handleShapeHits(2, h, v)
						}
					}
					previous = v
					if hasRaw && state&literalAutomatonOutBit != 0 {
						for _, hit := range a.out[state&literalAutomatonStateMask] {
							startSymbol := symbols - hit.length
							for phases := assembledPhaseMasks[codec][(startSymbol*c.width-hit.delta)&7]; phases != 0; phases &= phases - 1 {
								cue(bits.TrailingZeros8(phases), hit.pattern, &hit)
							}
						}
					}
					if budget.admissionOnly && budget.admitted {
						return reassemblyResult{}
					}
				}
			case useFlat && nGroups == 6 && !trackURLDiff:
				b0, b1, b2, b3, b4, b5 := biases[0], biases[1], biases[2], biases[3], biases[4], biases[5]
				for i := chunkStart; i < chunkEnd; i++ {
					v := values[text[i]]
					if v < 0 {
						continue
					}
					symbols++
					rawEnd = i + 1
					if hasRaw {
						state = a.step(state, v)
					}
					idx := ((((symbols - 1) & qMask) << width) | int(v)) * 6
					row := flat[idx : idx+6 : idx+6]
					k0, k1, k2, k3, k4, k5 := row[0], row[1], row[2], row[3], row[4], row[5]
					s0 = ((s0 + shapeOnes) & k0) | (b0 &^ k0)
					s1 = ((s1 + shapeOnes) & k1) | (b1 &^ k1)
					s2 = ((s2 + shapeOnes) & k2) | (b2 &^ k2)
					s3 = ((s3 + shapeOnes) & k3) | (b3 &^ k3)
					s4 = ((s4 + shapeOnes) & k4) | (b4 &^ k4)
					s5 = ((s5 + shapeOnes) & k5) | (b5 &^ k5)
					if (s0|s1|s2|s3|s4|s5)&shapeHigh != 0 {
						if h := s0 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s0 = (s0 &^ r) | (b0 & r)
							handleShapeHits(0, h, v)
						}
						if h := s1 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s1 = (s1 &^ r) | (b1 & r)
							handleShapeHits(1, h, v)
						}
						if h := s2 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s2 = (s2 &^ r) | (b2 & r)
							handleShapeHits(2, h, v)
						}
						if h := s3 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s3 = (s3 &^ r) | (b3 & r)
							handleShapeHits(3, h, v)
						}
						if h := s4 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s4 = (s4 &^ r) | (b4 & r)
							handleShapeHits(4, h, v)
						}
						if h := s5 & shapeHigh; h != 0 {
							r := (h >> 7) * 255
							s5 = (s5 &^ r) | (b5 & r)
							handleShapeHits(5, h, v)
						}
					}
					previous = v
					if hasRaw && state&literalAutomatonOutBit != 0 {
						for _, hit := range a.out[state&literalAutomatonStateMask] {
							startSymbol := symbols - hit.length
							for phases := assembledPhaseMasks[codec][(startSymbol*c.width-hit.delta)&7]; phases != 0; phases &= phases - 1 {
								cue(bits.TrailingZeros8(phases), hit.pattern, &hit)
							}
						}
					}
					if budget.admissionOnly && budget.admitted {
						return reassemblyResult{}
					}
				}
			default:
				for i := chunkStart; i < chunkEnd; i++ {
					b := text[i]
					v := values[b]
					if v < 0 {
						if trackURLDiff && (b == '-' || b == '_') {
							hasURLDiff = true
						}
						continue
					}
					if trackURLDiff && v >= 62 {
						hasURLDiff = true
					}
					symbols++
					rawEnd = i + 1
					if hasRaw {
						state = a.step(state, v)
					}
					pos := (symbols - 1) & qMask
					vi := int(v)
					switch nGroups {
					case 0:
					case 1:
						if hits := g0.step(pos, vi, &s0); hits != 0 {
							handleShapeHits(0, hits, v)
						}
					case 2:
						if hits := g0.step(pos, vi, &s0); hits != 0 {
							handleShapeHits(0, hits, v)
						}
						if hits := g1.step(pos, vi, &s1); hits != 0 {
							handleShapeHits(1, hits, v)
						}
					case 3:
						if hits := g0.step(pos, vi, &s0); hits != 0 {
							handleShapeHits(0, hits, v)
						}
						if hits := g1.step(pos, vi, &s1); hits != 0 {
							handleShapeHits(1, hits, v)
						}
						if hits := g2.step(pos, vi, &s2); hits != 0 {
							handleShapeHits(2, hits, v)
						}
					case 4:
						if hits := g0.step(pos, vi, &s0); hits != 0 {
							handleShapeHits(0, hits, v)
						}
						if hits := g1.step(pos, vi, &s1); hits != 0 {
							handleShapeHits(1, hits, v)
						}
						if hits := g2.step(pos, vi, &s2); hits != 0 {
							handleShapeHits(2, hits, v)
						}
						if hits := g3.step(pos, vi, &s3); hits != 0 {
							handleShapeHits(3, hits, v)
						}
					case 5:
						if hits := g0.step(pos, vi, &s0); hits != 0 {
							handleShapeHits(0, hits, v)
						}
						if hits := g1.step(pos, vi, &s1); hits != 0 {
							handleShapeHits(1, hits, v)
						}
						if hits := g2.step(pos, vi, &s2); hits != 0 {
							handleShapeHits(2, hits, v)
						}
						if hits := g3.step(pos, vi, &s3); hits != 0 {
							handleShapeHits(3, hits, v)
						}
						if hits := g4.step(pos, vi, &s4); hits != 0 {
							handleShapeHits(4, hits, v)
						}
					case 6:
						if hits := g0.step(pos, vi, &s0); hits != 0 {
							handleShapeHits(0, hits, v)
						}
						if hits := g1.step(pos, vi, &s1); hits != 0 {
							handleShapeHits(1, hits, v)
						}
						if hits := g2.step(pos, vi, &s2); hits != 0 {
							handleShapeHits(2, hits, v)
						}
						if hits := g3.step(pos, vi, &s3); hits != 0 {
							handleShapeHits(3, hits, v)
						}
						if hits := g4.step(pos, vi, &s4); hits != 0 {
							handleShapeHits(4, hits, v)
						}
						if hits := g5.step(pos, vi, &s5); hits != 0 {
							handleShapeHits(5, hits, v)
						}
					case 7:
						if hits := g0.step(pos, vi, &s0); hits != 0 {
							handleShapeHits(0, hits, v)
						}
						if hits := g1.step(pos, vi, &s1); hits != 0 {
							handleShapeHits(1, hits, v)
						}
						if hits := g2.step(pos, vi, &s2); hits != 0 {
							handleShapeHits(2, hits, v)
						}
						if hits := g3.step(pos, vi, &s3); hits != 0 {
							handleShapeHits(3, hits, v)
						}
						if hits := g4.step(pos, vi, &s4); hits != 0 {
							handleShapeHits(4, hits, v)
						}
						if hits := g5.step(pos, vi, &s5); hits != 0 {
							handleShapeHits(5, hits, v)
						}
						if hits := g6.step(pos, vi, &s6); hits != 0 {
							handleShapeHits(6, hits, v)
						}
					case 8:
						if hits := g0.step(pos, vi, &s0); hits != 0 {
							handleShapeHits(0, hits, v)
						}
						if hits := g1.step(pos, vi, &s1); hits != 0 {
							handleShapeHits(1, hits, v)
						}
						if hits := g2.step(pos, vi, &s2); hits != 0 {
							handleShapeHits(2, hits, v)
						}
						if hits := g3.step(pos, vi, &s3); hits != 0 {
							handleShapeHits(3, hits, v)
						}
						if hits := g4.step(pos, vi, &s4); hits != 0 {
							handleShapeHits(4, hits, v)
						}
						if hits := g5.step(pos, vi, &s5); hits != 0 {
							handleShapeHits(5, hits, v)
						}
						if hits := g6.step(pos, vi, &s6); hits != 0 {
							handleShapeHits(6, hits, v)
						}
						if hits := g7.step(pos, vi, &s7); hits != 0 {
							handleShapeHits(7, hits, v)
						}
					default:
						for j := range groups {
							if hits := groups[j].step(pos, vi, &shapeStates[j]); hits != 0 {
								handleShapeHits(j, hits, v)
							}
						}
					}
					previous = v
					if hasRaw && state&literalAutomatonOutBit != 0 {
						for _, hit := range a.out[state&literalAutomatonStateMask] {
							startSymbol := symbols - hit.length
							for phases := assembledPhaseMasks[codec][(startSymbol*c.width-hit.delta)&7]; phases != 0; phases &= phases - 1 {
								cue(bits.TrailingZeros8(phases), hit.pattern, &hit)
							}
						}
					}
					if budget.admissionOnly && budget.admitted {
						return reassemblyResult{}
					}
				}
			}
		}
		if codec == 1 {
			newURLDiff = hasURLDiff
		}
		if !budget.stopped && !budget.incomplete {
			if !hadActiveCue {
				newZeroMask |= 1 << uint(codec)
			}
			if scan.checked[codec] == nil {
				newZeroAdmitMask |= 1 << uint(codec)
			}
		}
		// Base64 (codec 1) and Base64URL (codec 2) differ only on + / - _.
		// When none of those four bytes appeared and codec 1 finished cleanly
		// with no admissions, codec 2 would execute the exact same transitions
		// and admit nothing.
		// checked belongs to this layer. Nested layers share budget.admitted.
		// Admission-only probes return immediately on their first admission.
		if trackURLDiff && !hasURLDiff && scan.checked[codec] == nil && !budget.stopped && !budget.incomplete {
			skip |= 1 << 2
			newZeroAdmitMask |= 1 << 2
			if !hadActiveCue {
				newZeroMask |= 1 << 2
			}
		}
	}
	if useZeroCue && initialSkip == 0 && !zcContained && (newZeroMask != 0 || newZeroAdmitMask != 0) && !budget.stopped && !budget.incomplete {
		ent := laneAssembledZeroCue{
			plan:          p,
			gen:           laneGen,
			patternSet:    uint8(patternSet),
			decoderOnly:   budget.decoderOnly,
			prevBase:      bBase,
			prevEnd:       bEnd,
			zeroMask:      newZeroMask,
			zeroAdmitMask: newZeroAdmitMask,
			urlDiff:       newURLDiff,
		}
		lane.mu.Lock()
		if lane.gen == laneGen {
			slot := -1
			emptySlot := -1
			narrowestSlot := -1
			narrowestSpan := int(^uint(0) >> 1)
			for i := range lane.zeroCue {
				e := lane.zeroCue[i]
				if e.plan == nil || e.gen != laneGen {
					if emptySlot < 0 {
						emptySlot = i
					}
					continue
				}
				if e.plan == p && e.gen == laneGen && e.patternSet == uint8(patternSet) && e.decoderOnly == budget.decoderOnly {
					// Same-tier update (shifted rolling window or strictly wider window):
					// never let a narrow suffix window (e.g. 4 KB fixed) overwrite a
					// wide rolling window (e.g. 18 KB joined) on the same lane.
					baseDiff := bBase - e.prevBase
					if baseDiff < 0 {
						baseDiff = -baseDiff
					}
					if (bBase <= e.prevBase && bEnd >= e.prevEnd) || baseDiff <= 2048 {
						slot = i
						break
					}
				}
				if span := e.prevEnd - e.prevBase; span < narrowestSpan {
					narrowestSpan = span
					narrowestSlot = i
				}
			}
			if slot < 0 {
				if emptySlot >= 0 {
					slot = emptySlot
				} else if narrowestSlot >= 0 {
					slot = narrowestSlot
				} else {
					slot = 0
				}
			}
			lane.zeroCue[slot] = ent
		}
		lane.mu.Unlock()
	}
	scan.result.incomplete = budget.incomplete
	scan.result.stopped = budget.stopped
	return scan.result
}

// Preserve each top-level alternative's own lower bound, including captures.
// regexp/syntax supplies the grammar; only admitted alternatives confirm cues.
func assembledShapeBranches(tree *syntax.Regexp) []*syntax.Regexp {
	if tree.Op == syntax.OpAlternate {
		var out []*syntax.Regexp
		for _, sub := range tree.Sub {
			out = append(out, assembledShapeBranches(sub)...)
		}
		return out
	}
	if tree.Op == syntax.OpCapture && len(tree.Sub) == 1 {
		branches := assembledShapeBranches(tree.Sub[0])
		out := make([]*syntax.Regexp, 0, len(branches))
		for _, branch := range branches {
			copyTree := *tree
			copyTree.Sub = []*syntax.Regexp{branch}
			out = append(out, &copyTree)
		}
		return out
	}
	return []*syntax.Regexp{tree}
}

// Reassembly consumers share the admitted language. Historical plaintext and
// normalizer scans keep the original compiled pattern unchanged.
func (a *assembledPlan) terminalPattern(id int, original *compiledPattern) *compiledPattern {
	if len(a.active) > 0 && !a.active[id] {
		return nil
	}
	if id < len(a.admitted) && a.admitted[id] != nil {
		copyPattern := *original
		copyPattern.re = a.admitted[id]
		return &copyPattern
	}
	return original
}

// patternHasUnboundedSpan reports whether searchLane can match or reject a
// candidate based on bytes beyond patternMaxBytes[id]: unbounded or over-cap
// regexes, cardPrefixRetry (carddlp.Visit spans unbounded separator runs and
// punctuation probes), validateAt (inspects the full lane view), and keywords
// (inspect surrounding and ancestor context windows).
func (a *assembledPlan) patternHasUnboundedSpan(id int, pattern *compiledPattern) bool {
	maxB := a.patternMaxBytes[id]
	return maxB < 0 || maxB > maxReassembledTokenLen ||
		pattern.cardPrefixRetry || pattern.validateAt != nil || pattern.keywords != nil
}
