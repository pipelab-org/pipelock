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
	nestedHex       bool
	nestedMinimum   int
	shapeGroups     [textDLPCardPatterns + 1][2][5][]assembledShapeGroup
	shapes          []*assembledShape
	unscreened      []int // Named residuals; these retain only historical scanner coverage.
	admitted        []*regexp.Regexp
	active          []bool
	decoderAllowed  []bool
	raw             [5]literalAutomaton[reassemblyNeedle]
	verify          []*regexp.Regexp
	literalBytes    []int
	patternMaxBytes []int
	cueMargin       [5]int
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
		rate := 0.0
		for _, lit := range literals {
			rate += assembledEmissionRatio * math.Pow(1.0/128, float64(len(lit)))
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
		delta           *assembledDeltaRegistry
		used            int
		incomplete      bool
		produced        map[assembledIdentity]struct{}
		admitted        bool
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
	if ok && prev.text == text && target >= prev.symbol && target <= position.symbols && prev.raw <= position.end {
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
	if s.budget.produced != nil {
		if _, exists := s.budget.produced[key]; exists {
			return false
		}
		s.budget.produced[key] = struct{}{}
	}
	pattern := s.p.patterns[id]
	informational := pattern.isPublicExample(view, begin, finish)
	s.result.findings = append(s.result.findings, pattern.textDLPFinding(view, s.encoding, begin, finish, informational))
	s.result.findings[len(s.result.findings)-1].span.ViewLabel = s.viewLabel
	return !informational && !pattern.warn
}

// admitsAssembledView runs the same context-independent admission grammar as
// matching, without decoding lanes or spending their inspection allowance.
func (p *reassemblyPlan) admitsAssembledView(text string) bool {
	probe := assembledBudget{admissionOnly: true}
	assembledLayer(p, text, &probe, 0)
	return probe.admitted || p.assembled.nestedHex && assembledOuterAdmits(p, text, 0)
}

type assembledScratch struct {
	predecoded  [5][8]assembledPredecodedLane
	readyMask   uint64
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
	for mask := sc.readyMask; mask != 0; mask &= mask - 1 {
		bit := bits.TrailingZeros64(mask)
		l := &sc.predecoded[bit/8][bit%8]
		l.ready = false
		l.data = nil
		l.digitPrefix = nil
		if cap(l.heapData) > maxAssembledPredecodeBytes {
			l.heapData = nil
			l.heapPrefix = nil
		}
	}
	sc.readyMask = 0
	assembledScratchPool.Put(sc)
}

func assembledLayer(p *reassemblyPlan, text string, budget *assembledBudget, skip uint8) reassemblyResult {
	patternSet := budget.patterns
	if patternSet != textDLPAllPatterns && patternSet != textDLPCardPatterns {
		patternSet = textDLPNonCardPatterns
	}
	decoderOnly := 0
	if budget.decoderOnly {
		decoderOnly = 1
	}
	scan := assembledScan{p: p, text: text, budget: budget}
	var grammarCache assembledGrammarCache
	if budget.memo != nil {
		grammarCache.receipt = budget.memo.receiptDecodes
	}
	scratch := getAssembledScratch()
	defer putAssembledScratch(scratch)
	usePredecode := len(text) <= maxAssembledPredecodeBytes && !disableAssembledPredecodeForTest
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
		state := uint32(0)
		symbols, rawEnd := 0, 0
		previous := int16(0)
		groups := p.assembled.shapeGroups[patternSet][decoderOnly][codec]
		// A lane whose whole decoded text lacks the pattern's minimum digit
		// count cannot match at any later position, so stop testing it.
		var deadLanes [32]uint8
		if cap(scratch.shapeStates) < len(groups) {
			scratch.shapeStates = make([]uint64, len(groups))
		}
		shapeStates := scratch.shapeStates[:len(groups)]
		for i := range groups {
			shapeStates[i] = groups[i].bias
		}
		cue := func(phase, id int, literal *reassemblyNeedle) {
			if id < 0 || budget.decoderOnly && !p.assembled.decoderAllowed[id] || !budget.patterns.includes(p.patterns[id].genericCard) {
				return
			}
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
		handleShapeHits := func(j int, hits uint64, v int16) {
			group := &groups[j]
			for hits != 0 {
				lane := shapePhase(hits)
				hits &^= uint64(128) << uint(lane*8)
				if j < len(deadLanes) && deadLanes[j]&(uint8(1)<<uint(lane)) != 0 {
					continue
				}
				entry := group.lanes[lane]
				shape, phase := entry.shape, entry.phase
				if scan.checked[codec] != nil && scan.checked[codec][shape.id]&(uint8(1)<<uint(phase)) != 0 {
					continue
				}
				if (symbols-phase)*c.width >= 8 && shape.pair(codec, phase, symbols, previous, v) {
					var matched bool
					if usePredecode {
						pl := &scratch.predecoded[codec][phase]
						if !pl.ready {
							scratch.readyMask |= uint64(1) << uint(codec*8+phase)
							pl.init(text, codec, phase)
						}
						var laneDead bool
						matched, laneDead = shape.runPredecoded(pl, assembledPosition{codec, phase, symbols, rawEnd}, &grammarCache)
						if laneDead && j < len(deadLanes) {
							deadLanes[j] |= uint8(1) << uint(lane)
						}
					} else {
						matched = shape.run(text, codec, phase, symbols, rawEnd, &grammarCache)
					}
					if matched {
						cue(phase, shape.id, nil)
					}
				}
			}
		}
		values := &c.values
		qMask := c.quantum - 1
		trackURLDiff := codec == 1 && skip&(1<<2) == 0
		hasURLDiff := false
		nGroups := len(groups)
		var g0, g1, g2, g3 *assembledShapeGroup
		var s0, s1, s2, s3 uint64
		if nGroups >= 1 && nGroups <= 4 {
			g0, s0 = &groups[0], shapeStates[0]
			if nGroups >= 2 {
				g1, s1 = &groups[1], shapeStates[1]
			}
			if nGroups >= 3 {
				g2, s2 = &groups[2], shapeStates[2]
			}
			if nGroups == 4 {
				g3, s3 = &groups[3], shapeStates[3]
			}
		}
		for chunkStart := 0; chunkStart < len(text); chunkStart += responseBodyContextCheckBytes {
			if chunkStart > 0 && budget.strideCanceled() {
				scan.result.stopped = true
				return scan.result
			}
			chunkEnd := min(chunkStart+responseBodyContextCheckBytes, len(text))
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
				state = a.step(state, v)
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
				default:
					for j := range groups {
						if hits := groups[j].step(pos, vi, &shapeStates[j]); hits != 0 {
							handleShapeHits(j, hits, v)
						}
					}
				}
				previous = v
				if state&literalAutomatonOutBit != 0 {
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
		// Base64 (codec 1) and Base64URL (codec 2) differ only on + / - _.
		// When none of those four bytes appeared and codec 1 finished cleanly
		// with no admissions, codec 2 would execute the exact same transitions
		// and admit nothing.
		// checked belongs to this layer. Nested layers share budget.admitted.
		// Admission-only probes return immediately on their first admission.
		if trackURLDiff && !hasURLDiff && scan.checked[codec] == nil && !budget.stopped && !budget.incomplete {
			skip |= 1 << 2
		}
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
