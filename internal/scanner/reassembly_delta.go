// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"html"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

const (
	// assembledDeltaMinBytes keeps short inputs (including receipt fragments
	// and individual commit hashes) on the direct path with no alignment cost.
	assembledDeltaMinBytes = 4096
	// assembledDeltaMaxBases caps distinct base views retained per pattern set
	// per scan so unrelated large views cannot make alignment lookup quadratic.
	assembledDeltaMaxBases = 16
	// assembledDeltaMaxEdits caps edits per delta alignment; densely edited
	// adversarial variants fall back to full inspection and full charging.
	assembledDeltaMaxEdits = 512

	// Longest HTML5 named entity is 33 bytes (&CounterClockwiseContourIntegral;).
	// Numeric entities (&#... / &#x...) expand further across contiguous digits.
	assembledHTMLMarginBytes = 36
	// Longest JSON unicode escape is a surrogate pair (\uXXXX\uYYYY = 12 bytes).
	assembledJSONEscapeMarginBytes = 16
)

func (set textDLPPatternSet) covers(need textDLPPatternSet) bool {
	return set == textDLPAllPatterns || set == need
}

func assembledBytesToSymbols(bytes, width int) int {
	if bytes <= 0 {
		return 0
	}
	return (bytes*8+width-1)/width + 2
}

// computeCueMargins derives, for each RFC 4648 codec, the sound symbol margin
// on each side of a localized edit in symbol space. Any cue + verifier in
// assembledLayer (literal needle, short-cue check, mandatory-prefix verifier,
// shape run + classRun + grammarNear) or any finite-width non-keyword match
// that reads a changed symbol lies wholly within this margin of the edit.
func (a *assembledPlan) computeCueMargins() {
	maxLitBytes := 0
	for id, n := range a.literalBytes {
		if a.verify[id] != nil {
			maxLitBytes = max(maxLitBytes, n)
		}
	}
	maxFiniteBytes := 0
	for id, maxB := range a.patternMaxBytes {
		if a.active[id] && maxB >= 0 && maxB <= maxReassembledTokenLen {
			maxFiniteBytes = max(maxFiniteBytes, maxB)
		}
	}
	for codec := range reassemblyCodecs {
		c := &reassemblyCodecs[codec]
		maxNeedle := 0
		hasKind1, hasKind2 := false, false
		for _, hits := range a.raw[codec].out {
			for _, hit := range hits {
				maxNeedle = max(maxNeedle, hit.length)
				if hit.kind == 1 {
					hasKind1 = true
				}
				if hit.kind == 2 {
					hasKind2 = true
				}
			}
		}
		litBackBytes := 0
		litFwdBytes := maxLitBytes
		if hasKind1 {
			litBackBytes = 23 * utf8.UTFMax
			litFwdBytes = max(litFwdBytes, 8*utf8.UTFMax)
		}
		if hasKind2 {
			litFwdBytes = max(litFwdBytes, 2*utf8.UTFMax+32)
		}
		litMargin := assembledBytesToSymbols(litBackBytes+litFwdBytes, c.width) + maxNeedle

		maxShapeReach := 0
		for _, s := range a.shapes {
			reachBytes := min(s.minimum, maxReassembledTokenLen)
			if s.window > 0 {
				reachBytes = max(reachBytes, s.window+utf8.UTFMax)
			}
			reachSyms := max(128, assembledBytesToSymbols(reachBytes, c.width))
			maxShapeReach = max(maxShapeReach, reachSyms)
		}
		shapeMargin := 2 * maxShapeReach
		finiteMargin := assembledBytesToSymbols(maxFiniteBytes+2*utf8.UTFMax, c.width) + maxNeedle
		a.cueMargin[codec] = max(litMargin, shapeMargin, finiteMargin) + 2*c.quantum
	}
}

type assembledDeltaRegistry struct {
	nestedBases [textDLPCardPatterns + 1][]*assembledNestedBase
	nestedBytes int
	layerBases  [textDLPCardPatterns + 1][5][]*assembledLayerBase
	layerBytes  int
}

func (r *assembledDeltaRegistry) findNestedBases(patterns textDLPPatternSet) [2][]*assembledNestedBase {
	if patterns == textDLPAllPatterns {
		return [2][]*assembledNestedBase{r.nestedBases[textDLPAllPatterns], nil}
	}
	return [2][]*assembledNestedBase{r.nestedBases[textDLPAllPatterns], r.nestedBases[patterns]}
}

func (r *assembledDeltaRegistry) findLayerBases(patterns textDLPPatternSet, codec int) [2][]*assembledLayerBase {
	if patterns == textDLPAllPatterns {
		return [2][]*assembledLayerBase{r.layerBases[textDLPAllPatterns][codec], nil}
	}
	return [2][]*assembledLayerBase{r.layerBases[textDLPAllPatterns][codec], r.layerBases[patterns][codec]}
}

func assembledNestedBaseCost(base *assembledNestedBase) int {
	cost := len(base.nibbles) + len(base.views[0]) + len(base.views[1])
	for ph := range 2 {
		for esc := 1; esc <= 2; esc++ {
			cost += len(base.escaped[ph][esc])
		}
	}
	return cost
}

func (r *assembledDeltaRegistry) storeNestedBase(base *assembledNestedBase) {
	cost := assembledNestedBaseCost(base)
	if cost > maxDecodeTotalBytes {
		return
	}
	slot := &r.nestedBases[base.patterns]
	if len(*slot) < assembledDeltaMaxBases && cost <= maxDecodeTotalBytes-r.nestedBytes {
		*slot = append(*slot, base)
		r.nestedBytes += cost
		return
	}
	// Prefer retaining larger views: full-body variants drive budget exhaustion,
	// whereas small segments must not crowd out a full-body base.
	smallest := -1
	for i, existing := range *slot {
		if len(existing.nibbles) < len(base.nibbles) && (smallest < 0 || len(existing.nibbles) < len((*slot)[smallest].nibbles)) {
			smallest = i
		}
	}
	if smallest < 0 {
		return
	}
	oldCost := assembledNestedBaseCost((*slot)[smallest])
	if cost-oldCost > maxDecodeTotalBytes-r.nestedBytes {
		return
	}
	(*slot)[smallest] = base
	r.nestedBytes += cost - oldCost
}

func (r *assembledDeltaRegistry) storeLayerBase(codec int, base *assembledLayerBase) {
	cost := len(base.symbols)
	if cost > maxDecodeTotalBytes {
		return
	}
	slot := &r.layerBases[base.patterns][codec]
	if len(*slot) < assembledDeltaMaxBases && cost <= maxDecodeTotalBytes-r.layerBytes {
		*slot = append(*slot, base)
		r.layerBytes += cost
		return
	}
	smallest := -1
	for i, existing := range *slot {
		if len(existing.symbols) < len(base.symbols) && (smallest < 0 || len(existing.symbols) < len((*slot)[smallest].symbols)) {
			smallest = i
		}
	}
	if smallest < 0 {
		return
	}
	oldCost := len((*slot)[smallest].symbols)
	if cost-oldCost > maxDecodeTotalBytes-r.layerBytes {
		return
	}
	(*slot)[smallest] = base
	r.layerBytes += cost - oldCost
}

type assembledLayerBase struct {
	plan       *reassemblyPlan
	patterns   textDLPPatternSet
	textual    bool
	symbols    string
	recheck    bool
	hasKeyword bool
}

type assembledNestedBase struct {
	plan                *reassemblyPlan
	patterns            textDLPPatternSet
	nibbles             string
	views               [2]string
	layerRecheck        uint8
	hasKeyword          bool
	hasEscape           [3]bool
	escaped             [2][3]string
	escapedEdits        [2][3][]matchingEdit
	escapedDeltaOK      [2][3]bool
	escapedLayerRecheck [3]uint8
	escapedPlainRecheck [3]bool
}

func (b *assembledBudget) ensureDelta() *assembledDeltaRegistry {
	if b.delta == nil {
		b.delta = &assembledDeltaRegistry{}
	}
	return b.delta
}

// assembledExtractSymbols projects text onto codec's canonical alphabet bytes.
// Case-folded symbols (hex, base32, base32hex) normalize to identical bytes,
// and every emitted byte maps back to its exact value through c.values.
func assembledExtractSymbols(text string, codec int, budget *assembledBudget) (string, bool) {
	c := &reassemblyCodecs[codec]
	out := make([]byte, 0, len(text)/2)
	nextCancel := responseBodyContextCheckBytes
	for i := range len(text) {
		if i >= nextCancel {
			nextCancel = i + responseBodyContextCheckBytes
			if budget.strideCanceled() {
				return "", false
			}
		}
		if v := c.values[text[i]]; v >= 0 {
			out = append(out, c.alphabet[v])
		}
	}
	return string(out), true
}

// assembledExtractSymbolsMask projects text onto the canonical alphabet bytes
// of every codec selected in mask in a single pass over text.
func assembledExtractSymbolsMask(text string, mask uint8, budget *assembledBudget) ([5]string, bool) {
	var bufs [5][]byte
	for codec := range reassemblyCodecs {
		if mask&(1<<uint(codec)) != 0 {
			bufs[codec] = make([]byte, 0, len(text)/2)
		}
	}
	nextCancel := responseBodyContextCheckBytes
	for i := range len(text) {
		if i >= nextCancel {
			nextCancel = i + responseBodyContextCheckBytes
			if budget.strideCanceled() {
				return [5]string{}, false
			}
		}
		b := text[i]
		if decoderAlphabetClasses[b] == 0 {
			continue
		}
		for codec := range reassemblyCodecs {
			if mask&(1<<uint(codec)) == 0 {
				continue
			}
			if v := reassemblyCodecs[codec].values[b]; v >= 0 {
				bufs[codec] = append(bufs[codec], reassemblyCodecs[codec].alphabet[v])
			}
		}
	}
	var out [5]string
	for codec := range bufs {
		if len(bufs[codec]) > 0 {
			out[codec] = string(bufs[codec])
		}
	}
	return out, true
}

type assembledByteSeg struct {
	data      string
	basePhase int
	baseStart int
	viewStart int
	changed   bool
}

type assembledRange struct{ start, end int }

// assembledLayerIncremental runs top-level assembledLayer while skipping any
// codec whose projection aligns to an already-inspected base view with no cues
// overlapping the edit windows. Returns the result and the bitmask of codecs
// proved clean via delta reuse.
func assembledLayerIncremental(p *reassemblyPlan, text string, budget *assembledBudget, skip uint8) (reassemblyResult, uint8) {
	if len(text) < assembledDeltaMinBytes || skip == 31 || budget == nil || budget.admissionOnly {
		return assembledLayer(p, text, budget, skip), 0
	}
	delta := budget.ensureDelta()
	mask := uint8(31) &^ skip
	syms, ok := assembledExtractSymbolsMask(text, mask, budget)
	if !ok {
		return reassemblyResult{stopped: true}, 0
	}
	var extraSkip uint8
	var recordMask uint8
	keywordsActive := budget.memo.keywordsActive()

	for codec := range reassemblyCodecs {
		if skip&(1<<uint(codec)) != 0 {
			continue
		}
		extracted := syms[codec]
		if len(extracted) < 2 {
			continue
		}
		aligned := false
		for _, bases := range delta.findLayerBases(budget.patterns, codec) {
			for _, base := range bases {
				if base.plan != p || !base.patterns.covers(budget.patterns) {
					continue
				}
				if !budget.decoderOnly && !base.textual {
					continue
				}
				edits, _, matched := responseDeltaEditsWithin(base.symbols, extracted, assembledDeltaMaxEdits)
				if !matched {
					continue
				}
				aligned = true
				if base.recheck || (keywordsActive && base.hasKeyword) {
					break
				}
				if len(edits) == 0 {
					extraSkip |= 1 << uint(codec)
					break
				}
				admitted, stopped := assembledProbeSymbolWindows(p, extracted, codec, edits, budget)
				if stopped {
					budget.stopped = true
					return reassemblyResult{stopped: true}, extraSkip
				}
				if !admitted {
					extraSkip |= 1 << uint(codec)
				}
				break
			}
			if aligned {
				break
			}
		}
		if !aligned {
			recordMask |= 1 << uint(codec)
		}
	}

	if skip|extraSkip == 31 {
		return reassemblyResult{}, extraSkip
	}
	budget.recheckMask = 0
	budget.keywordAdmitted = false
	res := assembledLayer(p, text, budget, skip|extraSkip)
	if !res.stopped && !budget.stopped && !res.incomplete && !budget.incomplete && recordMask != 0 {
		for codec := range reassemblyCodecs {
			if recordMask&(1<<uint(codec)) == 0 || len(syms[codec]) < 2 {
				continue
			}
			delta.storeLayerBase(codec, &assembledLayerBase{
				plan:       p,
				patterns:   budget.patterns,
				textual:    !budget.decoderOnly,
				symbols:    syms[codec],
				recheck:    budget.recheckMask&(1<<uint(codec)) != 0,
				hasKeyword: budget.keywordAdmitted,
			})
		}
	}
	return res, extraSkip
}

func assembledProbeSymbolWindows(p *reassemblyPlan, symbols string, codec int, edits []matchingEdit, budget *assembledBudget) (admitted, stopped bool) {
	margin := p.assembled.cueMargin[codec]
	codecSkip := uint8(31) &^ (1 << uint(codec))
	start, end := -1, -1
	runWindow := func(lo, hi int) (bool, bool) {
		probe := assembledBudget{
			memo:          budget.memo,
			patterns:      budget.patterns,
			decoderOnly:   budget.decoderOnly,
			admissionOnly: true,
		}
		r := assembledLayer(p, symbols[lo:hi], &probe, codecSkip)
		if r.stopped || probe.stopped {
			return false, true
		}
		return probe.admitted, false
	}
	for _, edit := range edits {
		lo := max(0, edit.viewStart-margin)
		hi := min(len(symbols), edit.viewEnd+margin)
		if start < 0 {
			start, end = lo, hi
			continue
		}
		if lo <= end {
			end = max(end, hi)
			continue
		}
		if adm, st := runWindow(start, end); adm || st {
			return adm, st
		}
		start, end = lo, hi
	}
	if start >= 0 {
		return runWindow(start, end)
	}
	return false, false
}

// assembledNestedHexIncremental inspects nested-hex views incrementally against
// previously inspected base hex projections in the current scan's allowance.
func assembledNestedHexIncremental(p *reassemblyPlan, text string, budget *assembledBudget) reassemblyResult {
	nibbles, ok := assembledExtractSymbols(text, 0, budget)
	if !ok {
		return reassemblyResult{stopped: true}
	}
	if len(nibbles) < 2 {
		return reassemblyResult{}
	}
	delta := budget.ensureDelta()
	keywordsActive := budget.memo.keywordsActive()
	for _, bases := range delta.findNestedBases(budget.patterns) {
		for _, base := range bases {
			if base.plan != p || !base.patterns.covers(budget.patterns) {
				continue
			}
			edits, _, matched := responseDeltaEditsWithin(base.nibbles, nibbles, assembledDeltaMaxEdits)
			if !matched {
				continue
			}
			if len(edits) == 0 {
				if keywordsActive && base.hasKeyword {
					return assembledNestedHexFull(p, text, nibbles, budget, false)
				}
				return reassemblyResult{}
			}
			return assembledNestedHexDelta(p, text, nibbles, base, edits, budget)
		}
	}
	return assembledNestedHexFull(p, text, nibbles, budget, true)
}

// assembledNestedHexFull runs the complete nested-hex inspection and optionally
// records an immutable base summary for subsequent localized variants.
func assembledNestedHexFull(p *reassemblyPlan, text, nibbles string, budget *assembledBudget, recordBase bool) (result reassemblyResult) {
	views := assembledHexViews(text, budget)
	if budget.incomplete {
		result.incomplete = true
		return result
	}
	if budget.stopped {
		result.stopped = true
		return result
	}
	var base *assembledNestedBase
	if recordBase {
		base = &assembledNestedBase{
			plan:           p,
			patterns:       budget.patterns,
			nibbles:        nibbles,
			views:          views,
			escapedDeltaOK: [2][3]bool{{true, true, true}, {true, true, true}},
		}
	}
	for phase, view := range views {
		if view == "" {
			continue
		}
		if budget.memo.keywordsActive() {
			budget.memo.registerReassemblyKeywordView(text, view, 0, phase)
		}
		budget.recheckMask = 0
		budget.keywordAdmitted = false
		more := assembledLayer(p, view, budget, 0)
		if base != nil {
			base.layerRecheck |= budget.recheckMask
			base.hasKeyword = base.hasKeyword || budget.keywordAdmitted
		}
		assembledMerge(&result, more)
		if budget.stopped || result.stopped || budget.incomplete {
			break
		}
		var prior string
		for escape := 1; escape <= 2; escape++ {
			decoded := view
			if escape == 1 && strings.Contains(view, "&") {
				decoded = html.UnescapeString(view)
			}
			if escape == 2 && strings.Contains(view, `\u`) {
				decoded = normalize.DecodeJSONUnicodeEscapes(view)
			}
			if decoded == view || decoded == prior {
				continue
			}
			prior = decoded
			escRes, plainRecheck, layerRecheck, kwAdmitted := assembledNestedHexRunEscape(p, view, decoded, escape, budget, 0)
			assembledMerge(&result, escRes)
			if base != nil {
				base.hasEscape[escape] = true
				base.escaped[phase][escape] = decoded
				base.escapedPlainRecheck[escape] = base.escapedPlainRecheck[escape] || plainRecheck
				base.escapedLayerRecheck[escape] |= layerRecheck
				base.hasKeyword = base.hasKeyword || kwAdmitted
				if !budget.stopped && !result.stopped && !budget.incomplete {
					eEdits, _, eOK := responseDeltaEditsWithin(view, decoded, assembledDeltaMaxEdits)
					base.escapedEdits[phase][escape] = eEdits
					base.escapedDeltaOK[phase][escape] = eOK
				}
			}
			if budget.stopped || result.stopped || budget.incomplete {
				break
			}
		}
		if budget.stopped || result.stopped || budget.incomplete {
			break
		}
	}
	if budget.stopped {
		result.stopped = true
		return result
	}
	result.incomplete = budget.incomplete
	if base != nil && !result.incomplete && !result.stopped {
		budget.ensureDelta().storeNestedBase(base)
	}
	return result
}

// assembledNestedHexRunEscape runs Step II (escape decode plain matching +
// inner assembledLayer) for one hex phase and escape kind. alreadyCharged is
// subtracted from len(decoded) when escalating from an incremental escape pass.
func assembledNestedHexRunEscape(p *reassemblyPlan, view, decoded string, escape int, budget *assembledBudget, alreadyCharged int) (result reassemblyResult, plainRecheck bool, layerRecheck uint8, kwAdmitted bool) {
	encoding := encodingHTML
	if escape == 2 {
		encoding = encodingJSONUnicode
	}
	if budget.memo.keywordsActive() {
		budget.memo.registerKeywordTransform(view, decoded, encoding)
	}
	toCharge := max(0, len(decoded)-alreadyCharged)
	remaining := maxDecodeTotalBytes - budget.used
	if toCharge > remaining {
		budget.used = maxDecodeTotalBytes
		budget.incomplete = true
		result.incomplete = true
		return result, true, 31, false
	}
	budget.used += toCharge

	plain := assembledScan{p: p, text: decoded, budget: budget, encoding: encoding, viewLabel: spanViewLabel("reassembly", encodingHex, encoding)}
	for id, pattern := range p.patterns {
		pattern = p.assembled.terminalPattern(id, pattern)
		if pattern == nil {
			continue
		}
		if !p.assembled.decoderAllowed[id] || !budget.patterns.includes(pattern.genericCard) {
			continue
		}
		if pattern.keywords != nil && budget.memo != nil {
			copyPattern := *pattern
			copyPattern.keywordContext = &keywordCandidateContext{exactDecoded: true, sourceUnavailable: len(budget.memo.keywordSources[decoded]) == 0 && budget.memo.keywordBudget != nil && budget.memo.keywordBudget.incomplete, memo: budget.memo, source: budget.memo.keywordUnit, alternatives: budget.memo.keywordSources[decoded]}
			pattern = &copyPattern
		}
		start, end, ok := pattern.matchSpanInView(decoded, decoded)
		if !ok && pattern.keywords != nil && budget.memo != nil && (budget.memo.inspectionIncomplete() || budget.memo.keywordBudget != nil && budget.memo.keywordBudget.incomplete) {
			plain.keywordIncomplete()
		}
		if ok {
			plain.produce(id, decoded, start, end)
			plainRecheck = true
			if pattern.keywords != nil {
				kwAdmitted = true
			}
		} else if pattern.keywords != nil && budget.memo.keywordsActive() {
			// A keyword-gated pattern whose regex matched without keyword
			// corroboration in base might gain keyword corroboration in a variant.
			noKW := *pattern
			noKW.keywords = nil
			noKW.keywordContext = nil
			if _, _, rawOK := noKW.matchSpanInView(decoded, decoded); rawOK {
				plainRecheck = true
				kwAdmitted = true
			}
		}
	}
	if !plainRecheck {
		for _, id := range p.assembled.plainUnbounded {
			if !budget.patterns.includes(p.patterns[id].genericCard) {
				continue
			}
			anchor := p.assembled.plainUnboundedAnchor[id]
			if anchor == nil || anchor.MatchString(decoded) {
				plainRecheck = true
				break
			}
		}
	}
	assembledMerge(&result, plain.result)
	budget.recheckMask = 0
	budget.keywordAdmitted = false
	more := assembledLayer(p, decoded, budget, 0)
	layerRecheck = budget.recheckMask
	kwAdmitted = kwAdmitted || budget.keywordAdmitted
	assembledMerge(&result, more)
	return result, plainRecheck, layerRecheck, kwAdmitted
}

// buildAssembledHexSegs partitions textViews[phase] into unchanged slices of
// base.views[0..1] (parity-adjusted) and newly decoded changed spans, inserting
// zero-width changed markers at deletion seams so adjacent unchanged runs are
// still inspected across the seam.
func buildAssembledHexSegs(base *assembledNestedBase, nibbles string, edits []matchingEdit, phase int) []assembledByteSeg {
	viewLen := max(0, (len(nibbles)-phase)/2)
	if viewLen == 0 {
		return nil
	}
	var segs []assembledByteSeg
	emitChanged := func(lo, hi int) {
		if lo > hi {
			return
		}
		if lo == hi {
			segs = append(segs, assembledByteSeg{basePhase: -1, viewStart: lo, changed: true})
			return
		}
		buf := make([]byte, hi-lo)
		for j := lo; j < hi; j++ {
			hiNib := byte(reassemblyCodecs[0].values[nibbles[2*j+phase]] & 15)
			loNib := byte(reassemblyCodecs[0].values[nibbles[2*j+phase+1]] & 15)
			buf[j-lo] = hiNib<<4 | loNib
		}
		segs = append(segs, assembledByteSeg{data: string(buf), basePhase: -1, viewStart: lo, changed: true})
	}

	prevJHi := 0
	bCur, uCur := 0, 0
	addUnchanged := func(uEnd int) {
		if uEnd <= uCur {
			return
		}
		jLo := 0
		if uCur > phase {
			jLo = (uCur - phase + 1) / 2
		}
		jHi := 0
		if uEnd > phase+1 {
			jHi = (uEnd - phase) / 2
		}
		jLo = max(jLo, prevJHi)
		if jHi <= jLo {
			return
		}
		if jLo > prevJHi || len(segs) > 0 || (len(edits) > 0 && edits[0].viewStart == 0) {
			// Emit changed span [prevJHi, jLo) or a zero-width seam marker when
			// two unchanged runs meet across a deletion (including at BOF).
			emitChanged(prevJHi, jLo)
		}
		nText := 2*jLo + phase
		nBase := bCur + (nText - uCur)
		basePhase := nBase & 1
		baseByteLo := (nBase - basePhase) / 2
		baseByteHi := baseByteLo + (jHi - jLo)
		segs = append(segs, assembledByteSeg{
			data:      base.views[basePhase][baseByteLo:baseByteHi],
			basePhase: basePhase,
			baseStart: baseByteLo,
			viewStart: jLo,
			changed:   false,
		})
		prevJHi = jHi
	}

	for _, edit := range edits {
		addUnchanged(edit.viewStart)
		bCur, uCur = edit.sourceEnd, edit.viewEnd
	}
	addUnchanged(len(nibbles))
	if prevJHi < viewLen || (len(edits) > 0 && edits[len(edits)-1].viewEnd == len(nibbles)) {
		emitChanged(prevJHi, viewLen)
	}
	return segs
}

func assembledSegsLen(segs []assembledByteSeg) int {
	if len(segs) == 0 {
		return 0
	}
	last := segs[len(segs)-1]
	return last.viewStart + len(last.data)
}

func assembledSegsMaterialize(segs []assembledByteSeg) string {
	var b strings.Builder
	b.Grow(assembledSegsLen(segs))
	for _, seg := range segs {
		b.WriteString(seg.data)
	}
	return b.String()
}

func assembledSegsSlice(segs []assembledByteSeg, lo, hi int) string {
	if hi <= lo || len(segs) == 0 {
		return ""
	}
	idx := sort.Search(len(segs), func(i int) bool {
		return segs[i].viewStart+len(segs[i].data) > lo
	})
	var b strings.Builder
	b.Grow(hi - lo)
	for i := idx; i < len(segs) && segs[i].viewStart < hi; i++ {
		seg := segs[i]
		if len(seg.data) == 0 {
			continue
		}
		sLo := max(0, lo-seg.viewStart)
		sHi := min(len(seg.data), hi-seg.viewStart)
		if sHi > sLo {
			b.WriteString(seg.data[sLo:sHi])
		}
	}
	return b.String()
}

func assembledSegsByteAt(segs []assembledByteSeg, pos int) byte {
	idx := sort.Search(len(segs), func(i int) bool {
		return segs[i].viewStart+len(segs[i].data) > pos
	})
	seg := segs[idx]
	return seg.data[pos-seg.viewStart]
}

// assembledProbeSegsLayer tests whether any inner-codec cue fires within
// p.assembled.cueMargin[codec] symbols of any changed segment (or seam) in segs.
func assembledProbeSegsLayer(p *reassemblyPlan, segs []assembledByteSeg, budget *assembledBudget) (admitted, stopped bool) {
	var changedIdx []int
	for i, seg := range segs {
		if seg.changed {
			changedIdx = append(changedIdx, i)
		}
	}
	if len(changedIdx) == 0 {
		return false, false
	}
	for codec := range reassemblyCodecs {
		c := &reassemblyCodecs[codec]
		margin := p.assembled.cueMargin[codec]
		codecSkip := uint8(31) &^ (1 << uint(codec))

		// Collect merged byte ranges around changed segments where each range
		// extends backward/forward by margin codec-symbols (skipping non-alphabet bytes).
		type segPos struct{ seg, off int }
		walkBack := func(segIdx, need int) segPos {
			for s := segIdx - 1; s >= 0; s-- {
				data := segs[s].data
				for i := len(data) - 1; i >= 0; i-- {
					if c.values[data[i]] >= 0 {
						need--
						if need == 0 {
							return segPos{s, i}
						}
					}
				}
			}
			return segPos{0, 0}
		}
		walkFwd := func(segIdx, need int) segPos {
			for s := segIdx + 1; s < len(segs); s++ {
				data := segs[s].data
				for i := range len(data) {
					if c.values[data[i]] >= 0 {
						need--
						if need == 0 {
							return segPos{s, i + 1}
						}
					}
				}
			}
			return segPos{len(segs), 0}
		}
		lessOrEq := func(a, b segPos) bool {
			return a.seg < b.seg || a.seg == b.seg && a.off <= b.off
		}
		runRange := func(from, to segPos) (bool, bool) {
			var syms []byte
			for s := from.seg; s < len(segs) && s <= to.seg; s++ {
				data := segs[s].data
				lo := 0
				if s == from.seg {
					lo = from.off
				}
				hi := len(data)
				if s == to.seg {
					hi = to.off
				}
				if s == to.seg && hi == 0 {
					break
				}
				for i := lo; i < hi; i++ {
					if v := c.values[data[i]]; v >= 0 {
						syms = append(syms, c.alphabet[v])
					}
				}
			}
			if len(syms) == 0 {
				return false, false
			}
			probe := assembledBudget{
				memo:          budget.memo,
				patterns:      budget.patterns,
				decoderOnly:   budget.decoderOnly,
				admissionOnly: true,
			}
			r := assembledLayer(p, string(syms), &probe, codecSkip)
			if r.stopped || probe.stopped {
				return false, true
			}
			return probe.admitted, false
		}

		var curFrom, curTo segPos
		hasCur := false
		for _, ci := range changedIdx {
			from := walkBack(ci, margin)
			to := walkFwd(ci, margin)
			if !hasCur {
				curFrom, curTo, hasCur = from, to, true
				continue
			}
			if lessOrEq(from, curTo) {
				if lessOrEq(curTo, to) {
					curTo = to
				}
				continue
			}
			if adm, st := runRange(curFrom, curTo); adm || st {
				return adm, st
			}
			curFrom, curTo = from, to
		}
		if hasCur {
			if adm, st := runRange(curFrom, curTo); adm || st {
				return adm, st
			}
		}
	}
	return false, false
}

func isHTMLNumericBodyByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' || b == 'x' || b == 'X' || b == '#'
}

func isHTMLNumericTailByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

func assembledUnescapeString(s string, escape int) string {
	if escape == 1 {
		if !strings.Contains(s, "&") {
			return s
		}
		return html.UnescapeString(s)
	}
	if !strings.Contains(s, `\u`) {
		return s
	}
	return normalize.DecodeJSONUnicodeEscapes(s)
}

func assembledEscapeRanges(segs []assembledByteSeg, escape int) []assembledRange {
	total := assembledSegsLen(segs)
	margin := assembledJSONEscapeMarginBytes
	if escape == 1 {
		margin = assembledHTMLMarginBytes
	}
	var ranges []assembledRange
	for _, seg := range segs {
		if !seg.changed {
			continue
		}
		lo := max(0, seg.viewStart-margin)
		hi := min(total, seg.viewStart+len(seg.data)+margin)
		if escape == 1 {
			for lo > 0 && isHTMLNumericBodyByte(assembledSegsByteAt(segs, lo-1)) {
				lo--
			}
			if lo > 0 && assembledSegsByteAt(segs, lo-1) == '&' {
				lo--
			}
			for hi < total && isHTMLNumericTailByte(assembledSegsByteAt(segs, hi)) {
				hi++
			}
			if hi < total && assembledSegsByteAt(segs, hi) == ';' {
				hi++
			}
		}
		if n := len(ranges); n > 0 && lo <= ranges[n-1].end {
			ranges[n-1].end = max(ranges[n-1].end, hi)
		} else {
			ranges = append(ranges, assembledRange{lo, hi})
		}
	}
	return ranges
}

// expandRangeForBaseEscapes widens r if either endpoint falls inside an
// unchanged segment's own base escape edit, ensuring every unchanged gap aligns
// cleanly to base.escaped[basePhase][escape].
func expandRangesForBaseEscapes(segs []assembledByteSeg, base *assembledNestedBase, escape int, ranges []assembledRange) []assembledRange {
	total := assembledSegsLen(segs)
	adjustPoint := func(pos int, isEnd bool) int {
		if pos <= 0 || pos >= total {
			return pos
		}
		idx := sort.Search(len(segs), func(i int) bool {
			return segs[i].viewStart+len(segs[i].data) > pos
		})
		if idx >= len(segs) {
			return pos
		}
		seg := segs[idx]
		if seg.changed || seg.basePhase < 0 {
			return pos
		}
		edits := base.escapedEdits[seg.basePhase][escape]
		if len(edits) == 0 {
			return pos
		}
		basePos := seg.baseStart + (pos - seg.viewStart)
		ei := sort.Search(len(edits), func(i int) bool { return edits[i].sourceEnd > basePos })
		if ei < len(edits) && edits[ei].sourceStart <= basePos {
			if isEnd {
				delta := edits[ei].sourceEnd - basePos
				return min(total, pos+delta)
			}
			delta := basePos - edits[ei].sourceStart
			return max(0, pos-delta)
		}
		return pos
	}
	var merged []assembledRange
	for _, r := range ranges {
		lo := adjustPoint(r.start, false)
		hi := adjustPoint(r.end, true)
		if n := len(merged); n > 0 && lo <= merged[n-1].end {
			merged[n-1].end = max(merged[n-1].end, hi)
		} else {
			merged = append(merged, assembledRange{lo, hi})
		}
	}
	return merged
}

// projectBaseEscapedSlice maps an unchanged byte slice [baseLo, baseHi) in
// base.views[basePhase] (whose endpoints do not cut any base escape edit) to
// its exact slice in base.escaped[basePhase][escape].
func projectBaseEscapedSlice(base *assembledNestedBase, basePhase, escape, baseLo, baseHi int) (string, bool) {
	escaped := base.escaped[basePhase][escape]
	if escaped == "" {
		return base.views[basePhase][baseLo:baseHi], false
	}
	edits := base.escapedEdits[basePhase][escape]
	mapOff := func(srcOff int) int {
		i := sort.Search(len(edits), func(i int) bool { return edits[i].sourceEnd > srcOff })
		if i == 0 {
			return srcOff
		}
		prev := edits[i-1]
		return srcOff + (prev.viewEnd - prev.sourceEnd)
	}
	escLo := mapOff(baseLo)
	escHi := mapOff(baseHi)
	// Any base edit inside [baseLo, baseHi) means this unchanged slice changed.
	i := sort.Search(len(edits), func(i int) bool { return edits[i].sourceEnd > baseLo })
	hasEdit := i < len(edits) && edits[i].sourceStart < baseHi
	return escaped[escLo:escHi], hasEdit
}

func buildAssembledEscapedSegs(segs []assembledByteSeg, base *assembledNestedBase, escape int) (out []assembledByteSeg, changedBytes int, anyChange bool) {
	ranges := expandRangesForBaseEscapes(segs, base, escape, assembledEscapeRanges(segs, escape))
	total := assembledSegsLen(segs)
	outPos := 0
	emitUnchanged := func(gapLo, gapHi int) {
		if gapHi <= gapLo {
			return
		}
		idx := sort.Search(len(segs), func(i int) bool {
			return segs[i].viewStart+len(segs[i].data) > gapLo
		})
		for i := idx; i < len(segs) && segs[i].viewStart < gapHi; i++ {
			seg := segs[i]
			if len(seg.data) == 0 {
				continue
			}
			sLo := max(0, gapLo-seg.viewStart)
			sHi := min(len(seg.data), gapHi-seg.viewStart)
			if sHi <= sLo {
				continue
			}
			// Gap lies strictly outside all changed segments, so seg.basePhase >= 0.
			slice, hasEdit := projectBaseEscapedSlice(base, seg.basePhase, escape, seg.baseStart+sLo, seg.baseStart+sHi)
			if hasEdit {
				anyChange = true
			}
			out = append(out, assembledByteSeg{
				data:      slice,
				basePhase: seg.basePhase,
				viewStart: outPos,
				changed:   false,
			})
			outPos += len(slice)
		}
	}
	cursor := 0
	for _, r := range ranges {
		emitUnchanged(cursor, r.start)
		raw := assembledSegsSlice(segs, r.start, r.end)
		dec := assembledUnescapeString(raw, escape)
		if dec != raw {
			anyChange = true
		}
		out = append(out, assembledByteSeg{
			data:      dec,
			basePhase: -1,
			viewStart: outPos,
			changed:   true,
		})
		outPos += len(dec)
		changedBytes += len(dec)
		cursor = r.end
	}
	emitUnchanged(cursor, total)
	return out, changedBytes, anyChange
}

// assembledProbeEscapedPlain checks whether any decoder-allowed plain pattern
// can match across a changed region of escapedSegs.
func assembledProbeEscapedPlain(p *reassemblyPlan, escapedSegs []assembledByteSeg, budget *assembledBudget) bool {
	total := assembledSegsLen(escapedSegs)
	finiteMargin := p.assembled.plainMaxFiniteBytes + 2*utf8.UTFMax
	unboundedMargin := 0
	for _, id := range p.assembled.plainUnbounded {
		if !budget.patterns.includes(p.patterns[id].genericCard) {
			continue
		}
		if p.assembled.plainUnboundedAnchor[id] == nil {
			return true
		}
		unboundedMargin = max(unboundedMargin, p.assembled.plainUnboundedAnchorBytes[id])
	}
	margin := max(finiteMargin, unboundedMargin)
	var ranges []assembledRange
	for _, seg := range escapedSegs {
		if !seg.changed {
			continue
		}
		lo := max(0, seg.viewStart-margin)
		hi := min(total, seg.viewStart+len(seg.data)+margin)
		if n := len(ranges); n > 0 && lo <= ranges[n-1].end {
			ranges[n-1].end = max(ranges[n-1].end, hi)
		} else {
			ranges = append(ranges, assembledRange{lo, hi})
		}
	}
	for _, r := range ranges {
		win := assembledSegsSlice(escapedSegs, r.start, r.end)
		for _, id := range p.assembled.plainUnbounded {
			if !budget.patterns.includes(p.patterns[id].genericCard) {
				continue
			}
			if p.assembled.plainUnboundedAnchor[id].MatchString(win) {
				return true
			}
		}
		for id, pattern := range p.patterns {
			pattern = p.assembled.terminalPattern(id, pattern)
			if pattern == nil || !p.assembled.decoderAllowed[id] || !budget.patterns.includes(pattern.genericCard) {
				continue
			}
			if maxB := p.assembled.patternMaxBytes[id]; maxB < 0 || maxB > maxReassembledTokenLen {
				continue
			}
			if pattern.keywords != nil {
				noKW := *pattern
				noKW.keywords = nil
				noKW.keywordContext = nil
				if _, _, ok := noKW.matchSpanInView(win, win); ok {
					return true
				}
				continue
			}
			if _, _, ok := pattern.matchSpanInView(win, win); ok {
				return true
			}
		}
	}
	return false
}

// assembledNibbleView decodes one hex phase of an already projected nibble
// string. It verifies reconstructed segments only, so it charges nothing.
func assembledNibbleView(nibbles string, phase int) string {
	n := max(0, (len(nibbles)-phase)/2)
	buf := make([]byte, n)
	for j := range n {
		hi := byte(reassemblyCodecs[0].values[nibbles[2*j+phase]] & 15)
		lo := byte(reassemblyCodecs[0].values[nibbles[2*j+phase+1]] & 15)
		buf[j] = hi<<4 | lo
	}
	return string(buf)
}

func assembledNestedHexDelta(p *reassemblyPlan, text, nibbles string, base *assembledNestedBase, edits []matchingEdit, budget *assembledBudget) (result reassemblyResult) {
	// Reuse is sound only when every unchanged segment is a contiguous slice of
	// an inspected base view and the reconstruction equals the true view. Any
	// disagreement falls back to complete inspection before anything is charged.
	var allSegs [2][]assembledByteSeg
	var truth [2]string
	for phase := range 2 {
		allSegs[phase] = buildAssembledHexSegs(base, nibbles, edits, phase)
		truth[phase] = assembledNibbleView(nibbles, phase)
		if assembledSegsMaterialize(allSegs[phase]) != truth[phase] {
			return assembledNestedHexFull(p, text, nibbles, budget, false)
		}
	}
	charges := budget.chargesFor(text)
	keywordsActive := budget.memo.keywordsActive()

	for phase := range 2 {
		segs := allSegs[phase]
		if len(segs) == 0 {
			continue
		}
		// Charge every newly decoded byte in changed segments.
		for _, seg := range segs {
			if !seg.changed {
				continue
			}
			for j := range len(seg.data) {
				if !budget.charge(charges, 0, phase, seg.viewStart+j) {
					result.incomplete = true
					return result
				}
			}
		}

		fullView := ""
		fullReady := false
		materializeFull := func() bool {
			if fullReady {
				return true
			}
			viewLen := assembledSegsLen(segs)
			for j := range viewLen {
				if !budget.charge(charges, 0, phase, j) {
					result.incomplete = true
					return false
				}
			}
			fullView = truth[phase]
			fullReady = true
			if keywordsActive {
				budget.memo.registerReassemblyKeywordView(text, fullView, 0, phase)
			}
			return true
		}

		// Step I: inner assembledLayer over textViews[phase].
		needFullLayer := base.layerRecheck != 0 || (keywordsActive && base.hasKeyword)
		if !needFullLayer {
			admitted, stopped := assembledProbeSegsLayer(p, segs, budget)
			if stopped {
				budget.stopped = true
				result.stopped = true
				return result
			}
			needFullLayer = admitted
		}
		if needFullLayer {
			if !materializeFull() {
				return result
			}
			more := assembledLayer(p, fullView, budget, 0)
			assembledMerge(&result, more)
			if budget.stopped || result.stopped || budget.incomplete {
				break
			}
		}

		// Step II: HTML entity and JSON unicode escape passes. The true decoded
		// view decides, exactly as the complete path does, whether an escape
		// changes anything and whether it repeats the previous escape's result.
		var prior string
		for escape := 1; escape <= 2; escape++ {
			decoded := assembledUnescapeString(truth[phase], escape)
			if decoded == truth[phase] || decoded == prior {
				continue
			}
			prior = decoded
			runFullEscape := func(alreadyCharged int) bool {
				if !materializeFull() {
					return false
				}
				escRes, _, _, _ := assembledNestedHexRunEscape(p, fullView, decoded, escape, budget, alreadyCharged)
				assembledMerge(&result, escRes)
				return !budget.stopped && !result.stopped && !budget.incomplete
			}

			if !base.hasEscape[escape] || !base.escapedDeltaOK[0][escape] || !base.escapedDeltaOK[1][escape] ||
				base.escapedPlainRecheck[escape] || base.escapedLayerRecheck[escape] != 0 ||
				(keywordsActive && base.hasKeyword) {
				if !runFullEscape(0) {
					break
				}
				continue
			}

			// The base escape map comes from a byte diff, which need not follow
			// entity boundaries ("&amp;" keeps its leading "&" as unchanged).
			// Reuse only a reconstruction that equals the true decoded view.
			escapedSegs, changedBytes, _ := buildAssembledEscapedSegs(segs, base, escape)
			if assembledSegsMaterialize(escapedSegs) != decoded {
				if !runFullEscape(0) {
					break
				}
				continue
			}
			if changedBytes > maxDecodeTotalBytes-budget.used {
				budget.used = maxDecodeTotalBytes
				budget.incomplete = true
				result.incomplete = true
				break
			}
			budget.used += changedBytes

			needFullEsc := assembledProbeEscapedPlain(p, escapedSegs, budget)
			if !needFullEsc {
				admitted, stopped := assembledProbeSegsLayer(p, escapedSegs, budget)
				if stopped {
					budget.stopped = true
					result.stopped = true
					return result
				}
				needFullEsc = admitted
			}
			if needFullEsc {
				if !runFullEscape(changedBytes) {
					break
				}
			}
		}
		if budget.stopped || result.stopped || budget.incomplete {
			break
		}
	}
	if budget.stopped {
		result.stopped = true
		return result
	}
	result.incomplete = budget.incomplete
	return result
}
