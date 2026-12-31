// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"html"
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
		maxShapeThresh := 0
		maxAdmitBytes := max(litBackBytes+litFwdBytes, maxLitBytes)
		for _, s := range a.shapes {
			reachBytes := min(s.minimum, maxReassembledTokenLen)
			if s.window > 0 {
				reachBytes = max(reachBytes, s.window+utf8.UTFMax)
			}
			reachSyms := max(128, assembledBytesToSymbols(reachBytes, c.width))
			maxShapeReach = max(maxShapeReach, reachSyms)
			thresh := max(1, min(128, s.minimum*8/c.width-2))
			maxShapeThresh = max(maxShapeThresh, thresh)
			maxAdmitBytes = max(maxAdmitBytes, reachBytes)
		}
		a.zeroCueBackSyms[codec] = max(maxNeedle, maxShapeThresh)
		a.zeroAdmitBackSyms[codec] = assembledBytesToSymbols(maxAdmitBytes, c.width) + maxNeedle + 2*c.quantum
		shapeMargin := 2 * maxShapeReach
		// Cover two leading runes for relaxSingleGluedBoundary plus one
		// trailing rune for a right word boundary.
		finiteMargin := assembledBytesToSymbols(maxFiniteBytes+3*utf8.UTFMax, c.width) + maxNeedle
		a.cueMargin[codec] = max(litMargin, shapeMargin, finiteMargin) + 2*c.quantum
	}
}

type assembledDeltaRegistry struct {
	nestedBases [textDLPCardPatterns + 1][]*assembledNestedBase
	nestedBytes int
}

func (r *assembledDeltaRegistry) findNestedBases(patterns textDLPPatternSet) [2][]*assembledNestedBase {
	if patterns == textDLPAllPatterns {
		return [2][]*assembledNestedBase{r.nestedBases[textDLPAllPatterns], nil}
	}
	return [2][]*assembledNestedBase{r.nestedBases[textDLPAllPatterns], r.nestedBases[patterns]}
}

func assembledNestedBaseCost(base *assembledNestedBase) int {
	return len(base.nibbles) + len(base.views[0]) + len(base.views[1])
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

type assembledNestedBase struct {
	plan         *reassemblyPlan
	patterns     textDLPPatternSet
	nibbles      string
	views        [2]string
	layerRecheck uint8
	hasKeyword   bool
}

func (b *assembledBudget) ensureDelta() *assembledDeltaRegistry {
	if b.delta == nil {
		b.delta = &assembledDeltaRegistry{}
	}
	return b.delta
}

// assembledExtractHexSymbols projects text onto canonical lowercase hex nibbles.
// Case-folded hex digits normalize to identical bytes, and every emitted byte
// maps back to its exact value through reassemblyCodecs[0].values.
func assembledExtractHexSymbols(text string, budget *assembledBudget) (string, bool) {
	c := &reassemblyCodecs[0]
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

type assembledByteSeg struct {
	data      string
	viewStart int
	changed   bool
}

// assembledNestedHexIncremental inspects nested-hex views incrementally against
// previously inspected base hex projections in the current scan's allowance.
func assembledNestedHexIncremental(p *reassemblyPlan, text string, budget *assembledBudget) reassemblyResult {
	nibbles, ok := assembledExtractHexSymbols(text, budget)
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
			plan:     p,
			patterns: budget.patterns,
			nibbles:  nibbles,
			views:    views,
		}
	}
	for phase, view := range views {
		if view == "" {
			continue
		}
		if budget.memo.keywordsActive() {
			budget.memo.registerReassemblyKeywordView(text, view, 0, phase)
		}
		if base != nil {
			budget.recheckMask = 0
			budget.keywordAdmitted = false
		}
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
			decoded := assembledUnescapeString(view, escape)
			if decoded == view || decoded == prior {
				continue
			}
			prior = decoded
			budget.nestedEscape = true
			escRes, kwAdmitted := assembledNestedHexRunEscape(p, view, decoded, escape, budget, base != nil)
			assembledMerge(&result, escRes)
			if base != nil {
				base.hasKeyword = base.hasKeyword || kwAdmitted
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
// inner assembledLayer) for one hex phase and escape kind.
func assembledNestedHexRunEscape(p *reassemblyPlan, view, decoded string, escape int, budget *assembledBudget, checkRawKeyword bool) (result reassemblyResult, kwAdmitted bool) {
	encoding := encodingHTML
	if escape == 2 {
		encoding = encodingJSONUnicode
	}
	if budget.memo.keywordsActive() {
		budget.memo.registerKeywordTransform(view, decoded, encoding)
	}
	remaining := budget.bytesLimit() - budget.used
	if len(decoded) > remaining {
		budget.used = budget.bytesLimit()
		budget.incomplete = true
		result.incomplete = true
		return result, false
	}
	budget.used += len(decoded)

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
		if !ok && pattern.keywords != nil && budget.memo != nil && (budget.memo.inspectionLimitReached() || budget.memo.keywordBudget != nil && budget.memo.keywordBudget.incomplete) {
			plain.keywordIncomplete()
		}
		if ok {
			plain.produce(id, decoded, start, end)
			if pattern.keywords != nil {
				kwAdmitted = true
			}
		} else if checkRawKeyword && pattern.keywords != nil && budget.memo.keywordsActive() {
			// A keyword-gated pattern whose regex matched without keyword
			// corroboration in base might gain keyword corroboration in a variant.
			noKW := *pattern
			noKW.keywords = nil
			noKW.keywordContext = nil
			if _, _, rawOK := noKW.matchSpanInView(decoded, decoded); rawOK {
				kwAdmitted = true
			}
		}
	}
	assembledMerge(&result, plain.result)
	budget.keywordAdmitted = false
	more := assembledLayer(p, decoded, budget, 0)
	kwAdmitted = kwAdmitted || budget.keywordAdmitted
	assembledMerge(&result, more)
	return result, kwAdmitted
}

// buildAssembledHexSegs partitions textViews[phase] into unchanged slices of
// base.views[0..1] (parity-adjusted) and newly decoded changed spans, inserting
// zero-width changed markers at deletion seams (including truncated base-view
// start and end boundaries) so adjacent unchanged runs and newly exposed view
// edges are still inspected.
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
			segs = append(segs, assembledByteSeg{viewStart: lo, changed: true})
			return
		}
		buf := make([]byte, hi-lo)
		for j := lo; j < hi; j++ {
			hiNib := byte(reassemblyCodecs[0].values[nibbles[2*j+phase]] & 15)
			loNib := byte(reassemblyCodecs[0].values[nibbles[2*j+phase+1]] & 15)
			buf[j-lo] = hiNib<<4 | loNib
		}
		segs = append(segs, assembledByteSeg{data: string(buf), viewStart: lo, changed: true})
	}

	prevJHi := 0
	bCur, uCur := 0, 0
	lastBaseTruncated := false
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
		nText := 2*jLo + phase
		nBase := bCur + (nText - uCur)
		basePhase := nBase & 1
		baseByteLo := (nBase - basePhase) / 2
		baseByteHi := baseByteLo + (jHi - jLo)
		if jLo > prevJHi || len(segs) > 0 || baseByteLo > 0 {
			// Emit changed span [prevJHi, jLo), or a zero-width seam marker when
			// two unchanged runs meet across a deletion or when the first
			// unchanged slice starts after byte 0 of its base view (BOF deletion).
			emitChanged(prevJHi, jLo)
		}
		segs = append(segs, assembledByteSeg{
			data:      base.views[basePhase][baseByteLo:baseByteHi],
			viewStart: jLo,
			changed:   false,
		})
		prevJHi = jHi
		lastBaseTruncated = baseByteHi < len(base.views[basePhase])
	}

	for _, edit := range edits {
		addUnchanged(edit.viewStart)
		bCur, uCur = edit.sourceEnd, edit.viewEnd
	}
	addUnchanged(len(nibbles))
	if prevJHi < viewLen || lastBaseTruncated {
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

type assembledSegPos struct{ seg, off int }

func assembledSegPosLessOrEq(a, b assembledSegPos) bool {
	return a.seg < b.seg || a.seg == b.seg && a.off <= b.off
}

// assembledProbeCodecWindows merges [margin symbols before, margin symbols after]
// windows around each changed segment using monotonic cursors so each unchanged
// byte is visited at most once per direction across all edits.
func assembledProbeCodecWindows(
	segs []assembledByteSeg,
	changedIdx []int,
	c *reassemblyCodec,
	margin int,
	checkCancel func() bool,
	emit func(from, to assembledSegPos) (admitted, stopped bool),
) (admitted, stopped bool) {
	segSyms := make([]int, len(segs))

	walkBackTo := func(segIdx, need int, hasFloor bool, floor assembledSegPos) (pos assembledSegPos, merged, canceled bool) {
		if hasFloor && assembledSegPosLessOrEq(assembledSegPos{segIdx, 0}, floor) {
			return floor, true, false
		}
		minSeg := 0
		if hasFloor {
			minSeg = floor.seg
		}
		for s := segIdx - 1; s >= minSeg; s-- {
			data := segs[s].data
			lo := 0
			if hasFloor && s == floor.seg {
				lo = floor.off + 1
			}
			for i := len(data) - 1; i >= lo; i-- {
				if checkCancel() {
					return assembledSegPos{}, false, true
				}
				if c.values[data[i]] >= 0 {
					need--
					if need == 0 {
						return assembledSegPos{s, i}, false, false
					}
				}
			}
		}
		if hasFloor {
			return floor, true, false
		}
		return assembledSegPos{0, 0}, false, false
	}

	walkFwdFrom := func(start assembledSegPos, need int) (pos assembledSegPos, canceled bool) {
		if need <= 0 || start.seg >= len(segs) {
			return start, false
		}
		for s := start.seg; s < len(segs); s++ {
			data := segs[s].data
			lo := 0
			if s == start.seg {
				lo = start.off
				if lo == 0 {
					segSyms[s] = 0
				}
			} else {
				segSyms[s] = 0
			}
			for i := lo; i < len(data); i++ {
				if checkCancel() {
					return assembledSegPos{}, true
				}
				if c.values[data[i]] >= 0 {
					segSyms[s]++
					need--
					if need == 0 {
						return assembledSegPos{s, i + 1}, false
					}
				}
			}
		}
		return assembledSegPos{len(segs), 0}, false
	}

	var curFrom, curTo assembledSegPos
	hasCur := false
	prevCI := -1
	for _, ci := range changedIdx {
		from, merged, canceled := walkBackTo(ci, margin, hasCur, curTo)
		if canceled {
			return false, true
		}
		if !hasCur {
			curFrom = from
			to, canceled := walkFwdFrom(assembledSegPos{ci + 1, 0}, margin)
			if canceled {
				return false, true
			}
			curTo, hasCur, prevCI = to, true, ci
			continue
		}
		if !merged {
			if adm, st := emit(curFrom, curTo); adm || st {
				return adm, st
			}
			curFrom = from
			to, canceled := walkFwdFrom(assembledSegPos{ci + 1, 0}, margin)
			if canceled {
				return false, true
			}
			curTo, prevCI = to, ci
			continue
		}
		afterCI := assembledSegPos{ci + 1, 0}
		switch {
		case assembledSegPosLessOrEq(curTo, afterCI):
			to, canceled := walkFwdFrom(afterCI, margin)
			if canceled {
				return false, true
			}
			curTo = to
		case curTo.seg < len(segs):
			passed := 0
			for s := prevCI + 1; s <= ci; s++ {
				passed += segSyms[s]
			}
			if passed > 0 {
				to, canceled := walkFwdFrom(curTo, passed)
				if canceled {
					return false, true
				}
				curTo = to
			}
		}
		prevCI = ci
	}
	if hasCur {
		if adm, st := emit(curFrom, curTo); adm || st {
			return adm, st
		}
	}
	return false, false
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
	rawChecked := 0
	nextCancel := responseBodyContextCheckBytes
	checkCancel := func() bool {
		if rawChecked >= nextCancel {
			nextCancel = rawChecked + responseBodyContextCheckBytes
			if budget.strideCanceled() {
				return true
			}
		}
		rawChecked++
		return false
	}
	for codec := range reassemblyCodecs {
		c := &reassemblyCodecs[codec]
		margin := p.assembled.cueMargin[codec]
		codecSkip := uint8(31) &^ (1 << uint(codec))

		runRange := func(from, to assembledSegPos) (bool, bool) {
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
					if checkCancel() {
						return false, true
					}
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

		if adm, st := assembledProbeCodecWindows(segs, changedIdx, c, margin, checkCancel, runRange); adm || st {
			return adm, st
		}
	}
	return false, false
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
			// Changed segments were already charged above; debit only unchanged
			// offsets so a nil charge registry never charges edited bytes twice.
			for _, seg := range segs {
				if seg.changed {
					continue
				}
				for j := range len(seg.data) {
					if !budget.charge(charges, 0, phase, seg.viewStart+j) {
						result.incomplete = true
						return false
					}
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
		// Any view with an active escape takes the complete escape path.
		var prior string
		for escape := 1; escape <= 2; escape++ {
			decoded := assembledUnescapeString(truth[phase], escape)
			if decoded == truth[phase] || decoded == prior {
				continue
			}
			prior = decoded
			if !materializeFull() {
				break
			}
			escRes, _ := assembledNestedHexRunEscape(p, fullView, decoded, escape, budget, false)
			assembledMerge(&result, escRes)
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
	return result
}
