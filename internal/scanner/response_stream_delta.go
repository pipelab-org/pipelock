// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

const responseStreamMinBytes = 256

const (
	rsTrackPrimary = 0
	rsTrackLeet    = 1
	rsTrackVowel   = 2
	rsTrackCount   = 3
)

type responseStreamLit struct {
	text  string
	fold  bool
	ascii bool
	pairs []uint16
}

type rsGateKind uint8

const (
	rsGateTrue rsGateKind = iota
	rsGateLit
	rsGateAll
	rsGateAny
)

type rsGate struct {
	kind     rsGateKind
	litID    uint16
	children []*rsGate
}

type rsPattern struct {
	pat                *compiledPattern
	gate               *rsGate
	reqLitIDs          []uint16
	width              responseDeltaWidth
	hasWidth           bool
	hasAnchored        bool
	isExternalTransfer bool
	isSecretAsk        bool
}

type responseStreamTrack struct {
	lits      []responseStreamLit
	patterns  []rsPattern
	maxLitLen int
}

type responseStreamPlan struct {
	tracks [rsTrackCount]responseStreamTrack
}

func newResponseStreamPlan(
	core *compiledCoreScanner,
	responseEnabled bool,
	respPats []*compiledPattern, respPF *responsePreFilter,
	optPats []*compiledPattern, optPF *responsePreFilter,
	vowelPats []*compiledPattern, vowelPF *responsePreFilter,
) *responseStreamPlan {
	plan := &responseStreamPlan{}
	overflow := false
	var intern [rsTrackCount]map[responseLiteralKey]uint16
	for t := range rsTrackCount {
		intern[t] = make(map[responseLiteralKey]uint16)
	}
	internLit := func(track int, text string, fold bool, pairs []uint16) uint16 {
		key := responseLiteralKey{text: text, fold: fold}
		if id, ok := intern[track][key]; ok {
			return id
		}
		tr := &plan.tracks[track]
		n := len(tr.lits)
		if n > 0xffff {
			overflow = true
			return 0
		}
		id := uint16(n)
		intern[track][key] = id
		tr.lits = append(tr.lits, responseStreamLit{
			text:  text,
			fold:  fold,
			ascii: isASCII(text),
			pairs: pairs,
		})
		if len(text) > tr.maxLitLen {
			tr.maxLitLen = len(text)
		}
		return id
	}
	var compileGate func(track int, g *responseGate) *rsGate
	compileGate = func(track int, g *responseGate) *rsGate {
		if g == nil {
			return nil
		}
		if g.near != nil {
			return &rsGate{kind: rsGateTrue}
		}
		if g.literal != "" {
			lit := g.literal
			if g.hasFold {
				lit = g.folded
			}
			return &rsGate{kind: rsGateLit, litID: internLit(track, lit, g.hasFold, g.pairs)}
		}
		if g.all != nil {
			children := make([]*rsGate, 0, len(g.all))
			for _, part := range g.all {
				c := compileGate(track, part)
				if c != nil && c.kind != rsGateTrue {
					children = append(children, c)
				}
			}
			if len(children) == 0 {
				return &rsGate{kind: rsGateTrue}
			}
			if len(children) == 1 {
				return children[0]
			}
			return &rsGate{kind: rsGateAll, children: children}
		}
		if g.any != nil {
			children := make([]*rsGate, 0, len(g.any))
			for _, br := range g.any {
				c := compileGate(track, br)
				if c == nil || c.kind == rsGateTrue {
					return &rsGate{kind: rsGateTrue}
				}
				children = append(children, c)
			}
			if len(children) == 0 {
				return &rsGate{kind: rsGateTrue}
			}
			if len(children) == 1 {
				return children[0]
			}
			return &rsGate{kind: rsGateAny, children: children}
		}
		return &rsGate{kind: rsGateTrue}
	}
	addGroup := func(track int, pf *responsePreFilter, patterns []*compiledPattern) {
		if len(patterns) == 0 {
			return
		}
		tr := &plan.tracks[track]
		for i, p := range patterns {
			var gate *rsGate
			if pf != nil && i < len(pf.gates) && pf.gates[i] != nil {
				g := compileGate(track, pf.gates[i])
				if g != nil && g.kind != rsGateTrue {
					gate = g
				}
			}
			var width responseDeltaWidth
			hasWidth := false
			hasAnchored := false
			if pf != nil && pf.deltaWidths != nil {
				if w, ok := pf.deltaWidths[p.re]; ok {
					width = w
					hasWidth = true
					hasAnchored = deltaWidthHasAnchored(w.program)
				}
			}
			var reqLitIDs []uint16
			if len(p.requiredLiteralsAny) > 0 {
				reqLitIDs = make([]uint16, 0, len(p.requiredLiteralsAny))
				for _, rl := range p.requiredLiteralsAny {
					folded := responseSimpleFold(rl)
					reqLitIDs = append(reqLitIDs, internLit(track, folded, true, literalBytePairs(folded)))
				}
			}
			isExt := p.name == externalDataTransferDirectivePatternName && p.re.String() == config.ExternalDataTransferDirectiveRegex
			tr.patterns = append(tr.patterns, rsPattern{
				pat:                p,
				gate:               gate,
				reqLitIDs:          reqLitIDs,
				width:              width,
				hasWidth:           hasWidth,
				hasAnchored:        hasAnchored,
				isExternalTransfer: isExt,
				isSecretAsk:        isSecretAskPattern(p.name),
			})
		}
	}

	if core != nil {
		addGroup(rsTrackPrimary, core.responsePreFilter, core.responsePatterns)
		addGroup(rsTrackPrimary, core.responseOptSpacePreFilter, core.responseOptSpacePatterns)
		addGroup(rsTrackLeet, core.responsePreFilter, core.responsePatterns)
		addGroup(rsTrackVowel, core.responseVowelFoldPreFilter, core.responseVowelFoldPatterns)
	}
	if responseEnabled {
		addGroup(rsTrackPrimary, respPF, respPats)
		addGroup(rsTrackPrimary, optPF, optPats)
		addGroup(rsTrackLeet, respPF, respPats)
		addGroup(rsTrackVowel, vowelPF, vowelPats)
	}
	if overflow {
		return nil
	}
	return plan
}

func deltaWidthHasAnchored(expr *deltaWidthExpr) bool {
	if expr == nil {
		return false
	}
	if expr.anchored {
		return true
	}
	for i := range expr.children {
		if deltaWidthHasAnchored(&expr.children[i]) {
			return true
		}
	}
	return false
}

func evalRSGate(g *rsGate, litPos []int32) bool {
	switch g.kind {
	case rsGateLit:
		return litPos[g.litID] >= 0
	case rsGateAll:
		for _, c := range g.children {
			if !evalRSGate(c, litPos) {
				return false
			}
		}
		return true
	case rsGateAny:
		for _, c := range g.children {
			if evalRSGate(c, litPos) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

type responseStreamParent struct {
	raw              string
	lastNonBase64Pos int
	litPos           [rsTrackCount][]int32
}

func isPrintableASCIIResponse(s string) bool {
	for i := range len(s) {
		b := s[i]
		if b >= 0x20 && b <= 0x7e {
			continue
		}
		if b == '\t' || b == '\n' || b == '\r' {
			continue
		}
		return false
	}
	return true
}

func isResponseNonBase64Byte(b byte) bool {
	if isBase64DataByte(b) {
		return false
	}
	return b != '=' && b != ' ' && b != '\t' && b != '\r' && b != '\n'
}

func lastResponseNonBase64Pos(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if isResponseNonBase64Byte(s[i]) {
			return i
		}
	}
	return -1
}

func hasDataImagePrefixASCII(s string) bool {
	const needle = "data:image/"
	if len(s) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(s); i++ {
		if s[i] == 'd' || s[i] == 'D' {
			if asciiEqualFold(s[i:i+len(needle)], needle) {
				return true
			}
		}
	}
	return false
}

func hasAdditionalInjectionEncodingDelta(text string, kept int) bool {
	for i := kept; i < len(text); i++ {
		switch text[i] {
		case '&', '%', '<', '+':
			return true
		case 'u':
			if i > 0 && text[i-1] == '\\' {
				return true
			}
		}
	}
	return false
}

func hasQuotedPrintableDelta(text string, kept int) bool {
	start := max(0, kept-2)
	return hasQuotedPrintable(text[start:])
}

func proveResponseTextEncodingEmpty(text string, drop, kept int) bool {
	isHardBarrier := func(b byte) bool {
		if b >= '0' && b <= '9' {
			return false
		}
		if isASCIIAlphaByte(b) {
			return false
		}
		if b == '_' || b == '.' || b == '-' {
			return false
		}
		if b < utf8.RuneSelf && asciiCharacterCodeSeparators[b] {
			return false
		}
		return true
	}
	if kept < len(text) {
		start := kept
		alphaRun := 0
		for start > 0 && !isHardBarrier(text[start-1]) {
			start--
			if isASCIIAlphaByte(text[start]) {
				alphaRun++
				if alphaRun >= 2 {
					break
				}
			} else {
				alphaRun = 0
			}
		}
		if len(textEncodingViewsMode(text[start:], true)) > 0 {
			return false
		}
	}
	if drop > 0 {
		end := 0
		alphaRun := 0
		for end < len(text) && !isHardBarrier(text[end]) {
			if isASCIIAlphaByte(text[end]) {
				alphaRun++
				if alphaRun >= 2 {
					end++
					break
				}
			} else {
				alphaRun = 0
			}
			end++
		}
		if end > 0 && len(textEncodingViewsMode(text[:end], true)) > 0 {
			return false
		}
	}
	return true
}

func hasCompressionCarrierSpan(slice string) bool {
	found := false
	maxBase32Padding := base32Alphabets[0].padded.EncodedLen(1) - rawBase32Standard.EncodedLen(1)
	visitEncodedRunSpans(slice, base64.RawStdEncoding.EncodedLen(4), func(run encodedRunSpan) bool {
		end := run.end
		for end < min(len(slice), run.end+maxBase32Padding) && slice[end] == '=' {
			end++
		}
		cand := slice[run.start:end]
		if decodeCompressionCarrier(cand) != nil || decodeCompressionBase32(cand) != nil {
			found = true
			return false
		}
		return true
	})
	return found
}

func noPrintableBase64HexRuns(text string) bool {
	var d responseCarrierDecoder
	found := false
	visitEncodedRunSpans(text, minSegmentDecodeLen, func(segment encodedRunSpan) bool {
		d.visitCarrierCodecs(segment, segment.text, printableResponseCarrierText, func(responseDecodedCarrier) bool {
			found = true
			return false
		})
		return !found
	})
	if found {
		return false
	}
	return !hasCompressionCarrierSpan(text)
}

func proveBoundaryBase64HexRunsEmpty(text string, drop, kept int) bool {
	var d responseCarrierDecoder
	found := false
	checkSpan := func(slice string) bool {
		visitEncodedRunSpans(slice, minSegmentDecodeLen, func(segment encodedRunSpan) bool {
			d.visitCarrierCodecs(segment, segment.text, printableResponseCarrierText, func(responseDecodedCarrier) bool {
				found = true
				return false
			})
			return !found
		})
		if found {
			return false
		}
		return !hasCompressionCarrierSpan(slice)
	}
	if drop > 0 {
		end := 0
		for end < len(text) && isBase64DataByte(text[end]) {
			end++
		}
		end = attachBase64Padding(text, end)
		maxBase32Padding := base32Alphabets[0].padded.EncodedLen(1) - rawBase32Standard.EncodedLen(1)
		padEnd := end
		for padEnd < min(len(text), end+maxBase32Padding) && text[padEnd] == '=' {
			padEnd++
		}
		if padEnd >= base64.RawStdEncoding.EncodedLen(4) && !checkSpan(text[:padEnd]) {
			return false
		}
	}
	if kept < len(text) {
		start := kept
		for start > 0 && (isBase64DataByte(text[start-1]) || text[start-1] == '=') {
			start--
		}
		if !checkSpan(text[start:]) {
			return false
		}
	}
	return true
}

func transformASCIIByte(track int, b byte, fold bool) byte {
	switch track {
	case rsTrackLeet:
		switch b {
		case '0':
			b = 'o'
		case '1':
			b = 'i'
		case '3':
			b = 'e'
		case '4':
			b = 'a'
		case '5':
			b = 's'
		case '7':
			b = 't'
		case '@':
			b = 'a'
		case '$':
			b = 's'
		}
	case rsTrackVowel:
		switch b {
		case 'e', 'i', 'o', 'u':
			b = 'a'
		case 'E', 'I', 'O', 'U':
			b = 'A'
		}
	}
	if fold && b >= 'a' && b <= 'z' {
		b -= 'a' - 'A'
	}
	return b
}

func transformASCIISliceInto(dst []byte, src string, track int, fold bool) string {
	if track == rsTrackPrimary && !fold {
		return src
	}
	if cap(dst) < len(src) {
		dst = make([]byte, len(src))
	} else {
		dst = dst[:len(src)]
	}
	switch {
	case track == rsTrackPrimary && fold:
		for i := range len(src) {
			b := src[i]
			if b >= 'a' && b <= 'z' {
				b -= 'a' - 'A'
			}
			dst[i] = b
		}
	case track == rsTrackLeet && !fold:
		for i := range len(src) {
			dst[i] = transformASCIIByte(rsTrackLeet, src[i], false)
		}
	case track == rsTrackLeet && fold:
		for i := range len(src) {
			dst[i] = transformASCIIByte(rsTrackLeet, src[i], true)
		}
	case track == rsTrackVowel && !fold:
		for i := range len(src) {
			dst[i] = transformASCIIByte(rsTrackVowel, src[i], false)
		}
	default:
		for i := range len(src) {
			dst[i] = transformASCIIByte(rsTrackVowel, src[i], true)
		}
	}
	return string(dst)
}

func (r *RollingResponse) buildStreamParent(ctx context.Context, sc *Scanner, text string) *responseStreamParent {
	if sc == nil || sc.responseStream == nil || sc.PromptInjectionMode() == config.ActionAllow {
		return nil
	}
	if ctx != nil && (ctx.Value(outboundInjectionContextKey{}) == true || httpUploadCompressionFrom(ctx) != nil || compressionSourceFrom(ctx) != nil) {
		return nil
	}
	if len(text) < responseStreamMinBytes || len(text) > normalize.StreamTailMaxBytes+(8<<10) {
		return nil
	}
	if !isPrintableASCIIResponse(text) {
		return nil
	}
	if fileinspect.PrefixKind([]byte(text)) != "" {
		return nil
	}
	if hasDataImagePrefixASCII(text) || hasAdditionalInjectionEncoding(text) || hasTextEncoding(text) {
		return nil
	}
	nonB64 := lastResponseNonBase64Pos(text)
	if nonB64 < 0 {
		return nil
	}
	if !noPrintableBase64HexRuns(text) {
		return nil
	}

	plan := sc.responseStream
	nextSlot := r.streamSlot ^ 1
	var litPos [rsTrackCount][]int32

	for t := range rsTrackCount {
		tr := &plan.tracks[t]
		if len(tr.patterns) == 0 {
			continue
		}
		var rawBuf, foldBuf []byte
		trackRaw := transformASCIISliceInto(rawBuf, text, t, false)
		trackFold := transformASCIISliceInto(foldBuf, text, t, true)

		var rawPairs, foldPairs bytePairFilter
		rawPairs.add(trackRaw)
		foldPairs.add(trackFold)

		buf := r.streamLitBuf[nextSlot][t]
		if cap(buf) < len(tr.lits) {
			buf = make([]int32, len(tr.lits))
		} else {
			buf = buf[:len(tr.lits)]
		}
		for i, lit := range tr.lits {
			if !lit.ascii {
				buf[i] = -1
				continue
			}
			filter := &rawPairs
			hay := trackRaw
			if lit.fold {
				filter = &foldPairs
				hay = trackFold
			}
			if !filter.mayContain(lit.pairs) || !strings.Contains(hay, lit.text) {
				buf[i] = -1
				continue
			}
			idx := strings.LastIndex(hay, lit.text)
			if idx < 0 {
				buf[i] = -1
				continue
			}
			if idx > 0x7fffffff {
				return nil
			}
			buf[i] = int32(idx & 0x7fffffff)
		}
		r.streamLitBuf[nextSlot][t] = buf
		litPos[t] = buf

		// Ensure no Credential Solicitation raw regex match was defensively filtered
		// out on parent; if one was, a later suffix could flip the defensive filter.
		for i := range tr.patterns {
			p := &tr.patterns[i]
			if !p.isSecretAsk {
				continue
			}
			if p.gate != nil && !evalRSGate(p.gate, buf) {
				continue
			}
			if p.pat.re.FindStringIndex(trackRaw) != nil {
				return nil
			}
		}
	}

	r.streamSlot = nextSlot
	return &responseStreamParent{
		raw:              text,
		lastNonBase64Pos: nonB64,
		litPos:           litPos,
	}
}

func (r *RollingResponse) tryStreamDelta(ctx context.Context, sc *Scanner, text string) (ResponseScanResult, bool) {
	parent := r.streamParent
	if r.scanner != sc || parent == nil || sc == nil || sc.responseStream == nil {
		return ResponseScanResult{}, false
	}
	if sc.PromptInjectionMode() == config.ActionAllow {
		return ResponseScanResult{}, false
	}
	if ctx != nil {
		if ctx.Err() != nil {
			return ResponseScanResult{}, false
		}
		if ctx.Value(outboundMatchWorkKey{}) != nil || ctx.Value(outboundInjectionContextKey{}) == true ||
			httpUploadCompressionFrom(ctx) != nil || compressionSourceFrom(ctx) != nil {
			return ResponseScanResult{}, false
		}
	}
	if len(text) < responseStreamMinBytes || len(text) > normalize.StreamTailMaxBytes+(8<<10) {
		return ResponseScanResult{}, false
	}
	if fileinspect.PrefixKind([]byte(text)) != "" {
		return ResponseScanResult{}, false
	}

	drop, kept, ok := dlpRollingShiftMin(parent.raw, text, responseStreamMinBytes)
	if !ok {
		return ResponseScanResult{}, false
	}
	if !isPrintableASCIIResponse(text[kept:]) {
		return ResponseScanResult{}, false
	}
	if kept < len(text) {
		dataStart := max(0, kept-len("data:image/"))
		if hasDataImagePrefixASCII(text[dataStart:]) {
			return ResponseScanResult{}, false
		}
		if hasAdditionalInjectionEncodingDelta(text, kept) || hasQuotedPrintableDelta(text, kept) {
			return ResponseScanResult{}, false
		}
	}
	if !proveResponseTextEncodingEmpty(text, drop, kept) {
		return ResponseScanResult{}, false
	}

	newNonB64 := -1
	if parent.lastNonBase64Pos >= drop {
		newNonB64 = parent.lastNonBase64Pos - drop
	}
	if pos := lastResponseNonBase64Pos(text[kept:]); pos >= 0 {
		newNonB64 = kept + pos
	}
	if newNonB64 < 0 {
		return ResponseScanResult{}, false
	}
	if !proveBoundaryBase64HexRunsEmpty(text, drop, kept) {
		return ResponseScanResult{}, false
	}

	plan := sc.responseStream
	nextSlot := r.streamSlot ^ 1
	var nextLitPos [rsTrackCount][]int32

	var editsBuf [2]matchingEdit
	edits := editsBuf[:0]
	if drop > 0 {
		edits = append(edits, matchingEdit{sourceStart: 0, sourceEnd: drop, viewStart: 0, viewEnd: 0})
	}
	if kept < len(text) {
		edits = append(edits, matchingEdit{sourceStart: len(parent.raw), sourceEnd: len(parent.raw), viewStart: kept, viewEnd: len(text)})
	}

	var stackRaw [512]byte
	var stackFold [512]byte
	var winStack [1024]byte

	for t := range rsTrackCount {
		tr := &plan.tracks[t]
		if len(tr.patterns) == 0 {
			continue
		}
		prevPos := parent.litPos[t]
		buf := r.streamLitBuf[nextSlot][t]
		if cap(buf) < len(tr.lits) {
			buf = make([]int32, len(tr.lits))
		} else {
			buf = buf[:len(tr.lits)]
		}

		if drop < 0 || drop > 0x7fffffff {
			return ResponseScanResult{}, false
		}
		drop32 := int32(drop)
		sufStart := max(0, kept-tr.maxLitLen+1)
		if kept == len(text) {
			// Pure left-trim (no appended bytes): no literal can appear on the right.
			for i := range tr.lits {
				if p := prevPos[i]; p >= drop32 {
					buf[i] = p - drop32
				} else {
					buf[i] = -1
				}
			}
		} else {
			sufRaw := transformASCIISliceInto(stackRaw[:0], text[sufStart:], t, false)
			sufFold := transformASCIISliceInto(stackFold[:0], text[sufStart:], t, true)
			var tailRawPairs, tailFoldPairs bytePairFilter
			tailRawPairs.add(sufRaw)
			tailFoldPairs.add(sufFold)

			for i, lit := range tr.lits {
				pos := int32(-1)
				if p := prevPos[i]; p >= drop32 {
					pos = p - drop32
				}
				if lit.ascii {
					filter := &tailRawPairs
					hay := sufRaw
					if lit.fold {
						filter = &tailFoldPairs
						hay = sufFold
					}
					if filter.mayContain(lit.pairs) {
						localStart := max(0, kept-len(lit.text)+1) - sufStart
						if idx := strings.LastIndex(hay[localStart:], lit.text); idx >= 0 {
							abs := sufStart + localStart + idx
							if abs < 0 || abs > 0x7fffffff {
								return ResponseScanResult{}, false
							}
							pos = int32(abs & 0x7fffffff)
						}
					}
				}
				buf[i] = pos
			}
		}
		r.streamLitBuf[nextSlot][t] = buf
		nextLitPos[t] = buf

		if len(edits) == 0 {
			continue
		}

		var probes [3]rsDeltaProbe
		for i := range tr.patterns {
			p := &tr.patterns[i]
			if len(p.reqLitIDs) > 0 {
				anyCur := false
				anyPrev := false
				for _, id := range p.reqLitIDs {
					if buf[id] >= 0 {
						anyCur = true
					}
					if prevPos[id] >= 0 {
						anyPrev = true
					}
				}
				if !anyCur {
					continue
				}
				if !anyPrev {
					// Extrinsic requiredLiteralsAny gate turned on: fallback to canonical.
					return ResponseScanResult{}, false
				}
			}
			if p.gate != nil && !evalRSGate(p.gate, buf) {
				continue
			}
			if p.isExternalTransfer || !p.hasWidth || p.hasAnchored {
				return ResponseScanResult{}, false
			}
			ranges, ok := rsLocalRanges(text, t, edits, p.width, &probes)
			if !ok {
				return ResponseScanResult{}, false
			}
			for _, w := range ranges {
				slice := transformASCIISliceInto(winStack[:0], text[w.start:w.end], t, false)
				if p.pat.re.FindStringIndex(slice) != nil {
					return ResponseScanResult{}, false
				}
			}
		}
	}

	if ctx != nil && ctx.Err() != nil {
		return ResponseScanResult{
			Clean:     false,
			ScanError: ctx.Err().Error(),
		}, true
	}

	parent.raw = text
	parent.lastNonBase64Pos = newNonB64
	parent.litPos = nextLitPos
	r.streamSlot = nextSlot
	r.parent = nil

	res := ResponseScanResult{Clean: true}
	sc.setInjectionAssessment(&res, !IsBlankInjectionView(text))
	return res, true
}

type rsDeltaProbe struct {
	ranges []regexpWindowRange
	runs   map[asciiByteSet]int
	ready  bool
	ok     bool
}

func (p *rsDeltaProbe) longestRun(text string, track int, barriers asciiByteSet) int {
	if run, ok := p.runs[barriers]; ok {
		return run
	}
	if len(p.runs) >= 16 {
		return responseWindowMaxWidth + 1
	}
	longest := 0
	for _, w := range p.ranges {
		run := 0
		for i := w.start; i < w.end; i++ {
			b := text[i]
			if track != rsTrackPrimary {
				b = transformASCIIByte(track, b, false)
			}
			if barriers.has(b) {
				longest = max(longest, run)
				run = 0
			} else {
				run++
			}
		}
		longest = max(longest, run)
	}
	if p.runs == nil {
		p.runs = make(map[asciiByteSet]int)
	}
	p.runs[barriers] = longest
	return longest
}

func rsLocalRanges(text string, track int, edits []matchingEdit, plan responseDeltaWidth, probes *[3]rsDeltaProbe) ([]regexpWindowRange, bool) {
	if plan.program == nil && plan.width.runs == 0 {
		consumed := plan.width.fixed
		if consumed <= 0 || consumed > responseWindowMaxWidth {
			return nil, false
		}
		return responseDeltaRanges(text, edits, consumed+utf8.UTFMax)
	}
	for i, radius := range [...]int{256, 1024, 4096} {
		probe := &probes[i]
		if !probe.ready {
			probe.ranges, probe.ok = responseDeltaRanges(text, edits, radius)
			probe.ok = probe.ok && responseChainWindowBytes(probe.ranges) <= len(text)/8
			probe.ready = true
		}
		if !probe.ok {
			break
		}
		width := plan.width
		if plan.program != nil {
			var ok bool
			width.fixed, ok = plan.program.eval(func(anchor responseDeltaRunAnchor, anchored bool) (int, bool) {
				if anchored || anchor.barriers == (asciiByteSet{}) {
					return 0, false
				}
				return probe.longestRun(text, track, anchor.barriers), true
			})
			if !ok {
				return nil, false
			}
		}
		consumed := width.fixed
		if width.runs != 0 {
			barriers := asciiByteSet{^responseWindowRunBytes[0], ^responseWindowRunBytes[1]}
			consumed += width.runs * probe.longestRun(text, track, barriers)
		}
		if consumed > 0 && consumed+utf8.UTFMax < radius {
			return responseDeltaRanges(text, edits, consumed+utf8.UTFMax)
		}
	}
	return nil, false
}
