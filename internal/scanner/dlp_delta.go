// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"regexp/syntax"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/seedprotect"
)

const (
	maxDLPDeltaParents          = 48
	maxDLPDeltaActiveSegs       = 256
	maxDLPDeltaActiveSegBytes   = 4096
	maxDLPDeltaActiveTotalBytes = 24 << 10
	dlpDeltaMinBytes            = 512
	dlpDeltaEdgeMargin          = 8
	dlpDeltaCardRadius          = 320
)

type dlpDeltaPattern struct {
	width      responseDeltaWidth
	hasWidth   bool
	bodyWidth  responseDeltaWidth
	hasBody    bool
	ineligible bool
	reqByte    byte    // non-zero non-alpha ASCII byte required in every match (e.g. '.', '_', '-')
	reqPair    [2]byte // non-zero lowercased 2-byte ASCII literal required in every match (e.g. "0x", "sk")
}

type dlpDeltaGroup struct {
	pf                   *dlpPreFilter
	patterns             []*compiledPattern
	info                 []dlpDeltaPattern
	prefixes             []dlpPrefix
	alwaysRun            []int
	maxPrefixLen         int
	prefixBitWords       int
	prefixFiniteWidth    []int // >0 if every pattern for prefix i is finite-width (no program/runs/ineligible); max fixed width
	maxFinitePrefixWidth int
}

type dlpDeltaSecretBucket struct {
	maxDirectSpan    int
	maxBase64Symbols int
	maxBase32Symbols int
	maxHexSymbols    int
}

type dlpDeltaPlan struct {
	core        dlpDeltaGroup
	configured  dlpDeltaGroup
	shortBucket dlpDeltaSecretBucket // secrets with len <= 64
	longBucket  dlpDeltaSecretBucket // secrets with len > 64
}

func newDLPDeltaGroup(pf *dlpPreFilter, patterns []*compiledPattern) dlpDeltaGroup {
	g := dlpDeltaGroup{
		pf:       pf,
		patterns: patterns,
		info:     make([]dlpDeltaPattern, len(patterns)),
	}
	if pf != nil {
		// Copy pf.prefixes and promote any pf.alwaysRun pattern that has a
		// proven conservative literal anchor set (e.g. Environment Variable
		// Secret and Credential in URL). isGenericCredentialAnchorSet keeps
		// those out of dlpPreFilter for query-string allocation reasons, not
		// soundness; in delta proofs gating them on their required keywords
		// eliminates full-window regex scans on benign/binary deltas.
		pfxMap := make(map[string][]int, len(pf.prefixes)+8)
		for _, pfx := range pf.prefixes {
			pfxMap[pfx.text] = append(pfxMap[pfx.text], pfx.indices...)
		}
		for _, idx := range pf.alwaysRun {
			p := patterns[idx]
			if p == nil || p.re == nil {
				g.alwaysRun = append(g.alwaysRun, idx)
				continue
			}
			anchors := extractConservativeLiteralAnchors(p.re.String(), true)
			if len(anchors) == 0 {
				g.alwaysRun = append(g.alwaysRun, idx)
				continue
			}
			if p.withoutLeftBoundary != nil {
				bodyAnchors := extractConservativeLiteralAnchors(p.withoutLeftBoundary.String(), true)
				if len(bodyAnchors) == 0 {
					g.alwaysRun = append(g.alwaysRun, idx)
					continue
				}
				seen := make(map[string]struct{}, len(anchors)+len(bodyAnchors))
				merged := make([]string, 0, len(anchors)+len(bodyAnchors))
				for _, a := range anchors {
					if _, ok := seen[a]; !ok {
						seen[a] = struct{}{}
						merged = append(merged, a)
					}
				}
				for _, a := range bodyAnchors {
					if _, ok := seen[a]; !ok {
						seen[a] = struct{}{}
						merged = append(merged, a)
					}
				}
				anchors = merged
			}
			for _, a := range anchors {
				pfxMap[a] = append(pfxMap[a], idx)
			}
		}
		g.prefixes = make([]dlpPrefix, 0, len(pfxMap))
		for text, idxs := range pfxMap {
			g.prefixes = append(g.prefixes, dlpPrefix{text: text, indices: idxs, pairs: literalBytePairs(text)})
		}
		g.prefixBitWords = (len(g.prefixes) + 63) / 64
		for _, pfx := range g.prefixes {
			if len(pfx.text) > g.maxPrefixLen {
				g.maxPrefixLen = len(pfx.text)
			}
		}
	}
	for i, p := range patterns {
		if p == nil || p.keywords != nil || p.validateAt != nil {
			g.info[i].ineligible = true
			continue
		}
		tree, err := syntax.Parse(p.re.String(), syntax.Perl)
		if err != nil {
			g.info[i].ineligible = true
			continue
		}
		w, ok := newResponseDeltaWidth(tree)
		if !ok {
			g.info[i].ineligible = true
			continue
		}
		g.info[i].width = w
		g.info[i].hasWidth = true
		reqB, reqP := extractRequiredDeltaFastLiteral(tree)
		if p.withoutLeftBoundary != nil {
			bodyTree, berr := syntax.Parse(p.withoutLeftBoundary.String(), syntax.Perl)
			if berr != nil {
				g.info[i].ineligible = true
				continue
			}
			bw, bok := newResponseDeltaWidth(bodyTree)
			if !bok {
				g.info[i].ineligible = true
				continue
			}
			g.info[i].bodyWidth = bw
			g.info[i].hasBody = true
			bReqB, bReqP := extractRequiredDeltaFastLiteral(bodyTree)
			if bReqB != reqB {
				reqB = 0
			}
			if bReqP != reqP {
				reqP = [2]byte{}
			}
		}
		g.info[i].reqByte = reqB
		g.info[i].reqPair = reqP
	}
	if len(g.prefixes) > 0 {
		g.prefixFiniteWidth = make([]int, len(g.prefixes))
		for i, pfx := range g.prefixes {
			allFinite := len(pfx.indices) > 0
			maxW := 0
			for _, idx := range pfx.indices {
				inf := &g.info[idx]
				if inf.ineligible || inf.width.program != nil || inf.width.width.runs != 0 ||
					inf.width.width.fixed <= 0 || inf.width.width.fixed > responseWindowMaxWidth {
					allFinite = false
					break
				}
				w := inf.width.width.fixed
				if inf.hasBody {
					if inf.bodyWidth.program != nil || inf.bodyWidth.width.runs != 0 ||
						inf.bodyWidth.width.fixed <= 0 || inf.bodyWidth.width.fixed > responseWindowMaxWidth {
						allFinite = false
						break
					}
					if inf.bodyWidth.width.fixed > w {
						w = inf.bodyWidth.width.fixed
					}
				}
				if w > maxW {
					maxW = w
				}
			}
			if allFinite {
				g.prefixFiniteWidth[i] = maxW
				if maxW > g.maxFinitePrefixWidth {
					g.maxFinitePrefixWidth = maxW
				}
			}
		}
	}
	return g
}

func newDLPDeltaPlan(core *compiledCoreScanner, patterns []*compiledPattern, pf *dlpPreFilter, envSecrets, fileSecrets []string, encodings map[string]*knownSecretEncodings) *dlpDeltaPlan {
	plan := &dlpDeltaPlan{
		configured: newDLPDeltaGroup(pf, patterns),
	}
	if core != nil {
		plan.core = newDLPDeltaGroup(core.dlpPreFilter, core.dlpPatterns)
	}
	for _, list := range [][]string{envSecrets, fileSecrets} {
		for _, secret := range list {
			if secret == "" {
				continue
			}
			b := &plan.shortBucket
			if len(secret) > 64 {
				b = &plan.longBucket
			}
			b.maxDirectSpan = max(b.maxDirectSpan, len(secret))
			enc := encodings[secret]
			if enc != nil {
				b.maxDirectSpan = max(b.maxDirectSpan, len(enc.base64Std), len(enc.base64URL), len(enc.hex), len(enc.base32Std))
				for _, d := range enc.hexDelimited {
					b.maxDirectSpan = max(b.maxDirectSpan, len(d))
				}
				for _, d := range enc.decimal {
					b.maxDirectSpan = max(b.maxDirectSpan, len(d))
				}
				b.maxBase64Symbols = max(b.maxBase64Symbols, len(enc.base64Std), len(enc.base64URL))
				b.maxBase32Symbols = max(b.maxBase32Symbols, len(enc.base32Std))
				b.maxHexSymbols = max(b.maxHexSymbols, len(enc.hex))
			} else {
				b.maxDirectSpan = max(b.maxDirectSpan, len(secret)*4+16)
				b.maxBase64Symbols = max(b.maxBase64Symbols, base64.StdEncoding.EncodedLen(len(secret)))
				b.maxBase32Symbols = max(b.maxBase32Symbols, base32.StdEncoding.EncodedLen(len(secret)))
				b.maxHexSymbols = max(b.maxHexSymbols, len(secret)*2)
			}
		}
	}
	return plan
}

type dlpDeltaConfig struct {
	patterns         textDLPPatternSet
	mergedClasses    bool
	scanSecretLeak   bool
	skipURLUserinfo  bool
	inbound          bool
	cardSource       bool
	cardText         bool
	cardPolicyStrict bool
}

// dlpDeltaActiveSeg records a short (<= 256 B) distinct segment whose decode
// produced at least one view (or had a known-only branch) in the clean parent.
// lastStart is the start offset of its rightmost occurrence in the parent view
// so interior survival after a front drop is checked in O(1).
type dlpDeltaActiveSeg struct {
	text          string
	lastStart     int
	views         []decodedResult
	complete      bool
	emptyPlan     *reassemblyPlan
	emptyPatterns textDLPPatternSet
}

// dlpDeltaParent stores verified clean-scan state for a stream's rolling text
// window so consecutive overlapping windows prove cleanliness in O(delta).
type dlpDeltaParent struct {
	cfg       dlpDeltaConfig
	text      string
	cleaned   string
	compacted string
	dotless   string

	hasControls bool
	hasCompact  bool
	hadDot      bool
	hadAmp      bool

	firstNonB64 int
	firstNonHex int
	firstNonB32 int

	tailBIP39Bytes  int
	headBIP39Bytes  int
	tailHexRunBytes int

	activeCleanedSegs   []dlpDeltaActiveSeg
	activeCompactedSegs []dlpDeltaActiveSeg
	activeRawSeedSegs   []dlpDeltaActiveSeg

	coreCleanBits   []uint64
	coreCompactBits []uint64
	coreDotBits     []uint64
	dlpCleanBits    []uint64
	dlpCompactBits  []uint64
	dlpDotBits      []uint64
}

func isPureASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func isCardControlASCII(b byte) bool {
	return (b < 0x20 && b != '\t' && b != '\n' && b != '\r') || b == 0x7f
}

func hasCardControlsASCII(s string) bool {
	for i := range len(s) {
		if isCardControlASCII(s[i]) {
			return true
		}
	}
	return false
}

func stripCardControlsASCII(s string) string {
	if !hasCardControlsASCII(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	start := 0
	for i := range len(s) {
		if isCardControlASCII(s[i]) {
			if start < i {
				b.WriteString(s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		b.WriteString(s[start:])
	}
	return b.String()
}

func countNonCardControlsASCII(s string) int {
	n := 0
	for i := range len(s) {
		if !isCardControlASCII(s[i]) {
			n++
		}
	}
	return n
}

func isASCIIStreamSafe(s string) bool {
	for i := range len(s) {
		b := s[i]
		if (b >= 0x20 && b <= 0x7E) || b == '\t' || b == '\n' || b == '\r' {
			continue
		}
		return false
	}
	return true
}

func hasASCIIControls(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func stripASCIIControls(s string) string {
	if !hasASCIIControls(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	start := 0
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			if start < i {
				b.WriteString(s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		b.WriteString(s[start:])
	}
	return b.String()
}

func countNonControlsASCII(s string) int {
	n := 0
	for i := range len(s) {
		if s[i] >= 0x20 && s[i] != 0x7f {
			n++
		}
	}
	return n
}

func countNonSpaceASCII(s string) int {
	n := 0
	for i := range len(s) {
		b := s[i]
		if b != ' ' && b != '\t' && b != '\n' && b != '\r' {
			n++
		}
	}
	return n
}

func stripASCIIWhitespace(s string) string {
	hasWS := false
	for i := range len(s) {
		b := s[i]
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' {
			hasWS = true
			break
		}
	}
	if !hasWS {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	start := 0
	for i := range len(s) {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			if start < i {
				b.WriteString(s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		b.WriteString(s[start:])
	}
	return b.String()
}

func countNonDot(s string) int {
	n := 0
	for i := range len(s) {
		if s[i] != '.' {
			n++
		}
	}
	return n
}

// dlpDeltaMaxBytes bounds rolling-window DLP delta caching to stream-tail-sized
// inputs so multi-megabyte single-message payloads never enter the parent ring.
const dlpDeltaMaxBytes = 128 << 10

// dlpRollingShift checks whether child shares an exact suffix-prefix overlap
// with parent: parent[drop:] == child[:kept], with kept >= max(256, len(child)/2).
func dlpRollingShift(parent, child string) (drop, kept int, ok bool) {
	return dlpRollingShiftBounded(parent, child, 256, dlpDeltaMinBytes, 256)
}

func dlpRollingShiftBounded(parent, child string, minParent, minChild, minOverlap int) (drop, kept int, ok bool) {
	if len(parent) < minParent || len(child) < minChild {
		return 0, 0, false
	}
	minKept := max(minOverlap, len(child)/2)
	if len(parent) <= len(child) && len(parent) >= minKept && child[:len(parent)] == parent {
		return 0, len(parent), true
	}
	if len(parent) == len(child) && parent == child {
		return 0, len(parent), true
	}
	if len(parent) < minKept {
		return 0, 0, false
	}
	minDrop := max(0, len(parent)-len(child))
	maxDrop := len(parent) - minKept
	if minDrop > maxDrop {
		return 0, 0, false
	}
	const (
		maxRollingShiftAttempts     = 32
		maxRollingShiftCompareBytes = 256 << 10
	)
	anchor := child[:16]
	searchLimit := min(len(parent), maxDrop+len(anchor))
	attempts := 0
	compared := 0
	for off := minDrop; off <= maxDrop; {
		idx := strings.Index(parent[off:searchLimit], anchor)
		if idx < 0 {
			return 0, 0, false
		}
		d := off + idx
		k := len(parent) - d
		attempts++
		if attempts > maxRollingShiftAttempts || compared > maxRollingShiftCompareBytes {
			return 0, 0, false
		}
		if k <= len(child) && parent[len(parent)-16:] == child[k-16:k] {
			compared += k
			if parent[d:] == child[:k] {
				return d, k, true
			}
		}
		off = d + 1
	}
	return 0, 0, false
}

func isBIP39WordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func trailingBIP39Bytes(text string, maxWords int) int {
	if maxWords <= 0 {
		maxWords = 12
	}
	words := 0
	inWord := false
	i := len(text)
	for i > 0 {
		b := text[i-1]
		if isBIP39WordByte(b) {
			if !inWord {
				words++
				if words > maxWords {
					break
				}
				inWord = true
			}
		} else {
			inWord = false
		}
		i--
	}
	return len(text) - i
}

func leadingBIP39Bytes(text string, maxWords int) int {
	if maxWords <= 0 {
		maxWords = 12
	}
	words := 0
	inWord := false
	i := 0
	for i < len(text) {
		b := text[i]
		if isBIP39WordByte(b) {
			if !inWord {
				words++
				if words > maxWords {
					break
				}
				inWord = true
			}
		} else {
			inWord = false
		}
		i++
	}
	return i
}

func trailingHexRunBytes(text string) int {
	i := len(text)
	lastSafe := i
	for i > 0 {
		for i > 0 && (encodingDelimiters[text[i-1]] || text[i-1] == '#') {
			i--
		}
		segEnd := i
		allHex := true
		for i > 0 && !encodingDelimiters[text[i-1]] && text[i-1] != '#' {
			if !isHexByte(text[i-1]) {
				allHex = false
			}
			i--
		}
		if segEnd == i {
			break
		}
		if !allHex {
			break
		}
		lastSafe = i
	}
	return len(text) - lastSafe
}

func leadingHexRunEnd(text string) int {
	i := 0
	for i < len(text) {
		for i < len(text) && (encodingDelimiters[text[i]] || text[i] == '#') {
			i++
		}
		segStart := i
		allHex := true
		for i < len(text) && !encodingDelimiters[text[i]] && text[i] != '#' {
			if !isHexByte(text[i]) {
				allHex = false
			}
			i++
		}
		if i == segStart {
			break
		}
		if !allHex {
			return segStart
		}
	}
	return i
}

func firstNonWholeEncodingByte(text string) (nonB64, nonHex, nonB32 int) {
	nonB64, nonHex, nonB32 = -1, -1, -1
	for i := range len(text) {
		c := text[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		if nonB64 < 0 && !isBase64DataByte(c) && c != '=' {
			nonB64 = i
		}
		if nonHex < 0 && !isHexByte(c) {
			nonHex = i
		}
		if nonB32 < 0 && decoderAlphabetClasses[c]&decoderBase32 == 0 && c != '=' {
			nonB32 = i
		}
		if nonB64 >= 0 && nonHex >= 0 && nonB32 >= 0 {
			break
		}
	}
	return nonB64, nonHex, nonB32
}

func computePrefixBits(g *dlpDeltaGroup, text string) []uint64 {
	if g == nil || len(g.prefixes) == 0 {
		return nil
	}
	bits := make([]uint64, g.prefixBitWords)
	var lowered dlpLoweredBytes
	lowered.add(text)
	lowerText := asciiLowerPreserveLen(text)
	for i, pfx := range g.prefixes {
		if lowered.hasPairs(pfx.pairs) && strings.Contains(lowerText, pfx.text) {
			bits[i/64] |= 1 << (uint(i) % 64)
		}
	}
	return bits
}

func (l *dlpLoweredBytes) hasPairs(pairs []uint16) bool {
	for _, pair := range pairs {
		if l.pairs[pair>>6]&(1<<(pair&63)) == 0 {
			return false
		}
	}
	return true
}

func dlpDeltaRanges(text string, edits []matchingEdit, plan responseDeltaWidth, probes *[3]responseDeltaProbe, margin int) ([]regexpWindowRange, bool) {
	if plan.program == nil && plan.width.runs == 0 {
		consumed := plan.width.fixed
		if consumed == 0 || consumed > responseWindowMaxWidth {
			return nil, false
		}
		return responseDeltaRanges(text, edits, consumed+margin)
	}
	for i, radius := range [...]int{256, 1024, 4096} {
		probe := &probes[i]
		if !probe.ready {
			probe.ranges, probe.ok = responseDeltaRanges(text, edits, radius)
			probe.ok = probe.ok && responseChainWindowBytes(probe.ranges) <= len(text)/2
			probe.ready = true
		}
		if !probe.ok {
			break
		}
		width := plan.width
		if plan.program != nil {
			var ok bool
			width.fixed, ok = plan.program.eval(func(anchor responseDeltaRunAnchor, anchored bool) (int, bool) {
				if anchor.barriers == (asciiByteSet{}) {
					return 0, false
				}
				if anchored {
					return dlpDeltaLongestAnchoredRun(text, probe.ranges, anchor), true
				}
				return probe.longestRun(text, anchor.barriers), true
			})
			if !ok {
				return nil, false
			}
		}
		consumed := width.fixed
		if width.runs != 0 {
			barriers := asciiByteSet{^responseWindowRunBytes[0], ^responseWindowRunBytes[1]}
			consumed += width.runs * probe.longestRun(text, barriers)
		}
		if consumed > 0 && consumed+margin < radius {
			return responseDeltaRanges(text, edits, consumed+margin)
		}
	}
	return nil, false
}

func dlpDeltaLongestAnchoredRun(text string, ranges []regexpWindowRange, anchor responseDeltaRunAnchor) int {
	longest := 0
	for _, w := range ranges {
		sub := text[w.start:w.end]
		for at := 0; at < len(sub); {
			next := strings.IndexByte(sub[at:], anchor.center)
			if next < 0 {
				break
			}
			end := at + next + 1
			start := end - 1
			for start > at && !anchor.barriers.has(sub[start-1]) && end-start <= responseWindowMaxWidth {
				start--
			}
			for end < len(sub) && !anchor.barriers.has(sub[end]) && end-start <= responseWindowMaxWidth {
				end++
			}
			longest = max(longest, end-start)
			if longest > responseWindowMaxWidth {
				return longest
			}
			at = end + 1
		}
	}
	return longest
}

func (g *dlpDeltaGroup) proveClean(
	text, parentText string,
	drop, kept int,
	parentBits []uint64,
	patterns textDLPPatternSet,
	joinedView bool,
	skipCardPrefixRetry bool,
) ([]uint64, bool) {
	return g.proveCleanWithEdits(text, parentText, drop, 0, kept, parentBits, false, patterns, joinedView, skipCardPrefixRetry)
}

func (g *dlpDeltaGroup) proveCleanWithEdits(
	text, parentText string,
	parentDrop, leftEditEnd, rightEditStart int,
	parentBits []uint64,
	hadEquals bool,
	patterns textDLPPatternSet,
	joinedView bool,
	skipCardPrefixRetry bool,
) ([]uint64, bool) {
	if g == nil || g.pf == nil || len(g.patterns) == 0 {
		return nil, true
	}
	if len(parentBits)*64 < len(g.prefixes) {
		// The parent kept no prefix record for this view, so it proves nothing.
		return nil, false
	}
	childBits := parentBits
	childCloned := false
	setChildBit := func(w int, bit uint64) {
		if !childCloned {
			childBits = make([]uint64, len(parentBits))
			copy(childBits, parentBits)
			childCloned = true
		}
		childBits[w] |= bit
	}

	var editsBuf [2]matchingEdit
	edits := editsBuf[:0]
	if parentDrop > 0 || leftEditEnd > 0 {
		edits = append(edits, matchingEdit{sourceStart: 0, sourceEnd: parentDrop, viewStart: 0, viewEnd: leftEditEnd})
	}
	if rightEditStart < len(text) {
		edits = append(edits, matchingEdit{sourceStart: len(parentText), sourceEnd: len(parentText), viewStart: rightEditStart, viewEnd: len(text)})
	}
	if len(edits) == 0 {
		return childBits, true
	}

	var checkedStack [4]uint64
	var checkedHeap []uint64
	markCheck := func(idx int) bool {
		w := idx / 64
		bit := uint64(1) << (uint(idx) % 64)
		if w < len(checkedStack) {
			if checkedStack[w]&bit != 0 {
				return false
			}
			checkedStack[w] |= bit
			return true
		}
		if checkedHeap == nil {
			checkedHeap = make([]uint64, (len(g.patterns)+63)/64)
		}
		if checkedHeap[w]&bit != 0 {
			return false
		}
		checkedHeap[w] |= bit
		return true
	}
	var toCheckBuf [32]int
	toCheck := toCheckBuf[:0]
	addPattern := func(idx int) {
		p := g.patterns[idx]
		if !patterns.includes(p.genericCard) {
			return
		}
		if joinedView && p.genericCard {
			return
		}
		if markCheck(idx) {
			toCheck = append(toCheck, idx)
		}
	}

	if patterns == textDLPCardPatterns {
		for idx, p := range g.patterns {
			if p.genericCard {
				addPattern(idx)
			}
		}
	} else {
		for _, idx := range g.alwaysRun {
			addPattern(idx)
		}
		var leftLowered, tailLowered dlpLoweredBytes
		var leftLower, tailLower string
		leftReady, tailReady := false, false
		var leftWinLowered, tailWinLowered dlpLoweredBytes
		var leftWinLower, tailWinLower string
		leftWinReady, tailWinReady := false, false
		hasLeft := leftEditEnd > 0
		hasLeftWin := parentDrop > 0 || leftEditEnd > 0
		hasTail := rightEditStart < len(text)
		for i, pfx := range g.prefixes {
			if i < len(g.prefixFiniteWidth) && g.prefixFiniteWidth[i] > 0 {
				// Every pattern for this prefix has a bounded fixed match width,
				// so any match overlapping an edit must contain pfx.text within
				// [0, leftEditEnd+maxFiniteWidth+margin) or
				// [rightEditStart-maxFiniteWidth-margin, len(text)).
				hit := false
				if hasLeftWin {
					if !leftWinReady {
						probeEnd := min(len(text), leftEditEnd+g.maxFinitePrefixWidth+dlpDeltaEdgeMargin)
						leftProbe := text[:probeEnd]
						leftWinLowered.add(leftProbe)
						leftWinLower = asciiLowerPreserveLen(leftProbe)
						leftWinReady = true
					}
					if leftWinLowered.hasPairs(pfx.pairs) && strings.Contains(leftWinLower, pfx.text) {
						hit = true
					}
				}
				if !hit && hasTail {
					if !tailWinReady {
						probeStart := max(0, rightEditStart-g.maxFinitePrefixWidth-dlpDeltaEdgeMargin)
						tailProbe := text[probeStart:]
						tailWinLowered.add(tailProbe)
						tailWinLower = asciiLowerPreserveLen(tailProbe)
						tailWinReady = true
					}
					if tailWinLowered.hasPairs(pfx.pairs) && strings.Contains(tailWinLower, pfx.text) {
						hit = true
					}
				}
				if hit {
					for _, idx := range pfx.indices {
						addPattern(idx)
					}
				}
				continue
			}
			w := i / 64
			bit := uint64(1) << (uint(i) % 64)
			if parentBits[w]&bit != 0 {
				for _, idx := range pfx.indices {
					addPattern(idx)
				}
				continue
			}
			hit := false
			if hasLeft {
				if leftWinReady && len(leftWinLower) >= min(len(text), leftEditEnd+g.maxPrefixLen-1) {
					sub := leftWinLower[:min(len(leftWinLower), leftEditEnd+g.maxPrefixLen-1)]
					if leftWinLowered.hasPairs(pfx.pairs) && strings.Contains(sub, pfx.text) {
						hit = true
					}
				} else {
					if !leftReady {
						leftProbe := text[:min(len(text), leftEditEnd+g.maxPrefixLen-1)]
						leftLowered.add(leftProbe)
						leftLower = asciiLowerPreserveLen(leftProbe)
						leftReady = true
					}
					if leftLowered.hasPairs(pfx.pairs) && strings.Contains(leftLower, pfx.text) {
						hit = true
					}
				}
			}
			if !hit && hasTail {
				tailNeed := len(text) - max(0, rightEditStart-g.maxPrefixLen+1)
				if tailWinReady && len(tailWinLower) >= tailNeed {
					sub := tailWinLower[len(tailWinLower)-tailNeed:]
					if tailWinLowered.hasPairs(pfx.pairs) && strings.Contains(sub, pfx.text) {
						hit = true
					}
				} else {
					if !tailReady {
						tailProbe := text[max(0, rightEditStart-g.maxPrefixLen+1):]
						tailLowered.add(tailProbe)
						tailLower = asciiLowerPreserveLen(tailProbe)
						tailReady = true
					}
					if tailLowered.hasPairs(pfx.pairs) && strings.Contains(tailLower, pfx.text) {
						hit = true
					}
				}
			}
			if hit {
				setChildBit(w, bit)
				for _, idx := range pfx.indices {
					addPattern(idx)
				}
			}
		}
	}

	var probes [3]responseDeltaProbe
	for _, idx := range toCheck {
		p := g.patterns[idx]
		info := &g.info[idx]
		if info.ineligible {
			return nil, false
		}
		if p.requiresEquals && !hadEquals {
			continue
		}
		if skipCardPrefixRetry && p.cardPrefixRetry && !p.cardURL {
			continue
		}
		ranges, ok := dlpDeltaRanges(text, edits, info.width, &probes, dlpDeltaEdgeMargin)
		if !ok {
			ranges = []regexpWindowRange{{start: 0, end: len(text)}}
		}
		if !provePatternCleanOnRanges(p, info, text, ranges, joinedView) {
			return nil, false
		}
		if info.hasBody {
			bodyRanges, bok := dlpDeltaRanges(text, edits, info.bodyWidth, &probes, dlpDeltaEdgeMargin)
			if !bok {
				bodyRanges = []regexpWindowRange{{start: 0, end: len(text)}}
			}
			if !proveBodyCleanOnRanges(p, info, text, bodyRanges) {
				return nil, false
			}
		}
	}
	return childBits, true
}

func extractRequiredDeltaFastLiteral(tree *syntax.Regexp) (reqByte byte, reqPair [2]byte) {
	if tree == nil {
		return 0, [2]byte{}
	}
	lits := collectRequiredASCIILiterals(tree)
	for _, lit := range lits {
		for i := range len(lit) {
			b := lit[i]
			if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && (b < '0' || b > '9') {
				if reqByte == 0 {
					reqByte = b
				}
			}
		}
		if reqPair[0] == 0 && len(lit) >= 2 {
			reqPair = [2]byte{asciiLowerByte(lit[0]), asciiLowerByte(lit[1])}
		}
	}
	return reqByte, reqPair
}

func collectRequiredASCIILiterals(r *syntax.Regexp) []string {
	if r == nil {
		return nil
	}
	switch r.Op {
	case syntax.OpLiteral:
		if len(r.Rune) == 0 {
			return nil
		}
		var b strings.Builder
		b.Grow(len(r.Rune))
		for _, ch := range r.Rune {
			if ch < 0 || ch >= utf8.RuneSelf {
				return nil
			}
			b.WriteByte(byte(ch))
		}
		return []string{b.String()}
	case syntax.OpCapture, syntax.OpPlus:
		if len(r.Sub) == 1 {
			return collectRequiredASCIILiterals(r.Sub[0])
		}
	case syntax.OpRepeat:
		if r.Min >= 1 && len(r.Sub) == 1 {
			return collectRequiredASCIILiterals(r.Sub[0])
		}
	case syntax.OpConcat:
		var out []string
		for _, sub := range r.Sub {
			out = append(out, collectRequiredASCIILiterals(sub)...)
		}
		return out
	case syntax.OpAlternate:
		if len(r.Sub) == 0 {
			return nil
		}
		// Intersect required non-alpha ASCII bytes present across every branch.
		first := collectRequiredASCIILiterals(r.Sub[0])
		if len(first) == 0 {
			return nil
		}
		var common [128]bool
		anyCommon := false
		for _, lit := range first {
			for i := range len(lit) {
				b := lit[i]
				if b < utf8.RuneSelf && (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && (b < '0' || b > '9') {
					common[b] = true
					anyCommon = true
				}
			}
		}
		if !anyCommon {
			return nil
		}
		for _, branch := range r.Sub[1:] {
			var bSet [128]bool
			for _, lit := range collectRequiredASCIILiterals(branch) {
				for i := range len(lit) {
					if lit[i] < utf8.RuneSelf {
						bSet[lit[i]] = true
					}
				}
			}
			anyCommon = false
			for b := range 128 {
				common[b] = common[b] && bSet[b]
				if common[b] {
					anyCommon = true
				}
			}
			if !anyCommon {
				return nil
			}
		}
		var out []string
		for b := range 128 {
			if common[b] {
				out = append(out, string(byte(b)))
			}
		}
		return out
	}
	return nil
}

func asciiLowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func containsFoldedPair(s string, pair [2]byte) bool {
	p0, p1 := pair[0], pair[1]
	for i := 0; i+1 < len(s); i++ {
		if asciiLowerByte(s[i]) == p0 && asciiLowerByte(s[i+1]) == p1 {
			return true
		}
	}
	return false
}

func (info *dlpDeltaPattern) admitsSlice(sub string) bool {
	if info.reqByte != 0 && strings.IndexByte(sub, info.reqByte) < 0 {
		return false
	}
	if info.reqPair[0] != 0 && !containsFoldedPair(sub, info.reqPair) {
		return false
	}
	return true
}

func provePatternCleanOnRanges(p *compiledPattern, info *dlpDeltaPattern, text string, ranges []regexpWindowRange, joinedView bool) bool {
	if p.wifOverlapRetry || p.xprvOverlapRetry {
		if p.validate == nil || p.validateJoined != nil || p.credentialURLWhitespaceGrammar || p.genericCard || (joinedView && (p.validateAt != nil || p.skipSpan != nil)) {
			return false
		}
		finder := firstWIFCandidate
		if p.xprvOverlapRetry {
			finder = firstXprvCandidate
		}
		for _, w := range ranges {
			sub := text[w.start:w.end]
			if !info.admitsSlice(sub) || !p.admitsView(sub) {
				continue
			}
			if _, _, found := finder(sub, func(start, end int) bool {
				return p.accepts(sub, start, end)
			}); found {
				return false
			}
		}
		return true
	}
	for _, w := range ranges {
		sub := text[w.start:w.end]
		if !info.admitsSlice(sub) || !p.admitsView(sub) {
			continue
		}
		locs := p.re.FindAllStringIndex(sub, -1)
		if len(locs) == 0 {
			continue
		}
		if p.validate == nil || p.validateJoined != nil || p.credentialURLWhitespaceGrammar || p.genericCard || (joinedView && (p.validateAt != nil || p.skipSpan != nil)) {
			return false
		}
		for _, loc := range locs {
			if (w.start > 0 && loc[0] < dlpDeltaEdgeMargin) ||
				(w.end < len(text) && loc[1] > len(sub)-dlpDeltaEdgeMargin) {
				return false
			}
			if p.accepts(sub, loc[0], loc[1]) {
				return false
			}
		}
	}
	return true
}

func proveBodyCleanOnRanges(p *compiledPattern, info *dlpDeltaPattern, text string, ranges []regexpWindowRange) bool {
	for _, w := range ranges {
		sub := text[w.start:w.end]
		if !info.admitsSlice(sub) || !p.admitsView(sub) {
			continue
		}
		locs := p.withoutLeftBoundary.FindAllStringIndex(sub, -1)
		if len(locs) == 0 {
			continue
		}
		if p.validate == nil || p.genericCard {
			return false
		}
		for _, loc := range locs {
			if (w.start > 0 && loc[0] < dlpDeltaEdgeMargin) ||
				(w.end < len(text) && loc[1] > len(sub)-dlpDeltaEdgeMargin) {
				return false
			}
			if p.accepts(sub, loc[0], loc[1]) {
				return false
			}
		}
	}
	return true
}

func proveCardSliceClean(cardText string, drop, kept int) bool {
	checkSlice := func(sub string) bool {
		if !hasMinimumASCIIDigits(sub, carddlp.MinDigits) {
			return true
		}
		found := false
		carddlp.VisitCorroborated(sub, func(carddlp.Candidate) bool {
			found = true
			return true
		})
		return !found
	}
	if drop > 0 {
		leftEnd := min(len(cardText), dlpDeltaCardRadius)
		if !checkSlice(cardText[:leftEnd]) {
			return false
		}
	}
	if kept < len(cardText) {
		rightStart := max(0, kept-dlpDeltaCardRadius)
		if !checkSlice(cardText[rightStart:]) {
			return false
		}
	}
	return true
}

func isASCIIAlphaByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func proveTextEncodingViewsEmpty(text string, drop, kept int) bool {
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
		if len(textEncodingViews(text[start:])) > 0 {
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
		if end > 0 && len(textEncodingViews(text[:end])) > 0 {
			return false
		}
	}
	return true
}

func collectActiveSegs(src string, minLen int, decodes *decodingMemo) ([]dlpDeltaActiveSeg, bool) {
	if strings.IndexByte(src, '/') >= 0 {
		return nil, false
	}
	var out []dlpDeltaActiveSeg
	totalBytes := 0
	idxBySeg := make(map[string]int)
	seenClean := make(map[string]struct{})
	overflow := false
	walkTextDLPSegments(src, func(seg string, start int) bool {
		if len(seg) < minLen || seg == src {
			return true
		}
		if idx, ok := idxBySeg[seg]; ok {
			out[idx].lastStart = start
			return true
		}
		if _, ok := seenClean[seg]; ok {
			return true
		}
		var baseRun decodedRun
		views := decodes.decodeRun(seg, true, 0, 0, &baseRun)
		if len(views) > 0 || baseRun.knownOnlyBranch {
			if len(seg) > maxDLPDeltaActiveSegBytes || len(out) >= maxDLPDeltaActiveSegs || totalBytes+len(seg) > maxDLPDeltaActiveTotalBytes {
				overflow = true
				return false
			}
			cloned := strings.Clone(seg)
			idxBySeg[cloned] = len(out)
			var savedViews []decodedResult
			comp := baseRun.complete && !baseRun.knownOnlyBranch && !decodes.inspectionIncomplete() && len(views) <= 16
			if comp && len(views) > 0 {
				savedViews = append([]decodedResult(nil), views...)
			}
			out = append(out, dlpDeltaActiveSeg{text: cloned, lastStart: start, views: savedViews, complete: comp})
			totalBytes += len(cloned)
			return true
		}
		seenClean[seg] = struct{}{}
		return true
	})
	if overflow {
		return nil, false
	}
	return out, true
}

func dlpDeltaViewPromotesSubstring(seg string, views []decodedResult, outerA, outerB string) bool {
	for _, v := range views {
		if v.text == seg || len(v.text) < dlpMinSegmentLen {
			continue
		}
		if (outerA != "" && strings.Contains(outerA, v.text)) || (outerB != "" && strings.Contains(outerB, v.text)) {
			return true
		}
	}
	return false
}

// replayAndVerifySegments replays surviving interior active segments into
// decodes (preserving exact reassemblyObserve, view-kind ancestry, and
// incomplete state) and verifies all boundary segments touching offset 0
// (if drop > 0) or [kept, len(text)).
// If a brand-new active segment appears at a boundary, or if a decoded view
// could match a skipped textual segment under kind-sensitive reassembly, it
// returns ok=false so the canonical full scan inspects it and updates the
// parent cleanly.
func replayAndVerifySegments(
	sc *Scanner,
	text string,
	drop, kept, minSegLen int,
	parentActive []dlpDeltaActiveSeg,
	decodes *decodingMemo,
	replayDecode bool,
	syncGrowingArena bool,
	outerA, outerB string,
	verifyNewSeg func(seg string, views []decodedResult, baseRun *decodedRun) bool,
) ([]dlpDeltaActiveSeg, bool) {
	// Step 1: carry forward surviving interior active segments (O(len(parentActive))).
	kindSensitive := decodes != nil && !decodes.reassemblyKindInsensitive
	canSkipEmpty := replayDecode && decodes != nil && decodes.reassemblyPlan != nil &&
		!decodes.keywordMode && !decodes.inspectionIncomplete() && !decodes.reassemblyIncomplete
	pendingSlack := 0
	if canSkipEmpty {
		pendingSlack = maxDecodeCandidates - 64 - len(decodes.reassemblyPending)
	}
	checkSegEmpty := func(a *dlpDeltaActiveSeg) bool {
		if !canSkipEmpty || !a.complete || pendingSlack < 1+len(a.views) {
			return false
		}
		plan := decodes.reassemblyPlan
		pats := decodes.reassemblyPatterns
		if a.emptyPlan == plan && a.emptyPatterns == pats {
			if kindSensitive {
				decodes.reassemblySetKind(a.text, assembledTextView)
			}
			pendingSlack -= 1 + len(a.views)
			return true
		}
		if !plan.emptyTerminal(assembledEmptyKey{plan, a.text, pats, false}, false) {
			return false
		}
		allTextualEmpty := true
		for _, v := range a.views {
			if plan.emptyTerminal(assembledEmptyKey{plan, v.text, pats, false}, false) {
				continue
			}
			if !kindSensitive || v.text == a.text || strings.ContainsAny(a.text, "%+&\\") {
				return false
			}
			if kind, known := decodes.viewKind(v.text); known && kind.textual() {
				return false
			}
			if !plan.emptyTerminal(assembledEmptyKey{plan, v.text, pats, true}, false) {
				return false
			}
			allTextualEmpty = false
		}
		if allTextualEmpty {
			a.emptyPlan = plan
			a.emptyPatterns = pats
		}
		if kindSensitive {
			decodes.reassemblySetKind(a.text, assembledTextView)
		}
		pendingSlack -= 1 + len(a.views)
		return true
	}
	var next []dlpDeltaActiveSeg
	totalBytes := 0
	if len(parentActive) > 0 {
		next = make([]dlpDeltaActiveSeg, 0, len(parentActive))
		for _, a := range parentActive {
			shifted := a.lastStart - drop
			survived := false
			if shifted >= 0 && shifted+len(a.text) <= kept {
				// Guaranteed still present in child[0:kept].
				a.lastStart = shifted
				survived = true
			} else if strings.Contains(text[:kept], a.text) {
				// Still present at an earlier offset; keep conservatively.
				a.lastStart = strings.LastIndex(text[:kept], a.text)
				survived = true
			}
			if !survived {
				continue
			}
			skip := checkSegEmpty(&a)
			if skip && kindSensitive && dlpDeltaViewPromotesSubstring(a.text, a.views, outerA, outerB) {
				return nil, false
			}
			next = append(next, a)
			totalBytes += len(a.text)
			if replayDecode && !skip {
				if kindSensitive {
					decodes.reassemblySetKind(a.text, assembledTextView)
				}
				views := decodes.decode(a.text, true)
				if kindSensitive && dlpDeltaViewPromotesSubstring(a.text, views, outerA, outerB) {
					return nil, false
				}
			}
		}
	}

	// Helper to find seg in parentActive (proven clean in parent!).
	findKnownActive := func(seg string) int {
		for i, a := range parentActive {
			if a.text == seg {
				return i
			}
		}
		return -1
	}
	updateNext := func(seg string, start int, views []decodedResult, comp bool) bool {
		for i := range next {
			if next[i].text == seg {
				if start > next[i].lastStart {
					next[i].lastStart = start
				}
				return true
			}
		}
		cloned := strings.Clone(seg)
		var savedViews []decodedResult
		comp = comp && len(views) <= 16
		if comp && len(views) > 0 {
			savedViews = append([]decodedResult(nil), views...)
		}
		next = append(next, dlpDeltaActiveSeg{text: cloned, lastStart: start, views: savedViews, complete: comp})
		totalBytes += len(cloned)
		if replayDecode {
			if kindSensitive {
				decodes.reassemblySetKind(seg, assembledTextView)
			}
			liveViews := decodes.decode(seg, true)
			if kindSensitive && dlpDeltaViewPromotesSubstring(seg, liveViews, outerA, outerB) {
				return false
			}
		}
		return true
	}

	checkBoundaryRange := func(sliceStart, sliceEnd int) bool {
		ok := true
		walkTextDLPSegments(text[sliceStart:sliceEnd], func(seg string, relStart int) bool {
			if len(seg) < minSegLen || seg == text {
				return true
			}
			absStart := sliceStart + relStart
			if idx := findKnownActive(seg); idx >= 0 {
				a := parentActive[idx]
				if !updateNext(seg, absStart, a.views, a.complete) {
					ok = false
					return false
				}
				return true
			}
			if kindSensitive && replayDecode {
				decodes.reassemblySetKind(seg, assembledTextView)
			}
			if syncGrowingArena && replayDecode && decodes != nil && decodes.arenaAllowed && decodes.shared != nil && len(seg) >= 256 {
				decodes.shared.syncMatchingArenaHeld(sc, "__compacted_seg__", 2, seg)
			}
			var baseRun decodedRun
			views := decodes.decodeRun(seg, true, 0, 0, &baseRun)
			if len(views) > 0 || baseRun.knownOnlyBranch {
				if kindSensitive && dlpDeltaViewPromotesSubstring(seg, views, outerA, outerB) {
					ok = false
					return false
				}
				if verifyNewSeg == nil || len(seg) > maxDLPDeltaActiveSegBytes || len(next) >= maxDLPDeltaActiveSegs || totalBytes+len(seg) > maxDLPDeltaActiveTotalBytes || !verifyNewSeg(seg, views, &baseRun) {
					ok = false
					return false
				}
				comp := baseRun.complete && !baseRun.knownOnlyBranch && !decodes.inspectionIncomplete() && len(views) <= 16
				if !updateNext(seg, absStart, views, comp) {
					ok = false
					return false
				}
				return true
			}
			return true
		})
		return ok
	}

	if kept < len(text) {
		start := kept
		for start > 0 && !encodingDelimiters[text[start-1]] {
			start--
		}
		if !checkBoundaryRange(start, len(text)) {
			return nil, false
		}
	}
	if drop > 0 {
		end := 0
		for end < len(text) && !encodingDelimiters[text[end]] {
			end++
		}
		if end >= minSegLen {
			if !checkBoundaryRange(0, end) {
				return nil, false
			}
		}
	}
	return next, true
}

func (b *dlpDeltaSecretBucket) phase0Start(cleaned string, kept int) int {
	if b.maxDirectSpan == 0 {
		return kept
	}
	start := max(0, kept-b.maxDirectSpan)
	if b.maxBase64Symbols > 0 {
		need := b.maxBase64Symbols
		i := kept
		for i > 0 && need > 0 {
			i--
			if !isEncodedTokenSeparator(cleaned[i], encodedTokenBase64Std) || !isEncodedTokenSeparator(cleaned[i], encodedTokenBase64URL) {
				need--
			}
		}
		start = min(start, i)
	}
	if b.maxBase32Symbols > 0 {
		need := b.maxBase32Symbols
		i := kept
		for i > 0 && need > 0 {
			i--
			if !isEncodedTokenSeparator(cleaned[i], encodedTokenBase32) {
				need--
			}
		}
		start = min(start, i)
	}
	if b.maxHexSymbols > 0 {
		need := b.maxHexSymbols
		i := kept
		for i > 0 && need > 0 {
			i--
			c := cleaned[i]
			if isHexByte(c) {
				if c == '0' && i+1 < len(cleaned) && (cleaned[i+1] == 'x' || cleaned[i+1] == 'X') {
					continue
				}
				need--
			}
		}
		start = min(start, i)
	}
	return start
}

func (s *sharedDecodes) lookupDLPDelta(sc *Scanner, cfg dlpDeltaConfig, text string) (*dlpDeltaParent, int, int, bool) {
	if s == nil || !s.streamScoped || len(text) < dlpDeltaMinBytes {
		return nil, 0, 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dlpDeltaScanner != sc {
		return nil, 0, 0, false
	}
	var best *dlpDeltaParent
	bestDrop, bestKept := 0, -1
	for i := len(s.dlpDelta) - 1; i >= 0; i-- {
		p := s.dlpDelta[i]
		if p == nil || p.cfg != cfg {
			continue
		}
		if drop, kept, ok := dlpRollingShift(p.text, text); ok && kept > bestKept {
			best, bestDrop, bestKept = p, drop, kept
			if kept == len(text) || drop == 0 {
				break
			}
		}
	}
	if best == nil {
		return nil, 0, 0, false
	}
	return best, bestDrop, bestKept, true
}

func (s *sharedDecodes) putDLPDelta(sc *Scanner, replace *dlpDeltaParent, next *dlpDeltaParent) {
	if s == nil || !s.streamScoped || next == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dlpDeltaScanner != sc {
		s.dlpDelta = s.dlpDelta[:0]
		s.dlpDeltaScanner = sc
	}
	if replace != nil && len(replace.text) <= len(next.text)+64 {
		for i, p := range s.dlpDelta {
			if p == replace {
				s.dlpDelta[i] = next
				return
			}
		}
	}
	// When a shorter suffix window (e.g. a 4 KB fixed window or prior tail)
	// matched a longer retained parent, keep the longer parent intact and
	// replace any matching same-tier parent instead so neither evicts the other.
	for i := len(s.dlpDelta) - 1; i >= 0; i-- {
		p := s.dlpDelta[i]
		if p == nil || p == replace || p.cfg != next.cfg {
			continue
		}
		if len(p.text) <= len(next.text)+64 && len(next.text) <= len(p.text)+256 {
			if _, _, ok := dlpRollingShift(p.text, next.text); ok {
				s.dlpDelta[i] = next
				return
			}
		}
	}
	if len(s.dlpDelta) >= maxDLPDeltaParents {
		copy(s.dlpDelta, s.dlpDelta[1:])
		s.dlpDelta[len(s.dlpDelta)-1] = next
		return
	}
	s.dlpDelta = append(s.dlpDelta, next)
}

func (s *Scanner) tryDLPDeltaClean(ctx context.Context, text string, opts textDLPOptions, decodes *decodingMemo) (TextDLPResult, bool) {
	if decodes == nil || decodes.shared == nil || !decodes.shared.streamScoped || s.dlpDelta == nil {
		return TextDLPResult{}, false
	}
	if opts.receiptCards || opts.fullDecode || s.hasDLPKeywords() || decodes.keywordMode || opts.protocolSuffix != "" || len(s.canaryTokens) > 0 ||
		httpUploadCompressionFrom(ctx) != nil || compressionSourceFrom(ctx) != nil {
		return TextDLPResult{}, false
	}
	if len(text) < dlpDeltaMinBytes || len(text) > dlpDeltaMaxBytes || decodes.terminalCanceled() || ctx.Err() != nil {
		return TextDLPResult{}, false
	}

	cfg := dlpDeltaConfig{
		patterns:         opts.patterns,
		mergedClasses:    opts.mergedClasses,
		scanSecretLeak:   opts.scanSecretLeak,
		skipURLUserinfo:  opts.skipURLUserinfo,
		inbound:          decodes.inbound,
		cardSource:       decodes.cardSource,
		cardText:         decodes.cardText,
		cardPolicyStrict: decodes.cardPolicyStrict,
	}
	parent, drop, kept, ok := decodes.shared.lookupDLPDelta(s, cfg, text)
	if !ok {
		return TextDLPResult{}, false
	}
	appended := text[kept:]
	if decodes.cardText {
		if !isPureASCII(appended) {
			return TextDLPResult{}, false
		}
	} else if !isASCIIStreamSafe(appended) {
		return TextDLPResult{}, false
	}
	// Reject triggers that activate extra views or slash-spanning encoded runs.
	if strings.ContainsAny(appended, "%+=/") {
		return TextDLPResult{}, false
	}
	if strings.Contains(text[max(0, kept-3):], textURLTokenSeparator) {
		return TextDLPResult{}, false
	}
	if strings.Contains(asciiLowerPreserveLen(text[max(0, kept-16):]), "data:image/") {
		return TextDLPResult{}, false
	}
	awsProbe := text[max(0, kept-len(officialAWSExampleSecret)):]
	if strings.Contains(awsProbe, officialAWSExampleKey) || strings.Contains(awsProbe, officialAWSExampleSecret) {
		return TextDLPResult{}, false
	}
	hadAmp := parent.hadAmp || strings.IndexByte(appended, '&') >= 0
	if hadAmp {
		if htmlEntityChanges(text[max(0, kept-48):]) {
			return TextDLPResult{}, false
		}
		if drop > 0 && htmlEntityChanges(text[:min(len(text), 48)]) {
			return TextDLPResult{}, false
		}
	}

	var cleaned string
	var cleanedDrop, keptCleaned int
	hasControls := false
	if decodes.cardText {
		appHasCtrl := hasCardControlsASCII(appended)
		if !parent.hasControls && !appHasCtrl {
			cleaned = text
			cleanedDrop = drop
			keptCleaned = kept
		} else {
			hasControls = true
			cleanedDrop = countNonCardControlsASCII(parent.text[:drop])
			keptCleaned = len(parent.cleaned) - cleanedDrop
			cleaned = parent.cleaned[cleanedDrop:] + stripCardControlsASCII(appended)
		}
	} else {
		appHasCtrl := hasASCIIControls(appended)
		if !parent.hasControls && !appHasCtrl {
			cleaned = text
			cleanedDrop = drop
			keptCleaned = kept
		} else {
			hasControls = true
			cleanedDrop = countNonControlsASCII(parent.text[:drop])
			keptCleaned = len(parent.cleaned) - cleanedDrop
			cleaned = parent.cleaned[cleanedDrop:] + stripASCIIControls(appended)
		}
	}

	cleanedAppended := cleaned[keptCleaned:]
	var compacted string
	var compactDrop, keptCompact int
	appCompacted := stripASCIIWhitespace(cleanedAppended)
	hasCompact := parent.hasCompact || len(appCompacted) != len(cleanedAppended)
	if !hasCompact {
		compacted = cleaned
		compactDrop = cleanedDrop
		keptCompact = keptCleaned
	} else {
		compactDrop = countNonSpaceASCII(parent.cleaned[:cleanedDrop])
		keptCompact = len(parent.compacted) - compactDrop
		if keptCompact == len(parent.compacted) && appCompacted == "" {
			compacted = parent.compacted
		} else {
			compacted = parent.compacted[compactDrop:] + appCompacted
		}
		if compacted == cleaned {
			hasCompact = false
		}
	}

	hadDot := parent.hadDot || strings.IndexByte(cleanedAppended, '.') >= 0
	var dotless string
	var dotDrop, keptDot int
	if hadDot && opts.patterns != textDLPCardPatterns {
		if !parent.hadDot {
			return TextDLPResult{}, false
		}
		dotDrop = countNonDot(parent.cleaned[:cleanedDrop])
		keptDot = len(parent.dotless) - dotDrop
		dotless = parent.dotless[dotDrop:] + removeHostnameDots(cleanedAppended)
	}

	plan := s.dlpDelta
	var nextCoreCleanBits, nextCoreCompactBits, nextCoreDotBits []uint64
	if opts.patterns != textDLPCardPatterns && s.core != nil && len(s.core.dlpPatterns) > 0 {
		var okCore bool
		nextCoreCleanBits, okCore = plan.core.proveClean(cleaned, parent.cleaned, cleanedDrop, keptCleaned, parent.coreCleanBits, textDLPAllPatterns, false, false)
		if !okCore {
			return TextDLPResult{}, false
		}
		if hadDot && dotless == cleaned {
			// Both views are the same text here, so they hold the same prefixes.
			nextCoreDotBits = nextCoreCleanBits
		}
		if hadDot && dotless != cleaned {
			nextCoreDotBits, okCore = plan.core.proveClean(dotless, parent.dotless, dotDrop, keptDot, parent.coreDotBits, textDLPAllPatterns, false, false)
			if !okCore {
				return TextDLPResult{}, false
			}
		}
		if compacted != cleaned {
			if !parent.hasCompact {
				return TextDLPResult{}, false
			}
			nextCoreCompactBits, okCore = plan.core.proveClean(compacted, parent.compacted, compactDrop, keptCompact, parent.coreCompactBits, textDLPAllPatterns, true, false)
			if !okCore {
				return TextDLPResult{}, false
			}
		}
	}

	var nextDLPCleanBits, nextDLPCompactBits, nextDLPDotBits []uint64
	if len(s.dlpPatterns) > 0 {
		var okDLP bool
		nextDLPCleanBits, okDLP = plan.configured.proveClean(cleaned, parent.cleaned, cleanedDrop, keptCleaned, parent.dlpCleanBits, opts.patterns, false, true)
		if !okDLP {
			return TextDLPResult{}, false
		}
		if opts.patterns.includes(true) && s.hasGenericCardPatterns() {
			cardTarget := cleaned
			cDrop, cKept := cleanedDrop, keptCleaned
			if decodes.cardSource {
				cardTarget = text
				cDrop, cKept = drop, kept
			}
			if !proveCardSliceClean(cardTarget, cDrop, cKept) {
				return TextDLPResult{}, false
			}
		}
		if opts.patterns != textDLPCardPatterns && hadDot && dotless == cleaned {
			nextDLPDotBits = nextDLPCleanBits
		}
		if opts.patterns != textDLPCardPatterns && hadDot && dotless != cleaned {
			nextDLPDotBits, okDLP = plan.configured.proveClean(dotless, parent.dotless, dotDrop, keptDot, parent.dlpDotBits, textDLPNonCardPatterns, false, true)
			if !okDLP {
				return TextDLPResult{}, false
			}
		}
		if opts.patterns != textDLPCardPatterns && compacted != cleaned {
			if !parent.hasCompact {
				return TextDLPResult{}, false
			}
			nextDLPCompactBits, okDLP = plan.configured.proveClean(compacted, parent.compacted, compactDrop, keptCompact, parent.dlpCompactBits, textDLPNonCardPatterns, true, true)
			if !okDLP {
				return TextDLPResult{}, false
			}
		}
	}

	decodedSeedFoundRaw := func(ds string) bool {
		if normalize.ContainsTags(ds) {
			return true
		}
		if len(seedprotect.DetectSpans(ds, s.seedMinWords, s.seedVerifyChecksum)) > 0 {
			return true
		}
		if normalize.ContainsInvisible(ds) {
			matching := normalize.ForMatching(ds)
			if spaced := normalize.ForMatchingSpaced(ds); spaced != matching {
				if len(seedprotect.DetectSpans(spaced, s.seedMinWords, s.seedVerifyChecksum)) > 0 {
					return true
				}
			}
		}
		return false
	}
	var seenSeedDS map[string]struct{}
	decodedSeedFound := func(ds string) bool {
		if ds == "" {
			return false
		}
		if seenSeedDS != nil {
			if _, ok := seenSeedDS[ds]; ok {
				return false
			}
		}
		if decodes.shared.checkBinarySeedClean(ds, s.seedMinWords, s.seedVerifyChecksum, decodedSeedFoundRaw) {
			if seenSeedDS == nil {
				seenSeedDS = make(map[string]struct{}, 8)
			}
			seenSeedDS[ds] = struct{}{}
			return false
		}
		return true
	}

	nextNonB64, nextNonHex, nextNonB32 := parent.firstNonB64-drop, parent.firstNonHex-drop, parent.firstNonB32-drop
	if s.seedEnabled && opts.patterns != textDLPCardPatterns {
		if !proveTextEncodingViewsEmpty(text, drop, kept) {
			return TextDLPResult{}, false
		}
		if nextNonB64 < 0 || nextNonHex < 0 || nextNonB32 < 0 {
			nextNonB64, nextNonHex, nextNonB32 = firstNonWholeEncodingByte(text)
			if nextNonB64 < 0 {
				trimmed := strings.TrimSpace(text)
				encs := []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding}
				if !strings.ContainsAny(trimmed, "+/-_") {
					encs = []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding}
				}
				for _, enc := range encs {
					if dec, err := enc.DecodeString(trimmed); err == nil && len(dec) > 0 {
						if decodedSeedFound(string(dec)) {
							return TextDLPResult{}, false
						}
					}
				}
			}
			if nextNonHex < 0 {
				if dec, err := hex.DecodeString(strings.TrimSpace(text)); err == nil && len(dec) > 0 {
					if decodedSeedFound(string(dec)) {
						return TextDLPResult{}, false
					}
				}
			}
			if nextNonB32 < 0 {
				for _, ds := range decodeBase32Strings(text) {
					if decodedSeedFound(ds) {
						return TextDLPResult{}, false
					}
				}
			}
		}
		if kept < len(text) {
			seedStart := max(0, kept-parent.tailBIP39Bytes-64)
			if len(seedprotect.DetectSpans(text[seedStart:], s.seedMinWords, s.seedVerifyChecksum)) > 0 {
				return TextDLPResult{}, false
			}
		}
		if drop > 0 {
			seedEnd := min(len(text), parent.headBIP39Bytes+128)
			if len(seedprotect.DetectSpans(text[:seedEnd], s.seedMinWords, s.seedVerifyChecksum)) > 0 {
				return TextDLPResult{}, false
			}
		}
	}

	needSplitHex := false
	if kept < len(text) {
		hexStart := max(0, kept-parent.tailHexRunBytes-32)
		for _, run := range adjacentHexRuns(textDLPFlatSegments(text[hexStart:])) {
			if len(run) >= 10 {
				needSplitHex = true
				break
			}
		}
	}
	if !needSplitHex && drop > 0 {
		hexEnd := leadingHexRunEnd(text)
		if hexEnd >= 10 {
			for _, run := range adjacentHexRuns(textDLPFlatSegments(text[:hexEnd])) {
				if len(run) >= 10 {
					needSplitHex = true
					break
				}
			}
		}
	}
	if needSplitHex {
		if m := s.decodeSplitHexRunsWithDecodes(text, decodes, opts.patterns, nil); len(m) > 0 {
			return TextDLPResult{}, false
		}
	}

	hasKnownSecrets := opts.scanSecretLeak && (len(s.envSecrets) > 0 || len(s.fileSecrets) > 0)
	if hasKnownSecrets && keptCleaned < len(cleaned) {
		checkBucket := func(bucket *dlpDeltaSecretBucket, longOnly bool) bool {
			if bucket.maxDirectSpan == 0 {
				return true
			}
			p0Start := bucket.phase0Start(cleaned, keptCleaned)
			sub := cleaned[p0Start:]
			texts := []spanTextView{{text: sub, viewLabel: ViewDLPNormalized}}
			lowerTexts := []spanTextView{{text: asciiLowerPreserveLen(sub), viewLabel: lowerViewLabel(ViewDLPNormalized)}}
			hits := newKnownValueWindowHits(texts)
			for _, list := range [][]string{s.envSecrets, s.fileSecrets} {
				for _, secret := range list {
					if (len(secret) > 64) != longOnly {
						continue
					}
					if _, _, _, _, matched := matchSecretEncodingSpanWithHits(secret, s.knownSecretWindows[secret], s.knownSecretEncodings[secret], texts, lowerTexts, hits); matched {
						return false
					}
				}
			}
			return true
		}
		if !checkBucket(&plan.shortBucket, false) || !checkBucket(&plan.longBucket, true) {
			return TextDLPResult{}, false
		}
	}

	// Canonical idempotent memo side effects.
	decodes.reassemblySetKind(text, assembledInputView)
	decodes.reassemblyObserve(text)
	decodes.observeNormalization(text, cleaned)
	if cleaned != text {
		decodes.asciiStripSource = text
		decodes.asciiStripText = cleaned
	}
	if compacted != cleaned {
		compacted = decodes.rememberGraphTransform(cleaned, compacted, assembledPayloadWhitespace)
		decodes.reassemblyDerive(cleaned, compacted)
		if decodes.replayPayload(cleaned) == nil && decodes.replayPayload(compacted) == nil {
			decodes.compactSource = cleaned
			decodes.compactText = compacted
			decodes.compactOffsets = nil
			decodes.compactReady = true
			decodes.compactOffsetsReady = false
		}
	}

	var cleanedRun decodedRun
	if opts.patterns != textDLPCardPatterns && s.core != nil && len(s.core.dlpPatterns) > 0 {
		coreDecoded, run := s.decodeAndMatchCoreRun(cleaned, decodes)
		cleanedRun = run
		if len(coreDecoded) > 0 {
			return TextDLPResult{}, false
		}
	}
	if len(s.dlpPatterns) > 0 || opts.patterns == textDLPCardPatterns {
		if m := s.decodeAndMatchWithDecodes(cleaned, decodes, opts.patterns, cleanedRun); len(m) > 0 {
			return TextDLPResult{}, false
		}
	}
	if !decodes.reassemblyKindInsensitive {
		outerB := ""
		if compacted != cleaned {
			outerB = compacted
		}
		if dlpDeltaViewPromotesSubstring(cleaned, cleanedRun.views, cleaned, outerB) {
			return TextDLPResult{}, false
		}
	}

	savedKnownFindings := len(decodes.knownPrefixFindings)
	knownMinimum := min(minKnownSecretSubstringLen, s.minEnvSecretLen)
	verifySegInline := func(checkCore, checkDLP, checkSeed, checkKnown bool) func(string, []decodedResult, *decodedRun) bool {
		return func(seg string, views []decodedResult, baseRun *decodedRun) bool {
			if checkCore && opts.patterns != textDLPCardPatterns && s.core != nil && len(s.core.dlpPatterns) > 0 {
				for _, d := range views {
					if len(decodes.matchDecodedCore(s, d.text, d.encoding)) > 0 {
						return false
					}
				}
			}
			if checkDLP && (len(s.dlpPatterns) > 0 || opts.patterns == textDLPCardPatterns) {
				for _, d := range views {
					if len(decodes.matchDecodedFor(s, d.text, d.encoding, opts.patterns)) > 0 {
						return false
					}
				}
			}
			if checkSeed && s.seedEnabled && opts.patterns != textDLPCardPatterns && len(seg) >= 20 {
				seedClean := decodes.seedCleanStore()
				if seedClean == nil || normalize.ContainsTags(seg) || !seedClean.hasSeedCleanSeg(seg, s.seedMinWords, s.seedVerifyChecksum) {
					hadTags := normalize.ContainsTags(seg)
					for _, d := range decodeEncodings(seg) {
						if !hadTags && normalize.ContainsTags(d.text) {
							hadTags = true
						}
						if decodedSeedFound(d.text) {
							return false
						}
					}
					if seedClean != nil && !hadTags {
						seedClean.addSeedCleanSeg(seg, s.seedMinWords, s.seedVerifyChecksum)
					}
				}
			}
			if checkKnown && hasKnownSecrets && len(seg) >= knownMinimum {
				var segViews []spanTextView
				var seen map[string]bool
				if len(views) > 0 {
					seen = make(map[string]bool, len(views))
					for _, d := range views {
						if _, exists := seen[d.text]; !exists {
							seen[d.text] = false
						}
						segViews = append(segViews, spanTextView{text: d.text, viewLabel: dlpViewLabel(d.encoding)})
					}
				}
				if baseRun.key.knownMinimum == 0 || int(baseRun.key.knownMinimum) > knownMinimum ||
					decodes.inspectionIncomplete() || baseRun.knownOnlyBranch {
					var knownRun decodedRun
					for _, d := range decodes.decodeKnownSecretRunAfterBase(seg, knownMinimum, views, &knownRun, baseRun) {
						if seen == nil {
							seen = make(map[string]bool)
						}
						covered, exists := seen[d.text]
						if knownRun.resumed && knownRun.complete && !covered {
							s.noteKnownPrefixPattern(decodes, d)
							covered = true
						}
						seen[d.text] = covered
						if !exists {
							segViews = append(segViews, spanTextView{text: d.text, viewLabel: dlpViewLabel(d.encoding)})
						}
					}
				}
				if len(decodes.knownPrefixFindings) > savedKnownFindings {
					return false
				}
				if len(segViews) > 0 {
					hits := newKnownValueWindowHits(segViews)
					for _, secret := range s.envSecrets {
						if _, _, _, _, matched := matchDecodedKnownSecret(secret, s.knownSecretWindows[secret], segViews, hits); matched {
							return false
						}
					}
					for _, secret := range s.fileSecrets {
						if _, _, _, _, matched := matchDecodedKnownSecret(secret, s.knownSecretWindows[secret], segViews, hits); matched {
							return false
						}
					}
				}
			}
			return !decodes.inspectionIncomplete() && !decodes.reassemblyIncomplete
		}
	}

	outerCompacted := ""
	if compacted != cleaned {
		outerCompacted = compacted
	}
	nextCleanedSegs, okSeg := replayAndVerifySegments(s, cleaned, cleanedDrop, keptCleaned, dlpMinSegmentLen, parent.activeCleanedSegs, decodes, true, false, cleaned, outerCompacted, verifySegInline(true, true, text == cleaned, true))
	if !okSeg {
		decodes.knownPrefixFindings = decodes.knownPrefixFindings[:savedKnownFindings]
		return TextDLPResult{}, false
	}
	// If cleaned had no delimiters (so seg == cleaned was skipped above), check
	// seedprotect on decoded views of cleaned when seed detection is enabled.
	if s.seedEnabled && opts.patterns != textDLPCardPatterns && text == cleaned && len(cleanedRun.views) > 0 && !strings.ContainsAny(cleaned, "/?&= \n\r\t\"'`{}[]()<>:,;") {
		for _, d := range cleanedRun.views {
			if decodedSeedFound(d.text) {
				decodes.knownPrefixFindings = decodes.knownPrefixFindings[:savedKnownFindings]
				return TextDLPResult{}, false
			}
		}
	}
	var nextCompactedSegs []dlpDeltaActiveSeg
	if compacted != cleaned {
		nextCompactedSegs, okSeg = replayAndVerifySegments(s, compacted, compactDrop, keptCompact, dlpMinSegmentLen, parent.activeCompactedSegs, decodes, true, true, cleaned, outerCompacted, verifySegInline(false, true, false, false))
		if !okSeg {
			decodes.knownPrefixFindings = decodes.knownPrefixFindings[:savedKnownFindings]
			return TextDLPResult{}, false
		}
	}
	var nextRawSeedSegs []dlpDeltaActiveSeg
	if s.seedEnabled && opts.patterns != textDLPCardPatterns && text != cleaned {
		nextRawSeedSegs, okSeg = replayAndVerifySegments(s, text, drop, kept, 20, parent.activeRawSeedSegs, decodes, false, false, cleaned, outerCompacted, verifySegInline(false, false, true, false))
		if !okSeg {
			decodes.knownPrefixFindings = decodes.knownPrefixFindings[:savedKnownFindings]
			return TextDLPResult{}, false
		}
	}

	if hasKnownSecrets && !decodes.stopRequested() {
		savedKnownFindings := len(decodes.knownPrefixFindings)
		minimum := min(minKnownSecretSubstringLen, s.minEnvSecretLen)
		var baseRun decodedRun
		base := decodes.decodeRun(cleaned, true, 0, 0, &baseRun)
		var phase1Views []spanTextView
		var seen map[string]bool
		if len(base) > 0 {
			seen = make(map[string]bool, len(base))
			for _, d := range base {
				if _, exists := seen[d.text]; !exists {
					seen[d.text] = false
				}
				phase1Views = append(phase1Views, spanTextView{text: d.text, viewLabel: dlpViewLabel(d.encoding)})
			}
		}
		if baseRun.key.knownMinimum == 0 || int(baseRun.key.knownMinimum) > minimum ||
			decodes.inspectionIncomplete() || baseRun.knownOnlyBranch {
			var knownRun decodedRun
			for _, d := range decodes.decodeKnownSecretRunAfterBase(cleaned, minimum, base, &knownRun, &baseRun) {
				if seen == nil {
					seen = make(map[string]bool)
				}
				covered, exists := seen[d.text]
				if knownRun.resumed && knownRun.complete && !covered {
					s.noteKnownPrefixPattern(decodes, d)
					covered = true
				}
				seen[d.text] = covered
				if !exists {
					phase1Views = append(phase1Views, spanTextView{text: d.text, viewLabel: dlpViewLabel(d.encoding)})
				}
			}
		}
		if len(decodes.knownPrefixFindings) > savedKnownFindings {
			decodes.knownPrefixFindings = decodes.knownPrefixFindings[:savedKnownFindings]
			return TextDLPResult{}, false
		}
		if len(phase1Views) > 0 {
			hits := newKnownValueWindowHits(phase1Views)
			for _, secret := range s.envSecrets {
				if _, _, _, _, matched := matchDecodedKnownSecret(secret, s.knownSecretWindows[secret], phase1Views, hits); matched {
					return TextDLPResult{}, false
				}
			}
			for _, secret := range s.fileSecrets {
				if _, _, _, _, matched := matchDecodedKnownSecret(secret, s.knownSecretWindows[secret], phase1Views, hits); matched {
					return TextDLPResult{}, false
				}
			}
		}
	}

	if decodes.inspectionIncomplete() || decodes.reassemblyIncomplete || decodes.terminalCanceled() || ctx.Err() != nil {
		return TextDLPResult{}, false
	}

	nextParent := &dlpDeltaParent{
		cfg:                 cfg,
		text:                text,
		cleaned:             cleaned,
		compacted:           compacted,
		dotless:             dotless,
		hasControls:         hasControls,
		hasCompact:          hasCompact,
		hadDot:              hadDot,
		hadAmp:              hadAmp,
		firstNonB64:         nextNonB64,
		firstNonHex:         nextNonHex,
		firstNonB32:         nextNonB32,
		tailBIP39Bytes:      trailingBIP39Bytes(text, s.seedMinWords),
		headBIP39Bytes:      leadingBIP39Bytes(text, s.seedMinWords),
		tailHexRunBytes:     trailingHexRunBytes(text),
		activeCleanedSegs:   nextCleanedSegs,
		activeCompactedSegs: nextCompactedSegs,
		activeRawSeedSegs:   nextRawSeedSegs,
		coreCleanBits:       nextCoreCleanBits,
		coreCompactBits:     nextCoreCompactBits,
		coreDotBits:         nextCoreDotBits,
		dlpCleanBits:        nextDLPCleanBits,
		dlpCompactBits:      nextDLPCompactBits,
		dlpDotBits:          nextDLPDotBits,
	}
	decodes.shared.putDLPDelta(s, parent, nextParent)
	return TextDLPResult{Clean: true}, true
}

func (s *Scanner) recordDLPDeltaParent(
	ctx context.Context,
	text, imageSource, beforeRedaction, cleaned, htmlDecoded string,
	opts textDLPOptions,
	decodes *decodingMemo,
) {
	if decodes == nil || decodes.shared == nil || !decodes.shared.streamScoped || s.dlpDelta == nil {
		return
	}
	if opts.receiptCards || opts.fullDecode || s.hasDLPKeywords() || decodes.keywordMode || opts.protocolSuffix != "" || len(s.canaryTokens) > 0 ||
		httpUploadCompressionFrom(ctx) != nil || compressionSourceFrom(ctx) != nil {
		return
	}
	if len(text) < dlpDeltaMinBytes || len(text) > dlpDeltaMaxBytes {
		return
	}
	if decodes.inspectionIncomplete() || decodes.reassemblyIncomplete || decodes.terminalCanceled() || ctx.Err() != nil {
		return
	}
	if text != imageSource || text != beforeRedaction || htmlDecoded != cleaned {
		return
	}
	if decodes.cardText {
		if !isPureASCII(text) {
			return
		}
	} else if !isASCIIStreamSafe(text) {
		return
	}
	if strings.Contains(text, officialAWSExampleKey) || strings.Contains(text, officialAWSExampleSecret) {
		return
	}
	if strings.Contains(asciiLowerPreserveLen(text), "data:image/") {
		return
	}
	if strings.ContainsAny(text, "%+=/") || strings.Contains(text, textURLTokenSeparator) {
		return
	}
	if opts.patterns != textDLPCardPatterns {
		if len(textEncodingViews(text)) > 0 {
			return
		}
	}
	// Pure-encoding text (e.g. pure digits in numberTail) retains -1 markers so
	// delta checks still verify whole-string decodes.
	nonB64, nonHex, nonB32 := firstNonWholeEncodingByte(text)
	compacted := stripASCIIWhitespace(cleaned)
	hasCompact := compacted != cleaned
	hadDot := strings.IndexByte(cleaned, '.') >= 0
	var dotless string
	if hadDot && opts.patterns != textDLPCardPatterns {
		dotless = removeHostnameDots(cleaned)
	}

	activeCleaned, ok := collectActiveSegs(cleaned, dlpMinSegmentLen, decodes)
	if !ok {
		return
	}
	var activeCompacted []dlpDeltaActiveSeg
	if hasCompact {
		activeCompacted, ok = collectActiveSegs(compacted, dlpMinSegmentLen, decodes)
		if !ok {
			return
		}
	}
	var activeRawSeed []dlpDeltaActiveSeg
	if s.seedEnabled && opts.patterns != textDLPCardPatterns && text != cleaned {
		activeRawSeed, ok = collectActiveSegs(text, 20, decodes)
		if !ok {
			return
		}
	}

	plan := s.dlpDelta
	p := &dlpDeltaParent{
		cfg: dlpDeltaConfig{
			patterns:         opts.patterns,
			mergedClasses:    opts.mergedClasses,
			scanSecretLeak:   opts.scanSecretLeak,
			skipURLUserinfo:  opts.skipURLUserinfo,
			inbound:          decodes.inbound,
			cardSource:       decodes.cardSource,
			cardText:         decodes.cardText,
			cardPolicyStrict: decodes.cardPolicyStrict,
		},
		text:                text,
		cleaned:             cleaned,
		compacted:           compacted,
		dotless:             dotless,
		hasControls:         cleaned != text,
		hasCompact:          hasCompact,
		hadDot:              hadDot,
		hadAmp:              strings.IndexByte(text, '&') >= 0,
		firstNonB64:         nonB64,
		firstNonHex:         nonHex,
		firstNonB32:         nonB32,
		tailBIP39Bytes:      trailingBIP39Bytes(text, s.seedMinWords),
		headBIP39Bytes:      leadingBIP39Bytes(text, s.seedMinWords),
		tailHexRunBytes:     trailingHexRunBytes(text),
		activeCleanedSegs:   activeCleaned,
		activeCompactedSegs: activeCompacted,
		activeRawSeedSegs:   activeRawSeed,
	}
	if opts.patterns != textDLPCardPatterns && s.core != nil && len(s.core.dlpPatterns) > 0 {
		p.coreCleanBits = computePrefixBits(&plan.core, cleaned)
		if hasCompact {
			p.coreCompactBits = computePrefixBits(&plan.core, compacted)
		}
		if hadDot && dotless != cleaned {
			p.coreDotBits = computePrefixBits(&plan.core, dotless)
		}
	}
	if len(s.dlpPatterns) > 0 {
		p.dlpCleanBits = computePrefixBits(&plan.configured, cleaned)
		if opts.patterns != textDLPCardPatterns && hasCompact {
			p.dlpCompactBits = computePrefixBits(&plan.configured, compacted)
		}
		if opts.patterns != textDLPCardPatterns && hadDot && dotless != cleaned {
			p.dlpDotBits = computePrefixBits(&plan.configured, dotless)
		}
	}
	decodes.shared.putDLPDelta(s, nil, p)
}

const maxBinaryDeltaParents = 96

func computePrefixBitsLowered(g *dlpDeltaGroup, text string, lowered *dlpLoweredBytes) []uint64 {
	if g == nil || len(g.prefixes) == 0 {
		return nil
	}
	bits := make([]uint64, g.prefixBitWords)
	var localLowered dlpLoweredBytes
	if lowered == nil {
		localLowered.add(text)
		lowered = &localLowered
	}
	lowerText := asciiLowerPreserveLen(text)
	for i, pfx := range g.prefixes {
		if lowered.hasPairs(pfx.pairs) && strings.Contains(lowerText, pfx.text) {
			bits[i/64] |= 1 << (uint(i) % 64)
		}
	}
	return bits
}

const binaryDeltaMinBytes = 128

// binaryMatchState retains the unified normalized clean-scan state of one
// large (>= 256 B) decoded binary view across core, configured, and cardOnly
// passes so core and configured share one ForDLP stitch and one entry.
type binaryMatchState struct {
	raw        string
	norm       string
	cardNorm   string
	hadEquals  bool
	hadScheme  bool
	coreClean  bool
	coreBits   []uint64
	dlpClean   bool
	dlpBits    []uint64
	cardClean  bool // carddlp.VisitCorroborated clean on norm
	cardSrcCln bool // carddlp.VisitCorroborated clean on cardNorm

	// Retained edit geometry against previous state so when configured runs
	// immediately after core on the exact same view (same lane & range), it
	// reuses curNorm without recomputing cuts or ForDLP.
	prevNorm       string
	prevDropNorm   int
	prevLeftEnd    int
	prevRightStart int
	prevDlpBits    []uint64
	prevHadDlp     bool
	prevCardClean  bool
	prevCardSrcCln bool
	prevCardNorm   string
	prevDropCard   int
	prevCardLeft   int
	prevCardRight  int
}

func dlpRollingShiftMin(parent, child string, minBytes int) (drop, kept int, ok bool) {
	return dlpRollingShiftBounded(parent, child, 128, minBytes, 128)
}

// findBinaryASCIICuts finds exact byte cut positions (cutL in parent, cutR in
// child) right before an ASCII byte (< 0x80) in BOTH parent and child so
// normalize.ForDLP and normalize.ForCardText are strictly compositional:
// an ASCII byte can neither continue a preceding UTF-8 sequence nor act as a
// combining mark on the preceding rune, so ForDLP(A+B+C) == ForDLP(A)+ForDLP(B)+ForDLP(C).
func findBinaryASCIICuts(parent, child string, drop, kept int) (cutL, cutR int, ok bool) {
	if drop == 0 {
		cutL = 0
	} else {
		limitL := min(len(parent)-1, drop+128)
		found := false
		for p := drop + 1; p <= limitL; p++ {
			if parent[p] < utf8.RuneSelf {
				cutL = p
				found = true
				break
			}
		}
		if !found {
			return 0, 0, false
		}
	}
	if kept == len(child) && drop+kept == len(parent) {
		cutR = kept
	} else {
		minR := max(cutL-drop+32, kept-128)
		found := false
		for c := min(kept, len(child)-1); c >= minR; c-- {
			if c > 0 && c < len(child) && child[c] < utf8.RuneSelf {
				pNext := drop + c
				if pNext >= len(parent) || parent[pNext] < utf8.RuneSelf {
					cutR = c
					found = true
					break
				}
			}
		}
		if !found {
			return 0, 0, false
		}
	}
	if cutR-(cutL-drop) < 32 {
		return 0, 0, false
	}
	return cutL, cutR, true
}

func (s *sharedDecodes) tryBinaryDeltaMatchClean(origText string, key decodedMatchKey, memo *decodingMemo) bool {
	if s == nil || key.scanner == nil || key.scanner.dlpDelta == nil || key.receiptCards || key.scanner.hasDLPKeywords() {
		return false
	}
	if memo.terminalCanceled() {
		return false
	}
	needCard := !key.core && (key.cardOnly || key.cardSource) && key.scanner.hasGenericCardPatterns()

	// Fast O(1) path: depth-1 views anchored directly on a physDecodedLane.
	if memo != nil && memo.arenaAllowed {
		if ref, ok := s.lookupLaneView(origText); ok {
			if handled, clean := s.tryLaneMatchClean(origText, key, ref, needCard); handled {
				return clean
			}
		}
	}

	s.mu.Lock()
	if !s.streamScoped || s.binaryDeltaScanner != key.scanner {
		s.mu.Unlock()
		return false
	}
	var parent *binaryMatchState
	bestDrop, bestKept := 0, -1
	exactHit := false
	if p := s.binaryExact[origText]; p != nil {
		parent = p
		exactHit = true
	} else {
		minParentLen := max(128, len(origText)/2)
		maxParentLen := len(origText) * 2
		scanned := 0
		for i := len(s.binaryDelta) - 1; i >= 0; i-- {
			p := s.binaryDelta[i]
			if p == nil || len(p.raw) < minParentLen || len(p.raw) > maxParentLen {
				continue
			}
			if key.core && !p.coreClean {
				continue
			}
			if !key.core && !key.cardOnly && !p.dlpClean {
				continue
			}
			if !key.core && key.cardOnly && !p.cardClean && !p.cardSrcCln {
				continue
			}
			scanned++
			if drop, kept, ok := dlpRollingShiftMin(p.raw, origText, binaryDeltaMinBytes); ok && kept > bestKept {
				parent, bestDrop, bestKept = p, drop, kept
				if kept == len(origText) || drop == 0 {
					break
				}
			}
			if scanned >= 24 {
				break
			}
		}
	}
	s.mu.Unlock()
	if parent == nil {
		return false
	}
	if exactHit {
		next, ok := proveBinaryExactSame(parent, origText, key, needCard)
		if !ok {
			return false
		}
		if next != parent {
			s.putBinaryDelta(key.scanner, parent, next)
		}
		return true
	}
	next, ok := proveBinaryRollingStep(parent, origText, bestDrop, bestKept, key, needCard)
	if !ok {
		return false
	}
	s.putBinaryDelta(key.scanner, parent, next)
	return true
}

func (s *sharedDecodes) tryLaneMatchClean(origText string, key decodedMatchKey, ref laneViewRef, needCard bool) (handled, clean bool) {
	lane := ref.lane
	lane.mu.Lock()
	if lane.gen != ref.gen || lane.matchScanner != key.scanner || lane.matchGen != ref.gen || lane.matchState == nil {
		lane.mu.Unlock()
		return false, false
	}
	prev := lane.matchState
	prevBase := lane.matchBase
	prevEnd := lane.matchEnd
	lane.mu.Unlock()

	if ref.bBase == prevBase && ref.bEnd == prevEnd && prev.raw == origText {
		next, ok := proveBinaryExactSame(prev, origText, key, needCard)
		if !ok {
			return false, false
		}
		if next != prev {
			lane.mu.Lock()
			if lane.gen == ref.gen && lane.matchBase == ref.bBase && lane.matchEnd == ref.bEnd {
				lane.matchState = next
			}
			lane.mu.Unlock()
		}
		return true, true
	}

	// O(1) rolling shift directly from physical lane byte coordinates!
	if ref.bBase < prevBase || ref.bBase >= prevEnd {
		return false, false
	}
	drop := ref.bBase - prevBase
	kept := min(prevEnd-ref.bBase, len(origText))
	if kept < max(128, len(origText)/2) {
		return false, false
	}
	next, ok := proveBinaryRollingStep(prev, origText, drop, kept, key, needCard)
	if !ok {
		return false, false
	}
	// Preserve a wider parent window (e.g. joined or numJoined) when a shorter
	// suffix or prefix sub-window (e.g. fixed or numberTail) probes the same lane.
	if ref.bEnd > prevEnd || (ref.bEnd == prevEnd && ref.bBase <= prevBase) {
		lane.mu.Lock()
		if lane.gen == ref.gen {
			lane.matchScanner = key.scanner
			lane.matchGen = ref.gen
			lane.matchBase = ref.bBase
			lane.matchEnd = ref.bEnd
			lane.matchState = next
		}
		lane.mu.Unlock()
	}
	return true, true
}

// proveBinaryExactSame handles the second pass (e.g. configured right after core)
// on the exact same origText without recomputing cuts or ForDLP.
func proveBinaryExactSame(st *binaryMatchState, origText string, key decodedMatchKey, needCard bool) (*binaryMatchState, bool) {
	if st == nil || st.hadScheme {
		return nil, false
	}
	if key.core {
		if st.coreClean {
			return st, true
		}
		return nil, false
	}
	// Check URL scheme trigger for card URL matching.
	if (key.cardOnly || key.cardSource) && strings.Contains(st.norm, textURLTokenSeparator) {
		return nil, false
	}
	if key.cardOnly {
		if key.cardSource {
			if st.cardSrcCln {
				return st, true
			}
		} else if st.cardClean {
			return st, true
		}
		return nil, false
	}
	if st.dlpClean {
		if !needCard {
			return st, true
		}
		if key.cardSource && st.cardSrcCln {
			return st, true
		}
		if !key.cardSource && st.cardClean {
			return st, true
		}
	}
	if !st.prevHadDlp {
		return nil, false
	}
	plan := key.scanner.dlpDelta
	nextDlpBits, ok := plan.configured.proveCleanWithEdits(
		st.norm, st.prevNorm, st.prevDropNorm, st.prevLeftEnd, st.prevRightStart,
		st.prevDlpBits, st.hadEquals, textDLPAllPatterns, false, true,
	)
	if !ok {
		return nil, false
	}
	cardClean := st.cardClean
	cardSrcCln := st.cardSrcCln
	cardNorm := st.cardNorm
	if needCard {
		if key.cardSource {
			if !cardSrcCln {
				if !st.prevCardSrcCln || st.prevCardNorm == "" {
					return nil, false
				}
				if cardNorm == "" {
					cardNorm = normalize.ForCardText(origText)
					if strings.Contains(cardNorm, textURLTokenSeparator) {
						return nil, false
					}
					if !proveCardSliceCleanEdits(cardNorm, true, len(cardNorm), len(cardNorm)) {
						return nil, false
					}
				} else if !proveCardSliceCleanEdits(cardNorm, st.prevDropCard > 0 || st.prevCardLeft > 0, st.prevCardLeft, st.prevCardRight) {
					return nil, false
				}
				cardSrcCln = true
			}
		} else if !cardClean {
			if !st.prevCardClean {
				return nil, false
			}
			if !proveCardSliceCleanEdits(st.norm, st.prevDropNorm > 0 || st.prevLeftEnd > 0, st.prevLeftEnd, st.prevRightStart) {
				return nil, false
			}
			cardClean = true
		}
	}
	updated := *st
	updated.dlpClean = true
	updated.dlpBits = nextDlpBits
	updated.cardClean = cardClean
	updated.cardSrcCln = cardSrcCln
	updated.cardNorm = cardNorm
	return &updated, true
}

func proveBinaryRollingStep(parent *binaryMatchState, origText string, bestDrop, bestKept int, key decodedMatchKey, needCard bool) (*binaryMatchState, bool) {
	if parent == nil || parent.hadScheme {
		return nil, false
	}
	if key.core && !parent.coreClean {
		return nil, false
	}
	if !key.core && !key.cardOnly && !parent.dlpClean {
		return nil, false
	}
	if !key.core && key.cardOnly {
		if key.cardSource && !parent.cardSrcCln {
			return nil, false
		}
		if !key.cardSource && !parent.cardClean {
			return nil, false
		}
	}

	cutL, cutR, ok := findBinaryASCIICuts(parent.raw, origText, bestDrop, bestKept)
	if !ok {
		return nil, false
	}

	dropNorm := 0
	if cutL > 0 {
		dropNorm = len(normalize.ForDLP(parent.raw[:cutL]))
	}
	tailOldNorm := 0
	if bestDrop+cutR < len(parent.raw) {
		tailOldNorm = len(normalize.ForDLP(parent.raw[bestDrop+cutR:]))
	}
	if dropNorm+tailOldNorm > len(parent.norm) {
		return nil, false
	}
	midNorm := parent.norm[dropNorm : len(parent.norm)-tailOldNorm]
	var leftNewNorm, rightNewNorm string
	if cutL > bestDrop {
		leftNewNorm = normalize.ForDLP(origText[:cutL-bestDrop])
	}
	if cutR < len(origText) {
		rightNewNorm = normalize.ForDLP(origText[cutR:])
	}
	curNorm := leftNewNorm + midNorm + rightNewNorm
	leftEditEnd := len(leftNewNorm)
	rightEditStart := leftEditEnd + len(midNorm)
	hadEquals := parent.hadEquals || strings.IndexByte(leftNewNorm, '=') >= 0 || strings.IndexByte(rightNewNorm, '=') >= 0

	// Check URL scheme trigger for card URL matching.
	edgeHasScheme := (leftEditEnd > 0 && strings.Contains(curNorm[:min(len(curNorm), leftEditEnd+3)], textURLTokenSeparator)) ||
		(rightEditStart < len(curNorm) && strings.Contains(curNorm[max(0, rightEditStart-3):], textURLTokenSeparator))
	if edgeHasScheme && !key.core && (key.cardOnly || key.cardSource) {
		return nil, false
	}

	plan := key.scanner.dlpDelta
	next := &binaryMatchState{
		raw:            origText,
		norm:           curNorm,
		hadEquals:      hadEquals,
		hadScheme:      edgeHasScheme,
		prevNorm:       parent.norm,
		prevDropNorm:   dropNorm,
		prevLeftEnd:    leftEditEnd,
		prevRightStart: rightEditStart,
		prevDlpBits:    parent.dlpBits,
		prevHadDlp:     parent.dlpClean,
		prevCardClean:  parent.cardClean,
		prevCardSrcCln: parent.cardSrcCln,
		prevCardNorm:   parent.cardNorm,
	}

	if key.core {
		nextCoreBits, okCore := plan.core.proveCleanWithEdits(curNorm, parent.norm, dropNorm, leftEditEnd, rightEditStart, parent.coreBits, hadEquals, textDLPAllPatterns, false, false)
		if !okCore {
			return nil, false
		}
		next.coreClean = true
		next.coreBits = nextCoreBits
		if parent.cardNorm != "" {
			// Carry stitched cardNorm so a following configured+cardSource pass avoids full ForCardText.
			dropCard := 0
			if cutL > 0 {
				dropCard = len(normalize.ForCardText(parent.raw[:cutL]))
			}
			tailOldCard := 0
			if bestDrop+cutR < len(parent.raw) {
				tailOldCard = len(normalize.ForCardText(parent.raw[bestDrop+cutR:]))
			}
			if dropCard+tailOldCard <= len(parent.cardNorm) {
				midCard := parent.cardNorm[dropCard : len(parent.cardNorm)-tailOldCard]
				var lc, rc string
				if cutL > bestDrop {
					lc = normalize.ForCardText(origText[:cutL-bestDrop])
				}
				if cutR < len(origText) {
					rc = normalize.ForCardText(origText[cutR:])
				}
				next.cardNorm = lc + midCard + rc
				next.prevDropCard = dropCard
				next.prevCardLeft = len(lc)
				next.prevCardRight = len(lc) + len(midCard)
			}
		}
		// Preserve configured/card clean chain on the same tiny delta so consecutive
		// core steps (e.g. padded then raw on the same lane) never discard parent.dlpClean.
		if parent.dlpClean {
			if nextDlpBits, okDLP := plan.configured.proveCleanWithEdits(curNorm, parent.norm, dropNorm, leftEditEnd, rightEditStart, parent.dlpBits, hadEquals, textDLPAllPatterns, false, true); okDLP {
				next.dlpClean = true
				next.dlpBits = nextDlpBits
			}
		}
		if !edgeHasScheme {
			if parent.cardClean && proveCardSliceCleanEdits(curNorm, dropNorm > 0 || leftEditEnd > 0, leftEditEnd, rightEditStart) {
				next.cardClean = true
			}
			if parent.cardSrcCln && next.cardNorm != "" &&
				!strings.Contains(next.cardNorm[:min(len(next.cardNorm), next.prevCardLeft+3)], textURLTokenSeparator) &&
				!strings.Contains(next.cardNorm[max(0, next.prevCardRight-3):], textURLTokenSeparator) &&
				proveCardSliceCleanEdits(next.cardNorm, next.prevDropCard > 0 || next.prevCardLeft > 0, next.prevCardLeft, next.prevCardRight) {
				next.cardSrcCln = true
			}
		}
		return next, true
	}

	if !key.cardOnly {
		nextDlpBits, okDLP := plan.configured.proveCleanWithEdits(curNorm, parent.norm, dropNorm, leftEditEnd, rightEditStart, parent.dlpBits, hadEquals, textDLPAllPatterns, false, true)
		if !okDLP {
			return nil, false
		}
		next.dlpClean = true
		next.dlpBits = nextDlpBits
	}
	if parent.coreClean {
		if nextCoreBits, okCore := plan.core.proveCleanWithEdits(curNorm, parent.norm, dropNorm, leftEditEnd, rightEditStart, parent.coreBits, hadEquals, textDLPAllPatterns, false, false); okCore {
			next.coreClean = true
			next.coreBits = nextCoreBits
		}
	}

	if needCard {
		if key.cardSource && parent.cardNorm != "" {
			dropCard := 0
			if cutL > 0 {
				dropCard = len(normalize.ForCardText(parent.raw[:cutL]))
			}
			tailOldCard := 0
			if bestDrop+cutR < len(parent.raw) {
				tailOldCard = len(normalize.ForCardText(parent.raw[bestDrop+cutR:]))
			}
			if dropCard+tailOldCard > len(parent.cardNorm) {
				return nil, false
			}
			midCard := parent.cardNorm[dropCard : len(parent.cardNorm)-tailOldCard]
			var leftNewCard, rightNewCard string
			if cutL > bestDrop {
				leftNewCard = normalize.ForCardText(origText[:cutL-bestDrop])
			}
			if cutR < len(origText) {
				rightNewCard = normalize.ForCardText(origText[cutR:])
			}
			curCardNorm := leftNewCard + midCard + rightNewCard
			if !proveCardSliceCleanEdits(curCardNorm, dropCard > 0 || len(leftNewCard) > 0, len(leftNewCard), len(leftNewCard)+len(midCard)) {
				return nil, false
			}
			next.cardNorm = curCardNorm
			next.cardSrcCln = true
		} else {
			if !proveCardSliceCleanEdits(curNorm, dropNorm > 0 || leftEditEnd > 0, leftEditEnd, rightEditStart) {
				return nil, false
			}
			next.cardClean = true
		}
	}
	return next, true
}

func proveCardSliceCleanEdits(cardText string, hasLeft bool, leftEnd, rightStart int) bool {
	checkSlice := func(sub string) bool {
		if !hasMinimumASCIIDigits(sub, carddlp.MinDigits) {
			return true
		}
		found := false
		carddlp.VisitCorroborated(sub, func(carddlp.Candidate) bool {
			found = true
			return true
		})
		return !found
	}
	if hasLeft {
		if !checkSlice(cardText[:min(len(cardText), leftEnd+dlpDeltaCardRadius)]) {
			return false
		}
	}
	if rightStart < len(cardText) {
		if !checkSlice(cardText[max(0, rightStart-dlpDeltaCardRadius):]) {
			return false
		}
	}
	return true
}

func (s *sharedDecodes) recordBinaryDeltaMatchClean(origText, normalized string, lowered *dlpLoweredBytes, key decodedMatchKey, allowArena bool) {
	if s == nil || key.scanner == nil || key.scanner.dlpDelta == nil || key.receiptCards || key.scanner.hasDLPKeywords() {
		return
	}
	s.mu.Lock()
	streamScoped := s.streamScoped
	s.mu.Unlock()
	if !streamScoped {
		return
	}
	plan := key.scanner.dlpDelta
	var coreBits, dlpBits []uint64
	if key.core {
		coreBits = computePrefixBitsLowered(&plan.core, normalized, lowered)
	} else if !key.cardOnly {
		dlpBits = computePrefixBitsLowered(&plan.configured, normalized, lowered)
	}
	var cardNorm string
	cardClean := false
	cardSrcCln := false
	if !key.core && (key.cardOnly || key.cardSource) && key.scanner.hasGenericCardPatterns() {
		if key.cardSource {
			cardNorm = normalize.ForCardText(origText)
			cardSrcCln = true
		} else {
			cardClean = true
		}
	}
	hadScheme := strings.Contains(normalized, textURLTokenSeparator) || (cardNorm != "" && strings.Contains(cardNorm, textURLTokenSeparator))

	// If this view is anchored on a physDecodedLane, merge into or store directly on the lane.
	if allowArena {
		if ref, ok := s.lookupLaneView(origText); ok {
			lane := ref.lane
			lane.mu.Lock()
			if lane.gen == ref.gen {
				if lane.matchScanner == key.scanner && lane.matchGen == ref.gen && lane.matchBase == ref.bBase && lane.matchEnd == ref.bEnd && lane.matchState != nil && lane.matchState.raw == origText {
					merged := *lane.matchState
					if key.core {
						merged.coreClean = true
						merged.coreBits = coreBits
					} else if !key.cardOnly {
						merged.dlpClean = true
						merged.dlpBits = dlpBits
					}
					if cardClean {
						merged.cardClean = true
					}
					if cardSrcCln {
						merged.cardSrcCln = true
						merged.cardNorm = cardNorm
					}
					merged.hadScheme = merged.hadScheme || hadScheme
					lane.matchState = &merged
				} else if lane.matchScanner != key.scanner || lane.matchGen != ref.gen || lane.matchState == nil || lane.matchEnd != ref.bEnd || lane.matchBase >= ref.bBase {
					lane.matchScanner = key.scanner
					lane.matchGen = ref.gen
					lane.matchBase = ref.bBase
					lane.matchEnd = ref.bEnd
					lane.matchState = &binaryMatchState{
						raw:        origText,
						norm:       normalized,
						cardNorm:   cardNorm,
						hadEquals:  strings.IndexByte(normalized, '=') >= 0,
						hadScheme:  hadScheme,
						coreClean:  key.core,
						coreBits:   coreBits,
						dlpClean:   !key.core && !key.cardOnly,
						dlpBits:    dlpBits,
						cardClean:  cardClean,
						cardSrcCln: cardSrcCln,
					}
				}
			}
			lane.mu.Unlock()
			return
		}
	}

	p := &binaryMatchState{
		raw:        origText,
		norm:       normalized,
		cardNorm:   cardNorm,
		hadEquals:  strings.IndexByte(normalized, '=') >= 0,
		hadScheme:  hadScheme,
		coreClean:  key.core,
		coreBits:   coreBits,
		dlpClean:   !key.core && !key.cardOnly,
		dlpBits:    dlpBits,
		cardClean:  cardClean,
		cardSrcCln: cardSrcCln,
	}
	s.putBinaryDelta(key.scanner, nil, p)
}

func (s *sharedDecodes) putBinaryDelta(sc *Scanner, replace *binaryMatchState, next *binaryMatchState) {
	if s == nil || next == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.streamScoped {
		return
	}
	if s.binaryDeltaScanner != sc {
		s.binaryDelta = s.binaryDelta[:0]
		clear(s.binaryExact)
		s.binaryDeltaScanner = sc
	}
	if s.binaryExact == nil {
		s.binaryExact = make(map[string]*binaryMatchState, maxBinaryDeltaParents)
	}
	if replace != nil {
		for i, p := range s.binaryDelta {
			if p == replace {
				delete(s.binaryExact, p.raw)
				s.binaryDelta[i] = next
				s.binaryExact[next.raw] = next
				return
			}
		}
	}
	if existing := s.binaryExact[next.raw]; existing != nil {
		merged := *existing
		if next.coreClean {
			merged.coreClean = true
			merged.coreBits = next.coreBits
		}
		if next.dlpClean {
			merged.dlpClean = true
			merged.dlpBits = next.dlpBits
		}
		if next.cardClean {
			merged.cardClean = true
		}
		if next.cardSrcCln {
			merged.cardSrcCln = true
			merged.cardNorm = next.cardNorm
		}
		merged.hadScheme = merged.hadScheme || next.hadScheme
		ptr := &merged
		for i := len(s.binaryDelta) - 1; i >= 0; i-- {
			if s.binaryDelta[i] == existing {
				s.binaryDelta[i] = ptr
				break
			}
		}
		s.binaryExact[next.raw] = ptr
		return
	}
	if len(s.binaryDelta) >= maxBinaryDeltaParents {
		if evicted := s.binaryDelta[0]; evicted != nil {
			delete(s.binaryExact, evicted.raw)
		}
		copy(s.binaryDelta, s.binaryDelta[1:])
		s.binaryDelta[len(s.binaryDelta)-1] = next
		s.binaryExact[next.raw] = next
		return
	}
	s.binaryDelta = append(s.binaryDelta, next)
	s.binaryExact[next.raw] = next
}
