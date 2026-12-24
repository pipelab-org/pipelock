// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/binary"
	"math/bits"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// responseGate is a necessary condition for a regex match. A nil gate means
// no useful literal could be proved, so the pattern must run.
type responseGate struct {
	literal string
	folded  string
	hasFold bool
	// pairs lists the byte pairs of the compared literal (folded when
	// hasFold). Nil skips the pair filter and always searches.
	pairs []uint16
	// grams hashes the 4-byte sequences of the compared literal.
	grams []uint32
	all   []*responseGate
	any   []*responseGate
	near  *responseNearGate
	// need holds the byte and length floor of a pattern's root gate. Only
	// newResponsePreFilter sets it.
	need *responseGateNeed
}

// responseGatePairs holds the pair filters of one prefilter call's raw and
// folded text. A nil *responseGatePairs searches every literal.
type responseGatePairs struct {
	raw, fold     bytePairFilter
	rawGrams      responseGramFilter
	foldGrams     responseGramFilter
	positions     *matchingView
	delta         *responseLiteralDelta
	view          *responsePreFilterView
	content       string
	searches      int
	distance      string
	distanceIndex *responsePairIndex
	distanceReads int // searches that read distance to its end
	pairsReady    bool
	densePairs    bool
	distanceReady bool
	legacyReady   bool
	// recordAbsent keeps literals the filters exclude in the literal memo. Only
	// a rolling scan reads them, to decide its next view from the edits.
	recordAbsent bool
}

// findLiteral reports whether text holds literal. Only a rolling scan, which
// also records absent literals, carries the last position to its next view.
func (p *responseGatePairs) findLiteral(text, literal string) (bool, int) {
	if !strings.Contains(text, literal) {
		return false, -1
	}
	if p == nil || !p.recordAbsent {
		return true, -1
	}
	return true, strings.LastIndex(text, literal)
}

// excludes reports that the filters prove a literal gate's text absent.
func (p *responseGatePairs) excludes(g *responseGate) bool {
	if g.hasFold {
		return !p.fold.mayContain(g.pairs) || !p.foldGrams.mayContain(g.grams)
	}
	return !p.raw.mayContain(g.pairs) || !p.rawGrams.mayContain(g.grams)
}

func (p *responseGatePairs) contentIsASCII() bool {
	if p == nil || p.view == nil {
		return false
	}
	if !p.view.asciiChecked {
		p.view.asciiChecked = true
		if p.delta != nil && p.delta.parentASCII {
			p.view.ascii = p.delta.isBothASCII()
		} else {
			p.view.ascii = isASCII(p.content)
		}
	}
	return p.view.ascii
}

func (p *responseGatePairs) recordLiteralPos(key responseLiteralKey, at int) {
	if p == nil || p.view == nil || at < 0 {
		return
	}
	if p.view.literalPos == nil {
		p.view.literalPos = make(map[responseLiteralKey]int)
	}
	if len(p.view.literalPos) < responseMemoMaxEntries {
		p.view.literalPos[key] = at
	}
}

func (p *responseGatePairs) ensureFolded() string {
	if p == nil || p.view == nil {
		return ""
	}
	if !p.view.ready {
		p.view.folded = responseSimpleFold(p.content)
		p.view.ready = true
	}
	return p.view.folded
}

func (p *responseGatePairs) ensureLegacy() {
	if p == nil || p.legacyReady || p.view == nil {
		return
	}
	p.legacyReady = true
	folded := p.ensureFolded()
	// A populated position index can still omit literals or truncate
	// frequent hits. Keep the pair filter for those full-text fallbacks.
	if p.view.index != nil {
		p.raw, p.fold = p.view.index.raw, p.view.index.fold
		p.rawGrams, p.foldGrams = p.view.index.rawGrams, p.view.index.foldGrams
	} else {
		p.raw.add(p.content)
		p.fold.add(folded)
		p.foldGrams.add(folded)
		p.rawGrams = p.foldGrams
		if folded != p.content {
			p.rawGrams = responseGramFilter{}
			p.rawGrams.add(p.content)
		}
		if p.view.literals != nil {
			p.view.index = &responsePairIndex{raw: p.raw, fold: p.fold, rawGrams: p.rawGrams, foldGrams: p.foldGrams}
		}
	}
	if p.positions != nil {
		p.positions.responseFilters = p.view.index
	}
	p.pairsReady = true
	p.densePairs = p.positions != nil && responseGatePairsDense(&p.fold)
}

// A few substring probes are cheaper than collecting every indexed literal
// position. For a selective pair filter, wait for a machine word's worth
// of surviving queries before building the index for the rest of the gate.
func (p *responseGatePairs) usePositions(distinctPairs int) bool {
	if p.positions == nil || p.positions.ready {
		return p.positions != nil && p.positions.hits != nil
	}
	if distinctPairs < 2 {
		return false
	}
	if p.foldGrams.table != nil {
		// The 4-byte filter leaves mostly literals the text holds, and finding
		// one stops early. Only repeated full-text misses pay for an index.
		return p.searches > bits.UintSize/8
	}
	p.searches++
	return p.densePairs || p.searches > bits.UintSize/8
}

// A populated byte-pair filter rarely rules out common identifier fragments.
// Build the index on demand once the filter averages a machine word's byte
// count of marked successors per bucket.
func responseGatePairsDense(filter *bytePairFilter) bool {
	count := 0
	for _, bucket := range filter {
		count += bits.OnesCount64(bucket)
	}
	return count >= len(filter)*(bits.UintSize/8)
}

type responseLiteralKey struct {
	text string
	fold bool
}

// A prefilter call has one immutable raw/folded text pair. Repeated necessary
// literals share only their exact presence result within that call.
type responseLiteralMemo map[responseLiteralKey]bool

func (g *responseGate) matches(content, folded string) bool {
	return g.matchesWithDistance(content, folded, responseDistanceText(folded))
}

func (g *responseGate) matchesWithDistance(content, folded, distanceText string) bool {
	return g.matchesWithMemo(content, folded, distanceText, nil)
}

func (g *responseGate) matchesWithMemo(content, folded, distanceText string, memo responseLiteralMemo) bool {
	return g.matchesWithPairs(content, folded, distanceText, memo, nil)
}

func (g *responseGate) matchesWithPairs(content, folded, distanceText string, memo responseLiteralMemo, pairs *responseGatePairs) bool {
	if g.near != nil {
		if pairs != nil && distanceText == "" {
			if !pairs.distanceReady {
				if folded == "" {
					folded = pairs.ensureFolded()
				}
				pairs.distance = responseDistanceText(folded)
				pairs.distanceReady = true
			}
			// Recording the filters costs about as much as a few searches that
			// read to the end of the text.
			if pairs.distanceIndex == nil && pairs.distanceReads > 3 && len(pairs.distance) >= responseMemoMinBytes {
				pairs.distanceIndex = &responsePairIndex{}
				pairs.distanceIndex.fold.add(pairs.distance)
				pairs.distanceIndex.foldGrams.add(pairs.distance)
			}
			return g.near.matchesIndexed(pairs.distance, pairs.distanceIndex, &pairs.distanceReads)
		}
		return g.near.matches(distanceText)
	}
	if g.literal != "" {
		// The filters answer sooner than the map of earlier results.
		if pairs != nil && pairs.pairsReady && !pairs.recordAbsent && pairs.excludes(g) {
			return false
		}
		literal := g.literal
		if g.hasFold {
			literal = g.folded
		}
		key := responseLiteralKey{text: literal, fold: g.hasFold}
		if pairs != nil && pairs.view != nil && pairs.view.literals != nil {
			memo = pairs.view.literals
		}
		if found, known := memo[key]; known {
			return found
		}
		recordMemo := func(val bool) {
			if pairs != nil && pairs.view != nil {
				pairs.view.recordLiteralResult(key, val)
				return
			}
			if memo != nil && len(memo) < responseMemoMaxEntries {
				memo[key] = val
			}
		}
		if pairs != nil && pairs.delta != nil {
			// The preceding view proved this literal absent or gave a surviving
			// offset inside an unchanged run.
			if present, proved, at := pairs.delta.containsWithPos(literal, g.hasFold, g.pairs); proved {
				recordMemo(present)
				if present && at >= 0 {
					pairs.recordLiteralPos(key, at)
				}
				return present
			}
		}
		if pairs != nil && !pairs.legacyReady {
			pairs.ensureLegacy()
		}
		text := content
		if g.hasFold {
			if folded == "" && pairs != nil {
				folded = pairs.ensureFolded()
			}
			text = folded
		}
		// Pair absence is already a constant-space proof. Record the negative
		// in memo so the next rolling view's responseLiteralDelta can prove
		// absence from tiny edit windows without folding or pair-scanning.
		if pairs != nil && pairs.pairsReady && pairs.excludes(g) {
			if pairs.recordAbsent {
				recordMemo(false)
			}
			return false
		}
		var found bool
		foundAt := -1
		if pairs != nil && pairs.usePositions(len(g.pairs)) {
			if positions, complete := pairs.positions.positions(literal); complete {
				for i := len(positions) - 1; i >= 0; i-- {
					at := positions[i]
					if text[at:at+len(literal)] == literal {
						found = true
						foundAt = at
						break
					}
				}
			} else {
				found, foundAt = pairs.findLiteral(text, literal)
			}
		} else {
			found, foundAt = pairs.findLiteral(text, literal)
		}
		if !found && pairs != nil && pairs.foldGrams.table != nil {
			pairs.searches++
		}
		recordMemo(found)
		if found && foundAt >= 0 && pairs != nil && (!g.hasFold || (len(text) == len(content) && pairs.contentIsASCII())) {
			pairs.recordLiteralPos(key, foundAt)
		}
		return found
	}
	if g.all != nil {
		for _, part := range g.all {
			if !part.matchesWithPairs(content, folded, distanceText, memo, pairs) {
				return false
			}
		}
		return true
	}
	for _, branch := range g.any {
		if branch.matchesWithPairs(content, folded, distanceText, memo, pairs) {
			return true
		}
	}
	return false
}

// responseLiteralGate keeps the boolean structure of mandatory regex paths.
// Concat needs every mandatory part; alternate needs one complete branch.
func responseLiteralGate(re *syntax.Regexp) *responseGate {
	switch re.Op {
	case syntax.OpLiteral, syntax.OpCharClass:
		literal, fold := responseLiteralPart(re)
		return newResponseLiteralGate(literal, fold)
	case syntax.OpCapture:
		if len(re.Sub) == 1 {
			return responseLiteralGate(re.Sub[0])
		}
	case syntax.OpConcat:
		var parts []*responseGate
		var run strings.Builder
		var runFold bool
		flush := func() {
			if gate := newResponseLiteralGate(run.String(), runFold); gate != nil {
				parts = append(parts, gate)
			}
			run.Reset()
		}
		for _, child := range re.Sub {
			literal, fold := responseLiteralPart(child)
			if literal != "" {
				if run.Len() > 0 && fold != runFold {
					flush()
				}
				run.WriteString(literal)
				runFold = fold
				continue
			}
			flush()
			if gate := responseLiteralGate(child); gate != nil {
				parts = append(parts, gate)
			}
		}
		flush()
		parts = append(parts, responseNearGates(re)...)
		if leading := responseLeadingGate(re); leading != nil {
			parts = append(parts, leading)
		}
		sort.SliceStable(parts, func(i, j int) bool { return parts[i].minLength() > parts[j].minLength() })
		return allResponseGates(parts)
	case syntax.OpAlternate:
		branches := make([]*responseGate, 0, len(re.Sub))
		for _, child := range re.Sub {
			gate := responseLiteralGate(child)
			if gate == nil {
				return nil
			}
			branches = append(branches, gate)
		}
		if len(branches) == 1 {
			return branches[0]
		}
		return &responseGate{any: branches}
	case syntax.OpPlus, syntax.OpRepeat:
		if re.Op == syntax.OpRepeat && re.Min == 0 {
			return nil
		}
		if len(re.Sub) == 1 {
			return responseLiteralGate(re.Sub[0])
		}
	}
	return nil
}

// regexp/syntax factors common prefixes across alternatives. Rebuild a bounded
// literal leading set so p(?:rovide|aste) can gate on provide|paste rather
// than the weaker rovide|aste. Folded matching is a safe superset here even
// when an individual source rune was case sensitive.
func responseLeadingGate(re *syntax.Regexp) *responseGate {
	values, _ := leadingLiteralAnchors(re)
	if len(values) == 0 {
		return nil
	}
	branches := make([]*responseGate, 0, len(values))
	for _, value := range values {
		gate := newResponseLiteralGate(value, true)
		if gate == nil {
			return nil
		}
		branches = append(branches, gate)
	}
	if len(branches) == 1 {
		return branches[0]
	}
	return &responseGate{any: branches}
}

func allResponseGates(parts []*responseGate) *responseGate {
	if len(parts) == 0 {
		return nil
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return &responseGate{all: parts}
}

func (g *responseGate) minLength() int {
	if g.literal != "" {
		return len(g.literal)
	}
	if g.all != nil {
		longest := 0
		for _, part := range g.all {
			longest = max(longest, part.minLength())
		}
		return longest
	}
	shortest := -1
	for _, branch := range g.any {
		if shortest < 0 || branch.minLength() < shortest {
			shortest = branch.minLength()
		}
	}
	return shortest
}

func responseLiteralPart(re *syntax.Regexp) (string, bool) {
	if re.Op == syntax.OpLiteral {
		return string(re.Rune), re.Flags&syntax.FoldCase != 0
	}
	if re.Op != syntax.OpCharClass {
		return "", false
	}
	// A singleton or one simple-fold family can be represented by one rune.
	var first rune
	count := 0
	for i := 0; i+1 < len(re.Rune); i += 2 {
		for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
			count++
			if count > 4 {
				return "", false
			}
			if count == 1 {
				first = r
			} else if !sameSimpleFold(first, r) {
				return "", false
			}
			if r == re.Rune[i+1] {
				break
			}
		}
	}
	if count == 0 {
		return "", false
	}
	return string(first), count > 1 || re.Flags&syntax.FoldCase != 0
}

func sameSimpleFold(first, other rune) bool {
	for r := unicode.SimpleFold(first); r != first; r = unicode.SimpleFold(r) {
		if r == other {
			return true
		}
	}
	return first == other
}

func newResponseLiteralGate(literal string, fold bool) *responseGate {
	// A single CJK rune is already selective on ordinary ASCII responses.
	// Keep the longer minimum for ASCII, where one-character gates are noise.
	if utf8.RuneCountInString(literal) < minPreFilterAnchorLength && isASCII(literal) {
		return nil
	}
	gate := &responseGate{literal: literal}
	// regexp decodes each malformed byte as U+FFFD, so a literal U+FFFD matches
	// input that does not contain its bytes. Only the folded text carries it.
	fold = fold || strings.ContainsRune(literal, utf8.RuneError)
	gate.pairs, gate.grams = literalBytePairs(literal), literalGrams(literal)
	if fold {
		gate.hasFold = true
		gate.folded = responseSimpleFold(literal)
		gate.pairs, gate.grams = literalBytePairs(gate.folded), literalGrams(gate.folded)
	}
	return gate
}

func isASCII(value string) bool {
	return asciiText(value)
}

func asciiUpperResponse(value string) string {
	first := -1
	for i := range len(value) {
		if value[i] >= 'a' && value[i] <= 'z' {
			first = i
			break
		}
	}
	if first < 0 {
		return value
	}
	// Build the folded string in its final storage. Converting a full-size
	// byte slice to a string would copy the entire response on each pass.
	var buf strings.Builder
	buf.Grow(len(value))
	buf.WriteString(value[:first])
	var block [8]byte
	i := first
	for ; i+8 <= len(value); i += 8 {
		word := loadWord(value, i)
		binary.LittleEndian.PutUint64(block[:], word-asciiLowercaseMask(word)>>2)
		buf.Write(block[:])
	}
	for ; i < len(value); i++ {
		c := value[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		buf.WriteByte(c)
	}
	return buf.String()
}

// Canonicalize each Unicode simple-fold orbit. Go's regexp (?i) uses these
// orbits, including Kelvin sign and long s; ToLower alone is insufficient.
func responseSimpleFold(value string) string {
	if isASCII(value) {
		return asciiUpperResponse(value)
	}
	var out strings.Builder
	// A fixed local cache avoids rewalking a repeated rune's fold orbit.
	var cache [128]struct{ source, canonical rune }
	for at, r := range value {
		canonical := r
		switch {
		case r < utf8.RuneSelf:
			if r >= 'a' && r <= 'z' {
				canonical -= 'a' - 'A'
			}
		default:
			entry := &cache[r%rune(len(cache))]
			if entry.source == r {
				canonical = entry.canonical
			} else {
				for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
					canonical = min(canonical, folded)
				}
				entry.source, entry.canonical = r, canonical
			}
		}
		if out.Len() == 0 {
			// Iteration reports invalid bytes as RuneError, which the fold
			// must repair. A literal replacement character needs no write.
			if canonical == r && (r != utf8.RuneError || strings.HasPrefix(value[at:], "\uFFFD")) {
				continue
			}
			out.Grow(len(value))
			out.WriteString(value[:at])
		}
		out.WriteRune(canonical)
	}
	if out.Len() == 0 {
		return value
	}
	return out.String()
}
