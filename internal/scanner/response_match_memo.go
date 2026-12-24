// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"maps"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// responseMatchMemo reuses only proven empty pattern results within one response
// scan. Core and configured patterns often repeat the same regex on the exact
// same normalized bytes. Positive results, attribution, spans, suppression and
// redaction are never cached here. The existing cross-request verdict cache is
// independent of this request-local optimization.
//
// Calls are sequential; the underlying matcher joins its workers before this
// object is read or written again. A Scanner never retains or shares the memo.
type responseMatchMemo struct {
	stableSource  string
	event         *ResponseEvent
	outboundMatch func(*compiledPattern, string) []ResponseMatch
	outboundErr   func() error
	views         map[string]map[responseNegativeKey]struct{}
	sharedViews   map[string]bool
	filterViews   map[string]*responsePreFilterView
	minBytes      int
	derivedBytes  int
	bytes         int
	entries       int
	matchingRoot  *matchingView
	chainWindows  *responseChainWindowMemo
	buffers       *responseMatchingBuffers
	normalized    [matchingVowel + 1]responseNormalizedView
	deltaParent   *responseDeltaParent
	deltaProof    responseDeltaProof
	deltaViews    [matchingVowel + 1]*responseDeltaView
	deltaReady    [matchingVowel + 1]bool
	// matched is the text each transform last matched, for the literal
	// results a rolling scan hands to the next view.
	matched     [matchingVowel + 1]string
	literalPool *[matchingVowel + 1]responseLiteralMemo
	posPool     *[matchingVowel + 1]map[responseLiteralKey]int
	poolUsed    [matchingVowel + 1]bool
	curKind     matchingTransform
	curKindSet  bool
	// undecodable is the last text a decode pass found no view in that still
	// needed matching.
	undecodable *responseDecodeVisit
	screened    *responseScreenVerdict
	screenWork  *responseScreenWork
}

func (m *responseMatchMemo) outboundError() error {
	if m == nil || m.outboundErr == nil {
		return nil
	}
	return m.outboundErr()
}

// releaseMatchingViews drops every view borrowing the walk's scratch buffers.
// Only negative pattern proofs can outlive this call. Call it after the
// matcher joins its workers and before the next memo can index into the buffers.
func (m *responseMatchMemo) releaseMatchingViews() {
	if m != nil && m.buffers != nil {
		m.matchingRoot = nil
		m.buffers = nil
	}
}

type responseNormalizedView struct {
	source, text string
	ready        bool
}

// Core and configured passes consume the same normalization of the same
// bytes. Keep one result per transform within their shared scan.
func (m *responseMatchMemo) normalize(text string, kind matchingTransform) string {
	if m == nil {
		return normalizeResponseMatchingView(text, kind)
	}
	if m.screenedText(text) {
		return m.screened.primary()
	}
	view := &m.normalized[kind]
	if view.ready && view.source == text {
		// An event can supply the transformation, but a no-op pass
		// inherits only this scan's own exact-content proof.
		if m.deltaProof[kind] == nil {
			m.deltaProof[kind] = m.views[view.text]
		}
		return view.text
	}
	var normalized string
	var mapped bool
	if kind == matchingPrimary && m.event != nil && m.deltaParent != nil &&
		m.deltaParent.stable && unchangedMatchingInterior(m.deltaParent.raw, text) {
		m.stableSource = text
		normalized, mapped = text, true
	}
	if kind == matchingSpaced && m.event != nil {
		primary := m.normalized[matchingPrimary]
		if primary.ready && primary.source == text && (m.stableSource == text || normalize.SpacedInputUnchanged(text)) {
			if primary.text == text {
				m.stableSource = text
			}
			normalized, mapped = primary.text, true
		}
	}
	if kind == matchingLeet || kind == matchingVowel {
		normalized, mapped = m.normalizeDelta(text, kind)
	}
	if !mapped {
		normalized = normalizeResponseMatchingView(text, kind)
	}
	*view = responseNormalizedView{text, normalized, true}
	// A no-op pass can reuse the exact-byte proof from an earlier pass.
	// Each lookup still requires the identical pattern and literal gate.
	m.deltaProof[kind] = m.views[normalized]
	return view.text
}

func (m *responseMatchMemo) normalizeDelta(text string, kind matchingTransform) (string, bool) {
	primary := m.deltaViews[matchingPrimary]
	if primary == nil || m.normalized[matchingPrimary].text != text || len(m.deltaParent.proof[kind]) == 0 {
		return "", false
	}
	parent := m.deltaParent.matchingText(kind)
	mapped, ok := mapResponseNormalizedEdits(kind, text, parent, primary)
	if ok {
		m.deltaViews[kind] = m.deltaParent.newView(kind, parent, primary.edits)
		m.deltaReady[kind] = true
	}
	return mapped, ok
}

func normalizeResponseMatchingView(text string, kind matchingTransform) string {
	switch kind {
	case matchingPrimary:
		return normalize.ForMatching(text)
	case matchingSpaced:
		return normalize.ForMatchingSpaced(text)
	case matchingLeet:
		return normalize.Leetspeak(text)
	case matchingVowel:
		return normalize.FoldVowels(text)
	default:
		return text
	}
}

type responseNegativeKey struct {
	regex      string
	companions bool
	literals   string
}

const (
	responseMemoMinBytes   = 4096
	responseMemoMaxBytes   = 16 << 20
	responseMemoMaxViews   = 8
	responseMemoMaxEntries = 512
)

func (m *responseMatchMemo) memoMinBytes() int {
	if m != nil && m.minBytes > 0 {
		return m.minBytes
	}
	return responseMemoMinBytes
}

func newResponseMatchMemo(size int) *responseMatchMemo {
	if size < responseMemoMinBytes || size > responseMemoMaxBytes {
		return nil
	}
	return &responseMatchMemo{views: make(map[string]map[responseNegativeKey]struct{})}
}

func newRollingResponseMatchMemo(size int) *responseMatchMemo {
	const rollingMinBytes = 512
	if size < rollingMinBytes || size > responseMemoMaxBytes {
		return nil
	}
	return &responseMatchMemo{
		views:    make(map[string]map[responseNegativeKey]struct{}),
		minBytes: rollingMinBytes,
	}
}

func responseNegativePatternKey(p *compiledPattern) (responseNegativeKey, bool) {
	// Equal expression text alone does not establish the same syntax mode for
	// arbitrary regex objects. Only immutable response regexes built by our
	// regexp.Compile path can participate. Required-literal gates are part of
	// the identity: their negative means this exact matching pipeline was empty,
	// not necessarily that the standalone expression was empty.
	if p.responseMemoRegexp == nil || p.responseMemoRegexp != p.re {
		return responseNegativeKey{}, false
	}
	var literals strings.Builder
	for _, literal := range p.requiredLiteralsAny {
		literals.WriteString(strconv.Itoa(len(literal)))
		literals.WriteByte(':')
		literals.WriteString(literal)
	}
	return responseNegativeKey{regex: p.re.String(), companions: hasExternalTransferCompanions(p), literals: literals.String()}, true
}

func (m *responseMatchMemo) matchingView(kind matchingTransform, text string, program *matchingLiterals) *matchingView {
	if m == nil || program == nil {
		return nil
	}
	if kind != matchingPrimary {
		return m.matchingRoot.transformed(kind, text)
	}
	if m.matchingRoot == nil {
		m.matchingRoot = newMatchingView(text, program)
	}
	if root := m.matchingRoot; root != nil && root.text == text && root.program == program {
		return root
	}
	return nil
}

func (m *responseMatchMemo) matchTransformed(pf *responsePreFilter, patterns []*compiledPattern, content string, program *matchingLiterals, kind matchingTransform) []ResponseMatch {
	if m.screenedText(content) {
		return nil
	}
	// A short decoded view can borrow normalization without enabling
	// indexed matching or exporting proofs, even if its text expands.
	if m != nil && m.views == nil && m.outboundMatch == nil {
		m = nil
	}
	if m != nil && m.views != nil {
		m.seedScreened(kind, content)
	}
	var delta *responseDeltaView
	if m != nil && m.deltaParent != nil {
		if !m.deltaReady[kind] {
			m.deltaViews[kind] = m.deltaParent.viewMin(kind, content, m.memoMinBytes())
			m.deltaReady[kind] = true
		}
		delta = m.deltaViews[kind]
	}
	positions := m.matchingView(kind, content, program)
	if positions != nil {
		positions.responseChainWindows = m.chainWindows
		if m.buffers != nil {
			positions.responseBuffers = &m.buffers.views[kind]
		}
	}
	if m != nil {
		m.curKind = kind
		m.curKindSet = true
	}
	result := m.matchPositioned(pf, patterns, content, positions, delta)
	if m != nil {
		m.curKindSet = false
		m.deltaProof[kind] = m.views[content]
		m.matched[kind] = content
	}
	return result
}

func (m *responseMatchMemo) match(pf *responsePreFilter, patterns []*compiledPattern, content string) []ResponseMatch {
	return m.matchPositioned(pf, patterns, content, nil, nil)
}

func (m *responseMatchMemo) matchPositioned(pf *responsePreFilter, patterns []*compiledPattern, content string, positions *matchingView, delta *responseDeltaView) []ResponseMatch {
	if m.outboundError() != nil {
		return nil
	}
	if m == nil || len(content) < m.memoMinBytes() || len(content) > responseMemoMaxBytes {
		return matchPatternsPreFiltered(pf, patterns, content)
	}
	// String keys compare exact bytes, with no digest collision assumption.
	known := m.views[content]
	remaining := patterns
	remainingFilter := pf
	if len(known) > 0 {
		remaining = make([]*compiledPattern, 0, len(patterns))
		if pf != nil {
			remainingFilter = &responsePreFilter{
				gates:           make([]*responseGate, 0, len(patterns)),
				proofs:          make([]*responseSuffixProof, 0, len(patterns)),
				prefixes:        make([]*responseSuffixProof, 0, len(patterns)),
				companionProofs: make([][]*responseSuffixProof, 0, len(patterns)),
				windows:         pf.windows,
				chains:          pf.chains,
				deltaWidths:     pf.deltaWidths,
			}
		}
		for i, p := range patterns {
			key, eligible := responseNegativePatternKey(p)
			_, clean := known[key]
			if eligible && clean {
				continue
			}
			remaining = append(remaining, p)
			if pf != nil {
				remainingFilter.gates = append(remainingFilter.gates, pf.gates[i])
				if i < len(pf.proofs) {
					remainingFilter.proofs = append(remainingFilter.proofs, pf.proofs[i])
				} else {
					remainingFilter.proofs = append(remainingFilter.proofs, nil)
				}
				if i < len(pf.prefixes) {
					remainingFilter.prefixes = append(remainingFilter.prefixes, pf.prefixes[i])
				} else {
					remainingFilter.prefixes = append(remainingFilter.prefixes, nil)
				}
				if i < len(pf.companionProofs) {
					remainingFilter.companionProofs = append(remainingFilter.companionProofs, pf.companionProofs[i])
				} else {
					remainingFilter.companionProofs = append(remainingFilter.companionProofs, nil)
				}
			}
		}
	}
	if len(remaining) == 0 {
		return nil
	}
	view := m.filterViews[content]
	retained := view != nil && view.ready
	if !retained {
		var literals responseLiteralMemo
		var literalPos map[responseLiteralKey]int
		var asciiChecked, ascii bool
		if view != nil {
			literals = view.literals
			literalPos = view.literalPos
			asciiChecked = view.asciiChecked
			ascii = view.ascii
		} else if m.curKindSet && m.literalPool != nil && !m.poolUsed[m.curKind] && len(content) >= m.memoMinBytes() && len(content) <= responseMemoMaxBytes {
			k := m.curKind
			m.poolUsed[k] = true
			if m.literalPool[k] == nil {
				m.literalPool[k] = make(responseLiteralMemo, 256)
			} else {
				clear(m.literalPool[k])
			}
			literals = m.literalPool[k]
			if m.posPool != nil {
				if m.posPool[k] == nil {
					m.posPool[k] = make(map[responseLiteralKey]int, 16)
				} else {
					clear(m.posPool[k])
				}
				literalPos = m.posPool[k]
			}
		}
		view = &responsePreFilterView{
			literals:      literals,
			literalPos:    literalPos,
			asciiChecked:  asciiChecked,
			ascii:         ascii,
			outboundMatch: m.outboundMatch,
		}
	}
	view.outboundMatch = m.outboundMatch
	view.outboundErr = m.outboundErr
	view.positions = positions
	view.delta = delta
	view.buffers = m.buffers
	view.minBytes = m.memoMinBytes()
	view.recordAbsent = m.literalPool != nil
	result := matchPatternsPreFilteredWithMemo(remainingFilter, remaining, content, view)
	view.outboundErr = nil
	view.positions = nil
	view.delta = nil
	view.buffers = nil
	if m.outboundError() != nil {
		return nil
	}
	if len(result) != 0 {
		return result
	}
	// Record only an entirely empty raw match result, before any caller can
	// remove defensive, suppressed or observed findings. A filtered finding
	// must never become evidence that the underlying regex had no match.
	reusedDeltaKnown := false
	if known == nil {
		if len(m.views) >= responseMemoMaxViews || m.bytes+len(content) > responseMemoMaxBytes || m.entries >= responseMemoMaxEntries {
			return nil
		}
		// Copy-on-write: reuse the preFilter's precomputed immutable key set
		// on full-set clean passes (e.g. core pass) without allocating a map.
		if pf != nil && len(pf.allNegativeKeys) > 0 && len(remaining) == len(patterns) && m.entries+len(pf.allNegativeKeys) <= responseMemoMaxEntries {
			known = pf.allNegativeKeys
			m.views[content] = known
			if m.sharedViews == nil {
				m.sharedViews = make(map[string]bool)
			}
			m.sharedViews[content] = true
			m.bytes += len(content)
			m.entries += len(pf.allNegativeKeys)
			reusedDeltaKnown = true
		} else if delta != nil && len(delta.known) > 0 && len(remaining) >= len(delta.known) {
			seen := make(map[responseNegativeKey]struct{}, len(delta.known))
			allInDelta := true
			for _, p := range remaining {
				key, eligible := responseNegativePatternKey(p)
				if !eligible {
					continue
				}
				if _, exists := delta.known[key]; !exists {
					allInDelta = false
					break
				}
				seen[key] = struct{}{}
			}
			if allInDelta && len(seen) == len(delta.known) {
				known = delta.known
				m.views[content] = known
				if m.sharedViews == nil {
					m.sharedViews = make(map[string]bool)
				}
				m.sharedViews[content] = true
				m.bytes += len(content)
				reusedDeltaKnown = true
			}
		}
		if !reusedDeltaKnown {
			known = make(map[responseNegativeKey]struct{}, min(len(remaining), responseMemoMaxEntries-m.entries))
			m.views[content] = known
			m.bytes += len(content)
		}
	}
	if m.filterViews == nil {
		m.filterViews = make(map[string]*responsePreFilterView)
	}
	if !retained {
		size := len(view.folded)
		if m.derivedBytes+size <= responseMemoMaxBytes {
			m.derivedBytes += size
		} else {
			view.folded, view.ready = "", false
		}
	}
	m.filterViews[content] = view
	if reusedDeltaKnown {
		return nil
	}
	for _, p := range remaining {
		key, eligible := responseNegativePatternKey(p)
		if !eligible {
			continue
		}
		if _, exists := known[key]; exists {
			continue
		}
		if m.entries >= responseMemoMaxEntries {
			break
		}
		if m.sharedViews[content] {
			known = maps.Clone(known)
			m.views[content] = known
			delete(m.sharedViews, content)
		}
		known[key] = struct{}{}
		m.entries++
	}
	return nil
}

// The parent passed both SpacedInputUnchanged and ForMatching unchanged.
// ASCII spaces are inert separators in the matching normalizer. They all
// survive, hence no additional spaces were produced, and each whole run
// between spaces is unchanged. Only the two outside pieces need rechecking.
func unchangedMatchingInterior(parent, text string) bool {
	const anchor = responseDeltaLook
	if len(text) < responseMemoMinBytes {
		return false
	}
	start := strings.IndexByte(text[:anchor], ' ')
	if start < 0 {
		return false
	}
	at := strings.Index(parent, text[start:start+anchor])
	if at < 0 {
		return false
	}
	n := responseDeltaPrefix(parent[at:], text[start:])
	end := start + strings.LastIndexByte(text[start:start+n], ' ')
	if end-start < responseMemoMinBytes/2 {
		return false
	}
	for _, side := range []string{text[:start], text[end+1:]} {
		if !normalize.SpacedInputUnchanged(side) || normalize.ForMatching(side) != side {
			return false
		}
	}
	return true
}
