// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// rawQuerySecurityPairs splits before decoding. Escaped separators remain
// value data, while literal ampersands and semicolons delimit recoverable pairs.
// Unlike ParseQuery, malformed percent escapes cannot remove a pair.
type rawQuerySecurityPair struct {
	key, value string
	hasValue   bool
}

func rawQuerySecurityPairs(query string) []rawQuerySecurityPair {
	if query == "" {
		return nil
	}
	var values []rawQuerySecurityPair
	start := 0
	for i := 0; i < len(query); i++ {
		if query[i] != '&' && query[i] != ';' {
			continue
		}
		if i > start {
			key, value, hasValue := strings.Cut(query[start:i], "=")
			values = append(values, rawQuerySecurityPair{key: key, value: value, hasValue: hasValue})
		}
		start = i + 1
	}
	if start < len(query) {
		key, value, hasValue := strings.Cut(query[start:], "=")
		values = append(values, rawQuerySecurityPair{key: key, value: value, hasValue: hasValue})
	}
	return values
}

// decodedKnownSecretViews shares the bounded candidate graph used for pattern
// DLP. Matching encoded representations alone misses secrets inside a carrier.
func (s *Scanner) decodedKnownSecretViews(text string, decodes *decodingMemo) []spanTextView {
	return s.decodedKnownSecretViewsAfter(text, decodes, nil)
}

// knownViewInputs records the inputs one known-value check has already walked
// for its view list, with the memo's incomplete state at that walk. That state
// decides transferred candidate credit, so an input walked under another state
// is walked again.
type knownViewInputs map[string]bool

// decodedKnownSecretViewsAfter is decodedKnownSecretViews for a later root of
// the same view list. An input already walked for an earlier root under the
// same memo state yields the same views, and those already sit earlier in the
// list. Known-value matching keeps the first match and the first longest
// partial run, so the repeats cannot change a result. Their known-prefix
// pattern findings repeat earlier entries, which text DLP deduplicates before
// reporting; callers that report each finding separately pass nil.
func (s *Scanner) decodedKnownSecretViewsAfter(text string, decodes *decodingMemo, walked knownViewInputs) []spanTextView {
	var views []spanTextView
	s.visitDecodedKnownSecretViews(text, decodes, walked, func(view spanTextView) { views = append(views, view) })
	return views
}

// visitDecodedKnownSecretViews hands each view to visit as it is decoded, so a
// caller can check it and let it go. A few megabytes of base64 make hundreds of
// thousands of views.
func (s *Scanner) visitDecodedKnownSecretViews(text string, decodes *decodingMemo, walked knownViewInputs, visit func(spanTextView)) {
	// A root's decode run lives only for this call: the tag views below read
	// the run add(text) holds. Later checks recompute through the memo, whose
	// retained bytes stay charged, rather than holding graphs across checks.
	// The value records pattern coverage from a completed continuation. A
	// known-only view from an ordinary walk is seen but not yet inspected.
	seen := make(map[string]bool)
	minimum := min(minKnownSecretSubstringLen, s.minEnvSecretLen)
	// The root's tag views below repeat the root decode add(text) made.
	var rootRun decodedRun
	add := func(value string, root bool) {
		if decodes.stopRequested() {
			return
		}
		// Decoding cannot grow a candidate; shorter input cannot contain a
		// whole configured secret or an eligible partial-secret window.
		if len(value) < minimum {
			return
		}
		if walked != nil {
			incomplete := decodes.inspectionIncomplete()
			if state, ok := walked[value]; ok && state == incomplete {
				return
			}
			walked[value] = incomplete
		}
		// Complete decodes come from the graph pattern DLP shares, under its
		// own byte budget. Recovered prefixes walk a separate graph and may
		// use the completed base walk's unused candidate slots.
		var baseRun decodedRun
		base := decodes.decodeRun(value, true, 0, 0, &baseRun)
		if root {
			rootRun = baseRun
		}
		for _, decoded := range base {
			if decoded.encoding == encodingUnicodeTags {
				decoded.text = decodes.normalize(decoded.text)
			}
			if _, exists := seen[decoded.text]; !exists {
				seen[decoded.text] = false
			}
			visit(spanTextView{text: decoded.text, viewLabel: dlpViewLabel(decoded.encoding)})
		}
		var knownRun decodedRun
		if decodes.stopRequested() {
			return
		}
		// A complete ordinary walk with no known-only branch already contains
		// the known walk's eligible views in the same order. The known walk
		// only filters short views on this path and cannot spend more budget.
		if baseRun.key.knownMinimum != 0 && int(baseRun.key.knownMinimum) <= minimum &&
			!decodes.inspectionIncomplete() && !baseRun.knownOnlyBranch {
			return
		}
		for _, decoded := range decodes.decodeKnownSecretRunAfterBase(value, minimum, base, &knownRun, &baseRun) {
			if decodes.stopRequested() {
				return
			}
			covered, exists := seen[decoded.text]
			if knownRun.resumed && knownRun.complete && !covered {
				s.noteKnownPrefixPattern(decodes, decoded)
				covered = true
			}
			seen[decoded.text] = covered
			if exists {
				continue
			}
			visit(spanTextView{text: decoded.text, viewLabel: dlpViewLabel(decoded.encoding)})
		}
	}
	add(text, true)
	if decodes.stopRequested() {
		return
	}
	for _, decoded := range decodes.decodeAgain(text, rootRun) {
		if decodes.stopRequested() {
			return
		}
		if decoded.encoding == encodingUnicodeTags {
			for _, segment := range textDLPSegments(decodes.normalize(decoded.text)) {
				add(segment, false)
			}
		}
	}
	// Consume segments in the same order without allocating the complete
	// list. The decoder still owns its own budget and continuation state.
	visitKnownSeg := func(segment string, _ int) bool {
		if decodes.stopRequested() {
			return false
		}
		if segment != text {
			add(segment, false)
		}
		return true
	}
	if minimum < dlpMinSegmentLen || !func() bool {
		w, ok := decodes.lookupArenaWindow(text)
		return ok && w.arena.WalkLongSegments(text, w.rawL, w.rawR, minimum, visitKnownSeg)
	}() {
		walkTextDLPSegments(text, visitKnownSeg)
	}
}

// decodedSecretBatchViews and decodedSecretBatchBytes bound the decoded views a
// known-secret check holds before it searches them.
const (
	decodedSecretBatchViews = 1024
	decodedSecretBatchBytes = 1 << 20
)

// decodedSecretSearch finds the match a search of one complete view list would
// return, a batch of views at a time: the first configured secret that any view
// holds, its earliest whole match, or without one its earliest longest part.
type decodedSecretSearch struct {
	scanner *Scanner
	secrets []string
	decodes *decodingMemo
	views   []spanTextView
	bytes   int

	matched    bool
	index      int // the matched secret's position in secrets
	match      knownSecretMatch
	start, end int
	viewLabel  string
}

func (d *decodedSecretSearch) add(view spanTextView) {
	d.views = append(d.views, view)
	d.bytes += len(view.text)
	if len(d.views) >= decodedSecretBatchViews || d.bytes >= decodedSecretBatchBytes {
		d.flush()
	}
}

// addFrom is add for views of a derived text. Its label names that text, so a
// span's label identifies the string its offsets index.
func (d *decodedSecretSearch) addFrom(source string) func(spanTextView) {
	labels := make(map[string]string)
	return func(view spanTextView) {
		label, ok := labels[view.viewLabel]
		if !ok {
			label = sourceViewLabel(view.viewLabel, source)
			labels[view.viewLabel] = label
		}
		d.add(spanTextView{text: view.text, viewLabel: label})
	}
}

func (d *decodedSecretSearch) flush() {
	views := d.views
	if len(views) == 0 {
		return
	}
	hits := &knownValueWindowHits{views: views}
	// Only an earlier secret, or a better match of the same one, can replace
	// what an earlier batch found.
	last := len(d.secrets) - 1
	if d.matched {
		last = d.index
		if d.match.partialLen == 0 {
			last--
		}
	}
	for i := 0; i <= last && !d.decodes.stopRequested(); i++ {
		secret := d.secrets[i]
		match, start, end, label, ok := matchDecodedKnownSecret(secret, d.scanner.knownSecretWindows[secret], views, hits)
		if !ok {
			continue
		}
		if !d.matched || i < d.index || match.partialLen == 0 || match.partialLen > d.match.partialLen {
			d.matched, d.index, d.match, d.start, d.end, d.viewLabel = true, i, match, start, end, label
		}
		break
	}
	clear(views) // let the decoded text go
	d.views, d.bytes = views[:0], 0
}

// noteKnownPrefixPattern runs the ordinary pattern matchers on a completed
// continuation's views. A view seen in an earlier known-prefix walk may not
// have had pattern coverage, and the continuation no longer leaves a refusal.
func (s *Scanner) noteKnownPrefixPattern(decodes *decodingMemo, view decodedResult) {
	if s == nil || decodes == nil || decodes.inbound || decodes.stopRequested() {
		return
	}
	patterns := textDLPAllPatterns
	if decodes.reassemblyPatternSelected {
		patterns = decodes.reassemblyPatterns
	}
	var run normalizationRun
	found := markFromToken(decodes.matchDecodedKeyWithNormalization(decodedMatchKey{scanner: s, text: view.text, encoding: view.encoding, core: true}, &run), view.fromToken)
	found = append(found, markFromToken(decodes.matchDecodedForWithNormalization(s, view.text, view.encoding, patterns, &run), view.fromToken)...)
	if len(found) == 0 {
		return
	}
	decodes.knownPrefixFindings = append(decodes.knownPrefixFindings, found...)
}

// knownSecretRoots are the texts one known-secret check builds decoded views
// for. Each is a pure function of the checked text.
type knownSecretRoots struct {
	original, decoded, percent string
}

func newKnownSecretRoots(original string) knownSecretRoots {
	return makeKnownSecretRoots(original, normalize.ForDLP(original))
}

// Borrow only an exact ForDLP result. The two decodings still run on every call.
func (m *decodingMemo) knownRoots(original string) knownSecretRoots {
	if m != nil && m.shared != nil && !m.cardText {
		m.shared.mu.Lock()
		text, ok := m.shared.store.normalized[original]
		m.shared.mu.Unlock()
		if ok {
			return makeKnownSecretRoots(original, text)
		}
	}
	return newKnownSecretRoots(original)
}

func makeKnownSecretRoots(original, text string) knownSecretRoots {
	return knownSecretRoots{original: original, decoded: IterativeDecode(text), percent: iterativePercentDecode(text)}
}

// The fixpoint graph already provides encoding layers as separate views. Only
// plaintext and partial-secret matching remain; re-encoding every secret for
// every decoded view repeats work without adding a security view.
func matchDecodedKnownSecret(secret string, windows knownValueWindowIndex, views []spanTextView, hits *knownValueWindowHits) (knownSecretMatch, int, int, string, bool) {
	if start, end, label, ok := hits.indexWhole(secret, windows, views); ok {
		return knownSecretMatch{encoding: strings.TrimPrefix(label, ViewDLPNormalized+":")}, start, end, label, true
	}
	if start, end, length, label, ok := indexKnownValueSubstringWithHits(secret, windows, views, hits); ok {
		return knownSecretMatch{encoding: strings.TrimPrefix(label, ViewDLPNormalized+":"), partialLen: length}, start, end, label, true
	}
	return knownSecretMatch{}, 0, 0, "", false
}

// queryDLPSecurityViews lets exemptions inspect the same raw components and
// decoding targets as query DLP. Trust validation remains separate and strict.
func queryDLPSecurityViews(rawQuery string) []string {
	var views []string
	for _, pair := range rawQuerySecurityPairs(rawQuery) {
		for _, raw := range []string{pair.key, pair.value} {
			once := normalize.QueryUnescapePartial(raw)
			decoded := IterativeDecode(raw)
			views = append(views, raw, once, decoded, stripURLNoise(decoded))
			for _, candidate := range queryValueDecodedTargets(once) {
				views = append(views, candidate.text)
			}
			for _, candidate := range queryValueDecodedTargets(decoded) {
				views = append(views, candidate.text)
			}
			if raw != decoded {
				for _, candidate := range queryValueDecodedTargets(raw) {
					views = append(views, candidate.text)
				}
			}
		}
	}
	return views
}

// relabelKnownSecretViews names the text a set of decoded views came from, so
// a span's label identifies the string its offsets index.
func relabelKnownSecretViews(views []spanTextView, source string) []spanTextView {
	for i := range views {
		views[i].viewLabel = sourceViewLabel(views[i].viewLabel, source)
	}
	return views
}

func sourceViewLabel(label, source string) string {
	return spanViewLabel(ViewDLPNormalized, source, strings.TrimPrefix(label, ViewDLPNormalized+":"))
}
