// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"slices"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// tagSegment is a segment of the normalized text of a tag view.
type tagSegment struct {
	text, view, tagged string
}

// tagSegmentWalk decodes the segments of tag views, the texts with their Unicode
// tag characters decoded.
//
// Most segments of a tag view hold none of the hidden text. They are also segments
// of the text without its tags, and get the checks that they would get if there were
// no tags at all. So the segments with hidden text come first, and they alone
// decide whether the walk is complete. Otherwise the ordinary words of a long text
// would use up the allowance, and one flag emoji would have it refused.
type tagSegmentWalk struct {
	seen      *decodeSeen
	opts      decodePhaseOptions
	out       []decodedResult
	consumed  int
	tagged    []string            // tag views whose segments are not listed yet
	ordinary  map[string]struct{} // segments of the texts without their tags
	hiddenCut bool                // a tag view was dropped because it did not fit
}

// decodeTagSegmentViews discovers segments in every tag view of s, including tags
// inside encoded segments and additional tag layers revealed during the walk. prior
// holds the views of s. The walk is iterative; each distinct segment and decoded
// result spends the existing candidate and byte budgets before it contributes
// another expansion. With keyword sources, each segment keeps its edge back to the
// tag view.
func decodeTagSegmentViews(s string, prior []decodedResult, seen *decodeSeen, opts decodePhaseOptions) ([]decodedResult, bool) {
	if !slices.ContainsFunc(prior, func(d decodedResult) bool { return d.encoding == encodingUnicodeTags }) {
		return nil, true
	}
	w := &tagSegmentWalk{seen: seen, opts: opts, ordinary: make(map[string]struct{})}
	w.addOrdinary(s)
	w.note(prior)

	var rest []tagSegment
	for len(w.tagged) > 0 {
		hidden, ordinary := w.next()
		rest = append(rest, ordinary...)
		for _, segment := range hidden {
			if !w.expand(segment) {
				return w.out, false
			}
		}
	}
	// The rest is read as far as the allowance goes. Hidden text that turns up
	// while an ordinary segment is decoded is not ordinary: it is read now, and
	// the walk is incomplete when it does not fit. Leaving it queued behind the
	// remaining ordinary segments would drop it and still report the walk complete.
	for i := 0; i < len(rest); i++ {
		ok := w.expand(rest[i])
		if w.hiddenCut || !w.takeHidden(&rest) {
			return w.out, false
		}
		if !ok {
			return w.out, true
		}
	}
	return w.out, true
}

// takeHidden decodes the hidden segments of tag views queued by the expansion
// just finished, and appends the ordinary segments of those views to rest.
func (w *tagSegmentWalk) takeHidden(rest *[]tagSegment) bool {
	for len(w.tagged) > 0 {
		hidden, ordinary := w.next()
		*rest = append(*rest, ordinary...)
		for _, segment := range hidden {
			if !w.expand(segment) {
				return false
			}
		}
	}
	return true
}

// note queues the tag views among views and lists the ordinary segments of the
// texts they come from. A tag view is no such text: its hidden text is in the open.
func (w *tagSegmentWalk) note(views []decodedResult) {
	for _, d := range views {
		if d.encoding == encodingUnicodeTags {
			w.tagged = append(w.tagged, d.text)
		} else {
			w.addOrdinary(d.text)
		}
	}
}

func (w *tagSegmentWalk) shortest() int { return max(w.opts.minPrefix, 10) }

func (w *tagSegmentWalk) addOrdinary(text string) {
	if !normalize.ContainsTags(text) {
		return
	}
	for _, view := range textDLPEncodingSegmentViews(normalize.ForDLP(text)) { // strips the tags
		walkTextDLPSegments(view.text, func(segment string, _ int) bool {
			if len(segment) >= w.shortest() {
				w.ordinary[segment] = struct{}{}
			}
			return true
		})
	}
}

// next takes one tag view and lists its segments, those with hidden text apart.
func (w *tagSegmentWalk) next() (hidden, ordinary []tagSegment) {
	tagged := w.tagged[0]
	w.tagged = w.tagged[1:]
	for _, view := range textDLPEncodingSegmentViews(normalize.ForDLP(tagged)) {
		walkTextDLPSegments(view.text, func(text string, _ int) bool {
			if len(text) < w.shortest() || w.seen.has(text) {
				return true
			}
			segment := tagSegment{text: text, view: view.text, tagged: tagged}
			if _, ok := w.ordinary[text]; ok {
				ordinary = append(ordinary, segment)
			} else {
				hidden = append(hidden, segment)
			}
			return true
		})
	}
	return hidden, ordinary
}

// expand decodes one segment. It reports false when the allowance ends the walk.
func (w *tagSegmentWalk) expand(segment tagSegment) bool {
	if w.seen.has(segment.text) {
		return true
	}
	if len(w.out) >= maxDecodeCandidates || len(segment.text) > maxDecodeTotalBytes-w.consumed {
		return false
	}
	w.seen.add(segment.text)
	before := len(w.out)
	root := decodedResult{text: segment.text, encoding: encodingUnicodeTags}
	if sources := w.opts.sources; sources != nil {
		sources.add(segment.tagged, segment.view, "projection")
		root.source = sources.add(segment.view, segment.text, keywordSegment)
	}
	w.out = append(w.out, root)
	var walked bool
	w.out, walked = runDecodeWalk(w.opts.mode, []string{segment.text}, nil, w.seen, w.opts.includeURL, w.opts.minPrefix, true, w.out, w.opts.sources)
	for i := before; i < len(w.out); i++ {
		if len(w.out[i].text) > maxDecodeTotalBytes-w.consumed {
			// The view that does not fit is unread. A tag view here is hidden
			// text, including one produced while decoding an ordinary segment.
			if w.out[i].encoding == encodingUnicodeTags {
				w.hiddenCut = true
			}
			w.out = w.out[:i]
			w.note(w.out[before:])
			return false
		}
		w.consumed += len(w.out[i].text)
	}
	w.note(w.out[before:])
	return walked
}
