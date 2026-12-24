// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"slices"
	"unicode/utf8"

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
	hiddenCut bool                // the allowance ended in a segment with tags inside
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

	complete := w.finish()
	return w.out, complete
}

// finish reads the queued tag views, those that turn up on the way included, and
// reports whether it read all hidden text that it came across.
func (w *tagSegmentWalk) finish() bool {
	var rest []tagSegment
	if !w.readHidden(&rest) {
		return false
	}
	// The rest is read as far as the allowance goes. Decoding an ordinary segment
	// can turn up hidden text, which is read before the next one.
	for i := 0; i < len(rest); i++ {
		walked := w.expand(rest[i])
		if w.hiddenCut || !w.readHidden(&rest) {
			return false
		}
		if !walked {
			break
		}
	}
	return true
}

// readHidden decodes the hidden segments of the queued tag views and adds the
// ordinary ones to rest. It reports false when the allowance ends first.
func (w *tagSegmentWalk) readHidden(rest *[]tagSegment) bool {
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
			if w.ordinarySegment(text) {
				ordinary = append(ordinary, segment)
			} else {
				hidden = append(hidden, segment)
			}
			return true
		})
	}
	return hidden, ordinary
}

// Subdivision flags are spelled with tag characters after U+1F3F4. The decoded
// letters are the only difference from the ordinary segment, and they are not
// hidden text. Any other insertion stays hidden.
var subdivisionFlagLetters = []string{"gbeng", "gbsct", "gbwls"}

func (w *tagSegmentWalk) ordinarySegment(text string) bool {
	if _, ok := w.ordinary[text]; ok {
		return true
	}
	for ordinary := range w.ordinary {
		if flagLettersOnly(text, ordinary) {
			return true
		}
	}
	return false
}

func flagLettersOnly(segment, ordinary string) bool {
	gap := len(segment) - len(ordinary)
	if gap <= 0 || gap%5 != 0 {
		return false
	}
	i, j := 0, 0
	for i < len(segment) && j <= len(ordinary) {
		if j < len(ordinary) && segment[i] == ordinary[j] {
			i++
			j++
			continue
		}
		if !subdivisionFlagAt(segment[i:]) || !blackFlagBefore(ordinary, j) {
			return false
		}
		i += 5
	}
	return i == len(segment) && j == len(ordinary)
}

func subdivisionFlagAt(s string) bool {
	for _, letters := range subdivisionFlagLetters {
		if len(s) >= len(letters) && s[:len(letters)] == letters {
			return true
		}
	}
	return false
}

func blackFlagBefore(s string, at int) bool {
	r, size := utf8.DecodeLastRuneInString(s[:at])
	return size > 0 && r == '\U0001F3F4'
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
	fits := before
	for fits < len(w.out) && len(w.out[fits].text) <= maxDecodeTotalBytes-w.consumed {
		w.consumed += len(w.out[fits].text)
		fits++
	}
	if walked = walked && fits == len(w.out); !walked {
		w.hiddenCut = w.hiddenCut || slices.ContainsFunc(w.out[before:], func(d decodedResult) bool { return normalize.ContainsTags(d.text) })
	}
	w.out = w.out[:fits]
	w.note(w.out[before:])
	return walked
}
