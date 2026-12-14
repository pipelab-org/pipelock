// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"unicode/utf8"
)

// responseDeltaLiterals are the literal searches one scan completed on text.
// A key with fold set was searched in responseSimpleFold(text).
type responseDeltaLiterals struct {
	text  string
	known responseLiteralMemo
}

const (
	// responseLiteralDeltaMaxEdits bounds the windows one literal checks.
	responseLiteralDeltaMaxEdits = 8
	// responseLiteralDeltaFoldBytes is the folded context kept on each side
	// of an edit. A folded literal of at most this many bytes plus one can
	// be decided from it.
	responseLiteralDeltaFoldBytes = 64
)

// responseLiteralDelta decides whether a literal occurs in text from a
// completed search of parent that did not find it.
//
// text is parent with edits applied, and every run between edits is byte for
// byte the parent's run: newResponseLiteralDelta compares them itself. An
// occurrence of a literal in text therefore either lies inside one unchanged
// run, where parent would hold the same occurrence, or it holds a changed
// byte or crosses an edit point. The second kind lies within len(literal)-1
// bytes of that edit, so searching those bytes decides the literal exactly.
//
// Folding maps one rune at a time, and an invalid byte is one rune. With
// every edit offset on a rune boundary of both texts, the fold of each text
// is the concatenation of the folds of its runs and edits, so the argument
// carries over to the folded text. A folded byte comes from one rune of at
// most utf8.UTFMax source bytes: utf8.UTFMax source bytes per folded byte of
// context always reach far enough.
type responseLiteralDelta struct {
	known     responseLiteralMemo
	text      string
	edits     []matchingEdit
	identical bool
	folds     []string
	foldReady bool
	foldOK    bool
	boundary  bool
}

func newResponseLiteralDelta(view *responseDeltaView, text string) *responseLiteralDelta {
	if view == nil || len(view.literals) == 0 {
		return nil
	}
	parent := view.parent
	edits := view.edits
	if len(edits) > responseLiteralDeltaMaxEdits {
		// A rolling view drops a prefix and appends. The general alignment
		// can split that into many edits when the text repeats itself.
		var ok bool
		if edits, ok = responseRollingEdits(parent, text); !ok {
			return nil
		}
	}
	boundary := true
	p, c, changed := 0, 0, 0
	for _, edit := range edits {
		if edit.sourceStart < p || edit.viewStart < c || edit.sourceEnd < edit.sourceStart || edit.viewEnd < edit.viewStart ||
			edit.sourceEnd > len(parent) || edit.viewEnd > len(text) ||
			parent[p:edit.sourceStart] != text[c:edit.viewStart] {
			return nil
		}
		boundary = boundary && responseRuneBoundary(parent, edit.sourceStart) && responseRuneBoundary(parent, edit.sourceEnd) &&
			responseRuneBoundary(text, edit.viewStart) && responseRuneBoundary(text, edit.viewEnd)
		changed += edit.viewEnd - edit.viewStart
		p, c = edit.sourceEnd, edit.viewEnd
	}
	if parent[p:] != text[c:] {
		return nil
	}
	// Past this share of the text a whole search costs about the same.
	if changed > len(text)/4 {
		return nil
	}
	return &responseLiteralDelta{known: view.literals, text: text, edits: edits, identical: len(edits) == 0, boundary: boundary}
}

// responseRollingEdits aligns text as a suffix of parent followed by new
// bytes. It only proposes an alignment; the caller compares every run.
func responseRollingEdits(parent, text string) ([]matchingEdit, bool) {
	if len(text) < responseDeltaLook {
		return nil, false
	}
	anchor := text[:responseDeltaLook]
	for from, tries := 0, 0; tries < responseLiteralDeltaMaxEdits; tries++ {
		at := strings.Index(parent[from:], anchor)
		if at < 0 {
			return nil, false
		}
		drop := from + at
		if kept := len(parent) - drop; kept <= len(text) && parent[drop:] == text[:kept] {
			return []matchingEdit{
				{sourceStart: 0, sourceEnd: drop},
				{sourceStart: len(parent), sourceEnd: len(parent), viewStart: kept, viewEnd: len(text)},
			}, true
		}
		from = drop + 1
	}
	return nil, false
}

// contains reports whether literal occurs in the text (or its fold), and
// whether it could decide that. An undecided literal takes the full search.
func (d *responseLiteralDelta) contains(literal string, fold bool) (found, decided bool) {
	if literal == "" {
		return false, false
	}
	if present, known := d.known[responseLiteralKey{text: literal, fold: fold}]; !known || present {
		return false, false
	}
	if d.identical {
		return false, true
	}
	reach := len(literal) - 1
	if !fold {
		for _, edit := range d.edits {
			if edit.sourceStart == 0 && edit.viewStart == 0 && edit.viewEnd == 0 {
				// Pure prefix deletion cannot create a new literal occurrence at byte 0.
				continue
			}
			if strings.Contains(d.text[max(0, edit.viewStart-reach):min(len(d.text), edit.viewEnd+reach)], literal) {
				return true, true
			}
		}
		return false, true
	}
	if reach > responseLiteralDeltaFoldBytes || !d.boundary {
		return false, false
	}
	if !d.foldReady {
		d.foldReady = true
		d.folds, d.foldOK = d.foldWindows()
	}
	if !d.foldOK {
		return false, false
	}
	for _, window := range d.folds {
		if strings.Contains(window, literal) {
			return true, true
		}
	}
	return false, true
}

// foldWindows folds the text around each edit, cut only on rune boundaries so
// each window is a slice of the whole text's fold.
func (d *responseLiteralDelta) foldWindows() ([]string, bool) {
	const reach = responseLiteralDeltaFoldBytes * utf8.UTFMax
	windows := make([]string, 0, len(d.edits))
	for _, edit := range d.edits {
		if edit.sourceStart == 0 && edit.viewStart == 0 && edit.viewEnd == 0 {
			// Pure prefix deletion cannot create a new folded literal occurrence at byte 0.
			continue
		}
		window, ok := alignResponseRegexpRange(d.text, regexpWindowRange{max(0, edit.viewStart-reach), min(len(d.text), edit.viewEnd+reach)})
		if !ok {
			return nil, false
		}
		windows = append(windows, responseSimpleFold(d.text[window.start:window.end]))
	}
	return windows, true
}
