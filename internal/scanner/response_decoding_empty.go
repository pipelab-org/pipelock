// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
)

// injectionEmptyViews finds the decoded views that add nothing to an outbound
// walk. "status=204" contains an escape, so a long log decodes into thousands
// of short runs. Each would take one of the walk's candidate slots, although
// decoding it further gives nothing and no pattern matches it.
//
// A view adds nothing when no pattern matches it or any view decoded from it, and
// the walk would inspect them all. That is decided by the walk's own expansion
// step, so it holds whatever slots are left. A view that reaches any limit of the
// walk or may hold compressed data is not decided here. It is admitted, charged
// and refused as before.
type injectionEmptyViews struct {
	ctx context.Context
	// unmatched proves that no pattern matches a text.
	unmatched func(string) bool
	// known holds the views decided before. A later copy of one adds nothing,
	// however deep it is: like the views in the queue, it was visited.
	known map[injectionEmptyView]struct{}
	// unread counts the views whose markup stayed, because it was taken once
	// already in their lineage.
	unread int
	// unchecked counts the bytes read since the scan was last seen to go on.
	unchecked int
}

// injectionEmptyView is a view that adds nothing. The text of its markup is taken
// once in a lineage, so a copy that can still lose its markup is another view. That
// makes a difference only if the view, or one decoded from it, has markup left.
type injectionEmptyView struct {
	text     string
	stripped bool
}

const (
	// Longer views share their lines with later ones in the walk's storage,
	// which its byte charge depends on, so they always take part in it.
	injectionEmptyMaxView = injectionLineMinView
	// injectionEmptyWork bounds the bytes one proof expands, as a multiple of
	// the view. An ordinary run ends after one or two steps.
	injectionEmptyWork = 8
)

// addsNothing reports that a view decoded from parent need not be admitted.
func (e *injectionEmptyViews) addsNothing(parent, view injectionDecodeView) bool {
	if len(view.text) >= injectionEmptyMaxView {
		return false
	}
	// The walk looks between the views it admits. A long text may have
	// thousands of others in between.
	if e.unchecked += len(view.text); e.unchecked >= responseBodyContextCheckBytes {
		if e.ctx.Err() != nil {
			return false
		}
		e.unchecked = 0
	}
	work := injectionEmptyWork * len(view.text)
	return e.empty(view.childOf(parent), &work)
}

// leftOut reports that a copy of a view was left out. Another one that the walk has no
// room for is then no gap: with the first in the queue, it would be a duplicate. A copy
// that had already lost its markup says nothing about one that has not.
func (e *injectionEmptyViews) leftOut(parent, view injectionDecodeView) bool {
	if e == nil || len(view.text) >= injectionEmptyMaxView {
		return false
	}
	if _, whole := e.known[injectionEmptyView{text: view.text}]; whole {
		return true
	}
	_, stripped := e.known[injectionEmptyView{view.text, true}]
	return stripped && strings.Contains(view.childOf(parent).applied, injectionHTMLTextLabel)
}

func (e *injectionEmptyViews) empty(view injectionDecodeView, work *int) bool {
	this := injectionEmptyView{view.text, strings.Contains(view.applied, injectionHTMLTextLabel)}
	if _, ok := e.known[injectionEmptyView{text: view.text}]; ok {
		return true
	}
	if _, ok := e.known[this]; ok {
		e.unread++
		return true
	}
	if view.depth > responseDecodeMaxDepth || len(view.text) > *work || fileinspect.PrefixKind([]byte(view.text)) != "" {
		return false
	}
	*work -= len(view.text)
	// This includes a view the pass before this walk has matched: a copy with
	// another label may follow, whose finding is reported under that label.
	if !e.unmatched(view.text) {
		return false
	}
	unread := e.unread
	if this.stripped && strings.Contains(view.text, "<") {
		e.unread++
	}
	// Whether a compressed carrier is read depends on the text around it, and
	// reading one takes work that only the walk counts. So this only looks for one.
	probe := compressionWalk{ctx: context.Background(), probing: true, source: &compressionSourceRef{text: view.text}}
	children, outcome := expandResponseDecodeStep(context.Background(), view.text, responseDecodeStepOptions{
		applied: view.applied, additionalInjection: true, recoverQP: true, compression: &probe,
	})
	if outcome.Truncated || probe.touched || probe.issue.kind != "" {
		return false
	}
	for _, child := range children {
		if child.text != "" && !e.empty(child.childOf(view), work) {
			return false
		}
	}
	if len(e.known) < maxDecodeCandidates {
		if e.known == nil {
			e.known = make(map[injectionEmptyView]struct{})
		}
		this.stripped = this.stripped && e.unread != unread
		e.known[this] = struct{}{}
	}
	return true
}
