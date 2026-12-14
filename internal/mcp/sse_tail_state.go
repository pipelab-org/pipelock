// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"errors"
	"fmt"

	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// sseTailIncompleteNote is appended to every finding a degraded stream reports.
const sseTailIncompleteNote = "cross-event inspection incomplete"

// sseTailState holds what one inbound event stream retains across events:
// a budget shared by every tail of the stream, and whether a tail had to
// fall back to its raw window.
//
// Block closes before the next event needs the lost window. Streams that
// continue report the loss once and mark later deliveries as incomplete.
type sseTailState struct {
	budget   *normalize.StreamTailBudget
	lost     error
	degraded bool
}

func newSSETailState() *sseTailState {
	return &sseTailState{budget: normalize.NewStreamTailBudget(0)}
}

// tail returns an empty tail charged to the stream's budget.
func (s *sseTailState) tail() normalize.StreamTail { return normalize.NewStreamTail(s.budget) }

// fieldTails returns field tails charged to the stream's budget.
func (s *sseTailState) fieldTails() *extract.FieldTails {
	tails := extract.NewFieldTails("")
	tails.UseBudget(s.budget)
	return tails
}

// retain advances tail by value, or replaces it when reset is set, and
// records a fallback to the raw window.
func (s *sseTailState) retain(tail *normalize.StreamTail, value, separator string, reset bool) {
	if reset {
		tail.Reset()
	}
	if err := tail.Retain(value, separator, rollingTailSize); err != nil && s.lost == nil {
		s.lost = err
	}
}

// observe runs before an event is scanned. It returns the warning to
// report, once, when an earlier event left a tail without its full window.
//
// When block is set the loss is not a warning: it returns an
// ErrSSEStreamScanError, so the stream closes as it does for every other
// incomplete inspection. Warn and exempt streams keep forwarding.
func (s *sseTailState) observe(base error, block bool, fields ...*extract.FieldTails) error {
	if s.degraded {
		return nil
	}
	lost := s.lost
	for _, tails := range fields {
		if lost == nil {
			lost = tails.TailLost()
		}
	}
	if lost == nil {
		return nil
	}
	if block {
		return fmt.Errorf("%w: cross-event inspection incomplete: %w", ErrSSEStreamScanError, lost)
	}
	s.degraded = true
	return sseFindingCause(fmt.Errorf("%w: %w; the stream is forwarded and later events are inspected without the full cross-event window (action=warn)", base, lost),
		session.FindingInspectionIncomplete)
}

// marker is the warned finding attached to each later event of a degraded
// stream, so a confirmed event is never recorded as fully inspected.
func (s *sseTailState) marker(base error) error {
	if !s.degraded {
		return nil
	}
	return sseFindingCause(fmt.Errorf("%w: %s (action=warn)", base, sseTailIncompleteNote), session.FindingInspectionIncomplete)
}

// mark adds the incomplete-inspection cause to a finding of a degraded
// stream. Errors that are not findings, and findings already carrying the
// cause, are returned unchanged.
func (s *sseTailState) mark(err error, base error) error {
	if !s.degraded || err == nil || !errors.Is(err, base) || errors.Is(err, sseFindingMarkers[session.FindingInspectionIncomplete]) {
		return err
	}
	return sseFindingCause(fmt.Errorf("%w; %s", err, sseTailIncompleteNote), session.FindingInspectionIncomplete)
}
