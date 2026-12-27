// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"errors"
	"slices"

	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

func responseScanFindingKinds(result scanner.ResponseScanResult) []session.HostileFindingKind {
	if result.Clean {
		return nil
	}
	// Buffered handlers refuse the response when inspection fails. Keep any
	// wording matches from completed checks, including those retained by Shield.
	var kinds []session.HostileFindingKind
	if len(result.Matches) > 0 {
		kinds = append(kinds, session.FindingWording)
	}
	if len(kinds) == 0 {
		if result.Failed() {
			return nil
		}
		kinds = append(kinds, session.FindingUnattributed)
	}
	return session.MergeFindingKinds(kinds)
}

// Content findings expose aggregate markers. Preserve framing causes exposed
// by sentinels, without parsing attacker-influenced error text for content kinds.
func sseTaintFindingKinds(err error) []session.HostileFindingKind {
	if IsSSEStreamFinding(err) {
		return observedSSEFindingKinds(err)
	}
	return nil
}

// finishedSSEFindingKinds adds how a stream ended to the kinds it recorded. A
// scan that could not finish says nothing by itself: the unread event was not
// delivered. But wording is only excused beside evidence that is not a secret
// when the whole stream was read, so there the unread rest counts.
func finishedSSEFindingKinds(recorded []session.HostileFindingKind, err error) []session.HostileFindingKind {
	kinds := session.MergeFindingKinds(recorded, sseTaintFindingKinds(err))
	// A non-finding error means the stream did not reach clean EOF. This covers
	// upstream read failures, cancellation and downstream write failures without
	// changing their transport outcome classification. A finding error is an
	// intentional policy stop, not evidence of an unread tail.
	if err != nil && !IsSSEStreamFinding(err) && slices.Contains(kinds, session.FindingWording) && slices.Contains(kinds, session.FindingDLPInformational) {
		kinds = session.MergeFindingKinds(kinds, []session.HostileFindingKind{session.FindingInspectionIncomplete})
	}
	return kinds
}

// OnFinding itself establishes the old finding signal, even without a marker.
func observedSSEFindingKinds(err error) []session.HostileFindingKind {
	kinds := mcp.SSETaintFindingKinds(err)
	if len(kinds) == 0 {
		if errors.Is(err, mcp.ErrSSEEventTooLarge) || errors.Is(err, mcp.ErrSSEInvalidUTF8) {
			return nil
		}
		kinds = append(kinds, session.FindingUnattributed)
	}
	return session.MergeFindingKinds(kinds)
}

// sseStreamFindingIsWording reports whether an SSE stream finding carries a
// prompt-injection wording cause. Audit text names wording only for those; a
// stream stopped by DLP or by framing limits is a response scan finding.
func sseStreamFindingIsWording(err error) bool {
	return slices.Contains(mcp.SSETaintFindingKinds(err), session.FindingWording)
}

func upstreamResponseFindingKinds(result scanner.ResponseScanResult) []session.HostileFindingKind {
	if result.Failed() {
		return nil
	}
	return responseScanFindingKinds(result)
}
