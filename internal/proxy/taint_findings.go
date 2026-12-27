// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/httpstream"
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

// finishedSSEFindingKinds adds how a stream ended to the kinds it recorded. An
// early end says nothing by itself: no unread event was delivered. But wording
// is only excused beside evidence that is not a secret when the whole stream
// was read, so there an unread rest counts, whether the scan could not finish or
// the upstream broke off or an event was refused unread. Any other finding ends
// a stream on purpose, and a client that goes away, as when a user stops a
// reply, says nothing about the content.
func finishedSSEFindingKinds(ctx context.Context, recorded []session.HostileFindingKind, err error) []session.HostileFindingKind {
	kinds := session.MergeFindingKinds(recorded, sseTaintFindingKinds(err))
	unread := err != nil && !IsSSEStreamFinding(err) && !stoppedByClient(ctx, err) || sseFramingRejected(err)
	if unread && slices.Contains(kinds, session.FindingWording) && slices.Contains(kinds, session.FindingDLPInformational) {
		kinds = session.MergeFindingKinds(kinds, []session.HostileFindingKind{session.FindingInspectionIncomplete})
	}
	return kinds
}

// stoppedByClient reports whether a stream ended only because the client went
// away. A scan that this interrupts reports an unfinished scan as well, some as
// text that ends in the reason. One that failed on the content itself, such as
// on its nesting depth, still counts as unread even if the client has left. So
// does an upstream that broke off first: a stream cut by the client ends in a
// canceled or closed read, never in an unexpected end.
func stoppedByClient(ctx context.Context, err error) bool {
	if httpstream.ClientWriteFailed(err) || errors.Is(err, net.ErrClosed) {
		return true
	}
	if httpstream.Reason(ctx, err) != httpstream.Cancelled || errors.Is(err, io.ErrUnexpectedEOF) {
		return false
	}
	if !IsSSEStreamScanError(err) {
		return errors.Is(err, context.Canceled)
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, scanner.ErrTextDLPIncomplete) || strings.HasSuffix(err.Error(), context.Canceled.Error())
}

// sseFramingRejected reports whether an event was refused before it was read,
// for its size or for bytes that are not UTF-8.
func sseFramingRejected(err error) bool {
	return errors.Is(err, mcp.ErrSSEEventTooLarge) || errors.Is(err, mcp.ErrSSEInvalidUTF8)
}

// OnFinding itself establishes the old finding signal, even without a marker.
func observedSSEFindingKinds(err error) []session.HostileFindingKind {
	kinds := mcp.SSETaintFindingKinds(err)
	if len(kinds) == 0 {
		if sseFramingRejected(err) {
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
