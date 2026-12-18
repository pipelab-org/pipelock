// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// refScanA2AStreamBaseline is ScanA2AStreamWithOptions as it stood before the
// stream pipeline reused number-tail results and fixed-window card passes. It
// is the differential oracle for the production stream: with shared false it
// performs every scan from scratch, so any cache, arena or clean proof in the
// production path must reproduce its verdicts, findings and warnings exactly.
func refScanA2AStreamBaseline(ctx context.Context, body io.Reader, w io.Writer, flusher http.Flusher, sc *scanner.Scanner, opts A2AStreamOptions, shared bool) error {
	ctx = scanner.WithInboundDirection(ctx)
	cfg := opts.Config
	if cfg == nil || !cfg.Enabled {
		// A2A scanning disabled: share the generic-SSE chunked
		// passthrough so per-read flushing preserves SSE TTFB. After the
		// SSE-streaming activation gate was decoupled from
		// response_scanning.enabled, this branch is now reachable for
		// disabled-A2A SSE responses; bare io.Copy would let the server's
		// bufio.Writer batch chunks and reintroduce the TTFB stall the
		// decoupling was meant to fix.
		return passthroughSSE(ctx, body, w, flusher)
	}

	reader := transport.NewSSEReader(body)
	tails := newSSETailState()
	injectionTail := newSSEInjectionTail(tails)
	rollingDLP := tails.tail()
	// The card view is padded by the same bytes as the text it mirrors.
	rollingCards := tails.tail()
	var cardTail string
	var numberTail string
	var numberCardTail string
	var previousLastNumber bool
	// The tails above join every string of an event, keys included, so a
	// field name always sits between two halves of a split artifact text.
	// The field tails join each JSON field only with its own earlier content.
	fieldTail := tails.fieldTails()
	fieldInjectionTail := tails.fieldTails()
	fieldInjRolling := make(map[string]*scanner.RollingResponse)
	// Without shared stream decodes every scan runs from scratch: no arena,
	// clean-proof or prior-result reuse can stand in for a scan.
	eventCtx, nextEventDecodes, releaseEventDecodes := ctx, func() {}, func() {}
	if shared {
		eventCtx, nextEventDecodes, releaseEventDecodes = scanner.WithStreamSharedDecodes(ctx)
	}
	defer releaseEventDecodes()

	for {
		nextEventDecodes()
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		event, err := reader.ReadMessage()
		if errors.Is(err, io.EOF) {
			// EOF can race with cancellation while the read is in flight.
			return ctx.Err()
		}
		if err != nil {
			return fmt.Errorf("a2a stream read: %w", err)
		}

		var warnedFinding error
		// Budget loss follows the configured A2A action: block closes like
		// any incomplete inspection, warn forwards with the warning.
		budgetBlock := a2aDefaultAction(cfg) == config.ActionBlock
		if loss := tails.observe(ErrA2AStreamFinding, budgetBlock, fieldTail, fieldInjectionTail); loss != nil {
			if budgetBlock {
				return loss
			}
			if opts.Warning.OnFinding != nil {
				opts.Warning.OnFinding(loss)
			}
		}
		var warnedMatches []scanner.TextDLPMatch
		recordNumberOnly := func(matches []scanner.TextDLPMatch) bool {
			if !scanner.OnlyInformational(matches) {
				return false
			}
			fresh := keepNewSSEDLPFindings(scanner.TextDLPResult{InformationalMatches: matches}, warnedMatches, nil, "", "")
			matches = fresh.Findings()
			if len(matches) > 0 {
				warnedMatches = append(warnedMatches, matches...)
				findingErr := fmt.Errorf("%w: informational JSON card run (action=warn)", sseFindingCause(ErrA2AStreamFinding, session.FindingDLP))
				if !scanner.OnlyNumberOnlyCardRuns(matches) {
					findingErr = fmt.Errorf("%w: dlp (action=warn): %s", sseFindingCause(ErrA2AStreamFinding, session.FindingDLP), sseDLPMatchNames(matches))
				}
				warnedFinding = errors.Join(warnedFinding, findingErr)
				sc.EmitTextDLPWarnMatches(ctx, matches)
				if opts.Warning.OnFinding != nil {
					opts.Warning.OnFinding(findingErr)
				}
			}
			return true
		}

		// Field-walk the event data payload.
		eventResult := scanA2ABody(eventCtx, event, sc, cfg, nil)
		if !eventResult.Clean {
			if eventResult.InspectionIncomplete {
				return fmt.Errorf("%w: %s", ErrSSEStreamScanError, eventResult.Reason)
			}
			if eventResult.ScanError != "" {
				return fmt.Errorf("%w: response scan incomplete: %s", ErrSSEStreamScanError, eventResult.ScanError)
			}
			if len(eventResult.InjectFindings) > 0 || len(eventResult.URLFindings) > 0 || eventResult.EntropyFinding != nil || eventResult.BudgetExceeded || !recordNumberOnly(eventResult.DLPFindings) {
				return fmt.Errorf("%w: %s", sseFindingCause(ErrA2AStreamFinding, A2ATaintFindingKinds(eventResult)...), eventResult.Reason)
			}
		}

		// Scan the canonical full-event text (event:/id:/retry: plus the
		// data: payload). scanA2ABody only inspects the JSON data payload,
		// so metadata-field injection (prompt-injection in id:, DLP in
		// event:) would otherwise slip through - same class of bypass as
		// external review finding #2 on the generic SSE path.
		canonical := canonicalSSEEventText(event, reader)
		cardCanonical := canonicalSSEEventText([]byte(jsonnumber.CardView(string(event), extract.MaxExtractDepth)), reader)
		// SSE metadata is string-valued (WHATWG server-sent events). Inspect
		// each value before envelope joins can remove a credential boundary.
		for _, metadata := range []string{reader.LastEventID(), reader.LastEventType(), reader.LastRetry()} {
			dlpResult := sc.ScanTextForDLP(eventCtx, metadata)
			if err := dlpResult.Err(); err != nil {
				return fmt.Errorf("%w: %w", ErrSSEStreamScanError, err)
			}
			if !dlpResult.Clean {
				return fmt.Errorf("%w: dlp in sse metadata: %s", sseFindingCause(ErrA2AStreamFinding, session.FindingDLP), sseDLPMatchNames(dlpResult.Findings()))
			}
		}
		if injResult := sc.ScanResponse(ctx, canonical); !injResult.Clean {
			if injResult.Failed() {
				return fmt.Errorf("%w: response scan incomplete: %s", ErrSSEStreamScanError, injResult.ScanError)
			}
			return fmt.Errorf("%w: injection in sse metadata: %s",
				sseFindingCause(ErrA2AStreamFinding, session.FindingWording), sseInjectionNames(injResult.Matches))
		}
		dlpResult := sc.ScanTextForDLPWithCardView(eventCtx, canonical, cardCanonical)
		if err := dlpResult.Err(); err != nil {
			return fmt.Errorf("%w: %w", ErrSSEStreamScanError, err)
		}
		if len(dlpResult.Findings()) > 0 && !recordNumberOnly(dlpResult.Findings()) {
			return fmt.Errorf("%w: dlp in sse metadata: %s",
				sseFindingCause(ErrA2AStreamFinding, session.FindingDLP), sseDLPMatchNames(dlpResult.Findings()))
		}

		// Rolling injection tails inspect both word-separated and adjacent
		// event text. DLP text joins without a separator. The card
		// view separates a seam only when it touches a JSON number.
		currentText, currentCardText, currentFirstNumber, currentLastNumber, currentTruncated := extractTextViewsFromEvent(event)
		if currentTruncated {
			return fmt.Errorf("%w: input exceeds maximum inspectable nesting depth", ErrSSEStreamScanError)
		}
		var crossInjectionMatches []scanner.ResponseMatch
		var responseWork scanner.ResponseEvent
		if currentText != "" {
			for i, view := range injectionTail.views(currentText) {
				tailResult := injectionTail.scan[i].ScanEvent(ctx, sc, view, "", nil, &responseWork)
				if tailResult.Failed() {
					return fmt.Errorf("%w: response scan incomplete: %s", ErrSSEStreamScanError, tailResult.ScanError)
				}
				crossInjectionMatches = appendUniqueResponseViewMatches(crossInjectionMatches, tailResult.Matches)
			}
		}
		frame := extract.ParseFieldTailFrame(event)
		for _, view := range fieldInjectionTail.Views(frame) {
			var tailResult scanner.ResponseScanResult
			var rolling *scanner.RollingResponse
			if view.Key != "" {
				rolling = fieldInjRolling[view.Key]
				if rolling == nil && len(fieldInjRolling) < 2*(extract.FieldTailMaxPaths+4) {
					rolling = &scanner.RollingResponse{}
					fieldInjRolling[view.Key] = rolling
				}
			}
			if rolling != nil {
				tailResult = rolling.ScanEvent(ctx, sc, view.Joined, "", nil, &responseWork)
			} else {
				tailResult = sc.ScanResponse(ctx, view.Joined)
			}
			if tailResult.Failed() {
				return fmt.Errorf("%w: response scan incomplete: %s", ErrSSEStreamScanError, tailResult.ScanError)
			}
			crossInjectionMatches = appendUniqueResponseViewMatches(crossInjectionMatches, tailResult.Matches)
		}
		if len(crossInjectionMatches) > 0 {
			return fmt.Errorf("%w: cross-event injection detected: %s", sseFindingCause(ErrA2AStreamFinding, session.FindingWording), sseInjectionNames(crossInjectionMatches))
		}
		if dlpTail := rollingDLP.String(); dlpTail != "" && currentText != "" {
			cardBoundary := jsonnumber.CardBoundary(previousLastNumber, currentFirstNumber)
			dlpResult := refScanA2ARollingDLPBaseline(eventCtx, sc, dlpTail, currentText, cardTail+cardBoundary+currentCardText)
			if err := dlpResult.Err(); err != nil {
				return fmt.Errorf("%w: %w", ErrSSEStreamScanError, err)
			}
			if len(dlpResult.Findings()) > 0 && scanner.CardRunAction(dlpResult.Findings(), config.ActionBlock) == config.ActionWarn {
				var err error
				dlpResult, err = scanNewSSEDLPWarnings(eventCtx, sc, dlpResult, sseDLPContinuation{tail: dlpTail, value: currentText, cardTail: cardTail, cardValue: cardBoundary + currentCardText, typed: true, current: eventResult.DLPFindings}, GenericSSEScanOptions{})
				if err != nil {
					return err
				}
			}
			if len(dlpResult.Findings()) > 0 && !recordNumberOnly(dlpResult.Findings()) {
				if scanner.HasInspectionLimit(dlpResult.Findings()) {
					return sseDLPFindingError(dlpResult.Findings(), "cross-event dlp")
				}
				return fmt.Errorf("%w: cross-event dlp detected: %s",
					sseFindingCause(ErrA2AStreamFinding, session.FindingDLP), sseDLPMatchNames(dlpResult.Findings()))
			}
		}
		// A2A status and part wrappers put string metadata before each numeric
		// value. Carry the typed numeric leaves across the event seam so that
		// those wrapper fields cannot hide a split card.
		numberText, numberCard := extract.JSONNumberStreamViews(event)
		if numberTail != "" && numberText != "" {
			result := sc.ScanTextForDLPWithTypedCardView(eventCtx, numberTail+numberText, numberCardTail+jsonnumber.NumberBoundary+numberCard)
			if err := result.Err(); err != nil {
				return fmt.Errorf("%w: %w", ErrSSEStreamScanError, err)
			}
			if len(result.Findings()) > 0 && scanner.CardRunAction(result.Findings(), config.ActionBlock) == config.ActionWarn {
				var err error
				result, err = scanNewSSEDLPWarnings(eventCtx, sc, result, sseDLPContinuation{tail: numberTail, value: numberText, cardTail: numberCardTail, cardValue: jsonnumber.NumberBoundary + numberCard, typed: true, current: eventResult.DLPFindings}, GenericSSEScanOptions{})
				if err != nil {
					return err
				}
			}
			if len(result.Findings()) > 0 && !recordNumberOnly(result.Findings()) {
				if scanner.HasInspectionLimit(result.Matches) {
					return sseDLPFindingError(result.Findings(), "cross-event dlp")
				}
				return fmt.Errorf("%w: cross-event dlp detected: %s", sseFindingCause(ErrA2AStreamFinding, session.FindingDLP), sseDLPMatchNames(result.Findings()))
			}
		}
		if numberText == "" {
			numberTail, numberCardTail = "", ""
		} else {
			numberTail = advanceSSERollingTail(numberTail, []byte(numberText), false, "")
			numberCardTail = advanceSSERollingTail(numberCardTail, []byte(numberCard), false, jsonnumber.NumberBoundary)
		}

		for _, view := range fieldTail.Views(frame) {
			if view.Key != "" {
				if baseKey, isRaw := strings.CutSuffix(view.Key, "\x00raw"); isRaw {
					scanner.RegisterStreamSubWindow(eventCtx, sc, "field:"+baseKey, view.Joined)
				} else {
					scanner.SyncStreamWindow(eventCtx, sc, "field:"+view.Key, view.Joined, "")
				}
			}
			dlpResult := sc.ScanTextForDLP(eventCtx, view.Joined)
			if err := dlpResult.Err(); err != nil {
				return fmt.Errorf("%w: %w", ErrSSEStreamScanError, err)
			}
			if len(dlpResult.Findings()) > 0 && scanner.CardRunAction(dlpResult.Findings(), config.ActionBlock) == config.ActionWarn {
				var err error
				dlpResult, err = scanNewSSEDLPWarnings(eventCtx, sc, dlpResult, sseDLPContinuation{tail: view.Tail, value: view.Value, cardTail: view.Tail, cardValue: view.Value, current: eventResult.DLPFindings}, GenericSSEScanOptions{})
				if err != nil {
					return err
				}
			}
			if len(dlpResult.Findings()) == 0 {
				continue
			}
			if recordNumberOnly(dlpResult.Findings()) {
				continue
			}
			findingErr := fmt.Errorf("%w: cross-event dlp detected: %s", sseFindingCause(ErrA2AStreamFinding, session.FindingDLP), sseDLPMatchNames(dlpResult.Findings()))
			if scanner.HasInspectionLimit(dlpResult.Findings()) {
				return sseDLPFindingError(dlpResult.Findings(), "cross-event dlp")
			}
			return findingErr
		}
		if fieldTail.Incomplete(frame) || fieldInjectionTail.Incomplete(frame) {
			return fmt.Errorf("%w: cross-event inspection incomplete: event exceeds JSON field limits", ErrSSEStreamScanError)
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: cross-event inspection incomplete: %s", ErrSSEStreamScanError, err.Error())
		}
		fieldTail.Advance(frame, false)
		fieldInjectionTail.Advance(frame, false)

		// Update rolling tails.
		if currentText != "" {
			current := []byte(currentText)
			injectionTail.advance(current, false)
			tails.retain(&rollingDLP, currentText, "", false)
			tails.retain(&rollingCards, currentCardText, "", false)
			cardTail = rollingCards.String()
			previousLastNumber = currentLastNumber
		}

		// Preserve SSE id, event, and retry fields during delivery.
		if marker := tails.marker(ErrA2AStreamFinding); marker != nil {
			warnedFinding = errors.Join(warnedFinding, marker)
		}
		if err := opts.Warning.deliverWarnedEvent(warnedFinding, func() (bool, error) {
			if err := writeSSEEvent(w, event, reader.LastEventID(), reader.LastEventType(), reader.LastRetry()); err != nil {
				return false, fmt.Errorf("a2a stream write: %w", err)
			}
			return flushSSEEvent(flusher, warnedFinding != nil && opts.Warning.DeliverFinding != nil)
		}); err != nil {
			return err
		}
	}
}

// refScanA2ARollingDLPBaseline is the baseline rolling DLP pair scan.
func refScanA2ARollingDLPBaseline(ctx context.Context, sc *scanner.Scanner, tail, value, card string) scanner.TextDLPResult {
	raw := normalize.FixedWindowSuffix(tail, rollingTailSize)
	joined := tail + value
	var fixed string
	if raw != "" {
		fixed = raw + value
	}
	scanner.SyncStreamWindow(ctx, sc, "a2a_rolling", joined, fixed)
	result := sc.ScanTextForDLPWithTypedCardView(ctx, joined, card)
	if fixed != "" && result.Err() == nil {
		result = mergeInputDLP(result, sc.ScanTextForDLPWithTypedCardView(ctx, fixed, card))
	}
	return result
}
