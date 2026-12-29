// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// ErrSSEStreamFinding is returned by ScanGenericSSEStream when scanning
// detects a DLP or injection finding inside a generic SSE event payload.
// Callers distinguish findings from IO errors via errors.Is so warn-mode
// behavior can mirror the A2A path (log only) while block-mode terminates
// with a receipt.
var ErrSSEStreamFinding = errors.New("sse stream finding")

// ErrSSEStreamScanError reports that an SSE response could not be completely
// scanned. It is distinct from ErrSSEStreamFinding so callers never turn a
// scanner failure into a prompt-injection finding or warn-mode pass-through.
var ErrSSEStreamScanError = errors.New("sse stream scan error")

// ErrSSEEventTooLarge is wrapped inside ErrSSEStreamFinding when a single
// event's joined data: payload exceeds cfg.MaxEventBytes. The check
// measures the data-payload bytes returned by transport.SSEReader, NOT
// the full wire size of the re-emitted event (event:/id:/retry: metadata
// is added by writeSSEEvent on top). Operators sizing the ceiling
// against expected payload - token deltas, JSON chunks - get the
// behavior they want; sizing it against total wire bytes will see
// metadata overhead on top.
var ErrSSEEventTooLarge = errors.New("sse event exceeds max_event_bytes")

// ErrSSEInvalidUTF8 is wrapped inside ErrSSEStreamFinding when an event's
// data: payload or metadata contains bytes that are not valid UTF-8. The SSE wire
// format is defined as UTF-8 by WHATWG, and Go's `string(b)` conversion
// silently replaces invalid sequences with U+FFFD, which would create a
// parser-differential between what the scanner regexes inspect and what
// the client actually receives. Failing closed on invalid UTF-8 closes
// that evasion vector.
var ErrSSEInvalidUTF8 = errors.New("sse event contains invalid UTF-8")

// DefaultGenericSSEMaxEventBytes caps per-event scanning to 64 KB. LLM
// streaming events are typically a few hundred bytes; 64 KB carries
// about 16k tokens, far above any realistic single-event payload. The
// limit measures the data-payload only (see ErrSSEEventTooLarge); the
// metadata fields (event:, id:, retry:) are negligible in practice.
const DefaultGenericSSEMaxEventBytes = 64 * 1024

// passthroughChunkSize is the buffer size used when scanning is disabled
// and the function falls through to flushing pass-through. Small enough
// to keep latency low, large enough to avoid syscall pressure.
const passthroughChunkSize = 4096

// GenericSSEScanOptions carries transport-level policy context for generic
// SSE scanning. It lets proxy transports preserve the existing response
// scanning contract for exempt domains and suppress rules without coupling
// this package to proxy logging or receipt emission.
type GenericSSEScanOptions struct {
	// Target is the URL/path used to evaluate suppress rules.
	Target string
	// Suppress contains global suppress rules from pipelock.yaml.
	Suppress []config.SuppressEntry
	// ResponseScanExempt means prompt-injection findings should be treated
	// as visibility-only for this target. DLP findings still apply.
	ResponseScanExempt bool
	// OnFinding is called for warn-mode findings that are forwarded rather
	// than returned. It must be safe to call inline from the stream loop.
	OnFinding func(error)
	// ConfirmFinding runs before an event with warned findings is forwarded.
	// A failure terminates the stream before writing that event.
	ConfirmFinding func(error) error
	// DeliverFinding wraps delivery of a warned event after ConfirmFinding.
	DeliverFinding func(finding error, deliver func() (bool, error)) error
	// OnDroppedDLP receives DLP matches removed by a scoped suppression. It is
	// observational only and must not alter stream control flow.
	OnDroppedDLP func(scanner.TextDLPMatch, string)
	// OnObservedCoreResponse receives core-floor findings a declared operator
	// exception downgraded from block to observe. Observational only; without
	// it a streamed floor finding could be withheld from blocking and never
	// recorded.
	OnObservedCoreResponse func(scanner.ObservedCoreMatch)
}

// ScanGenericSSEStream handles non-A2A text/event-stream responses with
// per-event DLP and injection scanning, plus a rolling-tail scan across
// adjacent events. Used for OpenAI, Anthropic, OpenAI-compatible gateways, and any
// other LLM SSE traffic the proxy intercepts.
//
// Contract:
//   - Caller copies response headers to w BEFORE calling this function.
//   - Caller has already verified the response is NOT compressed.
//   - Warn mode flushes each event as soon as it is scanned. Block mode
//     holds events while a later one could still complete a match with
//     them (see sseHoldback), then flushes them.
//   - Block-mode detection returns an error wrapping ErrSSEStreamFinding;
//     caller closes the connection.
//   - Warn-mode detection calls opts.OnFinding and keeps forwarding.
//   - IO errors return the underlying error wrapped with "sse stream read:".
//     Incomplete response scans wrap ErrSSEStreamScanError. Both close the
//     connection without treating the failure as a content finding.
//   - End of stream returns nil.
//
// When cfg is nil or cfg.Enabled is false the function falls through to
// flushing pass-through so the disabled mode preserves token-by-token UX
// instead of silently buffering a streaming protocol it recognizes.
//
// Every event is scanned as text: generic SSE data: payloads can be
// non-JSON (OpenAI emits "[DONE]" as a literal sentinel and some providers
// send raw text deltas), so the joined data: payload is the lowest-common
// denominator for DLP and injection patterns. Cross-event scanning keeps
// two kinds of tail: raw tails over the event text, and, for events that
// are JSON documents, per-field tails (extract.FieldTails) so a phrase or
// credential split across token deltas is joined the way the client joins
// it rather than across the JSON envelope between the halves.
func ScanGenericSSEStream(
	ctx context.Context,
	body io.Reader,
	w io.Writer,
	flusher http.Flusher,
	sc *scanner.Scanner,
	cfg *config.GenericSSEScanning,
) error {
	return ScanGenericSSEStreamWithOptions(ctx, body, w, flusher, sc, cfg, GenericSSEScanOptions{})
}

// ScanGenericSSEStreamWithOptions is ScanGenericSSEStream with transport-level
// policy context for suppress rules, response-scan exemptions, and warn-mode
// finding callbacks.
func ScanGenericSSEStreamWithOptions(
	ctx context.Context,
	body io.Reader,
	w io.Writer,
	flusher http.Flusher,
	sc *scanner.Scanner,
	cfg *config.GenericSSEScanning,
	opts GenericSSEScanOptions,
) error {
	if cfg == nil || !cfg.Enabled {
		return passthroughSSE(ctx, body, w, flusher)
	}
	// Server-sent events are responses: a decode bound must not refuse them.
	ctx = scanner.WithInboundDirection(ctx)
	viewStats, _ := ctx.Value(sseViewStatsKey{}).(*sseViewStats)

	maxEventBytes := cfg.MaxEventBytes
	if maxEventBytes <= 0 {
		maxEventBytes = DefaultGenericSSEMaxEventBytes
	}

	reader := transport.NewSSEReader(body)
	tails := newSSETailState()
	rollingDLP, payloadDLP := tails.tail(), tails.tail()
	var awsKeys sseAWSKeys
	// The card views are padded by the same bytes as the text they mirror.
	rollingCards, payloadCards := tails.tail(), tails.tail()
	var tail string
	var cardTail string
	injectionTail := newSSEInjectionTail(tails)
	var payloadTail string
	var cardPayloadTail string
	var numberTail string
	var numberCardTail string
	payloadInjectionTail := newSSEInjectionTail(tails)
	// JSON providers stream deltas whose text the client reassembles per
	// field; the raw tails above cannot see across the JSON envelope that
	// sits between two halves. These keep each field's own recent content.
	fieldTail := tails.fieldTails()
	fieldInjectionTail := tails.fieldTails()
	fieldInjRolling := scanner.NewRollingResponseMap(2*(extract.FieldTailMaxPaths+4), scanner.DefaultRollingResponseMapMaxBytes)
	prevFieldClean := make(map[string]*sseFieldCleanRing)
	prevFieldInjClean := make(map[string]*sseFieldCleanRing)
	cleanRingBytes := 0
	var priorDLP ssePriorDLPCache
	// Stream-scoped on purpose. injectionTail carries bytes from one event into
	// the next event's scan, so a finding in event N is presented again by
	// event N+1's rolling scan. A per-event recorder starts with an empty seen
	// map and reports that second sighting as a new observation, which is the
	// duplicate this recorder exists to stop.
	observedCore := newSSEObservedCoreRecorder(opts)

	var warnedFinding error
	var reportedWarnings map[string]struct{}
	onFinding := func(err error) {
		err = tails.mark(err, ErrSSEStreamFinding)
		// Independent retained views can report the same rule on one event. Keep
		// scanning every view, but deliver that identical warning only once. The
		// text doesn't say what kind of finding it is, and a match that is not a
		// secret must not hide one that is.
		key := fmt.Sprint(SSETaintFindingKinds(err), err)
		if _, ok := reportedWarnings[key]; ok {
			return
		}
		reportedWarnings[key] = struct{}{}
		warnedFinding = errors.Join(warnedFinding, err)
		if opts.OnFinding != nil {
			opts.OnFinding(err)
		}
	}
	// Pure immutable exact-key decodes, normalizations, short decoded matches,
	// and seed-clean segment proofs are shared across consecutive events of
	// this stream under a tight memory bound; large rolling-window entries are
	// pruned before each new event. Every scan still owns its own decodingMemo,
	// allowance, and incomplete accounting.
	eventCtx, nextEventShared, releaseStream := scanner.WithStreamSharedDecodes(ctx)
	defer releaseStream()
	holdback := newSSEHoldback(ctx, reader, cfg.Action != config.ActionWarn)
	holdback.headers = flusher
	for {
		nextEventShared()
		warnedFinding = nil
		reportedWarnings = make(map[string]struct{})
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		event, err, deliverErr := holdback.next()
		if deliverErr != nil {
			return deliverErr
		}
		if err != nil {
			return endSSEStream(ctx, holdback, err, "sse stream read")
		}

		if len(event) > maxEventBytes {
			findingErr := fmt.Errorf("%w: %w (size=%d, limit=%d)",
				ErrSSEStreamFinding, ErrSSEEventTooLarge, len(event), maxEventBytes)
			if cfg.Action == config.ActionWarn {
				// Warn-mode parity with injection + DLP: surface the finding
				// to the caller via OnFinding, drop this oversize event so
				// unscanned bytes never reach the client, and keep streaming
				// subsequent events. Block mode terminates the stream.
				onFinding(findingErr)
				continue
			}
			return findingErr
		}
		// Budget loss follows the stream's configured action: DLP tail history
		// is lost alongside injection history, so ResponseScanExempt does not
		// downgrade block mode.
		budgetBlock := cfg.Action != config.ActionWarn
		if loss := tails.observe(ErrSSEStreamFinding, budgetBlock, fieldTail, fieldInjectionTail); loss != nil {
			if budgetBlock {
				return loss
			}
			onFinding(loss)
		}

		droppedDLP := newSSEDLPDropRecorder(opts)
		// SSE is UTF-8 per WHATWG. Invalid UTF-8 in the event, including
		// metadata, must not reach the client through the re-emitted fields.
		// It would be silently mapped to U+FFFD by Go's string(...) view
		// while the original bytes still get re-emitted to the client,
		// creating a parser-differential where the scanner regexes
		// inspect different bytes than the client receives. Fail
		// closed in scan-enabled mode (matching the oversize-event
		// pattern: warn-mode drops the event and continues, block
		// mode terminates the stream). Passthrough mode (cfg disabled
		// or nil) does not enter this branch and forwards bytes
		// verbatim, which is the correct behavior for opt-out.
		if !utf8.Valid(event) || !utf8.ValidString(canonicalSSEEventText(event, reader)) {
			findingErr := fmt.Errorf("%w: %w", ErrSSEStreamFinding, ErrSSEInvalidUTF8)
			if cfg.Action == config.ActionWarn {
				onFinding(findingErr)
				reader.ClearInvalidLastEventID()
				continue
			}
			return findingErr
		}

		// canonicalSSEEventText includes event:/id:/retry: metadata
		// alongside the data: payload so scanning sees the full event
		// the client would observe. Without this, DLP content or
		// prompt-injection content placed in the metadata fields
		// rides through unscanned (external review finding #2).
		text := canonicalSSEEventText(event, reader)
		cardPayloadText := jsonnumber.StructuredCardView(string(event), extract.MaxExtractDepth)
		cardText := canonicalSSEEventText([]byte(cardPayloadText), reader)
		rollingText := sseRollingEventText(text, "")
		cardRollingText := sseRollingEventText(cardText, "")
		rollingInjectionText := sseRollingEventText(text, " ")
		// The rolling view leaves the id out so a persisted id cannot split
		// an event/data value; this view joins the id to the data instead.
		idDataText := sseIDDataEventText(text, "")
		cardIDDataText := sseIDDataEventText(cardText, "")
		idDataInjectionText := sseIDDataEventText(text, " ")
		payloadText := string(event)
		eventTailBytes := min(len(rollingText), len(event))
		numberText, numberCard := extract.JSONNumberStreamViews(event)

		clearDLPTailAfterCurrent := false
		clearInjectionTailAfterCurrent := false
		skipTailInjection := false
		skipTailDLP := false
		// Fixed event views can be identical. Only complete, finding-free
		// results are reused; findings still run every warning hook.
		once := newSSEScanOnce(eventCtx, sc, opts, viewStats)
		injectResult := once.response(text)
		observedCore.record(injectResult)
		if injectResult.Failed() {
			return fmt.Errorf("%w: response scan incomplete: %s", ErrSSEStreamScanError, injectResult.ScanError)
		}
		for _, view := range []string{rollingInjectionText, idDataInjectionText} {
			if view == "" {
				continue
			}
			result := once.response(view)
			observedCore.record(result)
			if result.Failed() {
				return fmt.Errorf("%w: response scan incomplete: %s", ErrSSEStreamScanError, result.ScanError)
			}
			injectResult.Clean = injectResult.Clean && result.Clean
			injectResult.Matches = appendUniqueResponseViewMatches(injectResult.Matches, result.Matches)
		}
		if !injectResult.Clean {
			findingErr := fmt.Errorf("%w: injection: %s",
				sseFindingCause(ErrSSEStreamFinding, session.FindingWording), sseInjectionNames(injectResult.Matches))
			if opts.ResponseScanExempt || cfg.Action == config.ActionWarn {
				onFinding(findingErr)
				clearInjectionTailAfterCurrent = true
				skipTailInjection = true
			} else {
				return findingErr
			}
		}

		dlpResult, droppedMatches := once.textDLP(text, cardText, false)
		if err := checkSSEDLPContext(ctx); err != nil {
			return err
		}
		droppedDLP.record(droppedMatches)
		for _, view := range [][2]string{{string(event), cardPayloadText}, {rollingText, cardRollingText}, {idDataText, cardIDDataText}} {
			result, dropped := once.textDLP(view[0], view[1], false)
			if err := checkSSEDLPContext(ctx); err != nil {
				return err
			}
			droppedDLP.record(dropped)
			dlpResult.Matches = appendUniqueA2ADLPFindings(dlpResult.Matches, result.Matches)
			dlpResult.InformationalMatches = appendUniqueA2ADLPFindings(dlpResult.InformationalMatches, result.InformationalMatches)
		}
		if len(dlpResult.Findings()) > 0 {
			findingErr := sseDLPFindingError(dlpResult.Findings(), "dlp")
			if scanner.CardRunAction(dlpResult.Findings(), cfg.Action) == config.ActionWarn {
				onFinding(findingErr)
				clearDLPTailAfterCurrent = !scanner.OnlyInformational(dlpResult.Findings())
				skipTailDLP = clearDLPTailAfterCurrent
			} else {
				return findingErr
			}
		}

		var crossInjectionMatches []scanner.ResponseMatch
		resetInjectionTail := false
		if !skipTailInjection {
			inputs := []struct {
				tail *sseInjectionTail
				text string
			}{{&injectionTail, rollingInjectionText}, {&injectionTail, idDataInjectionText}, {&payloadInjectionTail, payloadText}}
			var firstViews []string
			for i, input := range inputs {
				if i == 1 && input.text == "" {
					continue
				}
				// Equal inputs can share joined strings, but each tail still
				// runs its own response checks and records its own observations.
				var views []string
				if i != 0 && input.text == inputs[0].text && input.tail.spaced.String() == inputs[0].tail.spaced.String() && input.tail.adjacent.String() == inputs[0].tail.adjacent.String() {
					views = firstViews
				} else {
					views = input.tail.views(input.text)
					if i == 0 {
						firstViews = views
					}
				}
				for i, view := range views {
					result := once.rollingResponse(view, &input.tail.scan[i])
					observedCore.record(result)
					if result.Failed() {
						return fmt.Errorf("%w: response scan incomplete: %s", ErrSSEStreamScanError, result.ScanError)
					}
					if !result.Clean {
						crossInjectionMatches = appendUniqueResponseViewMatches(crossInjectionMatches, result.Matches)
					}
				}
			}
		}

		frame := extract.ParseFieldTailFrame(event)
		if !skipTailInjection {
			for _, view := range fieldInjectionTail.Views(frame) {
				if view.Key != "" && ctx.Err() == nil && prevFieldInjClean[view.Key].contains(view.Joined) {
					continue
				}
				rolling := fieldInjRolling.Get(view.Key)
				result := once.rollingResponse(view.Joined, rolling)
				fieldInjRolling.Account(view.Key)
				observedCore.record(result)
				if result.Failed() {
					return fmt.Errorf("%w: response scan incomplete: %s", ErrSSEStreamScanError, result.ScanError)
				}
				if result.Clean {
					if view.Key != "" && len(result.Matches) == 0 && len(result.ObservedCoreMatches) == 0 && len(result.WarnedMatches) == 0 && !result.InspectionIncomplete && ctx.Err() == nil {
						recordSSEFieldCleanRing(prevFieldInjClean, view.Key, view.Joined, &cleanRingBytes, maxSSEFieldCleanRingBytes)
					}
					continue
				}
				deleteSSEFieldCleanRing(prevFieldInjClean, view.Key, &cleanRingBytes)
				crossInjectionMatches = appendUniqueResponseViewMatches(crossInjectionMatches, result.Matches)
			}
		}
		if len(crossInjectionMatches) > 0 {
			findingErr := fmt.Errorf("%w: cross-event injection: %s", sseFindingCause(ErrSSEStreamFinding, session.FindingWording), sseInjectionNames(crossInjectionMatches))
			if opts.ResponseScanExempt || cfg.Action == config.ActionWarn {
				onFinding(findingErr)
				resetInjectionTail = true
			} else {
				return findingErr
			}
		}

		resetDLPTail := false
		if !skipTailDLP && tail != "" {
			// Only suppression bookkeeping reads this scan, so skip it when
			// nothing can be dropped or recorded, and keep it out of warn
			// telemetry for content an earlier event already reported.
			if opts.OnDroppedDLP != nil && len(opts.Suppress) > 0 {
				_, priorTailDrops := keepUnsuppressedDLP(sc.ScanTextForDLPQuiet(ctx, tail), opts.Target, opts.Suppress)
				if err := checkSSEDLPContext(ctx); err != nil {
					return err
				}
				droppedDLP.markSeen(priorTailDrops)
			}
			tailDLPResult, droppedMatches := once.rollingDLPSlot("rolling", tail, rollingText, cardTail+cardRollingText)
			if err := checkSSEDLPContext(ctx); err != nil {
				return err
			}
			droppedDLP.record(droppedMatches)
			if (tailDLPResult.Clean || scanner.OnlyInformational(tailDLPResult.Findings())) && idDataText != "" {
				var next scanner.TextDLPResult
				next, droppedMatches = once.rollingDLPSlot("iddata", tail, idDataText, cardTail+cardIDDataText)
				tailDLPResult = mergeInputDLP(tailDLPResult, next)
				if err := checkSSEDLPContext(ctx); err != nil {
					return err
				}
				droppedDLP.record(droppedMatches)
			}
			if len(tailDLPResult.Findings()) > 0 && scanner.CardRunAction(tailDLPResult.Findings(), cfg.Action) == config.ActionWarn {
				var err error
				tailDLPResult, err = scanNewSSEDLPWarnings(eventCtx, sc, tailDLPResult, sseDLPContinuation{tail: tail, value: rollingText, cardTail: cardTail, cardValue: cardRollingText, current: dlpResult.Findings(), priorCache: &priorDLP}, opts)
				if err != nil {
					return err
				}
			}
			if len(tailDLPResult.Findings()) > 0 {
				findingErr := sseDLPFindingError(tailDLPResult.Findings(), "cross-event dlp")
				if scanner.CardRunAction(tailDLPResult.Findings(), cfg.Action) == config.ActionWarn {
					onFinding(findingErr)
					resetDLPTail = !scanner.OnlyInformational(tailDLPResult.Findings())
				} else {
					return findingErr
				}
			}
		}
		resetPayloadTail := false
		if !skipTailDLP && payloadTail != "" {
			result, droppedMatches := once.rollingDLPSlot("payload", payloadTail, payloadText, cardPayloadTail+cardPayloadText)
			if err := checkSSEDLPContext(ctx); err != nil {
				return err
			}
			droppedDLP.record(droppedMatches)
			if len(result.Findings()) > 0 && scanner.CardRunAction(result.Findings(), cfg.Action) == config.ActionWarn {
				var err error
				result, err = scanNewSSEDLPWarnings(eventCtx, sc, result, sseDLPContinuation{slot: "payload", tail: payloadTail, value: payloadText, cardTail: cardPayloadTail, cardValue: cardPayloadText, current: dlpResult.Findings(), priorCache: &priorDLP}, opts)
				if err != nil {
					return err
				}
			}
			if len(result.Findings()) > 0 {
				findingErr := sseDLPFindingError(result.Findings(), "cross-event dlp")
				if scanner.CardRunAction(result.Findings(), cfg.Action) == config.ActionWarn {
					onFinding(findingErr)
					resetPayloadTail = !scanner.OnlyInformational(result.Findings())
				} else {
					return findingErr
				}
			}
		}
		// A value beside a split AWS key hides its edges in the joined text. Look
		// for one between the values, unless a scan above already reported.
		splitKeys := awsKeys.next(text, tail, payloadTail)
		if len(splitKeys) > 0 && !skipTailDLP && !resetDLPTail && !resetPayloadTail {
			var found scanner.TextDLPResult
			for _, id := range splitKeys {
				result, dropped := once.textDLP(id, "", false)
				if err := checkSSEDLPContext(ctx); err != nil {
					return err
				}
				droppedDLP.record(dropped)
				found = mergeInputDLP(found, result)
			}
			if len(found.Findings()) > 0 {
				findingErr := sseDLPFindingError(found.Findings(), "dlp")
				if scanner.CardRunAction(found.Findings(), cfg.Action) != config.ActionWarn {
					return findingErr
				}
				onFinding(findingErr)
				resetDLPTail = true
			}
		}
		resetNumberTail := false
		if !skipTailDLP && numberTail != "" && numberText != "" {
			numJoined := numberTail + numberText
			numCard := numberCardTail + jsonnumber.NumberBoundary + numberCard
			scanner.SyncStreamWindow(eventCtx, sc, "number", numJoined, "")
			if numCard != numJoined {
				scanner.SyncStreamWindow(eventCtx, sc, "number:card", numCard, "")
			}
			result, droppedMatches := once.textDLP(numJoined, numCard, true)
			if err := checkSSEDLPContext(ctx); err != nil {
				return err
			}
			if result.Err() == nil {
				priorDLP.put(numJoined, numCard, true, result)
			}
			droppedDLP.record(droppedMatches)
			if len(result.Findings()) > 0 && scanner.CardRunAction(result.Findings(), cfg.Action) == config.ActionWarn {
				var err error
				result, err = scanNewSSEDLPWarnings(eventCtx, sc, result, sseDLPContinuation{slot: "number", tail: numberTail, value: numberText, cardTail: numberCardTail, cardValue: jsonnumber.NumberBoundary + numberCard, typed: true, current: dlpResult.Findings(), priorCache: &priorDLP}, opts)
				if err != nil {
					return err
				}
			}
			if len(result.Findings()) > 0 {
				findingErr := sseDLPFindingError(result.Findings(), "cross-event dlp")
				if scanner.CardRunAction(result.Findings(), cfg.Action) == config.ActionWarn {
					onFinding(findingErr)
					resetNumberTail = !scanner.OnlyInformational(result.Findings())
				} else {
					return findingErr
				}
			}
		}
		if numberText == "" || clearDLPTailAfterCurrent || resetNumberTail {
			numberTail, numberCardTail = "", ""
		} else {
			numberTail = advanceSSERollingTail(numberTail, []byte(numberText), false, "")
			numberCardTail = advanceSSERollingTail(numberCardTail, []byte(numberCard), false, jsonnumber.NumberBoundary)
		}

		{
			var warnings []scanner.TextDLPMatch
			for _, view := range fieldTail.Views(frame) {
				if view.Key != "" && ctx.Err() == nil && prevFieldClean[view.Key].contains(view.Joined) {
					continue
				}
				var result scanner.TextDLPResult
				var droppedMatches []scanner.TextDLPMatch
				if cached, ok := once.lookupCleanDLP(view.Joined); ok {
					result = cached
				} else {
					if view.Key != "" {
						scanner.SyncStreamWindow(eventCtx, sc, "field:"+view.Key, view.Joined, "")
					}
					result, droppedMatches = keepUnsuppressedDLP(sc.ScanTextForDLP(eventCtx, view.Joined), opts.Target, opts.Suppress)
				}
				if err := checkSSEDLPContext(ctx); err != nil {
					return err
				}
				if result.Err() == nil {
					priorDLP.put(view.Joined, view.Joined, false, result)
				}
				droppedDLP.record(droppedMatches)
				if len(result.Findings()) == 0 {
					if view.Key != "" && result.Clean && !result.Incomplete && len(droppedMatches) == 0 && ctx.Err() == nil {
						recordSSEFieldCleanRing(prevFieldClean, view.Key, view.Joined, &cleanRingBytes, maxSSEFieldCleanRingBytes)
					}
					continue
				}
				deleteSSEFieldCleanRing(prevFieldClean, view.Key, &cleanRingBytes)
				if scanner.CardRunAction(result.Findings(), cfg.Action) == config.ActionWarn {
					var err error
					result, err = scanNewSSEDLPWarnings(eventCtx, sc, result, sseDLPContinuation{tail: view.Tail, value: view.Value, cardTail: view.Tail, cardValue: view.Value, current: dlpResult.Findings(), priorCache: &priorDLP}, opts)
					if err != nil {
						return err
					}
					if len(result.Findings()) > 0 && scanner.CardRunAction(result.Findings(), cfg.Action) != config.ActionWarn {
						return sseDLPFindingError(result.Findings(), "cross-event dlp")
					}
					result = keepNewSSEDLPFindings(result, warnings, nil, "", "")
					warnings = append(warnings, result.Findings()...)
					continue
				}
				return sseDLPFindingError(result.Findings(), "cross-event dlp")
			}
			if len(warnings) > 0 {
				onFinding(sseDLPFindingError(warnings, "cross-event dlp"))
			}
		}

		// Warn and an exempt response domain log a finding and continue. They
		// do not make an unjoined field safe to forward: the raw tail cannot
		// see across the JSON envelope, so this closes in every action.
		// A finding on this event skips another tail scan. It must not skip
		// the field-limit close; both tails can be skipped on one event.
		if fieldInjectionTail.Incomplete(frame) || fieldTail.Incomplete(frame) {
			return fmt.Errorf("%w: cross-event inspection incomplete: event exceeds JSON field limits", ErrSSEStreamScanError)
		}
		// Warning deduplication must not erase a pending credential, including
		// a new suffix in the same field as the warning.
		fieldTail.Advance(frame, false)
		clearInjFields := resetInjectionTail || clearInjectionTailAfterCurrent
		fieldInjectionTail.Advance(frame, clearInjFields)
		if clearInjFields {
			fieldInjRolling.Reset()
		}

		if clearDLPTailAfterCurrent {
			if boundary := strings.LastIndexByte(rollingText, ' '); boundary >= 0 {
				rollingText = rollingText[boundary+1:]
			}
			if boundary := strings.LastIndexByte(cardRollingText, ' '); boundary >= 0 {
				cardRollingText = cardRollingText[boundary+1:]
			}
			if boundary := strings.LastIndexByte(payloadText, ' '); boundary >= 0 {
				payloadText = payloadText[boundary+1:]
			}
			if boundary := strings.LastIndexByte(cardPayloadText, ' '); boundary >= 0 {
				cardPayloadText = cardPayloadText[boundary+1:]
			}
			tails.retain(&rollingDLP, rollingText, "", true)
			tails.retain(&rollingCards, cardRollingText, "", true)
			tails.retain(&payloadDLP, payloadText, "", true)
			tails.retain(&payloadCards, cardPayloadText, "", true)
		} else {
			if resetDLPTail {
				// The prior tail held the prefix that just fired, and the reset
				// drops it. The fragment after the last space comes from this
				// event alone, so it may start a new credential and is kept.
				if boundary := strings.LastIndexByte(rollingText, ' '); boundary >= 0 {
					rollingText = rollingText[boundary+1:]
				}
			}
			if resetPayloadTail {
				if boundary := strings.LastIndexByte(payloadText, ' '); boundary >= 0 {
					payloadText = payloadText[boundary+1:]
				}
			}
			tails.retain(&rollingDLP, rollingText, "", resetDLPTail)
			tails.retain(&rollingCards, cardRollingText, "", false)
			tails.retain(&payloadDLP, payloadText, "", resetPayloadTail)
			tails.retain(&payloadCards, cardPayloadText, "", false)
		}
		tail, payloadTail = rollingDLP.String(), payloadDLP.String()
		cardTail, cardPayloadTail = rollingCards.String(), payloadCards.String()
		if clearDLPTailAfterCurrent || resetDLPTail {
			// A fragment with no whitespace boundary can still hold the whole
			// credential that was just reported. Carrying it forward makes the
			// next benign event report the same value again, so a tail that
			// matches on its own is dropped.
			var err error
			if tail, err = dropSelfMatchingSSETail(eventCtx, sc, tail, opts); err != nil {
				return err
			}
			if cardTail, err = dropSelfMatchingSSETail(eventCtx, sc, cardTail, opts); err != nil {
				return err
			}
			if payloadTail, err = dropSelfMatchingSSETail(eventCtx, sc, payloadTail, opts); err != nil {
				return err
			}
			if tail != rollingDLP.String() {
				tails.retain(&rollingDLP, tail, "", true)
			}
			if payloadTail != payloadDLP.String() {
				tails.retain(&payloadDLP, payloadTail, "", true)
			}
			if cardPayloadTail, err = dropSelfMatchingSSETail(eventCtx, sc, cardPayloadTail, opts); err != nil {
				return err
			}
			if cardTail != rollingCards.String() {
				tails.retain(&rollingCards, cardTail, "", true)
			}
			if cardPayloadTail != payloadCards.String() {
				tails.retain(&payloadCards, cardPayloadTail, "", true)
			}
		}
		if clearInjectionTailAfterCurrent {
			for i, current := range []string{rollingInjectionText, string(event)} {
				next, err := dropSelfMatchingSSEInjectionTail(ctx, sc, current, opts)
				if err != nil {
					return err
				}
				if i == 0 {
					injectionTail.advance([]byte(next), true)
				} else {
					payloadInjectionTail.advance([]byte(next), true)
				}
			}
		} else {
			injectionTail.advance([]byte(rollingInjectionText), resetInjectionTail)
			payloadInjectionTail.advance(event, resetInjectionTail)
		}
		if marker := tails.marker(ErrSSEStreamFinding); marker != nil {
			warnedFinding = errors.Join(warnedFinding, marker)
		}
		// Aggregate rolling tails advance by at least eventTailBytes; per-field
		// JSON tails advance per path and share the documented 4 KiB aggregate
		// holdback window.
		finding, eventType, retry := warnedFinding, reader.LastEventType(), reader.LastRetry()
		if err := holdback.add(eventTailBytes, len(event)+len(eventType)+len(retry), reader.LastEventID(), func(id string) error {
			return opts.deliverWarnedEvent(finding, func() (bool, error) {
				if err := writeSSEEvent(w, event, id, eventType, retry); err != nil {
					return false, fmt.Errorf("sse stream write: %w", err)
				}
				return flushSSEEvent(flusher, finding != nil && opts.DeliverFinding != nil)
			})
		}); err != nil {
			return err
		}
	}
}

// endSSEStream delivers held events only when the upstream ends cleanly. A
// read error, reader limit, or canceled stream drops them because the stream
// contents were not fully scanned.
func endSSEStream(ctx context.Context, holdback *sseHoldback, readErr error, label string) error {
	// The reader marks a broken stream, whose cause can itself wrap io.EOF. The
	// read error is returned alone: a cancellation joined to it would make the
	// caller record a failed scan as an ordinary stop.
	if !errors.Is(readErr, io.EOF) || errors.Is(readErr, transport.ErrIncompleteResponse) {
		return fmt.Errorf("%s: %w", label, readErr)
	}
	// EOF can race with cancellation while the read is in flight.
	if err := ctx.Err(); err != nil {
		return err
	}
	return holdback.releaseAll()
}

func (o GenericSSEScanOptions) deliverWarnedEvent(finding error, deliver func() (bool, error)) error {
	if finding != nil {
		if o.ConfirmFinding != nil {
			if err := o.ConfirmFinding(finding); err != nil {
				return fmt.Errorf("sse finding confirmation: %w", err)
			}
		}
		if o.DeliverFinding != nil {
			return o.DeliverFinding(finding, deliver)
		}
	}
	_, err := deliver()
	return err
}

func flushSSEEvent(flusher http.Flusher, observe bool) (bool, error) {
	if flusher == nil {
		return false, nil
	}
	if f, ok := flusher.(interface{ FlushError() error }); observe && ok {
		err := httpstream.Flush(f)
		return err == nil && httpstream.CanObserveFlush(flusher), err
	}
	flusher.Flush()
	return false, nil
}

// dropSelfMatchingSSEInjectionTail keeps text after findings already reported
// for this event so a later event can complete another phrase without a repeat.
// Each reported phrase is cut and the remainder rescanned, so a second phrase
// in the same event is not carried into the next event's scan.
func dropSelfMatchingSSEInjectionTail(ctx context.Context, sc *scanner.Scanner, tail string, opts GenericSSEScanOptions) (string, error) {
	scan := func(text string) (bool, error) {
		result := sc.ScanResponseWithSuppress(ctx, text, opts.Target, opts.Suppress)
		if result.Failed() {
			return false, fmt.Errorf("%w: response scan incomplete: %s", ErrSSEStreamScanError, result.ScanError)
		}
		return !result.Clean, nil
	}
	probes := 0
	for tail != "" && probes < sseTailProbeLimit {
		result := sc.ScanResponseWithSuppress(ctx, tail, opts.Target, opts.Suppress)
		probes++
		if result.Failed() {
			return "", fmt.Errorf("%w: response scan incomplete: %s", ErrSSEStreamScanError, result.ScanError)
		}
		if result.Clean {
			break
		}
		end := 0
		start := len(tail)
		// ForMatching preserves byte offsets only for ASCII input with no
		// length-changing normalization. Other views cannot index the raw event.
		if len(normalize.ForMatching(tail)) == len(tail) && isASCII(tail) {
			for _, match := range result.Matches {
				span := match.Span()
				if span.ViewLabel == scanner.ViewForMatching && span.ByteStart >= 0 && span.ByteEnd > span.ByteStart && span.ByteEnd <= len(tail) {
					if span.ByteStart < start {
						start = span.ByteStart
					}
				}
				if span.ViewLabel == scanner.ViewForMatching && span.ByteEnd > end && span.ByteEnd <= len(tail) {
					end = span.ByteEnd
				}
			}
		}
		if end == 0 {
			// A decoded or normalized view has no raw offset. Bisect for the
			// end of the reported phrase; text after it may still begin a
			// second phrase and is kept.
			cut, err := sseBisectMatchEnd(tail, &probes, scan)
			if err != nil {
				return "", err
			}
			tail = tail[cut:]
			continue
		}
		// A separate phrase may already have started before the reported match.
		// Keep both unreported sides while removing the reported span.
		remaining := tail[end:]
		if start > 0 && start < end {
			remaining = tail[:start] + " " + remaining
		}
		tail = remaining
	}
	// An exhausted budget keeps the unexamined remainder.
	return advanceSSERollingTail("", []byte(tail), true, " "), nil
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// sseDLPContinuation holds the retained and current scan views for a warning.
type sseDLPContinuation struct {
	slot                             string
	tail, value, cardTail, cardValue string
	typed                            bool
	current                          []scanner.TextDLPMatch
	priorCache                       *ssePriorDLPCache
}

// ssePriorDLPCache retains a bounded ring of recent exact-key unsuppressed DLP
// scan results within a single SSE stream so scanNewSSEDLPWarnings can reuse
// the exact prior (tail, cardTail, typed) result when tail did not drop bytes
// from the front since the preceding event.
type ssePriorDLPEntry struct {
	text, card string
	typed      bool
	result     scanner.TextDLPResult
}

type ssePriorDLPCache struct {
	entries [8]ssePriorDLPEntry
	next    int
	count   int
}

func (c *ssePriorDLPCache) get(text, card string, typed bool) (scanner.TextDLPResult, bool) {
	if c == nil {
		return scanner.TextDLPResult{}, false
	}
	for i := range c.count {
		e := &c.entries[i]
		if e.typed == typed && e.text == text && e.card == card {
			return e.result, true
		}
	}
	return scanner.TextDLPResult{}, false
}

func (c *ssePriorDLPCache) put(text, card string, typed bool, result scanner.TextDLPResult) {
	if c == nil || result.Err() != nil {
		return
	}
	for i := range c.count {
		e := &c.entries[i]
		if e.typed == typed && e.text == text && e.card == card {
			e.result = result
			return
		}
	}
	c.entries[c.next] = ssePriorDLPEntry{text: text, card: card, typed: typed, result: result}
	c.next = (c.next + 1) % len(c.entries)
	if c.count < len(c.entries) {
		c.count++
	}
}

// scanNewSSEDLPWarnings scans a copy after completed prior findings. The full
// card view and retained traffic remain intact, including a card prefix after
// a warning in the same field. The existing probe budget bounds suffix work.
func scanNewSSEDLPWarnings(ctx context.Context, sc *scanner.Scanner, result scanner.TextDLPResult, view sseDLPContinuation, opts GenericSSEScanOptions) (scanner.TextDLPResult, error) {
	scan := func(text, cards string) scanner.TextDLPResult {
		if ctx.Err() == nil {
			if cached, ok := view.priorCache.get(text, cards, view.typed); ok {
				return cached
			}
		}
		if view.slot != "" {
			scanner.RegisterStreamSubWindow(ctx, sc, view.slot, text)
			if cards != "" && cards != text {
				scanner.RegisterStreamSubWindow(ctx, sc, view.slot+":card", cards)
			}
		}
		var r scanner.TextDLPResult
		if view.typed {
			r = sc.ScanTextForDLPQuietWithTypedCardView(ctx, text, cards)
		} else {
			r = sc.ScanTextForDLPQuietWithCardView(ctx, text, cards)
		}
		r, _ = keepUnsuppressedDLP(r, opts.Target, opts.Suppress)
		return r
	}
	prior := scan(view.tail, view.cardTail)
	if err := prior.Err(); err != nil {
		return result, fmt.Errorf("%w: %w", ErrSSEStreamScanError, err)
	}
	initial := result.Findings()
	fresh := keepNewSSEDLPFindings(result, view.current, prior.Findings(), view.tail, view.tail+view.value)
	suffix, err := dropSelfMatchingSSETailWithScan(ctx, view.tail, func(ctx context.Context, text string) scanner.TextDLPResult {
		if ctx.Err() == nil && text == view.tail && view.tail == view.cardTail && !view.typed {
			r := prior
			r.Clean = len(r.Findings()) == 0 && !r.Incomplete
			return r
		}
		if view.slot != "" {
			scanner.RegisterStreamSubWindow(ctx, sc, view.slot, text)
		}
		r, _ := keepUnsuppressedDLP(sc.ScanTextForDLPQuiet(ctx, text), opts.Target, opts.Suppress)
		// This bookkeeping predicate includes warnings. A warning must not hide
		// a distinct later value of the same rule in the scan-only suffix.
		r.Clean = len(r.Findings()) == 0 && !r.Incomplete
		return r
	})
	if err != nil {
		return result, err
	}
	if suffix == view.tail {
		return fresh, nil
	}
	next := scan(suffix+view.value, view.cardTail+view.cardValue)
	if err := next.Err(); err != nil {
		return result, fmt.Errorf("%w: %w", ErrSSEStreamScanError, err)
	}
	known := append(append(append([]scanner.TextDLPMatch{}, view.current...), prior.Findings()...), initial...)
	next = keepNewSSEDLPFindings(next, known, nil, "", "")
	fresh.Matches = append(fresh.Matches, next.Matches...)
	fresh.InformationalMatches = append(fresh.InformationalMatches, next.InformationalMatches...)
	fresh.Clean = !fresh.Incomplete && !scanner.HasEnforcingMatch(fresh.Findings())
	return fresh, nil
}

// keepNewSSEDLPFindings deduplicates warnings by rule and value, preserving
// enforcing verdicts at the caller and leaving all retained traffic intact.
func keepNewSSEDLPFindings(result scanner.TextDLPResult, current, prior []scanner.TextDLPMatch, priorText, joined string) scanner.TextDLPResult {
	type rule struct {
		name, bundle, version string
		informational         bool
		nonSecret             bool
	}
	type key struct {
		rule  rule
		value [32]byte
	}
	type origin struct {
		rule  rule
		start int
	}
	ruleOf := func(m scanner.TextDLPMatch) rule {
		return rule{m.PatternName, m.Bundle, m.BundleVersion, m.IsInformational(), m.IsNonSecretEvidence()}
	}
	identity := func(m scanner.TextDLPMatch) (key, bool) {
		value, ok := m.ValueIdentity()
		return key{ruleOf(m), value}, ok
	}
	seen := make(map[key]struct{})
	for _, matches := range [][]scanner.TextDLPMatch{current, prior} {
		for _, m := range matches {
			if k, ok := identity(m); ok {
				seen[k] = struct{}{}
			}
		}
	}
	// A greedy literal matcher can extend an already complete prior value.
	// Suppress that same origin, but never equate an informational prior match
	// with enforcing evidence. Decoded-coordinate extensions remain independent.
	normalized := normalize.ForDLP(priorText)
	if priorText != "" && strings.HasPrefix(normalize.ForDLP(joined), normalized) {
		ends := make(map[origin]int)
		for _, m := range prior {
			span := m.Span()
			if m.Encoded == "" && span.ViewLabel == scanner.ViewDLPNormalized && span.ByteEnd > span.ByteStart && span.ByteEnd <= len(normalized) {
				ends[origin{ruleOf(m), span.ByteStart}] = span.ByteEnd
			}
		}
		for _, m := range result.Findings() {
			span := m.Span()
			end, ok := ends[origin{ruleOf(m), span.ByteStart}]
			if ok && m.Encoded == "" && span.ViewLabel == scanner.ViewDLPNormalized && span.ByteEnd >= end {
				if k, ok := identity(m); ok {
					seen[k] = struct{}{}
				}
			}
		}
	}
	duplicate := func(m scanner.TextDLPMatch) bool {
		k, ok := identity(m)
		if !ok {
			return false
		}
		_, exists := seen[k]
		seen[k] = struct{}{}
		return exists
	}
	result.Matches = slices.DeleteFunc(slices.Clone(result.Matches), duplicate)
	result.InformationalMatches = slices.DeleteFunc(slices.Clone(result.InformationalMatches), duplicate)
	result.Clean = !result.Incomplete && !scanner.HasEnforcingMatch(result.Findings())
	return result
}

// dropSelfMatchingSSETail keeps only the bytes after a match already reported
// for the current event. That suffix may begin another credential. The quiet
// scans keep this bookkeeping check out of warn telemetry.
func dropSelfMatchingSSETail(ctx context.Context, sc *scanner.Scanner, tail string, opts GenericSSEScanOptions) (string, error) {
	return dropSelfMatchingSSETailWithScan(ctx, tail, func(ctx context.Context, text string) scanner.TextDLPResult {
		result, _ := keepUnsuppressedDLP(sc.ScanTextForDLPQuiet(ctx, text), opts.Target, opts.Suppress)
		return result
	})
}

// A dirty normalized or decoded view has no safe raw match offset, so the end
// of the reported value is found by bisecting prefixes: about 13 scans for a
// full rolling tail. The limit bounds work per event when a tail holds several
// such values; an exhausted budget keeps the unexamined remainder.
const sseTailProbeLimit = 32

// dropSelfMatchingSSETailWithScan uses the callback verdict after suppression.
// The callback chooses whether Clean accounts for warnings or enforcement only.
func dropSelfMatchingSSETailWithScan(ctx context.Context, tail string, scan func(context.Context, string) scanner.TextDLPResult) (string, error) {
	probes := 0
	for tail != "" {
		if probes >= sseTailProbeLimit {
			return tail, nil
		}
		result := scan(ctx, tail)
		probes++
		if err := checkSSEDLPContext(ctx); err != nil {
			return "", err
		}
		if err := result.Err(); err != nil {
			return "", fmt.Errorf("%w: %w", ErrSSEStreamScanError, err)
		}
		if result.Clean {
			return tail, nil
		}
		matchEnd := 0
		for _, match := range result.Findings() {
			span := match.Span()
			if match.Encoded == "" && span.ViewLabel == scanner.ViewDLPNormalized && span.ByteEnd > 0 && span.ByteEnd <= len(tail) &&
				(span.ByteEnd == len(tail) || sseTailRuneBoundary(tail, span.ByteEnd)) && strings.HasPrefix(normalize.ForDLP(tail), tail[:span.ByteEnd]) &&
				(matchEnd == 0 || span.ByteEnd < matchEnd) {
				matchEnd = span.ByteEnd
			}
		}
		if matchEnd == 0 {
			end, err := sseBisectMatchEnd(tail, &probes, func(prefix string) (bool, error) {
				result := scan(ctx, prefix)
				if err := checkSSEDLPContext(ctx); err != nil {
					return false, err
				}
				if err := result.Err(); err != nil {
					return false, fmt.Errorf("%w: %w", ErrSSEStreamScanError, err)
				}
				return !result.Clean, nil
			})
			if err != nil {
				return "", err
			}
			matchEnd = end
		}
		tail = tail[matchEnd:]
	}
	return "", nil
}

// sseBisectMatchEnd returns a prefix end where tail[:end] still matches, given
// that the whole tail matches. It narrows toward the shortest such prefix, and
// an exhausted budget returns the shortest one proven so far.
func sseBisectMatchEnd(tail string, probes *int, matches func(string) (bool, error)) (int, error) {
	lo, hi := 0, len(tail)
	for *probes < sseTailProbeLimit {
		mid := lo + (hi-lo)/2
		for mid < hi && !sseTailRuneBoundary(tail, mid) {
			mid++
		}
		if mid <= lo || mid >= hi {
			break
		}
		dirty, err := matches(tail[:mid])
		*probes++
		if err != nil {
			return 0, err
		}
		if dirty {
			hi = mid
		} else {
			lo = mid
		}
	}
	return hi, nil
}

func sseTailRuneBoundary(tail string, end int) bool {
	return end > 0 && end < len(tail) && utf8.RuneStart(tail[end])
}

func checkSSEDLPContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: dlp scan incomplete: %w", ErrSSEStreamScanError, err)
	}
	return nil
}

// isSSERetryDelay reports whether line is a retry field with a delay in
// milliseconds. The SSE specification ignores a value that isn't all digits. Ten
// digits are over three months, so a longer value is no delay either.
func isSSERetryDelay(line string) bool {
	value, ok := strings.CutPrefix(line, "retry:")
	value = strings.TrimPrefix(value, " ")
	if !ok || value == "" || len(value) > 10 {
		return false
	}
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

// sseRollingEventText keeps the values from the canonical, wire-shaped event
// while removing SSE field labels that can interrupt a split value at a
// boundary. The id is left out: it persists from earlier events and sits
// between the event and data values, so it would split a value across them. So
// would a retry delay, which is left out too. A retry value that is no delay is
// text like any other and stays. Current-event checks still scan the complete
// canonical text with both.
func sseRollingEventText(canonical, separator string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(canonical, "\n") {
		if strings.HasPrefix(line, "id:") || isSSERetryDelay(line) {
			continue
		}
		for _, field := range []string{"event:", "retry:", "data:"} {
			if value, ok := strings.CutPrefix(line, field); ok {
				value = strings.TrimPrefix(value, " ")
				if value != "" {
					if b.Len() > 0 {
						b.WriteString(separator)
					}
					b.WriteString(value)
				}
				break
			}
		}
	}
	return b.String()
}

// sseIDDataEventText joins the id value with the data values, dropping the
// field labels. It is empty when the event has no id, since the rolling and
// payload views already cover data alone.
func sseIDDataEventText(canonical, separator string) string {
	var values []string
	hasID := false
	for line := range strings.SplitSeq(canonical, "\n") {
		value, ok := strings.CutPrefix(line, "id:")
		if ok {
			hasID = true
		} else if value, ok = strings.CutPrefix(line, "data:"); !ok {
			continue
		}
		if value = strings.TrimPrefix(value, " "); value != "" {
			values = append(values, value)
		}
	}
	if !hasID {
		return ""
	}
	return strings.Join(values, separator)
}

// sseInjectionTail retains both application interpretations of event boundaries.
// Each view uses the same bounded rolling tail as the other SSE scanners.
type sseInjectionTail struct {
	state    *sseTailState
	spaced   normalize.StreamTail
	adjacent normalize.StreamTail
	scan     [4]scanner.RollingResponse
}

func newSSEInjectionTail(state *sseTailState) sseInjectionTail {
	return sseInjectionTail{state: state, spaced: state.tail(), adjacent: state.tail()}
}

func (t *sseInjectionTail) views(current string) []string {
	if t.spaced.Len() == 0 && t.adjacent.Len() == 0 {
		return nil
	}
	views := normalize.JoinedFixedWindows(t.spaced.String(), " ", current, rollingTailSize)
	for _, adjacent := range normalize.JoinedFixedWindows(t.adjacent.String(), "", current, rollingTailSize) {
		if !slices.Contains(views, adjacent) {
			views = append(views, adjacent)
		}
	}
	return views
}

func (t *sseInjectionTail) advance(current []byte, reset bool) {
	if t.state == nil {
		*t = newSSEInjectionTail(newSSETailState())
	}
	t.state.retain(&t.spaced, string(current), " ", reset)
	t.state.retain(&t.adjacent, string(current), "", reset)
}

func advanceSSERollingTail(tail string, event []byte, reset bool, separator string) string {
	if len(event) >= rollingTailSize {
		return string(event[len(event)-rollingTailSize:])
	}
	if reset || tail == "" {
		return string(event)
	}
	combined := tail + separator + string(event)
	if len(combined) > rollingTailSize {
		return combined[len(combined)-rollingTailSize:]
	}
	return combined
}

// passthroughSSE forwards body to w in small chunks, flushing after
// every successful read so the client sees bytes as soon as they arrive
// even when scanning is opt-out. Used by both the generic-SSE and A2A
// disabled-mode branches so SSE TTFB stays in microseconds whenever an
// operator turns scanning off. Bare io.Copy here would batch in the
// server's bufio.Writer until the chunk threshold trips and break the
// "still stream when SSE scanning is off" contract.
func passthroughSSE(ctx context.Context, body io.Reader, w io.Writer, flusher http.Flusher) error {
	buf := make([]byte, passthroughChunkSize)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		n, err := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if errors.Is(err, io.EOF) {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
	}
}

// sseDLPFindingError keeps an incomplete inspection on the scan-error path.
// Transport wrappers must never record a withheld limit-bearing event as warn.
func sseDLPFindingError(matches []scanner.TextDLPMatch, phase string) error {
	if scanner.HasInspectionLimit(matches) {
		return fmt.Errorf("%w: %s: %s", ErrSSEStreamScanError, phase, scanner.WithCompressionInspectionDetail(sseDLPMatchNames(matches), matches))
	}
	return fmt.Errorf("%w: %s: %s", sseFindingCause(ErrSSEStreamFinding, dlpFindingKind(matches)), phase, sseDLPMatchNames(matches))
}

// keepUnsuppressedDLP removes suppressed DLP matches and recomputes Clean.
func keepUnsuppressedDLP(res scanner.TextDLPResult, target string, suppress []config.SuppressEntry) (scanner.TextDLPResult, []scanner.TextDLPMatch) {
	if len(res.Findings()) == 0 || len(suppress) == 0 {
		return res, nil
	}
	var dropped []scanner.TextDLPMatch
	filter := func(matches []scanner.TextDLPMatch) []scanner.TextDLPMatch {
		var kept []scanner.TextDLPMatch
		for _, m := range matches {
			if m.IsInspectionLimit() || config.IsCoreDLPPatternName(m.PatternName) || !config.IsSuppressed(m.PatternName, target, suppress) {
				kept = append(kept, m)
			} else {
				dropped = append(dropped, m)
			}
		}
		return kept
	}
	res.Matches = filter(res.Matches)
	res.InformationalMatches = filter(res.InformationalMatches)
	res.Clean = !res.Incomplete && !scanner.HasEnforcingMatch(res.Matches)
	return res, dropped
}

func recordDroppedSSEDLP(opts GenericSSEScanOptions, matches []scanner.TextDLPMatch) {
	if opts.OnDroppedDLP == nil {
		return
	}
	for _, match := range matches {
		opts.OnDroppedDLP(match, "suppressed")
	}
}

type sseDLPDropRecorder struct {
	opts GenericSSEScanOptions
	seen map[string]struct{}
}

func newSSEDLPDropRecorder(opts GenericSSEScanOptions) *sseDLPDropRecorder {
	return &sseDLPDropRecorder{opts: opts, seen: make(map[string]struct{})}
}

func (r *sseDLPDropRecorder) record(matches []scanner.TextDLPMatch) {
	if r == nil || r.opts.OnDroppedDLP == nil {
		return
	}
	for _, match := range matches {
		key := sseDLPDropKey(match)
		if _, ok := r.seen[key]; ok {
			continue
		}
		r.seen[key] = struct{}{}
		r.opts.OnDroppedDLP(match, "suppressed")
	}
}

func (r *sseDLPDropRecorder) markSeen(matches []scanner.TextDLPMatch) {
	if r == nil {
		return
	}
	for _, match := range matches {
		r.seen[sseDLPDropKey(match)] = struct{}{}
	}
}

func sseDLPDropKey(match scanner.TextDLPMatch) string {
	return match.PatternName + "\x00" + match.Bundle + "\x00" + match.BundleVersion
}

func sseInjectionNames(matches []scanner.ResponseMatch) string {
	if len(matches) == 0 {
		return patternUnknown
	}
	names := make([]string, 0, len(matches))
	seen := make(map[string]struct{}, len(matches))
	for _, m := range matches {
		if _, ok := seen[m.PatternName]; ok {
			continue
		}
		seen[m.PatternName] = struct{}{}
		names = append(names, m.PatternName)
	}
	return strings.Join(names, ", ")
}

func sseDLPMatchNames(matches []scanner.TextDLPMatch) string {
	if len(matches) == 0 {
		return patternUnknown
	}
	names := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, m.PatternName)
	}
	return strings.Join(names, ", ")
}

// sseObservedCoreRecorder reports declared core-floor observations from an SSE
// scan exactly once per stream.
//
// Two scans see the same bytes: the current event, and then the rolling tail,
// which is the retained prior bytes plus this event. The scanner's own
// duplicate guard is per-call, so without a stream-local seen set the same
// observation reaches audit and metrics twice and inflates both. This mirrors
// sseDLPDropRecorder, which already solves the identical problem for dropped
// DLP matches.
type sseObservedCoreRecorder struct {
	opts GenericSSEScanOptions
	seen map[string]struct{}
}

func newSSEObservedCoreRecorder(opts GenericSSEScanOptions) *sseObservedCoreRecorder {
	return &sseObservedCoreRecorder{opts: opts, seen: make(map[string]struct{})}
}

func (r *sseObservedCoreRecorder) record(result scanner.ResponseScanResult) {
	if r == nil || r.opts.OnObservedCoreResponse == nil {
		return
	}
	for _, observed := range result.ObservedCoreMatches {
		key := sseObservedCoreKey(observed)
		if _, ok := r.seen[key]; ok {
			continue
		}
		r.seen[key] = struct{}{}
		r.opts.OnObservedCoreResponse(observed)
	}
}

// sseObservedCoreKey identifies an observation by what it asserts, not by
// where it was found. Offsets shift between the current-event scan and the
// rolling-tail scan for the same finding, so including one would defeat the
// deduplication this exists for.
func sseObservedCoreKey(observed scanner.ObservedCoreMatch) string {
	return observed.Match.PatternName + "\x00" + observed.Host + "\x00" + observed.Match.MatchText
}

const (
	maxSSEFieldCleanRingEntries = 16
	maxSSEFieldCleanRingKeys    = 2 * (extract.FieldTailMaxPaths + 4)
	// maxSSEFieldCleanRingBytes bounds total retained string bytes across both
	// the DLP and injection clean-field rings for a single SSE stream.
	maxSSEFieldCleanRingBytes = 1 << 20
)

type sseFieldCleanRing struct {
	entries [maxSSEFieldCleanRingEntries]string
	count   int
	next    int
	bytes   int
}

func (r *sseFieldCleanRing) contains(s string) bool {
	if r == nil || s == "" {
		return false
	}
	for i := 0; i < r.count; i++ {
		if r.entries[i] == s {
			return true
		}
	}
	return false
}

func (r *sseFieldCleanRing) add(s string, streamBytes *int, maxStreamBytes int) bool {
	if r == nil || s == "" || r.contains(s) {
		return false
	}
	evicted := 0
	if r.count == maxSSEFieldCleanRingEntries {
		evicted = len(r.entries[r.next])
	}
	if streamBytes != nil && *streamBytes-evicted+len(s) > maxStreamBytes {
		return false
	}
	r.entries[r.next] = s
	r.next = (r.next + 1) % maxSSEFieldCleanRingEntries
	if r.count < maxSSEFieldCleanRingEntries {
		r.count++
	}
	delta := len(s) - evicted
	r.bytes += delta
	if streamBytes != nil {
		*streamBytes += delta
	}
	return true
}

func recordSSEFieldCleanRing(rings map[string]*sseFieldCleanRing, key, value string, streamBytes *int, maxStreamBytes int) {
	if key == "" || value == "" {
		return
	}
	ring := rings[key]
	if ring == nil {
		if len(rings) >= maxSSEFieldCleanRingKeys {
			return
		}
		if streamBytes != nil && *streamBytes+len(value) > maxStreamBytes {
			return
		}
		ring = &sseFieldCleanRing{}
		rings[key] = ring
	}
	ring.add(value, streamBytes, maxStreamBytes)
}

func deleteSSEFieldCleanRing(rings map[string]*sseFieldCleanRing, key string, streamBytes *int) {
	ring := rings[key]
	if ring == nil {
		return
	}
	if streamBytes != nil {
		*streamBytes -= ring.bytes
	}
	delete(rings, key)
}
