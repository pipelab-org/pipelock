// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

type outboundInjectionContextKey struct{}

// ScanResponseOutbound scans text the agent sends. Unlike inbound responses,
// an outbound decoding limit refuses delivery even under warn-only policy.
func (s *Scanner) ScanResponseOutbound(ctx context.Context, content string) ResponseScanResult {
	if ctx == nil {
		ctx = context.Background()
	}
	return s.ScanResponse(context.WithValue(ctx, outboundInjectionContextKey{}, true), content)
}

const (
	injectionInspectionPrefix  = "injection inspection incomplete: "
	injectionDecodeLimitReason = injectionInspectionPrefix + "decoding limit reached"
)

// Shared lines reduce retained bytes, not the amount of logical text passed
// through decoders and matchers. Bound those deeper views independently.
const outboundInjectionDecodeWorkBytes = 4 * maxDecodeTotalBytes

const (
	// Most of a decoded copy is usually text that an earlier view holds too. While
	// the walk remembers what the decoders made of it, decoding it again takes less
	// than a quarter of the time. It is charged at that rate.
	injectionSharedWork = 4
	// injectionLinesCheap is the share of a view up to which storing it in lines
	// is cheap.
	injectionLinesCheap = 8
)

// Sparse retention lowers memory cost, but materialization and fallback
// matching still consume logical bytes. Limit the discounted inbound views
// in addition to the existing retained-byte, depth and candidate limits.
const inboundSparseInjectionDecodeBytes = 4 * maxDecodeTotalBytes

// On-demand per-byte nesting derivation (for phase-1 ancestors, uncached maps
// when the retained budget is full, and exact uncompressed rechecks) re-runs
// decoder span attribution over parent text. Cap total derivation bytes per
// walk so uncached or compressed lineages cannot multiply CPU past the decode
// work bounds.
const injectionNestingWorkBytes = 4 * maxDecodeTotalBytes

// injectionHTMLTextLabel marks the one HTML extraction on a decode lineage.
const injectionHTMLTextLabel = "html_text"

// injectionDeepLegacyLabel marks an all-legacy decoded view admitted past
// responseDecodeMaxDepth, which Engine 1's depth-capped pass did not inspect.
const injectionDeepLegacyLabel = "decoded_view"

type injectionDecodeView struct {
	text, label string
	// applied lists transforms already run on this lineage. HTML extraction
	// is one tokenizer pass over a payload: running it again treats the
	// extracted text as markup and never reaches a fixed point.
	applied     string
	depth       int
	stepKind    injectionDecodeStepKind
	sourceStart int
	sourceEnd   int
	spans       []injectionDecodeSpan
	hasSpans    bool
	charged     bool // counts against the limits of the walk
	fromToken   bool // derived from a token or file decoder
	proof       responseDeltaProof
}

// childOf places a view the expansion of parent produced within its lineage.
func (v injectionDecodeView) childOf(parent injectionDecodeView) injectionDecodeView {
	v.depth = parent.depth + 1
	v.fromToken = v.fromToken || parent.fromToken
	if v.label == "" {
		// A legacy payload is new text. Transforms run again; the
		// inherited label is provenance for the coordinates only.
		v.applied = ""
		v.label = parent.label
		if v.label == "" && v.depth > responseDecodeMaxDepth {
			v.label = injectionDeepLegacyLabel
		}
	} else {
		v.applied = spanViewLabel(v.label, parent.applied)
		v.label = spanViewLabel(v.label, parent.label)
	}
	return v
}

// coveredByLegacyPass reports whether the historical depth-first pass already
// inspected this view directly. Only all-legacy lineages within its depth cap
// are covered; deeper admitted views must be inspected by the visitor.
func (v injectionDecodeView) coveredByLegacyPass() bool {
	return v.label == "" && v.depth <= responseDecodeMaxDepth
}

// scanAdditionalInjectionViews runs after the historical passes so their
// findings, order and coordinates remain unchanged. Only new decoded views
// are matched. A single transform of the scanned input, and one HTML
// extraction of that transform, is admitted when the view itself fits.
// Deeper copies share the retained-byte budget. Nesting uses the injection
// depth cap.
func (s *Scanner) scanAdditionalInjectionViews(ctx context.Context, content, target string, suppress []config.SuppressEntry, result ResponseScanResult) ResponseScanResult {
	return s.scanAdditionalInjectionViewsWithProof(ctx, content, target, suppress, result, responseDeltaProof{})
}

func (s *Scanner) scanAdditionalInjectionViewsWithProof(ctx context.Context, content, target string, suppress []config.SuppressEntry, result ResponseScanResult, proof responseDeltaProof) ResponseScanResult {
	return s.walkAdditionalInjectionViews(ctx, content, target, suppress, result, injectionWalkOptions{outboundWorkLimit: outboundInjectionDecodeWorkBytes, rootProof: proof})
}

type injectionWalkOptions struct {
	event                *ResponseEvent
	outboundWorkLimit    int
	nestingWorkLimit     int
	rootProof            responseDeltaProof
	screen               *responseScreenWork
	includeLegacyCovered bool
	onNestingDerive      func(index, bytes int)
	// unmatched proves that no pattern matches a text. With it, the walk
	// leaves out the short views that add nothing.
	unmatched func(string) bool
	// wholeViews decodes every view in full, for comparison in tests.
	wholeViews bool
}

func (s *Scanner) walkAdditionalInjectionViews(ctx context.Context, content, target string, suppress []config.SuppressEntry, result ResponseScanResult, options injectionWalkOptions) (out ResponseScanResult) {
	if ctx == nil {
		ctx = context.Background()
	}
	outbound, _ := ctx.Value(outboundInjectionContextKey{}).(bool)
	screen := options.screen
	if screen == nil {
		screen = s.newResponseScreenWork()
	}
	chainWindows := &responseChainWindowMemo{}
	var buffers responseMatchingBuffers
	var alternateDeltaParent *responseDeltaParent
	alternateDeltaIndex := -1
	var deltaParent *responseDeltaParent
	deltaHead := -1
	var walk injectionWalk
	// The walk charges a view for what is new in it. Reading it has a limit of its
	// own: the screen reads what it does not remember, the patterns all of it. A view
	// the screen clears is read by then, so the last one may pass the limit. With no
	// wording rule on, nothing reads a view, and only the walk's own limit applies.
	readsWording := s.PromptInjectionMode() != config.ActionAllow
	read, unread, screened := 0, false, screen.read
	defer func() {
		// A cancellation or other scan error already decides the result; a
		// decode limit reached before it must not replace that reason.
		if out.ScanError != "" {
			return
		}
		issue := walk.compression.issue
		if issue.kind != "" && (!outbound || issue.refuses(ctx)) {
			out.InspectionIncomplete = true
			if outbound {
				out.Clean = false
				out.ScanError = injectionInspectionPrefix + issue.reason()
				out.compressionStarved = issue.limited && issue.starved
			} else {
				s.EmitTextDLPWarnMatches(ctx, []TextDLPMatch{partialEncodedContentMatch(issue)})
			}
			return
		}
		if !walk.incomplete && !unread {
			return
		}
		// On received text a content finding already decides the verdict, and the
		// limit is partial evidence beside it. Text being sent is refused anyway:
		// the finding may only warn, and it says nothing about what was not read.
		if !outbound && len(out.Matches)+len(out.WarnedMatches) > 0 {
			s.EmitTextDLPWarnMatches(ctx, []TextDLPMatch{partialEncodedContentMatch()})
			return
		}
		out.InspectionIncomplete = true
		if outbound {
			out.Clean = false
			out.ScanError = injectionDecodeLimitReason
		} else {
			s.EmitTextDLPWarnMatches(ctx, []TextDLPMatch{partialEncodedContentMatch()})
		}
	}()
	var err error
	options.wholeViews = options.wholeViews || s.responseVerdicts.screen.off
	// Stacked marks or an image alone are not assessed. Whether that is the answer
	// for the body depends on the views that follow, so a walk that meets such a view
	// starts again and leaves none out.
	initial, again := result, false
	if outbound && screen.screen != nil && result.Assessment.Status != AssessmentNotAssessed {
		options.unmatched = func(text string) bool {
			wording := exciseVerifiedImageDataURLs(text)
			if IsBlankInjectionView(wording) && (normalize.ZalgoSuspicious(text) || !IsBlankInjectionView(text)) {
				again = true
				return false
			}
			verdict := screen.verdict(wording, false)
			return verdict.clean()
		}
	} else if outbound && !readsWording {
		// No pattern can match, so only the walk's limits decide what is left out.
		options.unmatched = func(string) bool { return true }
	}
	visit := func(head int, parent, view injectionDecodeView, alignment injectionDecodeAlignment, aligned bool, proof *responseDeltaProof) bool {
		if again {
			return false
		}
		// A previous warning must not end outbound inspection before the
		// walk discovers a wrapper that cannot be read.
		if outbound && len(result.Matches)+len(result.WarnedMatches) > 0 {
			return true
		}
		charged := outbound && view.charged && readsWording
		if charged && read >= options.outboundWorkLimit {
			unread = true
			return true
		}
		// Proving the view empty needs neither its parent's proofs nor the
		// matcher's buffers.
		var verdict responseScreenVerdict
		if screen.screen != nil {
			verdict = screen.verdict(exciseVerifiedImageDataURLs(view.text), false)
		}
		if charged {
			work := len(view.text)
			if verdict.clean() {
				work = min(work, screen.read-screened)
			} else if work > options.outboundWorkLimit-read {
				unread = true
				return true
			}
			read += work
		}
		screened = screen.read
		memo := newResponseMatchMemo(len(view.text))
		if memo != nil && !verdict.clean() {
			memo.chainWindows = chainWindows
			memo.buffers = &buffers
		}
		if memo != nil && aligned && !verdict.clean() {
			switch {
			case alignment.index != head && alignment.base.proof.hasNegatives():
				if alignment.index != alternateDeltaIndex {
					alternateDeltaParent = newResponseDeltaParent(alignment.base)
					alternateDeltaIndex = alignment.index
				}
				memo.deltaParent = alternateDeltaParent
			case parent.proof.hasNegatives():
				if deltaHead != head {
					deltaHead = head
					deltaParent = newResponseDeltaParent(parent)
				}
				memo.deltaParent = deltaParent
			}
		}
		// Only the pure transformations cross walks. Each visitor still
		// owns its matching buffers, negative proofs and suppression state.
		var prepared *responseMatchMemo
		if !outbound && options.event != nil && !verdict.clean() {
			prepared = options.event.decoded(s, view.text)
			if prepared != nil {
				if memo == nil {
					memo = &responseMatchMemo{}
				}
				memo.normalized = prepared.normalized
			}
		}
		checked := s.scanResponseMatchesWithOptions(ctx, view.text, target, suppress, responseScanOptions{skipEncodedDecode: true, decoded: true, screened: &verdict}, memo)
		if prepared != nil {
			prepared.normalized = memo.normalized
		}
		memo.releaseMatchingViews()
		if memo != nil && checked.Clean && !checked.Failed() &&
			len(checked.WarnedMatches)+len(checked.SuppressedMatches)+len(checked.ObservedCoreMatches) == 0 {
			*proof = memo.deltaProof
		}
		if BlankViewAddsNoCoverage(view.text, checked) {
			return true
		}
		if again = readsWording && options.unmatched != nil && checked.Assessment.Status == AssessmentNotAssessed; again {
			return false
		}
		// Coordinates belong to a decoded view, never to the original body. A
		// strip caller must not rewrite the original using these offsets.
		for i := range checked.Matches {
			checked.Matches[i].span.ViewLabel = spanViewLabel(checked.Matches[i].span.ViewLabel, view.label)
			checked.Matches[i].hasDecodedSource = false
			checked.Matches[i].fromToken = checked.Matches[i].fromToken || view.fromToken
		}
		for i := range checked.WarnedMatches {
			checked.WarnedMatches[i].span.ViewLabel = spanViewLabel(checked.WarnedMatches[i].span.ViewLabel, view.label)
			checked.WarnedMatches[i].hasDecodedSource = false
			checked.WarnedMatches[i].fromToken = checked.WarnedMatches[i].fromToken || view.fromToken
		}
		checked.SuppressedMatches = append(result.SuppressedMatches, checked.SuppressedMatches...)
		checked.ObservedCoreMatches = append(result.ObservedCoreMatches, checked.ObservedCoreMatches...)
		checked.WarnedMatches = append(result.WarnedMatches, checked.WarnedMatches...)
		checked.StegoDetected = result.StegoDetected
		checked.StegoDensity = result.StegoDensity
		result = checked
		if result.Failed() || !outbound && (!result.Clean || len(result.WarnedMatches) > 0) {
			return false
		}
		return true
	}
	walk, err = runInjectionWalk(ctx, content, options, visit)
	if again {
		result, again, options.unmatched = initial, false, nil
		read, unread, screened = 0, false, screen.read
		alternateDeltaIndex, deltaHead = -1, -1
		walk, err = runInjectionWalk(ctx, content, options, visit)
	}
	if err != nil {
		result.Clean = false
		result.ScanError = err.Error()
	}
	return result
}

// visitAdditionalInjectionViews owns queue admission and decode limits. The
// visitor can stop after a finding and can record a negative matching proof.
//
// The walk has two phases. The first is the lineage-capped walk: a view is
// decoded only while fewer than responseDecodeMaxDepth transforms produced
// it, and storage and budgets are unchanged. Ordinary text often holds more
// independent escape kinds than that, so a lineage can pass the cap with no
// byte decoded twice. The second phase therefore takes the views the first
// phase dropped at the lineage cap or the retained-byte budget, and admits
// them and their descendants by byte nesting levels instead. It has its own
// retained-byte allowance and shares every other limit. Because the first
// phase is unchanged and finishes first, every view it inspects is still
// inspected, and a walk the first phase completes is the whole walk.
func runInjectionWalk(ctx context.Context, content string, options injectionWalkOptions, visit func(int, injectionDecodeView, injectionDecodeView, injectionDecodeAlignment, bool, *responseDeltaProof) bool) (injectionWalk, error) {
	outbound, _ := ctx.Value(outboundInjectionContextKey{}).(bool)
	queue := newInjectionDecodeQueue(content, outbound)
	queue.views[0].proof = options.rootProof
	queue.onNestingDerive = options.onNestingDerive
	w := injectionWalk{
		queue:                &queue,
		compression:          compressionWalk{ctx: ctx, source: &compressionSourceRef{text: content}},
		outbound:             outbound,
		workLimit:            options.outboundWorkLimit,
		nestingWorkLimit:     options.nestingWorkLimit,
		includeLegacyCovered: options.includeLegacyCovered,
		visit:                visit,
		lines:                lineDecodes{off: options.wholeViews},
		candidates:           decodeCandidates(ctx),
	}
	if options.unmatched != nil {
		w.empty = &injectionEmptyViews{ctx: ctx, unmatched: options.unmatched}
	}
	queue.passages = &w.lines
	if stop, err := w.expand(ctx, 0, false); stop || err != nil {
		w.incomplete = w.incomplete || w.pending > 0
		return w, err
	}
	extended := len(queue.views)
	deferred := w.deferred
	w.deferred, w.extended = nil, true
	for i, d := range deferred {
		if err := ctx.Err(); err != nil {
			w.incomplete = true
			return w, err
		}
		if stopped, restPending := w.expandParent(ctx, d.head, true); stopped {
			w.incomplete = w.incomplete || restPending
			for _, rest := range deferred[i+1:] {
				w.incomplete = w.incomplete || rest.pending
			}
			return w, ctx.Err()
		}
	}
	if stop, err := w.expand(ctx, extended, true); stop || err != nil {
		return w, err
	}
	return w, ctx.Err()
}

type injectionWalk struct {
	compression          compressionWalk
	empty                *injectionEmptyViews // nil admits every view
	lines                lineDecodes
	candidates           int // 0 is maxDecodeCandidates
	queue                *injectionDecodeQueue
	outbound             bool
	workLimit            int
	nestingWorkLimit     int
	includeLegacyCovered bool
	visit                func(int, injectionDecodeView, injectionDecodeView, injectionDecodeAlignment, bool, *responseDeltaProof) bool
	// used is the lineage-capped phase's retained-byte charge. extendedUsed
	// is the second phase's own allowance. Both phases share expanded,
	// sparseExpanded, nestingWork and the candidate count.
	used, extendedUsed, expanded, sparseExpanded, nestingWork int
	extended                                                  bool
	incomplete                                                bool
	// deferred holds unique parent head indices whose children the first phase
	// dropped at the lineage cap or the retained-byte budget. Storing indices
	// rather than decoded view strings keeps deferred memory bounded while
	// phase 2 re-expands each parent once. pending counts reported drops so an
	// early stop in phase 1 preserves incompleteness.
	deferred []injectionDeferredHead
	pending  int
	// nestCached lists queue indices whose non-zero nesting maps are currently
	// charged to extendedUsed (oldest first), and nestCacheBytes is their exact
	// retained byte sum. Cached maps have strictly lower priority than view
	// admission and are evicted on demand if a phase-2 view needs their space.
	nestCached     []int
	nestCacheBytes int
}

func (w *injectionWalk) nestingLimit() int {
	limit := w.nestingWorkLimit
	if limit <= 0 {
		limit = injectionNestingWorkBytes
	}
	if w.outbound && w.workLimit > 0 && w.workLimit < limit {
		return w.workLimit
	}
	return limit
}

type injectionDeferredHead struct {
	head    int
	pending bool
}

func viewReported(view injectionDecodeView) bool {
	// A leftover shorter than an encoded segment cannot hold a phrase.
	// The same floor is minSegmentDecodeLen.
	return view.label != "" || len(view.text) >= minSegmentDecodeLen
}

// expand decodes heads from start onward. It reports stop when the visitor
// ended the walk.
func (w *injectionWalk) expand(ctx context.Context, start int, extended bool) (bool, error) {
	for head := start; head < len(w.queue.views); head++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if stopped, remainingPending := w.expandParent(ctx, head, extended); stopped {
			if extended {
				w.incomplete = w.incomplete || remainingPending
			}
			return true, ctx.Err()
		}
	}
	return false, nil
}

type injectionParentNesting struct {
	lines          *decodedLines // passages of the parent, or nil
	nesting        injectionNesting
	pending        []derivedInjectionNesting
	ready          bool
	exhausted      bool
	exact          injectionNesting
	exactReady     bool
	exactExhausted bool
}

// cacheNesting retains a compacted nesting map on q.views[index] only when it
// fits within the remaining phase-2 allowance after view admission.
func (w *injectionWalk) cacheNesting(index int, nesting injectionNesting) {
	stored := &w.queue.views[index]
	if stored.nestReady {
		return
	}
	nesting.compact()
	nestCost := nesting.retainedBytes()
	if nestCost == 0 {
		stored.nesting, stored.nestReady = nesting, true
		return
	}
	if !w.extended || nestCost > maxDecodeTotalBytes-w.extendedUsed {
		return
	}
	stored.nesting, stored.nestReady = nesting, true
	w.extendedUsed += nestCost
	w.nestCacheBytes += nestCost
	w.nestCached = append(w.nestCached, index)
}

func (w *injectionWalk) cachePendingNesting(parentNest *injectionParentNesting) {
	if len(parentNest.pending) == 0 {
		return
	}
	// Cache deepest ancestors first (starting at the expanded parent head) so
	// future lookups stop as close to the frontier as possible.
	for i := len(parentNest.pending) - 1; i >= 0; i-- {
		entry := parentNest.pending[i]
		w.cacheNesting(entry.index, entry.nesting)
	}
	parentNest.pending = nil
}

// reclaimNestingCache evicts previously cached nesting maps (oldest first)
// until needed bytes fit within the phase-2 retained allowance.
func (w *injectionWalk) reclaimNestingCache(needed int) {
	for w.extendedUsed+needed > maxDecodeTotalBytes && len(w.nestCached) > 0 {
		idx := w.nestCached[0]
		w.nestCached = w.nestCached[1:]
		stored := &w.queue.views[idx]
		if !stored.nestReady {
			continue
		}
		freed := stored.nesting.retainedBytes()
		stored.nesting = injectionNesting{}
		stored.nestReady = false
		w.extendedUsed -= freed
		w.nestCacheBytes -= freed
	}
	if len(w.nestCached) == 0 {
		w.nestCached = nil
	}
}

// expandParent decodes one parent head once and admits each produced child.
// When the visitor stops early, remainingPending reports whether any later
// non-duplicate child would have counted as incomplete.
func (w *injectionWalk) expandParent(ctx context.Context, head int, extended bool) (stopped, remainingPending bool) {
	if w.overWork() {
		w.incomplete = true
		return false, false
	}
	parent := w.queue.decodeView(head)
	w.compression.ctx = ctx
	if len(parent.text) > maxDecodeTotalBytes {
		// The caller already scanned this text. A larger plain payload is
		// not a decoding limit; only a transform we will not open is.
		if additionalInjectionTransformApplies(parent.text) || normalize.ContainsTags(parent.text) || hasTextEncoding(parent.text) {
			w.incomplete = true
		}
		return false, false
	}
	// A lineage within the cap needs no byte levels: no byte can be
	// deeper than its lineage.
	nested := extended && parent.depth >= responseDecodeMaxDepth
	// Defer span generation to budgeted child nesting derivation so duplicate
	// or over-budget children do no uncharged span work and multi-pass decoders
	// charge every round against the walk's nesting-work cap.
	// The queue owns ordinary cancellation checkpoints. Only the wrapper
	// reader gets the live context during expansion.
	options := responseDecodeStepOptions{
		applied: parent.applied, additionalInjection: true, recoverQP: true,
		compression: &w.compression, usedSlots: len(w.queue.views),
		lines: w.passagesOf(head, parent.text),
	}
	if w.overWork() {
		w.incomplete = true
		return false, false
	}
	options.workSpent = w.expanded
	if w.empty != nil {
		options.addsNothing = func(view injectionDecodeView) bool { return w.empty.addsNothing(parent, view) }
	}
	views, outcome := expandResponseDecodeStep(context.Background(), parent.text, options)
	w.incomplete = w.incomplete || outcome.Truncated
	parentNest := injectionParentNesting{lines: options.lines}
	for i, view := range views {
		if !w.admit(head, parent, nested, &parentNest, view) {
			for _, rest := range views[i+1:] {
				if !viewReported(rest) {
					continue
				}
				if _, dup := w.queue.lookup(rest.text); !dup {
					return true, true
				}
			}
			return true, false
		}
	}
	return false, false
}

// drop records a view that was not inspected. In the first phase, a view
// dropped at the lineage cap or the retained-byte budget records its parent
// head index so phase 2 can re-expand it once without retaining view strings.
func (w *injectionWalk) drop(head int, deferrable, reported bool) {
	if deferrable && !w.extended {
		if last := len(w.deferred) - 1; last >= 0 && w.deferred[last].head == head {
			w.deferred[last].pending = w.deferred[last].pending || reported
		} else {
			w.deferred = append(w.deferred, injectionDeferredHead{head: head, pending: reported})
		}
		if reported {
			w.pending++
		}
		return
	}
	w.incomplete = w.incomplete || reported
}

func (w *injectionWalk) deriveChildNesting(head int, parentText string, lines *decodedLines, parentNesting injectionNesting, view *injectionDecodeView, compress bool) (injectionNesting, bool) {
	budget := w.queue.stepBudget(head, &w.nestingWork, w.nestingLimit())
	return w.queue.stepNesting(parentText, lines, parentNesting, view, compress, budget)
}

// viewWork returns what a view counts for when fresh bytes of it are in no other.
func (w *injectionWalk) viewWork(size, fresh int) int {
	if w.lines.off {
		return size
	}
	return min(size, fresh+size/injectionSharedWork)
}

// passagesOf returns the passages of a view about to be decoded, or nil. The view
// was admitted at a discount. If the walk has to decode more of it than that
// allowed for, because it remembers no passages yet or has no more room for them,
// or because they end elsewhere than the stored parts, it counts for that much.
func (w *injectionWalk) passagesOf(head int, text string) *decodedLines {
	before := w.lines.read
	lines := w.lines.of(text)
	read := w.lines.read - before
	if lines == nil {
		read = len(text)
	}
	stored := &w.queue.views[head]
	if more := min(stored.discount, read-(len(text)-stored.discount)); more > 0 {
		stored.discount -= more
		w.expanded += more
	}
	return lines
}

// overWork reports that the views admitted took more work than the walk may do.
func (w *injectionWalk) overWork() bool {
	return w.outbound && w.expanded > w.workLimit
}

// admit adds one decoded view and visits it. It reports false when the
// visitor ended the walk.
func (w *injectionWalk) admit(head int, parent injectionDecodeView, nested bool, parentNest *injectionParentNesting, view injectionDecodeView) bool {
	candidates, levels := maxDecodeCandidates, responseDecodeMaxDepth
	if w.candidates > 0 {
		candidates = w.candidates
	}
	if candidates > maxDecodeCandidates {
		levels = denseDecodeLevels
	}
	queue := w.queue
	digest, duplicate := queue.lookup(view.text)
	if duplicate {
		return true
	}
	reported := viewReported(view) && !w.empty.leftOut(parent, view)
	// One transform of the scanned input, and HTML extraction of that
	// transform, must not push each other out of the retained-byte
	// budget. Charging them did: tag stripping was dropped on a page
	// still inside the response cap, including after entity decoding.
	htmlOfDecoded := view.label == injectionHTMLTextLabel && parent.depth == 1 && !strings.Contains(parent.applied, injectionHTMLTextLabel)
	charge := parent.depth > 0 && !htmlOfDecoded
	if len(queue.views) >= candidates || len(view.text) > maxDecodeTotalBytes ||
		(w.outbound && charge && w.viewWork(len(view.text), 0) > w.workLimit-w.expanded) {
		w.drop(head, false, reported)
		return true
	}
	used := &w.used
	if w.extended {
		used = &w.extendedUsed
	}
	level := parent.depth + 1
	var nesting injectionNesting
	if nested {
		if !parentNest.ready {
			if parentNest.exhausted {
				w.drop(head, false, reported)
				return true
			}
			derived, pending, ok := queue.nesting(head, &w.nestingWork, w.nestingLimit())
			if !ok {
				parentNest.exhausted = true
				w.drop(head, false, reported)
				return true
			}
			parentNest.nesting = derived
			parentNest.pending = pending
			parentNest.ready = true
		}
		var ok bool
		nesting, ok = w.deriveChildNesting(head, parent.text, parentNest.lines, parentNest.nesting, &view, true)
		if !ok {
			w.drop(head, false, reported)
			return true
		}
		level = nesting.level
		if level > levels && parentNest.nesting.compressed {
			if !parentNest.exactReady {
				if parentNest.exactExhausted {
					w.drop(head, false, reported)
					return true
				}
				exactParent, ok := queue.exactNesting(head, &w.nestingWork, w.nestingLimit())
				if !ok {
					parentNest.exactExhausted = true
					w.drop(head, false, reported)
					return true
				}
				parentNest.exact = exactParent
				parentNest.exactReady = true
			}
			exact, ok := w.deriveChildNesting(head, parent.text, parentNest.lines, parentNest.exact, &view, false)
			if !ok {
				w.drop(head, false, reported)
				return true
			}
			level = exact.level
			if level <= levels {
				if len(exact.runs) == 0 {
					nesting = exact
				} else {
					nesting = finishInjectionNesting(exact.runs, len(view.text))
				}
			}
		}
	}
	if level > levels {
		if view.label == encodingCompressed {
			w.compression.issue.record(compressionIssue{kind: encodingCompressed, limited: true})
		}
		w.drop(head, view.label != encodingCompressed, reported)
		return true
	}
	remaining := maxDecodeTotalBytes
	if charge {
		remaining -= *used
	}
	budget := remaining
	if w.extended && charge {
		budget += w.nestCacheBytes
	}
	lines, fresh, cost, useLines := queue.lineCost(view.text, budget, !charge)
	work := w.viewWork(len(view.text), fresh)
	if w.outbound && charge && work > w.workLimit-w.expanded {
		w.drop(head, false, reported)
		return true
	}
	// Edits cost less memory than lines and more time. They are worth it where
	// the lines hold much that is new.
	sparse := charge && (!useLines || cost > len(view.text)/injectionLinesCheap) && len(view.text) <= inboundSparseInjectionDecodeBytes-w.sparseExpanded
	// In the second phase, a legacy transform of the whole view, such as
	// quoted-printable decoding, aligns and packs like a labeled one. A
	// decoded payload is new text, and its alignment fails on the length
	// check.
	aligned := (view.label != "" || w.extended) && len(view.text) >= responseMemoMinBytes && (cost <= budget || sparse)
	var alignment injectionDecodeAlignment
	var stored storedInjectionView
	useSparse := false
	if aligned {
		alignment = queue.align(head, parent, view)
		if sparse {
			if packed, sparseCost := alignment.prepare(view.text, budget); sparseCost != 0 && sparseCost < cost {
				stored, cost, useLines, useSparse = packed, sparseCost, false, true
			}
		}
	}
	if cost > budget {
		if view.label == encodingCompressed {
			w.compression.issue.record(compressionIssue{kind: encodingCompressed, limited: true, starved: cost <= maxDecodeTotalBytes})
		}
		w.drop(head, view.label != encodingCompressed, reported)
		return true
	}
	if w.extended && charge && cost > remaining {
		w.reclaimNestingCache(cost)
	}
	switch {
	case useSparse:
		w.sparseExpanded += len(view.text)
	case useLines:
		stored = queue.storeLines(lines, len(view.text))
	default:
		stored = storedInjectionView{size: len(view.text)}
	}
	if aligned && view.label != "" {
		if _, exists := queue.first[view.label]; !exists {
			queue.first[view.label] = len(queue.views)
		}
	}
	if !aligned && view.label == "" && len(view.text) >= responseMemoMinBytes {
		// A first-phase legacy view keeps its flat storage and charge. The
		// matcher can still skip unchanged bytes against a proven parent.
		alignment, aligned = queue.align(head, parent, view), true
	}
	view = view.childOf(parent)
	view.charged = charge
	stored.lineage = head
	if charge {
		stored.discount = len(view.text) - work
		*used += cost
		w.expanded += work
	}
	queue.add(stored, view, digest)
	if nested {
		w.cachePendingNesting(parentNest)
		w.cacheNesting(len(queue.views)-1, nesting)
	}
	return w.deliver(head, parent, view, alignment, aligned, &queue.views[len(queue.views)-1].proof)
}

// deliver passes an admitted view to the visitor. Views already covered by
// Engine 1's depth-capped legacy pass are skipped unless the caller explicitly
// asked to observe the full queue. Any other admitted view must carry a
// non-empty provenance label; if not, mark the walk incomplete so no caller
// can silently drop an uninspected view.
func (w *injectionWalk) deliver(head int, parent, view injectionDecodeView, alignment injectionDecodeAlignment, aligned bool, proof *responseDeltaProof) bool {
	if w.compression.parent(view.text).raw {
		if kind := fileinspect.PrefixKind([]byte(view.text)); kind != "" && kind != "zlib" {
			return true // The next expansion opens the nested binary view.
		}
	}
	if !w.includeLegacyCovered {
		if view.coveredByLegacyPass() {
			return true
		}
		if view.label == "" {
			w.incomplete = true
			return true
		}
	}
	return w.visit(head, parent, view, alignment, aligned, proof)
}

func hasAdditionalInjectionEncoding(text string) bool {
	return strings.ContainsAny(text, "&%<+") || strings.Contains(text, `\u`)
}

// additionalInjectionTransformApplies reports whether one of the existing
// injection decoders would change text. Punctuation alone does not: "C++",
// "a < b", "R&D" and "100%" contain the admission characters and decode to
// themselves. The checks stay on the original bytes so an oversize payload
// is not copied just to learn that.
func additionalInjectionTransformApplies(text string) bool {
	return jsonUnicodeEscapeApplies(text) || utf7ShiftApplies(text) || htmlEntityApplies(text) || percentEncodingApplies(text) || htmlMarkupApplies(text)
}

func jsonUnicodeEscapeApplies(text string) bool {
	for i := 0; i+6 <= len(text); i++ {
		if text[i] != '\\' || text[i+1] != 'u' {
			continue
		}
		if hexDigits(text[i+2:i+6]) == 4 {
			return true
		}
	}
	return false
}

func hexDigits(text string) int {
	for i := range len(text) {
		c := text[i]
		digit := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !digit {
			return i
		}
	}
	return len(text)
}

func utf7ShiftApplies(text string) bool {
	if !strings.Contains(text, "+") {
		return false
	}
	for i := 0; i < len(text); {
		if text[i] != '+' {
			next := strings.IndexByte(text[i:], '+')
			if next < 0 {
				return false
			}
			i += next
		}
		_, consumed, ok := utf7ShiftAt(text[i:])
		if ok {
			return true
		}
		if consumed < 1 {
			return false
		}
		i += consumed
	}
	return false
}

func htmlEntityApplies(text string) bool {
	start := 0
	for {
		rel := strings.IndexByte(text[start:], '&')
		if rel < 0 {
			return false
		}
		i := start + rel
		end := i + 1
		limit := min(len(text), i+64)
		for end < limit && text[end] != '&' {
			end++
			if text[end-1] == ';' {
				break
			}
		}
		decoded, _ := decodeHTMLEntitiesChecked(text[i:end])
		if decoded != text[i:end] {
			return true
		}
		start = i + 1
	}
}

func percentEncodingApplies(text string) bool {
	if !strings.Contains(text, "%") {
		return false
	}
	plus := false
	for i := 0; i < len(text); i++ {
		if text[i] == '+' {
			plus = true
		}
		if text[i] == '%' && i+2 < len(text) && hexDigits(text[i+1:i+3]) == 2 {
			return true
		}
	}
	// Form decoding maps '+' to a space only on a value that also contains '%'.
	return plus
}

func htmlMarkupApplies(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] != '<' || i+1 >= len(text) {
			continue
		}
		switch text[i+1] {
		case '/':
			if i+2 < len(text) && asciiLetter(text[i+2]) {
				return true
			}
		case '!', '?':
			return true
		default:
			if asciiLetter(text[i+1]) {
				return true
			}
		}
	}
	return false
}

func asciiLetter(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func additionalInjectionViews(text, applied string) ([]injectionDecodeView, bool) {
	return additionalInjectionViewsWithSpans(text, applied, false)
}

func additionalInjectionViewsWithSpans(text, applied string, withSpans bool) ([]injectionDecodeView, bool) {
	return additionalInjectionViewsOf(text, applied, withSpans, nil)
}

// additionalInjectionViewsOf reads what lines, the passages of text, already
// know. It is nil when nothing is known.
func additionalInjectionViewsOf(text, applied string, withSpans bool, lines *decodedLines) ([]injectionDecodeView, bool) {
	var views []injectionDecodeView
	complete := true
	if !hasAdditionalInjectionEncoding(text) && !strings.Contains(text, "<") {
		return nil, true
	}
	if withSpans {
		if decoded, spans := decodeJSONUnicodeEscapesWithSpans(text); decoded != text {
			views = append(views, injectionDecodeView{
				text: decoded, label: "json_unicode_decoded",
				stepKind: injectionStepJSONUnicode, spans: spans, hasSpans: true,
			})
		}
	} else if decoded, _ := lines.decode(passageJSON, text); decoded != text {
		views = append(views, injectionDecodeView{
			text: decoded, label: "json_unicode_decoded",
			stepKind: injectionStepJSONUnicode,
		})
	}
	if withSpans {
		if decoded, spans := injectionUTF7ViewWithSpans(text, true); decoded != text {
			views = append(views, injectionDecodeView{
				text: decoded, label: "utf7_shifted_decoded",
				stepKind: injectionStepUTF7, spans: spans, hasSpans: true,
			})
		}
	} else if decoded, _ := lines.decode(passageUTF7, text); decoded != text {
		views = append(views, injectionDecodeView{
			text: decoded, label: "utf7_shifted_decoded",
			stepKind: injectionStepUTF7,
		})
	}
	if strings.Contains(text, "&") {
		var decoded string
		var spans []injectionDecodeSpan
		var converged bool
		if withSpans {
			decoded, spans, converged = decodeHTMLEntitiesWithSpans(text)
		} else {
			decoded, converged = lines.decode(passageEntities, text)
		}
		complete = complete && converged
		if decoded != text {
			views = append(views, injectionDecodeView{
				text: decoded, label: "html_entity_decoded",
				stepKind: injectionStepHTMLEntity, spans: spans, hasSpans: withSpans,
			})
		}
	}
	if strings.Contains(text, "%") {
		if withSpans {
			form, formSpans := iterativeDecodeWithSpans(text, true)
			if form != text {
				views = append(views, injectionDecodeView{
					text: form, label: "url_decoded",
					stepKind: injectionStepURLForm, spans: formSpans, hasSpans: true,
				})
				complete = complete && normalize.QueryUnescapePartial(form) == form
			}
			percent, percentSpans := iterativeDecodeWithSpans(text, false)
			if percent != text && percent != form {
				views = append(views, injectionDecodeView{
					text: percent, label: "percent_decoded",
					stepKind: injectionStepPercent, spans: percentSpans, hasSpans: true,
				})
				complete = complete && normalize.PercentUnescapePartial(percent) == percent
			}
		} else {
			// The same two forms as urlComponentDecodes.
			form, settled := lines.decode(passageForm, text)
			if form != text && form != "" {
				views = append(views, injectionDecodeView{
					text: form, label: "url_decoded",
					stepKind: injectionStepURLForm,
				})
				complete = complete && settled
			}
			percent, settled := lines.decode(passagePercent, text)
			if percent != text && percent != form && percent != "" {
				views = append(views, injectionDecodeView{
					text: percent, label: "percent_decoded",
					stepKind: injectionStepPercent,
				})
				complete = complete && settled
			}
		}
	}
	// One extraction per lineage. A second pass parses the extracted text as
	// markup, so ordinary "<" and "+" keep producing new views until the depth cap.
	if strings.Contains(text, "<") && !strings.Contains(applied, injectionHTMLTextLabel) {
		var decoded string
		var spans []injectionDecodeSpan
		spansOK := false
		if withSpans {
			decoded, spans, spansOK = injectionHTMLTextWithSpans(text, true)
		} else {
			decoded = lines.markupText(text)
		}
		if decoded != text {
			views = append(views, injectionDecodeView{
				text: decoded, label: injectionHTMLTextLabel,
				stepKind: injectionStepHTMLText, spans: spans, hasSpans: spansOK,
			})
		}
	}
	return views, complete
}

// injectionHTMLText uses the same HTML parser's text-node semantics as fetch
// extraction: tags and comments disappear, adjacent text nodes concatenate,
// and character references decode. script, style and noscript text is omitted,
// matching the element names fetch conceals. template and textarea stay.
// The raw view is always scanned first.
func injectionHTMLText(text string) string {
	decoded, _, _ := injectionHTMLTextWithSpans(text, false)
	return decoded
}

func injectionHTMLConcealedElement(name []byte) bool {
	switch string(name) {
	case "script", "style", "noscript":
		return true
	default:
		return false
	}
}

// injectionUTF7View reuses DLP's RFC 4648 decoder for the RFC 2152 shifted
// sequence. The existing UTF-16 body decoder receives an explicit big-endian BOM so it
// cannot infer little-endian ASCII from non-ASCII UTF-7 code units.
func injectionUTF7View(text string) string {
	decoded, _ := injectionUTF7ViewWithSpans(text, false)
	return decoded
}

// utf7ShiftAt parses one RFC 2152 shifted sequence at the start of rest.
// rest must begin with '+'. A shift that does not decode to UTF-16 reports
// the bytes consumed and ok false, so the caller keeps them literal.
func utf7ShiftAt(rest string) (decoded string, consumed int, ok bool) {
	// RFC 2152 ends a shifted sequence at a non-base64 byte or EOF.
	// Only an explicit '-' terminator is consumed; other bytes stay literal.
	end := 1
	for end < len(rest) {
		c := rest[end]
		base64Byte := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
		if !base64Byte {
			break
		}
		end++
	}
	consumed = end
	if end < len(rest) && rest[end] == '-' {
		consumed++
	}
	encoded := rest[1:end]
	if encoded == "" {
		return "", consumed, false
	}
	buffer := make([]byte, base64.RawStdEncoding.DecodedLen(len(encoded)))
	parts := decodeBase64PaddingVariants(encoded, base64.StdEncoding, base64.RawStdEncoding, buffer, 0)
	value := parts[0]
	if value == "" {
		value = parts[1]
	}
	if value == "" || len(value)%2 != 0 {
		return "", consumed, false
	}
	// The existing UTF-16 body decoder receives an explicit big-endian BOM so it
	// cannot infer little-endian ASCII from non-ASCII UTF-7 code units.
	utf16, decodedOK, _ := decodeLikelyUTF16ResponseBody(context.Background(), append([]byte{0xfe, 0xff}, []byte(value)...))
	if !decodedOK {
		return "", consumed, false
	}
	return utf16, consumed, true
}
