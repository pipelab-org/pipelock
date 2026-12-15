// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// RollingResponse retains raw negative pattern proofs for one sequence of
// response views. Call Scan serially. The standard matcher checks the changed
// regions or reruns a pattern when it cannot prove a safe local check.
type RollingResponse struct {
	scanner      *Scanner
	parent       *responseDeltaParent
	streamParent *responseStreamParent
	// Ping-pong literal memo scratch maps reused across serial ScanEvent calls
	// so parent.literals and the current scan's memo never alias and never
	// re-allocate a fresh map on every event.
	litPool        [2][matchingVowel + 1]responseLiteralMemo
	posPool        [2][matchingVowel + 1]map[responseLiteralKey]int
	litSlot        int
	streamLitBuf   [2][rsTrackCount][]int32
	streamSlot     int
	streamMisses   uint8
	streamCooldown uint8
	streamHits     uint64
}

const responseStreamMissCooldown = 32

// Scan performs a full response assessment, reusing eligible pattern work
// from the preceding view. Decoding, suppression, and finding policy still
// run on the new response.
func (r *RollingResponse) Scan(ctx context.Context, sc *Scanner, text, target string, suppress []config.SuppressEntry) ResponseScanResult {
	return r.ScanEvent(ctx, sc, text, target, suppress, nil)
}

// ResponseEvent shares decoded matching work across serial views of one
// message. Discard it at the end of the message. Keys compare exact bytes,
// and the existing match memo records only empty raw pattern results.
// Each caller still decodes its input and handles findings independently.
type ResponseEvent struct {
	scanner *Scanner
	views   map[string]*responseMatchMemo
	bytes   int
}

// Keep at most 16 decoded inputs and two tails of source bytes. Small
// fragments and capacity misses use the original uncached path.
func (w *ResponseEvent) decoded(sc *Scanner, text string) *responseMatchMemo {
	if w == nil || len(text) < 256 || w.scanner != nil && w.scanner != sc {
		return nil
	}
	if m := w.views[text]; m != nil {
		return m
	}
	if len(w.views) >= 16 || w.bytes+len(text) > 2*normalize.StreamTailMaxBytes {
		return nil
	}
	if w.views == nil {
		w.views = make(map[string]*responseMatchMemo)
		w.scanner = sc
	}
	m := &responseMatchMemo{views: make(map[string]map[responseNegativeKey]struct{})}
	w.views[text] = m
	w.bytes += len(text)
	return m
}

// ScanEvent performs the same assessment as Scan with optional per-event scratch.
func (r *RollingResponse) ScanEvent(ctx context.Context, sc *Scanner, text, target string, suppress []config.SuppressEntry, work *ResponseEvent) ResponseScanResult {
	if ctx == nil {
		ctx = context.Background()
	}
	hadStreamParent := r.streamParent != nil
	if res, ok := r.tryStreamDelta(ctx, sc, text); ok {
		if !res.Failed() {
			r.streamMisses = 0
			r.streamCooldown = 0
			r.streamHits++
		}
		return res
	}
	if hadStreamParent {
		if r.streamMisses < 255 {
			r.streamMisses++
		}
		if r.streamMisses >= 2 {
			r.streamCooldown = responseStreamMissCooldown
		}
	} else if r.streamCooldown > 0 {
		r.streamCooldown--
	}
	if len(text) > normalize.StreamTailMaxBytes+(8<<10) {
		r.parent = nil
		r.streamParent = nil
		return sc.ScanResponseWithSuppress(ctx, text, target, suppress)
	}
	memo := newRollingResponseMatchMemo(len(text))
	if memo == nil {
		r.parent = nil
		r.streamParent = nil
		return sc.ScanResponseWithSuppress(ctx, text, target, suppress)
	}
	memo.event = work
	if r.scanner == sc {
		memo.deltaParent = r.parent
	}
	nextSlot := r.litSlot ^ 1
	memo.literalPool = &r.litPool[nextSlot]
	memo.posPool = &r.posPool[nextSlot]
	result := sc.scanResponseWithSuppressMemo(ctx, text, target, suppress, false, memo)
	r.scanner, r.parent, r.streamParent = sc, nil, nil
	if ctx.Err() == nil && result.Clean && !result.Failed() && !result.InspectionIncomplete {
		if r.streamCooldown == 0 && len(result.Matches) == 0 && len(result.WarnedMatches) == 0 && len(result.SuppressedMatches) == 0 && len(result.ObservedCoreMatches) == 0 && !result.StegoDetected {
			sp := r.buildStreamParent(sc, text)
			if ctx.Err() != nil {
				return ResponseScanResult{
					Clean:     false,
					ScanError: ctx.Err().Error(),
				}
			}
			if sp != nil {
				r.streamParent = sp
				return result
			}
		}
		if memo.deltaProof.hasNegatives() {
			parent := newResponseDeltaParent(injectionDecodeView{text: text, proof: memo.deltaProof})
			for kind, view := range memo.normalized {
				if !view.ready || len(parent.proof[kind]) == 0 {
					continue
				}
				source := parent.raw
				if kind == int(matchingLeet) || kind == int(matchingVowel) {
					if !parent.ready[matchingPrimary] {
						continue
					}
					source = parent.text[matchingPrimary]
				}
				if view.source == source {
					parent.text[kind], parent.ready[kind] = view.text, true
				}
			}
			parent.stable = parent.raw != "" && memo.stableSource == parent.raw
			for kind, text := range memo.matched {
				// Completed searches are facts about this exact text. The next
				// view uses them only after comparing its parent text with it.
				if view := memo.filterViews[text]; text != "" && view != nil && len(view.literals) != 0 {
					ascii := view.ascii
					if !view.asciiChecked && len(view.literalPos) > 0 {
						ascii = isASCII(text)
					}
					parent.literals[kind] = responseDeltaLiterals{text: text, known: view.literals, pos: view.literalPos, ascii: ascii}
				}
			}
			r.parent = parent
			r.litSlot = nextSlot
		}
	}
	return result
}
