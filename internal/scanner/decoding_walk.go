// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"slices"
	"strings"
	"unsafe"
)

// knownPrefixProbe records where the normal walk cannot prove that the
// known-prefix walk stays within its completed graph. Each decoder supplies
// evidence from its own error, truncation or normalization branch.
type knownPrefixProbe struct {
	minimum     int
	possible    bool         // current codec may recover a prefix
	recovery    decoderClass // codecs that may recover on this step
	extraHex    bool
	branched    bool // any step may differ from the ordinary walk
	unsupported bool // other phases or a filtered parent can change the graph
	steps       []knownPrefixStep
}

// Each first-phase parent admits an ordered, contiguous range in the base
// result. The end offset and recovery flags suffice to replay that range.
type knownPrefixStep struct {
	end      uint16
	recovery decoderClass
	extraHex bool
}

const (
	_                   uint16 = denseDecodeCandidates
	knownPrefixStepSize        = int(unsafe.Sizeof(knownPrefixStep{}))
)

func (p *knownPrefixProbe) finishCodec(class decoderClass) {
	if p != nil && p.possible {
		p.recovery |= class
		p.possible = false
	}
}

// noteRecovery bounds prefix output by the leading data symbols. Go's
// codecs ignore CR/LF; padding can end a group but cannot contribute bits.
func (p *knownPrefixProbe) noteRecovery(value string, kind encodedTokenKind, width int) {
	if p == nil || p.possible || len(value)*width/8 < p.minimum {
		return
	}
	need := (p.minimum*8 + width - 1) / width
	for i := range len(value) {
		c := value[i]
		if c == '\r' || c == '\n' {
			continue
		}
		if c == '=' || !encodedTokenBytes[kind][c] {
			return
		}
		need--
		if need == 0 {
			p.possible = true
			return
		}
	}
}

type outboundDecodePause struct{ state *outboundDecodeState }

type outboundDecodeOptions struct {
	compression *compressionWalk
	includeURL  bool
	minPrefix   int
	withHTML    bool
	sources     *keywordDecodeSources
	pause       *outboundDecodePause
	probe       *knownPrefixProbe
	arenaWin    *arenaWindowBinding
	arenaShared *sharedDecodes
	candidates  int // 0 is maxDecodeCandidates
}

type outboundDecodeState struct {
	out                                 []decodedResult
	queue                               []string
	seen                                *decodeSeen
	opts                                outboundDecodeOptions
	consumed, limit, freeRoots, outBase int
	complete                            bool
	scratch                             [16]decodedResult
	views                               []decodedResult
	head, next                          int
	loaded, charged                     bool
}

func newOutboundDecodeState(out []decodedResult, queue []string, seen *decodeSeen, opts outboundDecodeOptions) outboundDecodeState {
	return outboundDecodeState{out: out, queue: queue, seen: seen, opts: opts, limit: maxDecodeCandidates, freeRoots: len(queue), outBase: len(out), complete: true}
}

func (s *outboundDecodeState) admit(d decodedResult) bool {
	if len(d.text) < max(s.opts.minPrefix, 1) || s.seen.has(d.text) {
		return true
	}
	if len(s.out) >= s.limit {
		return false
	}
	d.fromToken = d.fromToken || isTokenEncoding(d.encoding)
	s.seen.add(d.text)
	s.out = append(s.out, d)
	s.queue = append(s.queue, d.text)
	return true
}

// run retains its exact queue, sibling and parent charge at a candidate stop.
// Byte exhaustion cannot be resumed and never receives another allowance.
func (s *outboundDecodeState) run() ([]decodedResult, bool, bool) {
	for s.head < len(s.queue) {
		if !s.loaded {
			if s.views == nil {
				s.views = s.scratch[:0]
			}
			var stepComplete bool
			s.views, stepComplete = decodeEncodingsOnceInto(s.views[:0], s.queue[s.head], decodeStepOptions{
				includeURL:  s.opts.includeURL,
				minPrefix:   s.opts.minPrefix,
				withHTML:    s.opts.withHTML,
				compression: s.opts.compression,
				spent:       s.consumed,
				usedSlots:   len(s.out),
			})
			s.complete = s.complete && stepComplete
			s.charged, s.loaded, s.next = s.head < s.freeRoots, true, 0
		}
		parentFromToken := false
		if idx := s.outBase + s.head - s.freeRoots; s.head >= s.freeRoots && idx >= 0 && idx < len(s.out) {
			parentFromToken = s.out[idx].fromToken
		}
		for s.next < len(s.views) {
			d := s.views[s.next]
			d.fromToken = d.fromToken || parentFromToken || isTokenEncoding(d.encoding)
			if s.opts.sources != nil {
				d.source = s.opts.sources.add(s.queue[s.head], d.text, d.encoding)
			}
			if len(d.text) < max(s.opts.minPrefix, 1) || s.seen.has(d.text) {
				s.next++
				continue
			}
			if !s.charged {
				if len(s.queue[s.head]) > maxDecodeTotalBytes-s.consumed {
					return s.out, false, false
				}
				s.consumed += len(s.queue[s.head])
				s.charged = true
			}
			if !s.admit(d) {
				return s.out, false, true
			}
			s.next++
		}
		s.head++
		s.loaded = false
	}
	return s.out, s.complete, false
}

func (s *outboundDecodeState) resume(prefix []decodedResult, credit int) ([]decodedResult, bool) {
	s.out = prefix
	s.limit = len(prefix) + max(0, min(credit, maxDecodeCandidates))
	out, complete, _ := s.run()
	return out, complete
}

// Only known-secret walks with paired candidate credit retain paused state.
func decodeOutboundWalk(out []decodedResult, queue []string, start []decodedResult, seen *decodeSeen, opts outboundDecodeOptions) ([]decodedResult, bool) {
	consumed := 0
	freeRoots := len(queue)
	outBase := len(out)
	complete := true
	limit := opts.candidates
	if limit == 0 {
		limit = maxDecodeCandidates
	}
	admit := func(d decodedResult) bool {
		if len(d.text) < max(opts.minPrefix, 1) {
			return true
		}
		if seen.has(d.text) {
			return true
		}
		if len(out) >= limit {
			return false
		}
		d.fromToken = d.fromToken || isTokenEncoding(d.encoding)
		seen.add(d.text)
		out = append(out, d)
		queue = append(queue, d.text)
		return true
	}
	for _, d := range start {
		if !admit(d) {
			return out, false
		}
	}
	var scratch [16]decodedResult
	views := scratch[:0]
	for head := 0; head < len(queue); head++ {
		var stepComplete bool
		var stepArena *arenaWindowBinding
		if head == 0 {
			stepArena = opts.arenaWin
		} else if opts.arenaShared != nil && len(queue[head]) >= 256 {
			if w, ok := opts.arenaShared.lookupArenaWindowFor(queue[head], nil); ok {
				stepArena = &w
			}
		}
		views, stepComplete = decodeEncodingsOnceInto(views[:0], queue[head], decodeStepOptions{
			includeURL:  opts.includeURL,
			minPrefix:   opts.minPrefix,
			withHTML:    opts.withHTML,
			compression: opts.compression,
			probe:       opts.probe,
			arenaWin:    stepArena,
			spent:       consumed,
			usedSlots:   len(out),
		})
		complete = complete && stepComplete
		parentFromToken := head >= freeRoots && out[outBase+head-freeRoots].fromToken
		charged := head < freeRoots
		shortParent := opts.probe != nil && len(queue[head]) < opts.probe.minimum
		for next, d := range views {
			d.fromToken = d.fromToken || parentFromToken || isTokenEncoding(d.encoding)
			if shortParent && len(d.text) >= opts.probe.minimum {
				// Removing the short parent could move the child's first
				// admission to a different path and alter recursive charges.
				opts.probe.unsupported = true
			}
			if opts.sources != nil {
				d.source = opts.sources.add(queue[head], d.text, d.encoding)
			}
			if len(d.text) < max(opts.minPrefix, 1) {
				continue
			}
			if seen.has(d.text) {
				continue
			}
			if !charged {
				if len(queue[head]) > maxDecodeTotalBytes-consumed {
					return out, false
				}
				consumed += len(queue[head])
				charged = true
			}
			if !admit(d) {
				if opts.pause != nil {
					seenCopy := *seen
					// Copy stack-backed storage only at a real candidate stop.
					// HTML/tag phases may extend the original graph before resume.
					opts.pause.state = &outboundDecodeState{
						out: slices.Clone(out), queue: slices.Clone(queue), seen: &seenCopy,
						opts:     outboundDecodeOptions{includeURL: opts.includeURL, minPrefix: opts.minPrefix, withHTML: opts.withHTML, sources: opts.sources, compression: opts.compression},
						consumed: consumed, limit: maxDecodeCandidates, freeRoots: freeRoots, outBase: outBase, complete: complete,
						views: slices.Clone(views), head: head, next: next, loaded: true, charged: charged,
					}
				}
				return out, false
			}
		}
		if end := len(out); opts.probe != nil && !opts.withHTML && end <= limit {
			opts.probe.steps = append(opts.probe.steps, knownPrefixStep{uint16(end), opts.probe.recovery, opts.probe.extraHex}) // #nosec G115 -- end is at most limit, which the constant above fits in a uint16
			opts.probe.branched = opts.probe.branched || opts.probe.recovery != 0 || opts.probe.extraHex
			opts.probe.recovery, opts.probe.extraHex = 0, false
		}
	}
	return out, complete
}

// The original HTML/tag phases have already spent their own allowances. A
// resumed first walk may complete only when those phases are still closed;
// discovering work they did not inspect remains an incomplete scan.
func resumedDecodePhasesClosed(tail []decodedResult, seen *decodeSeen) bool {
	for _, view := range tail {
		if view.encoding == encodingUnicodeTags {
			return false
		}
		if strings.IndexByte(view.text, '&') < 0 {
			continue
		}
		decoded, complete := decodeHTMLEntitiesChecked(view.text)
		if !complete || decoded != "" && decoded != view.text && !seen.has(decoded) {
			return false
		}
	}
	return true
}

// decodeKnownEncodingsForScan owns the state that can survive the first walk.
// The ordinary decoder does not pass stack-backed bookkeeping to this path.
func decodeKnownEncodingsForScan(text string, includeURL bool, minPrefix int, mode decodeBudgetMode) ([]decodedResult, bool) {
	var seen decodeSeen
	seen.add(text)
	var queue [8]string
	var views [32]decodedResult
	var pause outboundDecodePause
	collected, complete := decodeOutboundWalk(views[:0], append(queue[:0], text), nil, &seen, outboundDecodeOptions{includeURL: includeURL, minPrefix: minPrefix, pause: &pause, candidates: decodeCandidates(mode.ctx), compression: mode.compression, arenaWin: mode.arenaWin, arenaShared: mode.arenaShared})
	collected, phasesComplete := finishDecodePhases(text, collected, &seen, decodePhaseOptions{includeURL: includeURL, minPrefix: minPrefix, mode: mode})
	complete = complete && phasesComplete
	if pause.state != nil && phasesComplete {
		*pause.state.seen = seen
		before := len(collected)
		collected, complete = pause.state.resume(collected, min(mode.knownCredit, maxDecodeCandidates))
		if mode.knownResumed != nil {
			*mode.knownResumed = true
		}
		complete = complete && resumedDecodePhasesClosed(collected[before:], &seen)
	}
	if len(collected) == 0 {
		return nil, complete
	}
	// This is the ownership copy from scratch storage, made only on a
	// fresh walk. The memo publishes the result as an immutable slice.
	return slices.Clone(collected), complete
}
