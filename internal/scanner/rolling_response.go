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
			sp := r.buildStreamParent(ctx, sc, text)
			if ctx.Err() != nil {
				return ResponseScanResult{
					Clean:     false,
					ScanError: ctx.Err().Error(),
				}
			}
			if sp != nil {
				r.streamParent = sp
				r.releaseDeltaPools()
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
			return result
		}
	}
	r.releaseDeltaPools()
	r.streamLitBuf = [2][rsTrackCount][]int32{}
	return result
}

func (r *RollingResponse) releaseDeltaPools() {
	r.litPool = [2][matchingVowel + 1]responseLiteralMemo{}
	r.posPool = [2][matchingVowel + 1]map[responseLiteralKey]int{}
}

// DefaultRollingResponseMapMaxBytes bounds total retained parent proof bytes
// across all keyed RollingResponse entries in one stream or connection.
const DefaultRollingResponseMapMaxBytes = 1 << 20

const (
	litPoolMapBaseBytes = 256 * 32
	posPoolMapBaseBytes = 16 * 32
	poolMapEntryBytes   = 32
)

// RetainedBytes reports the approximate retained parent text, literal-index,
// and scratch-pool bytes currently held by r.
func (r *RollingResponse) RetainedBytes() int {
	if r == nil {
		return 0
	}
	total := 0
	if sp := r.streamParent; sp != nil {
		total += len(sp.raw)
		for t := range rsTrackCount {
			if cap(r.streamLitBuf[r.streamSlot][t]) == 0 {
				total += len(sp.litPos[t]) * 4
			}
		}
	}
	for slot := range r.streamLitBuf {
		for t := range rsTrackCount {
			total += cap(r.streamLitBuf[slot][t]) * 4
		}
	}
	if p := r.parent; p != nil {
		total += len(p.raw)
		for k := range p.text {
			total += len(p.text[k])
		}
		for k := range p.literals {
			total += len(p.literals[k].text)
		}
	}
	for slot := range r.litPool {
		for kind := range r.litPool[slot] {
			if m := r.litPool[slot][kind]; m != nil {
				total += max(litPoolMapBaseBytes, len(m)*poolMapEntryBytes)
			}
		}
	}
	for slot := range r.posPool {
		for kind := range r.posPool[slot] {
			if m := r.posPool[slot][kind]; m != nil {
				total += max(posPoolMapBaseBytes, len(m)*poolMapEntryBytes)
			}
		}
	}
	return total
}

type rollingResponseEntry struct {
	key    string
	roller RollingResponse
	bytes  int
	prev   *rollingResponseEntry
	next   *rollingResponseEntry
}

// RollingResponseMap bounds per-key RollingResponse state by both key count
// and total retained parent bytes using LRU eviction. Evicting an entry only
// drops cached parent proofs; callers still scan the full joined view via the
// canonical scanner path. Call serially within one stream or connection.
type RollingResponseMap struct {
	maxKeys    int
	maxBytes   int
	totalBytes int
	entries    map[string]*rollingResponseEntry
	head       *rollingResponseEntry // most recently used
	tail       *rollingResponseEntry // least recently used
}

// NewRollingResponseMap constructs a byte- and key-bounded rolling response
// cache. When maxBytes <= 0, DefaultRollingResponseMapMaxBytes is used.
func NewRollingResponseMap(maxKeys, maxBytes int) *RollingResponseMap {
	if maxBytes <= 0 {
		maxBytes = DefaultRollingResponseMapMaxBytes
	}
	return &RollingResponseMap{
		maxKeys:  maxKeys,
		maxBytes: maxBytes,
	}
}

// Get returns the RollingResponse for key, creating and LRU-evicting as needed.
// Returns nil when key is empty or caching is disabled.
func (m *RollingResponseMap) Get(key string) *RollingResponse {
	if m == nil || key == "" || m.maxKeys <= 0 || m.maxBytes <= 0 {
		return nil
	}
	if e, ok := m.entries[key]; ok {
		m.moveToFront(e)
		return &e.roller
	}
	if m.entries == nil {
		m.entries = make(map[string]*rollingResponseEntry)
	}
	for len(m.entries) >= m.maxKeys && m.tail != nil {
		m.remove(m.tail)
	}
	e := &rollingResponseEntry{key: key}
	m.entries[key] = e
	m.pushFront(e)
	return &e.roller
}

// Account updates retained-byte accounting for key after a scan and evicts
// least-recently-used entries until total retained bytes stay within maxBytes.
func (m *RollingResponseMap) Account(key string) {
	if m == nil || key == "" {
		return
	}
	e := m.entries[key]
	if e == nil {
		return
	}
	if e.roller.streamParent == nil && e.roller.parent == nil {
		m.remove(e)
		return
	}
	newBytes := e.roller.RetainedBytes()
	m.totalBytes += newBytes - e.bytes
	e.bytes = newBytes
	m.moveToFront(e)
	for m.totalBytes > m.maxBytes && m.tail != nil && m.tail != e {
		m.remove(m.tail)
	}
	if m.totalBytes > m.maxBytes {
		m.remove(e)
	}
}

// ScanEvent scans text using the bounded RollingResponse for key, falling back
// to canonical ScanResponseWithSuppress when key is uncached.
func (m *RollingResponseMap) ScanEvent(ctx context.Context, sc *Scanner, key, text, target string, suppress []config.SuppressEntry, work *ResponseEvent) ResponseScanResult {
	r := m.Get(key)
	if r == nil {
		return sc.ScanResponseWithSuppress(ctx, text, target, suppress)
	}
	res := r.ScanEvent(ctx, sc, text, target, suppress, work)
	m.Account(key)
	return res
}

// Reset discards all retained per-key rolling state.
func (m *RollingResponseMap) Reset() {
	if m == nil {
		return
	}
	clear(m.entries)
	m.head = nil
	m.tail = nil
	m.totalBytes = 0
}

// Len returns the number of currently tracked keys.
func (m *RollingResponseMap) Len() int {
	if m == nil {
		return 0
	}
	return len(m.entries)
}

// RetainedBytes returns the total tracked retained parent bytes across all keys.
func (m *RollingResponseMap) RetainedBytes() int {
	if m == nil {
		return 0
	}
	return m.totalBytes
}

func (m *RollingResponseMap) pushFront(e *rollingResponseEntry) {
	e.prev = nil
	e.next = m.head
	if m.head != nil {
		m.head.prev = e
	} else {
		m.tail = e
	}
	m.head = e
}

func (m *RollingResponseMap) moveToFront(e *rollingResponseEntry) {
	if m.head == e {
		return
	}
	if e.prev != nil {
		e.prev.next = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else if m.tail == e {
		m.tail = e.prev
	}
	m.pushFront(e)
}

func (m *RollingResponseMap) remove(e *rollingResponseEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else if m.head == e {
		m.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else if m.tail == e {
		m.tail = e.prev
	}
	e.prev = nil
	e.next = nil
	m.totalBytes -= e.bytes
	if m.totalBytes < 0 {
		m.totalBytes = 0
	}
	delete(m.entries, e.key)
}
