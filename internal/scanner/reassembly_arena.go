// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"context"
	"math/bits"
	"slices"
	"sync"
	"unicode/utf8"
)

// Hard memory bound per active stream arena (~1.5 MiB across slab, symbol maps,
// 26 physical phase lanes, digit rank directories, and sparse hit logs).
// Any stream growth or pathological cue density exceeding these caps cleanly
// disables arena acceleration for that call and falls back to cold canonical paths.
const (
	phaseArenaSlabCap        = 128 << 10 // 128 KiB raw sliding slab (2x 64 KiB max tail)
	phaseArenaMaxSymbols     = 96 << 10  // max retained symbols per codec before rebuild/fallback
	phaseArenaInnerSlabCap   = 24 << 10  // compact 24 KiB slab for lazy per-lane inner arenas
	phaseArenaMaxCuesPerLane = 16 << 10  // cap on retained AC literal hits / compatible intervals
	dlpMinSegmentLen         = 10        // minimum segment length for DLP segment decoding
	polyHashBase             = uint64(1099511628211)
)

var polyHashPow = func() []uint64 {
	p := make([]uint64, phaseArenaMaxSymbols+1)
	p[0] = 1
	for i := 1; i < len(p); i++ {
		p[i] = p[i-1] * polyHashBase
	}
	return p
}()

type arenaSegSpan struct {
	start uint32
	end   uint32
}

// physCompatibleRun is a maximal contiguous interval [startSym, endSym) of
// physical symbols in one (shape, codec, physPhase) lane where every symbol
// satisfied shape.compatible. Only closed runs with endSym-startSym >= threshold
// are materialized; openStartSym tracks the active tail run.
type physCompatibleRun struct {
	startSym uint32
	endSym   uint32
	// [cleanLo, cleanHi] caches a contiguous range of step endpoints
	// startSym + k*thresh proven non-matching in an unclamped interior window.
	cleanLo uint32
	cleanHi uint32
}

// physLiteralHit records an Aho-Corasick output emitted by p.assembled.raw[codec]
// at 1-based physical symbol index endSym. A hit is valid in window [L, R) iff
// int(endSym)-needle.length >= int(L) && endSym <= R.
type physLiteralHit struct {
	endSym uint32
	needle reassemblyNeedle
}

type laneAssembledZeroCue struct {
	plan          *reassemblyPlan
	gen           uint64
	patternSet    uint8
	decoderOnly   bool
	prevBase      int
	prevEnd       int
	zeroMask      uint8 // bit c set => codec c had zero active literal hits and zero shape hits on [prevBase:prevEnd)
	zeroAdmitMask uint8 // bit c set => codec c had zero admitted cues (scan.checked[c] == nil) on [prevBase:prevEnd)
	urlDiff       bool  // codec 1: true if '+', '/', '-', or '_' appeared in [prevBase:prevEnd)
}

// physDecodedLane holds the append-only physical decoded bytes for one
// (codec, physPhase) along with a 64-byte block digit bitmap + cumulative uint32
// rank directory. One physical lane backs both AssembledLayerWindow (replacing
// assembledPredecodedLane.init) and zero-copy ArenaStrippedCarrierDecodes.
type physDecodedLane struct {
	data      []byte   // decoded bytes starting at stream symbol 0
	digitBits []uint64 // bit (i&63) of digitBits[i>>6] == 1 iff data[i] in '0'..'9'
	digitRank []uint32 // digitRank[w] == total ASCII digits in data[:w*64]
	// Codec 0 (hex) only: cumulative prefix counts for O(1) assembledOuterAdmits.
	trackOuter     bool
	outerEscapePfx []uint32 // count of '&' or '\\' in data[:i]
	outerAlphaPfx  []uint32 // count of decoderAlphabetClasses[b] != 0 in data[:i]

	bitAcc uint32
	nbits  int
	skip   int

	// Per-lane incremental acceleration state (protected by mu; lock order: shared.mu -> lane.mu).
	mu           sync.Mutex
	gen          uint64
	matchScanner *Scanner
	matchGen     uint64
	matchBase    int
	matchEnd     int
	matchState   *binaryMatchState
	zeroCue      [4]laneAssembledZeroCue
}

func (l *physDecodedLane) reset(physPhase int) {
	l.mu.Lock()
	l.gen++
	l.matchScanner = nil
	l.matchState = nil
	l.zeroCue = [4]laneAssembledZeroCue{}
	l.mu.Unlock()
	l.data = l.data[:0]
	l.digitBits = l.digitBits[:0]
	l.digitRank = append(l.digitRank[:0], 0)
	if l.trackOuter {
		l.outerEscapePfx = append(l.outerEscapePfx[:0], 0)
		l.outerAlphaPfx = append(l.outerAlphaPfx[:0], 0)
	}
	l.bitAcc = 0
	l.nbits = 0
	l.skip = physPhase
}

func (l *physDecodedLane) pushSymbol(val int16, width int) {
	if l.skip > 0 {
		l.skip--
		return
	}
	if val < 0 || width < 0 || width > 8 {
		return
	}
	l.bitAcc = (l.bitAcc << uint(width)) | uint32(val)
	l.nbits += width
	if l.nbits >= 8 {
		l.nbits -= 8
		b := byte((l.bitAcc >> uint(l.nbits)) & 0xff)
		idx := len(l.data)
		l.data = append(l.data, b)
		wordIdx := idx >> 6
		if wordIdx >= len(l.digitBits) {
			l.digitBits = append(l.digitBits, 0)
			l.digitRank = append(l.digitRank, l.digitRank[len(l.digitRank)-1])
		}
		if b >= '0' && b <= '9' {
			l.digitBits[wordIdx] |= uint64(1) << uint(idx&63)
			l.digitRank[wordIdx+1]++
		}
		if l.trackOuter {
			esc := l.outerEscapePfx[len(l.outerEscapePfx)-1]
			alp := l.outerAlphaPfx[len(l.outerAlphaPfx)-1]
			if b == '&' || b == '\\' {
				esc++
			}
			if decoderAlphabetClasses[b] != 0 {
				alp++
			}
			l.outerEscapePfx = append(l.outerEscapePfx, esc)
			l.outerAlphaPfx = append(l.outerAlphaPfx, alp)
		}
	}
}

func (l *physDecodedLane) digitsIn(lo, hi int) int {
	if hi <= lo {
		return 0
	}
	return l.digitsPrefix(hi) - l.digitsPrefix(lo)
}

func (l *physDecodedLane) digitsPrefix(pos int) int {
	if pos <= 0 {
		return 0
	}
	if pos >= len(l.data) {
		pos = len(l.data)
	}
	w := pos >> 6
	rem := uint(pos & 63)
	count := int(l.digitRank[w])
	if rem != 0 {
		mask := (uint64(1) << rem) - 1
		count += bits.OnesCount64(l.digitBits[w] & mask)
	}
	return count
}

// sliceForWindow returns the exact zero-copy decoded byte slice and
// [byteBase, byteEnd) inside l.data for logical window [L, R) and local phase p.
func (l *physDecodedLane) sliceForWindow(L, R, p, codec int) (view []byte, byteBase, byteEnd int) {
	c := &reassemblyCodecs[codec]
	q, w := c.quantum, c.width
	phys := (L + p) % q
	byteBase = ((L + p - phys) * w) >> 3
	if byteBase > len(l.data) {
		byteBase = len(l.data)
	}
	if R <= L+p {
		return nil, byteBase, byteBase
	}
	byteLen := ((R - L - p) * w) >> 3
	byteEnd = byteBase + byteLen
	if byteEnd > len(l.data) {
		byteEnd = len(l.data)
	}
	if byteBase >= byteEnd {
		return nil, byteBase, byteBase
	}
	return l.data[byteBase:byteEnd], byteBase, byteEnd
}

// shapeRunTrack tracks maximal compatible intervals for one (shape, physPhase).
type shapeRunTrack struct {
	shape        *assembledShape
	threshold    uint32
	physPhase    uint8
	open         bool
	openStartSym uint32
	openCleanLo  uint32
	openCleanHi  uint32
	runs         []physCompatibleRun
}

func (t *shapeRunTrack) stepSymbol(symIdx uint32, compatible bool) {
	if compatible {
		if !t.open {
			t.open = true
			t.openStartSym = symIdx
			t.openCleanLo = 0
			t.openCleanHi = 0
		}
		return
	}
	if t.open {
		if symIdx-t.openStartSym >= t.threshold {
			t.runs = append(t.runs, physCompatibleRun{
				startSym: t.openStartSym,
				endSym:   symIdx,
				cleanLo:  t.openCleanLo,
				cleanHi:  t.openCleanHi,
			})
		}
		t.open = false
		t.openCleanLo = 0
		t.openCleanHi = 0
	}
}

type shapeCueEvent struct {
	endSym     uint32 // 1-based physical symbol endpoint (local symbols == endSym - L)
	tieKey     uint16 // canonical (shapeOrd*quantum + localPhase) tie-break order
	trackIdx   uint16 // index into codecArena.tracks
	localPhase uint8
}

// findFirstMatchedHit walks compatible-run step endpoints in [L, R) for one
// (shape, physPhase) track and returns the earliest endpoint where both
// shape.pair and runShapeOnArena confirm a match. Because a matched shape cue
// always marks scan.checked[codec][shape.id] for localPhase (or hits a terminal
// budget state), each (shape, localPhase) can fire at most once per window.
// Strictly interior run segments proven clean are recorded in [cleanLo, cleanHi]
// so subsequent sliding windows skip them in O(1).
func (t *shapeRunTrack) findFirstMatchedHit(
	ca *codecArena,
	lane *physDecodedLane,
	L, R uint32,
	codec, lp, bBase, bEnd int,
	receipt *sharedDecodes,
) (uint32, bool) {
	if len(t.runs) == 0 && !t.open {
		return 0, false
	}
	shape := t.shape
	laneLen := bEnd - bBase
	if shape.local != nil && shape.validate == nil && shape.glued == nil && lane.digitsIn(bBase, bEnd) < int(shape.minDigits) {
		return 0, false
	}
	c := &reassemblyCodecs[codec]
	thresh := t.threshold
	margin := min(shape.minimum, maxReassembledTokenLen)
	if shape.local != nil {
		if w := shape.window + utf8.UTFMax; w > margin {
			margin = w
		}
	}

	// Maximum 1-based physical symbol endpoint whose decoded byte count satisfies
	// count + margin <= laneLen.
	var maxIntEnd uint32
	if laneLen >= 2*margin {
		maxBytes := laneLen - margin
		// count = (e - L - lp) * c.width / 8 <= maxBytes
		// => (e - L - lp) * c.width <= maxBytes*8 + 7
		maxDelta := (maxBytes*8 + 7) / c.width
		maxIntEnd = L + uint32(lp&0xff) + uint32(maxDelta&0x7fffffff)
		if maxIntEnd > R {
			maxIntEnd = R
		}
	}

	checkInterval := func(startSym, endSym uint32, cleanLo, cleanHi *uint32) (uint32, bool, bool) {
		start := max(startSym, L)
		end := min(endSym, R)
		if start+thresh > end {
			return 0, false, false
		}
		unclampedLeft := startSym >= L
		cLo, cHi := *cleanLo, *cleanHi
		var runIntLo, runIntHi uint32
		for e := start + thresh; e <= end; e += thresh {
			localSymbols := int(e - L)
			count := (localSymbols - lp) * c.width / 8
			isInterior := unclampedLeft && localSymbols >= 2 && count >= margin && count+margin <= laneLen
			if isInterior {
				if runIntLo == 0 {
					runIntLo = e
				}
				if cLo != 0 && e >= cLo && e <= cHi {
					limit := min(cHi, min(end, maxIntEnd))
					if e <= limit {
						jump := ((limit - e) / thresh) * thresh
						e += jump
						if e > runIntHi {
							runIntHi = e
						}
						continue
					}
				}
			}
			if (localSymbols-lp)*c.width >= 8 {
				prev := int16(0)
				if localSymbols >= 2 {
					prev = int16(ca.symVals[e-2])
				}
				v := int16(ca.symVals[e-1])
				if shape.pair(codec, lp, localSymbols, prev, v) {
					matched, laneDead := shape.runShapeOnArena(lane, bBase, bEnd, codec, lp, localSymbols, receipt)
					if laneDead {
						return 0, false, true
					}
					if matched {
						return e, true, false
					}
				}
			}
			if isInterior && e > runIntHi {
				runIntHi = e
			}
		}
		if runIntLo != 0 && runIntHi >= runIntLo {
			if cLo == 0 {
				*cleanLo, *cleanHi = runIntLo, runIntHi
			} else if runIntLo <= cHi+thresh && runIntHi+thresh >= cLo {
				*cleanLo = min(cLo, runIntLo)
				*cleanHi = max(cHi, runIntHi)
			} else if runIntHi-runIntLo > cHi-cLo {
				*cleanLo, *cleanHi = runIntLo, runIntHi
			}
		}
		return 0, false, false
	}

	lo, hi := 0, len(t.runs)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if t.runs[mid].endSym < L+thresh {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	for i := lo; i < len(t.runs); i++ {
		r := &t.runs[i]
		if max(r.startSym, L)+thresh > R {
			break
		}
		hitSym, matched, dead := checkInterval(r.startSym, r.endSym, &r.cleanLo, &r.cleanHi)
		if dead {
			return 0, false
		}
		if matched {
			return hitSym, true
		}
	}
	if t.open && max(t.openStartSym, L)+thresh <= R {
		hitSym, matched, dead := checkInterval(t.openStartSym, R, &t.openCleanLo, &t.openCleanHi)
		if dead {
			return 0, false
		}
		if matched {
			return hitSym, true
		}
	}
	return 0, false
}

// codecShapeRef binds one canonical shape in (patternSet, decoderOnly, codec)
// to its q physical-phase tracks in codecArena.tracks.
type codecShapeRef struct {
	baseTrack uint16 // tracks[baseTrack + physPhase] is (shape, physPhase)
}

type codecArena struct {
	codec           int
	numSyms         uint32
	symRawOff       []uint32
	symVals         []uint8
	stdPlusSlashPfx []uint32
	polyHashPfx     []uint64

	acState uint32
	litHits []physLiteralHit

	lanes     [8]physDecodedLane
	tracks    []shapeRunTrack
	shapeList []*assembledShape
	shapeOpen []uint64 // byte phys is 0xff iff tracks[sIdx*quantum+phys].open

	// Canonical ordered shape list per (patternSet, decoderOnly).
	shapeRefs [textDLPCardPatterns + 1][2][]codecShapeRef
}

// StreamPhaseArena owns a zero-copy sliding byte slab and the 5 codecArenas for
// one logical stream tail. Both the long retained window and the fixed 4,096-byte
// suffix window are sub-ranges of this single arena.
type StreamPhaseArena struct {
	plan    *reassemblyPlan
	slabCap int
	slab    []byte
	head    int
	end     int
	failed  bool
	gen     uint64

	// Sparse raw byte positions for rare special bytes (zero 128 KiB prefix arrays!).
	eqRawPos        []uint32
	urlHyphenRawPos []uint32
	tagLeadRawPos   []uint32
	pctPlusRawPos   []uint32
	ampRawPos       []uint32
	backslashRawPos []uint32
	slashRawPos     []uint32
	rawToSym64      [5][]uint32

	// Incremental encodingDelimiters segment tape for segments of length >= dlpMinSegmentLen.
	openSegStart   int
	longSegs       []arenaSegSpan
	lastDigitPos   int
	lastStdWtoZRaw int

	// Lazy Base32Hex-on-Base32Std-stripped lanes (only allocated for streams
	// whose Base32Std-stripped token has zero W-Z bytes, e.g. pure-digit tails).
	stdHex32       *[8]physDecodedLane
	stdHex32Synced uint32

	codecs       [5]codecArena
	eventScratch []shapeCueEvent
}

// NewStreamPhaseArena initializes an arena bound to plan.
func NewStreamPhaseArena(plan *reassemblyPlan) *StreamPhaseArena {
	return newStreamPhaseArenaWithCap(plan, phaseArenaSlabCap)
}

func newStreamPhaseArenaWithCap(plan *reassemblyPlan, slabCap int) *StreamPhaseArena {
	if plan == nil || plan.assembled == nil {
		return nil
	}
	initCap := min(4096, slabCap)
	a := &StreamPhaseArena{
		plan:           plan,
		slabCap:        slabCap,
		slab:           make([]byte, 0, initCap),
		openSegStart:   -1,
		lastDigitPos:   -1,
		lastStdWtoZRaw: -1,
	}
	a.initCodecs()
	return a
}

func (a *StreamPhaseArena) initCodecs() {
	ap := a.plan.assembled
	for codec := range reassemblyCodecs {
		ca := &a.codecs[codec]
		ca.codec = codec
		ca.polyHashPfx = append(ca.polyHashPfx[:0], 0)
		c := &reassemblyCodecs[codec]
		for phase := range c.quantum {
			ca.lanes[phase].trackOuter = (codec == 0)
			ca.lanes[phase].reset(phase)
		}
		baseByShape := make(map[*assembledShape]uint16)
		for ps := range ap.shapeGroups {
			for do := range 2 {
				groups := ap.shapeGroups[ps][do][codec]
				seenInMode := make(map[*assembledShape]struct{})
				var refs []codecShapeRef
				for gIdx := range groups {
					g := &groups[gIdx]
					for lIdx := range g.lanes {
						entry := g.lanes[lIdx]
						if entry.shape == nil {
							continue
						}
						if _, dup := seenInMode[entry.shape]; dup {
							continue
						}
						seenInMode[entry.shape] = struct{}{}
						base, ok := baseByShape[entry.shape]
						if !ok {
							trackLen := len(ca.tracks)
							if trackLen > 0xffff {
								continue
							}
							base = uint16(trackLen)
							for phys := range c.quantum {
								biasByte := uint8((entry.shape.bias[codec] >> uint(phys*8)) & 0xff)
								var thresh uint32
								if biasByte < 128 {
									thresh = uint32(128 - biasByte)
								}
								ca.tracks = append(ca.tracks, shapeRunTrack{
									shape:     entry.shape,
									threshold: thresh,
									physPhase: uint8(phys),
								})
							}
							ca.shapeList = append(ca.shapeList, entry.shape)
							ca.shapeOpen = append(ca.shapeOpen, 0)
							baseByShape[entry.shape] = base
						}
						refs = append(refs, codecShapeRef{baseTrack: base})
					}
				}
				ca.shapeRefs[ps][do] = refs
			}
		}
	}
}

// Reset clears all retained state while reusing backing slices.
func (a *StreamPhaseArena) Reset() {
	if a == nil {
		return
	}
	a.gen++
	a.slab = a.slab[:0]
	a.head = 0
	a.end = 0
	a.failed = false
	a.eqRawPos = a.eqRawPos[:0]
	a.urlHyphenRawPos = a.urlHyphenRawPos[:0]
	a.tagLeadRawPos = a.tagLeadRawPos[:0]
	a.pctPlusRawPos = a.pctPlusRawPos[:0]
	a.ampRawPos = a.ampRawPos[:0]
	a.backslashRawPos = a.backslashRawPos[:0]
	a.slashRawPos = a.slashRawPos[:0]
	a.openSegStart = -1
	a.longSegs = a.longSegs[:0]
	a.lastDigitPos = -1
	a.lastStdWtoZRaw = -1
	a.stdHex32Synced = 0
	if a.stdHex32 != nil {
		for p := range 8 {
			a.stdHex32[p].reset(p)
		}
	}
	for codec := range reassemblyCodecs {
		a.rawToSym64[codec] = a.rawToSym64[codec][:0]
		ca := &a.codecs[codec]
		ca.numSyms = 0
		ca.symRawOff = ca.symRawOff[:0]
		ca.symVals = ca.symVals[:0]
		ca.stdPlusSlashPfx = ca.stdPlusSlashPfx[:0]
		ca.polyHashPfx = append(ca.polyHashPfx[:0], 0)
		ca.acState = 0
		ca.litHits = ca.litHits[:0]
		for p := range reassemblyCodecs[codec].quantum {
			ca.lanes[p].reset(p)
		}
		clear(ca.shapeOpen)
		for i := range ca.tracks {
			ca.tracks[i].open = false
			ca.tracks[i].openCleanLo = 0
			ca.tracks[i].openCleanHi = 0
			ca.tracks[i].runs = ca.tracks[i].runs[:0]
		}
	}
}

// CanExtendTail reports in O(1)/bounded time whether joined extends or slides
// from this arena's current active slab window (so SyncTail will append rather
// than Reset).
func (a *StreamPhaseArena) CanExtendTail(joined string) bool {
	if a == nil || a.failed || len(joined) == 0 || a.end <= a.head {
		return false
	}
	cur := a.slab[a.head:a.end]
	if len(joined) >= len(cur) && string(cur) == joined[:len(cur)] {
		return true
	}
	if len(joined) >= 32 && len(cur) >= 32 {
		var anchor [32]byte
		copy(anchor[:], joined[:32])
		if idx := bytes.Index(cur, anchor[:]); idx >= 0 {
			kept := len(cur) - idx
			if kept <= len(joined) && string(cur[idx:]) == joined[:kept] {
				return true
			}
		}
	}
	return false
}

// SyncTail synchronizes the arena with the latest sliding window string joined.
// In steady-state streaming, this appends only the newly arrived bytes (O(|delta|)),
// rebuilding cleanly once every ~110 KiB of appends (~1x per 1,100 events).
func (a *StreamPhaseArena) SyncTail(joined string) (rawStart, rawEnd int, ok bool) {
	return a.syncTail(joined, 0)
}

func (a *StreamPhaseArena) syncTail(joined string, retained int) (rawStart, rawEnd int, ok bool) {
	if a == nil || a.failed || len(joined) > maxAssembledPredecodeBytes {
		return 0, 0, false
	}
	if len(joined) == 0 {
		return a.end, a.end, true
	}
	cur := a.slab[a.head:a.end]
	overlapStart := -1
	overlapLen := 0
	if len(cur) > 0 {
		if len(joined) >= len(cur) && string(cur) == joined[:len(cur)] {
			overlapStart = a.head
			overlapLen = len(cur)
		} else if retained > 0 && retained <= len(cur) && retained <= len(joined) &&
			string(cur[len(cur)-retained:]) == joined[:retained] {
			// The caller's split is only a hint. Exact byte equality proves
			// the active suffix supplies this prefix even when the retained
			// part is shorter than the rolling search probe.
			overlapStart = a.end - retained
			overlapLen = retained
		} else {
			probeLen := min(len(joined), max(64, min(len(cur), len(joined)/2)))
			minOff := max(0, len(cur)-len(joined))
			if probeLen <= len(cur) && minOff <= len(cur)-probeLen {
				var anchorBuf [32]byte
				anchorLen := min(probeLen, len(anchorBuf))
				copy(anchorBuf[:], joined[:anchorLen])
				anchor := anchorBuf[:anchorLen]
				const maxSyncTailProbeAttempts = 32
				const maxSyncTailCompareBytes = 128 << 10
				attempts := 0
				compared := 0
				searchEnd := len(cur) - probeLen + anchorLen
				for off := minOff; off <= len(cur)-probeLen; {
					idx := bytes.Index(cur[off:searchEnd], anchor)
					if idx < 0 {
						break
					}
					pos := off + idx
					kept := len(cur) - pos
					attempts++
					if attempts > maxSyncTailProbeAttempts || compared > maxSyncTailCompareBytes {
						break
					}
					tailProbe := min(16, kept)
					if kept <= len(joined) && string(cur[len(cur)-tailProbe:]) == joined[kept-tailProbe:kept] {
						compared += kept
						if string(cur[pos:]) == joined[:kept] {
							overlapStart = a.head + pos
							overlapLen = kept
							break
						}
					}
					off = pos + 1
				}
			}
		}
	}
	if overlapStart < 0 {
		a.Reset()
		if !a.appendBytes(joined) {
			return 0, 0, false
		}
		return 0, a.end, true
	}

	a.head = overlapStart
	delta := joined[overlapLen:]
	if a.end+len(delta) > min(a.slabCap, phaseArenaMaxSymbols) {
		// Clean single-window rebuild once every ~110 KiB of appends (~0.0007 ms/event amortized).
		a.Reset()
		if !a.appendBytes(joined) {
			return 0, 0, false
		}
		return 0, a.end, true
	}
	if len(delta) > 0 && !a.appendBytes(delta) {
		return 0, 0, false
	}
	return a.head, a.end, true
}

// SubWindowSuffix resolves a suffix of the synced window (such as the 4,096-byte
// fixed raw window) to exact slab offsets [rawStart, rawEnd) in O(1).
func (a *StreamPhaseArena) SubWindowSuffix(suffix string) (rawStart, rawEnd int, ok bool) {
	if a == nil || a.failed || len(suffix) > a.end-a.head {
		return 0, 0, false
	}
	start := a.end - len(suffix)
	if string(a.slab[start:a.end]) != suffix {
		return 0, 0, false
	}
	return start, a.end, true
}

func countPosIn(positions []uint32, rawL, rawR int) int {
	if len(positions) == 0 || rawR <= rawL {
		return 0
	}
	lo, hi := 0, len(positions)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if int(positions[mid]) < rawL {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	start := lo
	hi = len(positions)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if int(positions[mid]) < rawR {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo - start
}

func hasPosIn(positions []uint32, rawL, rawR int) bool {
	if len(positions) == 0 || rawR <= rawL {
		return false
	}
	lo, hi := 0, len(positions)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if int(positions[mid]) < rawL {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(positions) && int(positions[lo]) < rawR
}

func (a *StreamPhaseArena) eqCount(rawL, rawR int) int {
	if rawL < 0 || rawR > a.end || rawR < rawL {
		return 1 // force safe cold fallback
	}
	return countPosIn(a.eqRawPos, rawL, rawR)
}

func (a *StreamPhaseArena) HasTagLead(rawL, rawR int) bool {
	if a == nil || rawL < 0 || rawR > a.end || rawR < rawL {
		return true
	}
	return hasPosIn(a.tagLeadRawPos, rawL, rawR)
}

func (a *StreamPhaseArena) HasPctPlus(rawL, rawR int) bool {
	if a == nil || rawL < 0 || rawR > a.end || rawR < rawL {
		return true
	}
	return hasPosIn(a.pctPlusRawPos, rawL, rawR)
}

func (a *StreamPhaseArena) HasAmp(rawL, rawR int) bool {
	if a == nil || rawL < 0 || rawR > a.end || rawR < rawL {
		return true
	}
	return hasPosIn(a.ampRawPos, rawL, rawR)
}

func (a *StreamPhaseArena) HasBackslash(rawL, rawR int) bool {
	if a == nil || rawL < 0 || rawR > a.end || rawR < rawL {
		return true
	}
	return hasPosIn(a.backslashRawPos, rawL, rawR)
}

func (a *StreamPhaseArena) HasSlash(rawL, rawR int) bool {
	if a == nil || rawL < 0 || rawR > a.end || rawR < rawL {
		return true
	}
	return hasPosIn(a.slashRawPos, rawL, rawR)
}

// HasDigit reports whether slab[rawL:rawR] may contain an ASCII digit '0'..'9'.
// Uses O(1) lastDigitPos (sound conservative check: returns false only when no
// digit has been seen at or after rawL in the entire slab).
func (a *StreamPhaseArena) HasDigit(rawL, rawR int) bool {
	if a == nil || rawL < 0 || rawR > a.end || rawR < rawL {
		return true
	}
	return a.lastDigitPos >= rawL
}

// HasEnoughSymbols reports in O(1) whether slab[rawL:rawR] holds at least
// minimum bytes with decoderAlphabetClasses[b] != 0 (exact match to
// assembledEnoughSymbols: Base64Std symbols plus '-' and '_').
func (a *StreamPhaseArena) HasEnoughSymbols(rawL, rawR, minimum int) bool {
	if a == nil || a.failed || rawL < a.head || rawR > a.end {
		return true
	}
	if minimum <= 0 {
		return true
	}
	n := int(a.rawOffsetToSym(1, rawR)) - int(a.rawOffsetToSym(1, rawL))
	if n >= minimum {
		return true
	}
	return n+countPosIn(a.urlHyphenRawPos, rawL, rawR) >= minimum
}

// AssembledFingerprint returns the exact polynomial rolling fingerprint for all
// five codecs over slab[rawL:rawR] in O(1) time.
func (a *StreamPhaseArena) AssembledFingerprint(rawL, rawR int) (out [5]assembledProjection, ok bool) {
	if a == nil || a.failed || rawL < a.head || rawR > a.end {
		return out, false
	}
	for codec := range reassemblyCodecs {
		ca := &a.codecs[codec]
		L := int(a.rawOffsetToSym(codec, rawL))
		R := int(a.rawOffsetToSym(codec, rawR))
		n := R - L
		if n < 0 || n >= len(polyHashPow) || R >= len(ca.polyHashPfx) {
			return out, false
		}
		out[codec] = assembledProjection{
			hash:    ca.polyHashPfx[R] - ca.polyHashPfx[L]*polyHashPow[n],
			symbols: n,
		}
	}
	return out, true
}

// WalkLongSegments invokes visit for every encodingDelimiters-delimited segment
// (and '#' fragment sub-pieces) of length >= minLen in text == slab[rawL:rawR].
// Returns false if the arena cannot serve this window (caller falls back to
// full walkTextDLPSegments).
func (a *StreamPhaseArena) WalkLongSegments(text string, rawL, rawR, minLen int, visit func(string, int) bool) bool {
	if a == nil || a.failed || minLen < dlpMinSegmentLen || rawL < a.head || rawR > a.end || rawR-rawL != len(text) || a.HasSlash(rawL, rawR) {
		return false
	}
	emit := func(cs, ce int) bool {
		if ce-cs < minLen {
			return true
		}
		start := cs - rawL
		seg := text[start : ce-rawL]
		if !visit(seg, start) {
			return false
		}
		if bytes.IndexByte(a.slab[cs:ce], '#') < 0 {
			return true
		}
		seen := make(map[string]bool)
		return walkDelimitedTextSpans(seg, isURLFragmentDelimiter, func(lo, hi int) bool {
			piece := seg[lo:hi]
			if seen[piece] {
				return true
			}
			seen[piece] = true
			return visit(piece, start+lo)
		})
	}
	// Binary-search first span in a.longSegs with end > rawL.
	lo, hi := 0, len(a.longSegs)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if int(a.longSegs[mid].end) <= rawL {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	for i := lo; i < len(a.longSegs); i++ {
		sp := a.longSegs[i]
		if int(sp.start) >= rawR {
			break
		}
		cs := max(int(sp.start), rawL)
		ce := min(int(sp.end), rawR)
		if !emit(cs, ce) {
			return true
		}
	}
	if a.openSegStart >= 0 && a.openSegStart < rawR && a.end > rawL {
		cs := max(a.openSegStart, rawL)
		ce := min(a.end, rawR)
		if ce-cs >= minLen {
			emit(cs, ce)
		}
	}
	return true
}

func (a *StreamPhaseArena) firstEqIn(rawL, rawR int) (int, bool) {
	lo, hi := 0, len(a.eqRawPos)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if int(a.eqRawPos[mid]) < rawL {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < len(a.eqRawPos) && int(a.eqRawPos[lo]) < rawR {
		return int(a.eqRawPos[lo]), true
	}
	return 0, false
}

func (a *StreamPhaseArena) appendBytes(delta string) bool {
	startRaw := a.end
	a.slab = append(a.slab, delta...)
	a.end += len(delta)
	return a.ingestFrom(startRaw)
}

func (a *StreamPhaseArena) ingestFrom(startRaw int) bool {
	if startRaw < 0 || a.end < startRaw || a.end > phaseArenaMaxSymbols {
		a.failed = true
		return false
	}
	for i := startRaw; i < a.end; i++ {
		b := a.slab[i]
		ui := uint32(i & 0x7fffffff)
		switch b {
		case '-', '_':
			a.urlHyphenRawPos = append(a.urlHyphenRawPos, ui)
		case '=':
			a.eqRawPos = append(a.eqRawPos, ui)
		case 0xF3:
			a.tagLeadRawPos = append(a.tagLeadRawPos, ui)
		case '%', '+':
			a.pctPlusRawPos = append(a.pctPlusRawPos, ui)
		case '&':
			a.ampRawPos = append(a.ampRawPos, ui)
		case '\\':
			a.backslashRawPos = append(a.backslashRawPos, ui)
		case '/':
			a.slashRawPos = append(a.slashRawPos, ui)
		}
		if b >= '0' && b <= '9' {
			a.lastDigitPos = i
		} else if (b >= 'W' && b <= 'Z') || (b >= 'w' && b <= 'z') {
			a.lastStdWtoZRaw = i
		}
		if encodingDelimiters[b] {
			if a.openSegStart >= 0 {
				if i-a.openSegStart >= dlpMinSegmentLen {
					a.longSegs = append(a.longSegs, arenaSegSpan{start: uint32(a.openSegStart & 0x7fffffff), end: ui})
				}
				a.openSegStart = -1
			}
		} else if a.openSegStart < 0 {
			a.openSegStart = i
		}
	}

	ap := a.plan.assembled
	for codec := range reassemblyCodecs {
		ca := &a.codecs[codec]
		c := &reassemblyCodecs[codec]
		ac := &ap.raw[codec]
		qMask := uint32((c.quantum - 1) & 0x7fffffff)
		values := &c.values

		plusSlash := uint32(0)
		if codec == 1 {
			if len(ca.stdPlusSlashPfx) == 0 {
				ca.stdPlusSlashPfx = append(ca.stdPlusSlashPfx, 0)
			}
			plusSlash = ca.stdPlusSlashPfx[len(ca.stdPlusSlashPfx)-1]
		}

		for i := startRaw; i < a.end; i++ {
			for (i >> 6) >= len(a.rawToSym64[codec]) {
				a.rawToSym64[codec] = append(a.rawToSym64[codec], ca.numSyms)
			}
			v := values[a.slab[i]]
			if v < 0 {
				continue
			}
			symIdx := ca.numSyms
			ca.numSyms++
			if ca.numSyms > phaseArenaMaxSymbols {
				a.failed = true
				return false
			}
			ca.symRawOff = append(ca.symRawOff, uint32(i&0x7fffffff))
			ca.symVals = append(ca.symVals, uint8(v&0xff))
			prevHash := ca.polyHashPfx[len(ca.polyHashPfx)-1]
			ca.polyHashPfx = append(ca.polyHashPfx, prevHash*polyHashBase+uint64(v+1))
			if codec == 1 {
				if v >= 62 {
					plusSlash++
				}
				ca.stdPlusSlashPfx = append(ca.stdPlusSlashPfx, plusSlash)
			}

			for p := range c.quantum {
				ca.lanes[p].pushSymbol(v, c.width)
			}

			ca.acState = ac.step(ca.acState, v)
			if ca.acState&literalAutomatonOutBit != 0 {
				for _, hit := range ac.out[ca.acState&literalAutomatonStateMask] {
					if len(ca.litHits) >= phaseArenaMaxCuesPerLane {
						a.failed = true
						return false
					}
					ca.litHits = append(ca.litHits, physLiteralHit{
						endSym: ca.numSyms,
						needle: hit,
					})
				}
			}

			posModQ := symIdx & qMask
			vi := int(v)
			for sIdx, sh := range ca.shapeList {
				mask := sh.masks[codec][posModQ][vi]
				// Each mask byte is 0xff for a compatible phase or zero.
				// stepSymbol changes a track only when compatibility differs
				// from its open state. Unchanged open tracks keep their start
				// offset; unchanged closed tracks cannot finish a run.
				changed := (ca.shapeOpen[sIdx] ^ mask) & shapeOnes
				for changed != 0 {
					phys := bits.TrailingZeros64(changed) / 8
					changed &= changed - 1
					tr := &ca.tracks[sIdx*c.quantum+phys]
					tr.stepSymbol(symIdx, mask&(uint64(1)<<uint(phys*8)) != 0)
					if !tr.open && len(tr.runs) >= phaseArenaMaxCuesPerLane {
						a.failed = true
						return false
					}
				}
				ca.shapeOpen[sIdx] = mask
			}
		}
		for (a.end >> 6) >= len(a.rawToSym64[codec]) {
			a.rawToSym64[codec] = append(a.rawToSym64[codec], ca.numSyms)
		}
	}
	return true
}

func (a *StreamPhaseArena) rawOffsetToSym(codec, rawOff int) uint32 {
	ca := &a.codecs[codec]
	if rawOff <= 0 || ca.numSyms == 0 {
		return 0
	}
	if rawOff >= a.end {
		return ca.numSyms
	}
	dir := a.rawToSym64[codec]
	b := rawOff >> 6
	lo := uint32(0)
	if b < len(dir) {
		lo = dir[b]
	}
	hi := ca.numSyms
	if b+1 < len(dir) {
		hi = min(ca.numSyms, dir[b+1]+64)
	}
	target := uint32(rawOff & 0x7fffffff)
	for lo < hi {
		mid := (lo + hi) >> 1
		if ca.symRawOff[mid] < target {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo
}

func (s *assembledShape) runShapeOnArena(
	lane *physDecodedLane,
	byteBase, byteEnd int,
	codec, localPhase, localSymbols int,
	receipt *sharedDecodes,
) (matched, laneDead bool) {
	laneLen := byteEnd - byteBase
	if s.local != nil && s.validate == nil && s.glued == nil && lane.digitsIn(byteBase, byteEnd) < int(s.minDigits) {
		return false, true
	}
	c := &reassemblyCodecs[codec]
	count := (localSymbols - localPhase) * c.width / 8
	if count <= 0 || count > laneLen {
		return false, false
	}
	data := lane.data[byteBase:byteEnd]
	required := min(s.minimum, maxReassembledTokenLen)
	startByte := max(0, count-required)
	consecutive := 0
	for p := count - 1; p >= startByte; p-- {
		if !s.members[data[p]] {
			break
		}
		consecutive++
	}
	if consecutive == 0 {
		return false, false
	}
	for p := count; consecutive < required; p++ {
		if p >= len(data) || !s.members[data[p]] {
			return false, false
		}
		consecutive++
	}
	if s.local == nil {
		return true, false
	}
	window := s.window + utf8.UTFMax
	lo := max(0, count-window)
	hi := min(len(data), lo+2*window)
	if s.validate == nil && s.glued == nil {
		if lane.digitsIn(byteBase+lo, byteBase+hi) < int(s.minDigits) || !hasASCIIDigitRun(data[lo:hi], s.minDigitRun) {
			return false, false
		}
		if receipt == nil {
			return s.local.Match(data[lo:hi]), false
		}
	}
	return receipt.receiptGrammarMatch(s, data[lo:hi]), false
}

// AssembledLayerWindow executes assembledLayer over slab[rawL:rawR] using exact
// physical-lane projections, compatible-run intervals, AC literal hits, virtual
// 4,096-byte cancellation checkpoints, and untouched budget replay.
func (a *StreamPhaseArena) AssembledLayerWindow(
	text string,
	rawL, rawR int,
	budget *assembledBudget,
	skip uint8,
) (reassemblyResult, bool) {
	if a == nil || a.failed || disableAssembledPredecodeForTest ||
		rawL < a.head || rawR > a.end || rawR-rawL != len(text) {
		return reassemblyResult{}, false
	}

	p := a.plan
	patternSet := budget.patterns
	if patternSet != textDLPAllPatterns && patternSet != textDLPCardPatterns {
		patternSet = textDLPNonCardPatterns
	}
	decoderOnly := 0
	if budget.decoderOnly {
		decoderOnly = 1
	}

	scan := assembledScan{p: p, text: text, budget: budget}
	var receipt *sharedDecodes
	if budget.memo != nil {
		receipt = budget.memo.receiptDecodes
	}

	for codec := range reassemblyCodecs {
		if budget.stopped {
			scan.result.stopped = true
			return scan.result, true
		}
		if skip&(1<<uint(codec)) != 0 {
			continue
		}
		c := &reassemblyCodecs[codec]
		q := c.quantum
		ca := &a.codecs[codec]
		L := a.rawOffsetToSym(codec, rawL)
		R := a.rawOffsetToSym(codec, rawR)

		nextCancelRel := responseBodyContextCheckBytes
		advanceCancelTo := func(relPos int) bool {
			for nextCancelRel <= relPos {
				nextCancelRel += responseBodyContextCheckBytes
				if budget.strideCanceled() {
					scan.result.stopped = true
					return true
				}
			}
			return false
		}

		if L < R {
			// Precompute O(1) physical lane mapping & bounds for localPhase 0..q-1.
			var laneBounds [8][2]int
			var physForLocal [8]int
			for lp := range q {
				phys := (int(L) + lp) % q
				physForLocal[lp] = phys
				_, bBase, bEnd := ca.lanes[phys].sliceForWindow(int(L), int(R), lp, codec)
				laneBounds[lp] = [2]int{bBase, bEnd}
			}

			// Evaluate each (shape, localPhase) track and collect only confirmed
			// earliest shape cue hits (at most one per track) with canonical
			// tieKey = shapeOrd*q + localPhase so merge order matches assembledLayer.
			refs := ca.shapeRefs[patternSet][decoderOnly]
			events := a.eventScratch[:0]
			for sOrd, ref := range refs {
				tr0 := &ca.tracks[ref.baseTrack]
				sid := tr0.shape.id
				if sid < 0 || (budget.decoderOnly && !p.assembled.decoderAllowed[sid]) || !budget.patterns.includes(p.patterns[sid].genericCard) {
					continue
				}
				for lp := range q {
					phys := physForLocal[lp]
					tIdx := ref.baseTrack + uint16(phys&0xff)
					tk := sOrd*q + lp
					if tk > 0xffff {
						return reassemblyResult{}, false
					}
					bounds := laneBounds[lp]
					if hitSym, matched := ca.tracks[tIdx].findFirstMatchedHit(
						ca, &ca.lanes[phys], L, R, codec, lp, bounds[0], bounds[1], receipt,
					); matched {
						events = append(events, shapeCueEvent{
							endSym:     hitSym,
							tieKey:     uint16(tk & 0xffff),
							trackIdx:   tIdx,
							localPhase: uint8(lp & 0xff),
						})
					}
				}
			}
			if len(events) > 1 {
				slices.SortFunc(events, func(x, y shapeCueEvent) int {
					if x.endSym != y.endSym {
						if x.endSym < y.endSym {
							return -1
						}
						return 1
					}
					return int(x.tieKey) - int(y.tieKey)
				})
			}
			a.eventScratch = events

			// Binary-search first AC literal hit with endSym > L.
			litLo, litHi := 0, len(ca.litHits)
			for litLo < litHi {
				mid := int(uint(litLo+litHi) >> 1)
				if ca.litHits[mid].endSym <= L {
					litLo = mid + 1
				} else {
					litHi = mid
				}
			}

			cue := func(localPhase, id, localSymbols, localRawEnd int, literal *reassemblyNeedle) {
				if id < 0 || (budget.decoderOnly && !p.assembled.decoderAllowed[id]) || !budget.patterns.includes(p.patterns[id].genericCard) {
					return
				}
				if scan.checked[codec] != nil && scan.checked[codec][id]&(uint8(1)<<uint(localPhase)) != 0 {
					return
				}
				if literal != nil && literal.kind != 0 {
					phys := physForLocal[localPhase]
					bBase, bEnd := laneBounds[localPhase][0], laneBounds[localPhase][1]
					if !assembledShortEligibleArena(ca.lanes[phys].data[bBase:bEnd], codec, localPhase, localSymbols, *literal) {
						return
					}
				}
				if literal != nil {
					scan.literal(codec, localPhase, localSymbols, localRawEnd, *literal)
				} else {
					scan.searchLane(codec, localPhase, id)
				}
			}

			evIdx := 0
			litIdx := litLo
			for {
				nextShapeSym := uint32(0xffffffff)
				if evIdx < len(events) {
					nextShapeSym = events[evIdx].endSym
				}
				nextLitSym := uint32(0xffffffff)
				for litIdx < len(ca.litHits) && ca.litHits[litIdx].endSym <= R {
					h := ca.litHits[litIdx]
					if int(h.endSym)-h.needle.length >= int(L) {
						nextLitSym = h.endSym
						break
					}
					litIdx++
				}
				curSym := min(nextShapeSym, nextLitSym)
				if curSym == 0xffffffff {
					break
				}

				symZeroIdx := curSym - 1
				symRelByte := int(ca.symRawOff[symZeroIdx]) - rawL
				if advanceCancelTo(symRelByte) {
					return scan.result, true
				}

				localSymbols := int(curSym - L)
				localRawEnd := symRelByte + 1

				// 1. Confirmed shape hits at curSym in canonical (shapeOrd, localPhase) order.
				for evIdx < len(events) && events[evIdx].endSym == curSym {
					ev := events[evIdx]
					evIdx++
					tr := &ca.tracks[ev.trackIdx]
					localPhase := int(ev.localPhase)
					shape := tr.shape
					if scan.checked[codec] != nil && scan.checked[codec][shape.id]&(uint8(1)<<uint(localPhase)) != 0 {
						continue
					}
					cue(localPhase, shape.id, localSymbols, localRawEnd, nil)
				}

				// 2. AC literal hits at curSym.
				for litIdx < len(ca.litHits) && ca.litHits[litIdx].endSym == curSym {
					hit := ca.litHits[litIdx].needle
					litIdx++
					if int(curSym)-hit.length < int(L) {
						continue
					}
					startSymbol := localSymbols - hit.length
					for phases := assembledPhaseMasks[codec][(startSymbol*c.width-hit.delta)&7]; phases != 0; phases &= phases - 1 {
						cue(bits.TrailingZeros8(phases), hit.pattern, localSymbols, localRawEnd, &hit)
					}
				}

				if budget.admissionOnly && budget.admitted {
					return reassemblyResult{}, true
				}
			}
		}

		if len(text) > 0 && advanceCancelTo(len(text)-1) {
			return scan.result, true
		}

		// Exact O(1) codec 1 -> codec 2 skip equivalence.
		if codec == 1 && skip&(1<<2) == 0 && scan.checked[1] == nil && !budget.stopped && !budget.incomplete {
			hasHyphen := hasPosIn(a.urlHyphenRawPos, rawL, rawR)
			symPlusSlashDiff := uint32(0)
			if len(ca.stdPlusSlashPfx) > int(R) {
				symPlusSlashDiff = ca.stdPlusSlashPfx[R] - ca.stdPlusSlashPfx[L]
			}
			if !hasHyphen && symPlusSlashDiff == 0 {
				skip |= 1 << 2
			}
		}
	}

	scan.result.incomplete = budget.incomplete
	scan.result.stopped = budget.stopped
	return scan.result, true
}

// ArenaStrippedCarrierDecodes computes exact stripped-carrier decoded views for
// codec in {1 (b64std), 2 (b64url), 3 (b32std), 4 (b32hex)} over slab[rawL:rawR]
// in O(1) time with zero byte allocations when the window contains no '=' pad.
// assembledShortEligibleArena matches assembledShortEligible bit-for-bit by
// reading directly from the arena's already-decoded lane slice instead of
// re-decoding raw text from assembledOrigin.
func assembledShortEligibleArena(data []byte, codec, phase, symbols int, hit reassemblyNeedle) bool {
	if hit.kind == 0 {
		return true
	}
	c := &reassemblyCodecs[codec]
	startBit := (symbols-hit.length)*c.width - hit.delta
	if startBit < phase*c.width {
		return false
	}
	literalByte := (startBit - phase*c.width) / 8
	if literalByte < 0 || literalByte >= len(data) {
		return false
	}
	pos := literalByte
	nextRune := func() (rune, bool) {
		if pos >= len(data) {
			return 0, false
		}
		b := data[pos]
		if b < utf8.RuneSelf {
			pos++
			return rune(b), true
		}
		if !utf8.FullRune(data[pos:]) {
			return 0, false
		}
		v, sz := utf8.DecodeRune(data[pos:])
		pos += sz
		return v, v != utf8.RuneError
	}
	next, ok := nextRune()
	if !ok {
		return false
	}
	if hit.kind == 1 {
		if next != '.' {
			return false
		}
		for range 6 {
			v, ok := nextRune()
			member := v >= 'A' && v <= 'Z' || v >= 'a' && v <= 'z' || v >= '0' && v <= '9' || v == '-' || v == '_' || v == '\u017f' || v == '\u212a'
			if !ok || !member {
				return false
			}
		}
		v, ok := nextRune()
		if !ok || v != '.' {
			return false
		}
		before := data[:literalByte]
		for range 23 {
			r, size := utf8.DecodeLastRune(before)
			member := r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == 'ſ' || r == 'K'
			if size == 0 || !member {
				return false
			}
			before = before[:len(before)-size]
		}
		return true
	}
	if next != 'S' && next != 's' && next != '\u017f' {
		return false
	}
	next, ok = nextRune()
	if !ok || next != 'K' && next != 'k' && next != '\u212a' {
		return false
	}
	if pos+32 > len(data) {
		return false
	}
	for i := range 32 {
		v := data[pos+i]
		member := v >= '0' && v <= '9' || v >= 'a' && v <= 'f' || v >= 'A' && v <= 'F'
		if !member {
			return false
		}
	}
	return true
}

// CodecSymCount returns the number of codec symbols inside slab[rawL:rawR].
func (a *StreamPhaseArena) CodecSymCount(codec, rawL, rawR int) int {
	if a == nil || a.failed || rawL < a.head || rawR > a.end {
		return -1
	}
	return int(a.rawOffsetToSym(codec, rawR)) - int(a.rawOffsetToSym(codec, rawL))
}

// ArenaStrippedCarrierDecodes serves the exact separator-stripped RFC 4648
// padded and raw decodes from the arena's physical lanes when slab[rawL:rawR]
// contains no '=' padding bytes. Returned strings are immutable copies safe
// for caching across events and compaction.
func (a *StreamPhaseArena) ArenaStrippedCarrierDecodes(
	codec int,
	rawL, rawR int,
	minPrefix int,
) (paddedView, rawView string, ok bool) {
	paddedView, rawView, _, ok = a.ArenaStrippedCarrierDecodesWithCount(codec, rawL, rawR, minPrefix)
	return paddedView, rawView, ok
}

// ArenaStrippedCarrierDecodesWithCount is ArenaStrippedCarrierDecodes plus the
// stripped symbol count M so callers can compute exact knownPrefixProbe states
// without rescanning the raw text.
func (a *StreamPhaseArena) ArenaStrippedCarrierDecodesWithCount(
	codec int,
	rawL, rawR int,
	minPrefix int,
) (paddedView, rawView string, symCount int, ok bool) {
	paddedView, rawView, symCount, _, ok = a.ArenaStrippedCarrierDecodesFull(codec, rawL, rawR, minPrefix, nil)
	return paddedView, rawView, symCount, ok
}

// ArenaStrippedCarrierDecodesFull serves stripped RFC 4648 decodes (including
// O(1) handling of interior '=' on binary depth-1 views), reports probeSyms
// (the leading symbol count eligible for known-prefix recovery when minPrefix==0
// and decoding failed, or 0 if decoding succeeded/not needed), and lazily
// registers emitted depth-1 lane views with shared for depth-2 & reassembly reuse.
func (a *StreamPhaseArena) ArenaStrippedCarrierDecodesFull(
	codec int,
	rawL, rawR int,
	minPrefix int,
	shared *sharedDecodes,
) (paddedView, rawView string, symCount int, probeSyms int, ok bool) {
	if a == nil || a.failed || codec == 0 || rawL < a.head || rawR > a.end {
		return "", "", 0, 0, false
	}
	ca := &a.codecs[codec]
	c := &reassemblyCodecs[codec]
	L := int(a.rawOffsetToSym(codec, rawL))
	R := int(a.rawOffsetToSym(codec, rawR))
	M := R - L
	rawLen := rawR - rawL
	eqCnt := a.eqCount(rawL, rawR)

	totalKept := M + eqCnt
	if totalKept == rawLen || totalKept < 4 || totalKept > maxReassembledTokenLen {
		return "", "", M, 0, true
	}

	q, w := c.quantum, c.width
	if eqCnt > 0 {
		firstEq, hasEq := a.firstEqIn(rawL, rawR)
		if !hasEq {
			return "", "", M, 0, false
		}
		symsBefore := int(a.rawOffsetToSym(codec, firstEq)) - L
		symsAfter := R - int(a.rawOffsetToSym(codec, firstEq))
		if minPrefix == 0 && symsAfter > 0 && q == 4 {
			// Only Base64 rejects every such input. Let the Base32 decoder
			// decide whether the padded group completes the view.
			return "", "", M, symsBefore, true
		}
		if minPrefix > 0 && (symsBefore*w)/8 < minPrefix {
			// Cannot reach minPrefix bytes before the first '='.
			return "", "", M, 0, true
		}
		return "", "", M, 0, false
	}

	phys := L % q
	lane := &ca.lanes[phys]
	view, bBase, _ := lane.sliceForWindow(L, R, 0, codec)
	reqMin := max(minPrefix, 1)

	validRawLen := func(m int) (int, bool) {
		rem := m % q
		switch q {
		case 4:
			if rem == 1 {
				return 0, false
			}
		case 8:
			if rem == 1 || rem == 3 || rem == 6 {
				return 0, false
			}
		}
		return (m * w) >> 3, true
	}

	wholeSyms := (M / q) * q
	wholeBytes := (wholeSyms * w) >> 3
	paddedLen := 0
	if M%q == 0 {
		if wholeBytes >= reqMin {
			paddedLen = wholeBytes
		}
	} else if minPrefix > 0 && wholeBytes >= minPrefix {
		paddedLen = wholeBytes
	}

	rawOutLen := 0
	if nBytes, valid := validRawLen(M); valid {
		if nBytes >= reqMin {
			rawOutLen = nBytes
		}
	} else if minPrefix > 0 {
		for m := M - 1; m >= wholeSyms; m-- {
			if nBytes, valid := validRawLen(m); valid && nBytes >= minPrefix {
				rawOutLen = nBytes
				break
			}
		}
	} else if q == 8 && wholeBytes >= reqMin {
		// Go's raw base32 Decode silently drops an incomplete final group (rem 1, 3, 6)
		// and returns err == nil with wholeBytes.
		rawOutLen = wholeBytes
	}

	if minPrefix == 0 && M%q != 0 {
		probeSyms = M
	}

	if paddedLen > 0 && paddedLen == rawOutLen {
		s := string(view[:paddedLen])
		paddedView, rawView = s, s
	} else if rawOutLen > paddedLen && paddedLen > 0 {
		// padded is a prefix of raw; share one immutable string allocation.
		s := string(view[:rawOutLen])
		paddedView, rawView = s[:paddedLen], s
	} else {
		if paddedLen > 0 {
			paddedView = string(view[:paddedLen])
		}
		if rawOutLen > 0 {
			rawView = string(view[:rawOutLen])
		}
	}
	if shared != nil {
		gen := lane.gen
		if paddedLen >= binaryDeltaMinBytes {
			shared.registerLaneView(paddedView, lane, gen, codec, bBase, bBase+paddedLen)
		}
		if rawOutLen >= binaryDeltaMinBytes && rawOutLen != paddedLen {
			shared.registerLaneView(rawView, lane, gen, codec, bBase, bBase+rawOutLen)
		}
	}
	return paddedView, rawView, M, probeSyms, true
}

// ArenaStdBase32AsHexDecodes serves appendBase32HexOnStdToken (decoding the
// Base32Std-stripped token as Base32Hex) directly from a lazy per-arena lane
// set when eqCnt == 0 and probe == nil, registering emitted views in
// shared.laneViews. For windows containing any 'W'..'Z'/'w'..'z', it returns
// ("", "", true) in O(1) without scanning the window.
func (a *StreamPhaseArena) ArenaStdBase32AsHexDecodes(rawL, rawR int, shared *sharedDecodes) (paddedView, rawView string, handled bool) {
	if a == nil || a.failed || rawL < a.head || rawR > a.end {
		return "", "", false
	}
	if a.lastStdWtoZRaw >= rawL {
		if rawR == a.end {
			return "", "", true
		}
		for i := rawL; i < rawR; i++ {
			b := a.slab[i]
			if (b >= 'W' && b <= 'Z') || (b >= 'w' && b <= 'z') {
				return "", "", true
			}
		}
	}
	ca3 := &a.codecs[3]
	L := int(a.rawOffsetToSym(3, rawL))
	R := int(a.rawOffsetToSym(3, rawR))
	M := R - L
	if M < 2 {
		return "", "", true
	}
	if a.stdHex32 == nil {
		a.stdHex32 = new([8]physDecodedLane)
		for p := range 8 {
			a.stdHex32[p].reset(p)
		}
		a.stdHex32Synced = 0
	}
	hexVals := &reassemblyCodecs[4].values
	for symIdx := a.stdHex32Synced; symIdx < ca3.numSyms; symIdx++ {
		off := int(ca3.symRawOff[symIdx])
		v := hexVals[a.slab[off]]
		if v < 0 {
			v = 0 // W..Z before rawL is never sliced into [L, R)
		}
		for p := range 8 {
			a.stdHex32[p].pushSymbol(v, 5)
		}
	}
	a.stdHex32Synced = ca3.numSyms

	phys := L & 7
	lane := &a.stdHex32[phys]
	view, bBase, _ := lane.sliceForWindow(L, R, 0, 4)
	wholeBytes := ((M / 8) * 8 * 5) >> 3
	paddedLen := 0
	if M&7 == 0 && wholeBytes >= 1 {
		paddedLen = wholeBytes
	}
	rawOutLen := 0
	rem := M & 7
	if rem != 1 && rem != 3 && rem != 6 {
		if nBytes := (M * 5) >> 3; nBytes >= 1 {
			rawOutLen = nBytes
		}
	} else if wholeBytes >= 1 {
		rawOutLen = wholeBytes
	}
	if paddedLen > 0 && paddedLen == rawOutLen {
		s := string(view[:paddedLen])
		paddedView, rawView = s, s
	} else if rawOutLen > paddedLen && paddedLen > 0 {
		s := string(view[:rawOutLen])
		paddedView, rawView = s[:paddedLen], s
	} else {
		if paddedLen > 0 {
			paddedView = string(view[:paddedLen])
		}
		if rawOutLen > 0 {
			rawView = string(view[:rawOutLen])
		}
	}
	if shared != nil {
		lane.mu.Lock()
		gen := lane.gen
		lane.mu.Unlock()
		if paddedLen >= binaryDeltaMinBytes {
			shared.registerLaneView(paddedView, lane, gen, 4, bBase, bBase+paddedLen)
		}
		if rawOutLen >= binaryDeltaMinBytes && rawOutLen != paddedLen {
			shared.registerLaneView(rawView, lane, gen, 4, bBase, bBase+rawOutLen)
		}
	}
	return paddedView, rawView, true
}

// RegisterRawLaneView binds a decoded view produced by the non-stripped raw
// leading-carrier path (e.g. pure-digit numberTail) to its backing physical
// lane so both binaryMatchState and assembledLayerWithLane can reuse it.
func (a *StreamPhaseArena) RegisterRawLaneView(codec, rawL, rawR int, decoded string, shared *sharedDecodes) bool {
	if a == nil || a.failed || shared == nil || len(decoded) < binaryDeltaMinBytes || rawL < a.head || rawR > a.end {
		return false
	}
	c := &reassemblyCodecs[codec]
	L := int(a.rawOffsetToSym(codec, rawL))
	R := int(a.rawOffsetToSym(codec, rawR))
	if R <= L {
		return false
	}
	phys := L % c.quantum
	lane := &a.codecs[codec].lanes[phys]
	view, bBase, bEnd := lane.sliceForWindow(L, R, 0, codec)
	if len(decoded) > bEnd-bBase || string(view[:len(decoded)]) != decoded {
		return false
	}
	lane.mu.Lock()
	gen := lane.gen
	lane.mu.Unlock()
	shared.registerLaneView(decoded, lane, gen, codec, bBase, bBase+len(decoded))
	return true
}

// ArenaHexDecode serves a pure even-length hex window directly from codec 0's
// physical lane and registers it in shared.laneViews.
func (a *StreamPhaseArena) ArenaHexDecode(s string, rawL, rawR int, shared *sharedDecodes) (string, bool) {
	if a == nil || a.failed || len(s) < 2 || len(s)%2 != 0 || rawL < a.head || rawR > a.end || rawR-rawL != len(s) {
		return "", false
	}
	L := int(a.rawOffsetToSym(0, rawL))
	R := int(a.rawOffsetToSym(0, rawR))
	if R-L != len(s) {
		return "", false
	}
	phys := L & 1
	lane := &a.codecs[0].lanes[phys]
	view, bBase, bEnd := lane.sliceForWindow(L, R, 0, 0)
	if bEnd-bBase != len(s)/2 {
		return "", false
	}
	decoded := string(view)
	if shared != nil && len(decoded) >= binaryDeltaMinBytes {
		lane.mu.Lock()
		gen := lane.gen
		lane.mu.Unlock()
		shared.registerLaneView(decoded, lane, gen, 0, bBase, bEnd)
	}
	return decoded, true
}

// ArenaNestedHexAdmitted executes assembledNestedHexAdmitted directly from
// codec 0's physical decoded lanes, preserving exact outer byte charging,
// stride cancellation checkpoints, and O(1) escape-skip proofs.
func (a *StreamPhaseArena) ArenaNestedHexAdmitted(
	text string,
	rawL, rawR int,
	budget *assembledBudget,
) (reassemblyResult, bool) {
	if a == nil || a.failed || a.plan == nil || a.plan.assembled == nil ||
		disableAssembledPredecodeForTest || rawL < a.head || rawR > a.end || rawR-rawL != len(text) {
		return reassemblyResult{}, false
	}
	if budget.memo.keywordsActive() || budget.delta != nil {
		return reassemblyResult{}, false
	}
	previousPolicy := budget.decoderOnly
	budget.decoderOnly = true
	defer func() { budget.decoderOnly = previousPolicy }()

	ca := &a.codecs[0]
	L := int(a.rawOffsetToSym(0, rawL))
	R := int(a.rawOffsetToSym(0, rawR))
	N := R - L

	var result reassemblyResult
	charges := budget.chargesFor(text)
	nextCancel := responseBodyContextCheckBytes
	advanceCancel := func(relPos int) bool {
		for nextCancel <= relPos {
			nextCancel += responseBodyContextCheckBytes
			if budget.strideCanceled() {
				result.stopped = true
				return true
			}
		}
		return false
	}
	for s := 1; s < N; s++ {
		relPos := int(ca.symRawOff[L+s]) - rawL
		if advanceCancel(relPos) {
			return result, true
		}
		phase := (s - 1) & 1
		if !budget.charge(charges, 0, phase, (s-1)/2) {
			if budget.incomplete {
				result.incomplete = true
			}
			if budget.stopped {
				result.stopped = true
			}
			return result, true
		}
	}
	if len(text) > 0 && advanceCancel(len(text)-1) {
		return result, true
	}
	if N < 2 {
		return result, true
	}

	for lp := range 2 {
		phys := (L + lp) & 1
		lane := &ca.lanes[phys]
		viewBytes, bBase, bEnd := lane.sliceForWindow(L, R, lp, 0)
		if bEnd <= bBase {
			continue
		}
		view := string(viewBytes)
		lane.mu.Lock()
		laneGen := lane.gen
		lane.mu.Unlock()
		more := assembledLayerWithLane(a.plan, view, budget, 0, lane, bBase, bEnd, laneGen)
		assembledMerge(&result, more)
		if budget.stopped || result.stopped || budget.incomplete {
			break
		}
		if lane.outerEscapePfx[bEnd]-lane.outerEscapePfx[bBase] > 0 {
			var prior string
			for escape := 1; escape <= 2; escape++ {
				decoded := assembledUnescapeString(view, escape)
				if decoded == view || decoded == prior {
					continue
				}
				prior = decoded
				escRes, _ := assembledNestedHexRunEscape(a.plan, view, decoded, escape, budget, false)
				assembledMerge(&result, escRes)
				if budget.stopped || result.stopped || budget.incomplete {
					break
				}
			}
			if budget.stopped || result.stopped || budget.incomplete {
				break
			}
		}
	}
	if budget.stopped {
		result.stopped = true
		return result, true
	}
	result.incomplete = budget.incomplete
	return result, true
}

// SubWindowLocate finds sub inside slab[head:end] without mutating head/end.
func (a *StreamPhaseArena) SubWindowLocate(sub string) (rawL, rawR int, ok bool) {
	if a == nil || a.failed || len(sub) == 0 || len(sub) > a.end-a.head {
		return 0, 0, false
	}
	cur := a.slab[a.head:a.end]
	if len(sub) <= len(cur) && string(cur[len(cur)-len(sub):]) == sub {
		return a.end - len(sub), a.end, true
	}
	if string(cur[:len(sub)]) == sub {
		return a.head, a.head + len(sub), true
	}
	if idx := bytes.Index(cur, []byte(sub)); idx >= 0 {
		return a.head + idx, a.head + idx + len(sub), true
	}
	return 0, 0, false
}

// RegisterStreamSubWindow registers sub against an already-synced slot arena
// without mutating the arena's sliding head or ingesting new bytes.
func RegisterStreamSubWindow(ctx context.Context, sc *Scanner, slot, sub string) {
	if sc == nil || sc.reassemblyPlan == nil || len(sub) < 256 || len(sub) > maxAssembledPredecodeBytes {
		return
	}
	shared := contextDecodes(ctx, true)
	if shared == nil {
		return
	}
	defer shared.endScan()
	shared.registerArenaSubWindow(sc, slot, sub)
}

// OuterHexAdmits returns the exact result of assembledOuterAdmits(a.plan, text)
// in O(1) time from codec 0's physical decoded lanes.
func (a *StreamPhaseArena) OuterHexAdmits(rawL, rawR int) (admits, ok bool) {
	if a == nil || a.failed || a.plan == nil || a.plan.assembled == nil || rawL < a.head || rawR > a.end {
		return false, false
	}
	minimum := a.plan.assembled.nestedMinimum
	if minimum == 0 {
		return true, true
	}
	ca := &a.codecs[0]
	L := int(a.rawOffsetToSym(0, rawL))
	R := int(a.rawOffsetToSym(0, rawR))
	for lp := range 2 {
		phys := (L + lp) & 1
		lane := &ca.lanes[phys]
		_, bBase, bEnd := lane.sliceForWindow(L, R, lp, 0)
		if bEnd <= bBase {
			continue
		}
		if lane.outerEscapePfx[bEnd]-lane.outerEscapePfx[bBase] > 0 {
			return true, true
		}
		if int(lane.outerAlphaPfx[bEnd]-lane.outerAlphaPfx[bBase]) >= minimum {
			return true, true
		}
	}
	return false, true
}

const maxStreamPhaseArenas = 16

type arenaWindowBinding struct {
	text   string
	arena  *StreamPhaseArena
	shared *sharedDecodes
	rawL   int
	rawR   int
	gen    uint64
}

func (w arenaWindowBinding) live() bool {
	return w.arena != nil && w.arena.gen == w.gen
}

// SyncStreamWindow synchronizes a bounded per-stream StreamPhaseArena for slot
// with joined (and optionally its trailing fixedSuffix) and registers both
// views on the stream's sharedDecodes for the current event. The work waits for
// the event's first full scan. An event whose texts are proved clean has none.
func SyncStreamWindow(ctx context.Context, sc *Scanner, slot, joined, fixedSuffix string) {
	syncStreamWindow(ctx, sc, slot, joined, fixedSuffix, 0)
}

// SyncAppendedStreamWindow registers a joined view and its new suffix.
// The arena verifies the retained bytes against the previous window before
// reusing its indexing work. All views still receive their ordinary scans.
func SyncAppendedStreamWindow(ctx context.Context, sc *Scanner, slot, joined string, retained int) {
	if retained < 0 || retained > len(joined) {
		return
	}
	syncStreamWindow(ctx, sc, slot, joined, joined[retained:], retained)
}

func syncStreamWindow(ctx context.Context, sc *Scanner, slot, joined, fixedSuffix string, retained int) {
	if sc == nil || sc.reassemblyPlan == nil || len(joined) < 256 || len(joined) > maxAssembledPredecodeBytes {
		return
	}
	shared := contextDecodes(ctx, true)
	if shared == nil {
		return
	}
	defer shared.endScan()
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if shared.streamScoped {
		shared.arenaPending = append(shared.arenaPending, arenaPendingWindow{sc, slot, joined, fixedSuffix, retained})
	}
}
