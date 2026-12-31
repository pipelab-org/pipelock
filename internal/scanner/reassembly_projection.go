// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"sync"
)

// Fingerprints use a polynomial rolling hash (hash*B + (v+1)) so arena windows
// can compute exact range fingerprints in O(1) via prefix subtraction. They are
// only an index: exact projection comparison, or equality of SHA-256 projection
// digests for a replayed payload, is required before reusing work.
type (
	assembledProjection struct {
		hash    uint64
		symbols int
	}
	assembledProjectionEntry struct {
		key     assembledProjection
		view    int
		ready   bool
		codec   uint8
		textual bool
	}
)

func assembledFingerprint(text string) (out [5]assembledProjection) {
	// Keep independent accumulators for the five RFC alphabets so their
	// hash updates can overlap. The symbol order within each lane is unchanged.
	for i := range len(text) {
		x := text[i]
		if decoderAlphabetClasses[x] == 0 {
			continue
		}
		out[0].add(reassemblyCodecs[0].values[x])
		out[1].add(reassemblyCodecs[1].values[x])
		out[2].add(reassemblyCodecs[2].values[x])
		out[3].add(reassemblyCodecs[3].values[x])
		out[4].add(reassemblyCodecs[4].values[x])
	}
	return out
}

func (p *assembledProjection) add(v int16) {
	if v >= 0 {
		p.hash = p.hash*polyHashBase + uint64(v+1)
		p.symbols++
	}
}

// assembledProjectionDigest is the SHA-256 of text's symbol values in one
// codec. Two texts have equal digests exactly when assembledSameProjection
// holds for them, barring a SHA-256 collision.
func assembledProjectionDigest(text string, codec int) [sha256.Size]byte {
	alphabet := &reassemblyCodecs[codec]
	h := sha256.New()
	var block [sha256.BlockSize]byte
	n := 0
	for i := range len(text) {
		v := alphabet.values[text[i]]
		if v < 0 {
			continue
		}
		// Values are int16; both bytes keep distinct values distinct.
		block[n], block[n+1] = byte(v), byte(uint16(v)>>8) // #nosec G115 -- v is non-negative here; both bytes are kept.
		n += 2
		if n == len(block) {
			_, _ = h.Write(block[:])
			n = 0
		}
	}
	_, _ = h.Write(block[:n])
	var digest [sha256.Size]byte
	h.Sum(digest[:0])
	return digest
}

func assembledSameProjection(a, b string, codec int) bool {
	if a == b {
		return true
	}
	alphabet := &reassemblyCodecs[codec]
	i, j := 0, 0
	for {
		for i+8 <= len(a) && j+8 <= len(b) && a[i:i+8] == b[j:j+8] {
			i += 8
			j += 8
		}
		for i < len(a) && j < len(b) && a[i] == b[j] {
			i++
			j++
		}
		for i < len(a) && alphabet.values[a[i]] < 0 {
			i++
		}
		for j < len(b) && alphabet.values[b[j]] < 0 {
			j++
		}
		if i == len(a) || j == len(b) {
			return i == len(a) && j == len(b)
		}
		if alphabet.values[a[i]] != alphabet.values[b[j]] {
			return false
		}
		i++
		j++
	}
}

// Equal projections have equal symbol values, phase streams, literal cues,
// decoded bytes and regex/validator decisions. Keyword decisions still depend
// on each source context and replay only the retained validated candidates.
// Hex and base32 fold through the RFC value tables; base64 does not fold.
// A hash collision costs comparison time and never suppresses scanning.
// Linear probing follows the open-addressing construction in CLRS, section
// 11.4. At most maxDecodeCandidates codec entries occupy a half-full table.
// Growth retains no payloads, and its cumulative backing arrays have a fixed
// bound even if garbage collection has not reclaimed any replaced array.
// sync.Pool recycles only cleared storage, as described by Go's sync package.
// A scan retains its owner until all of that scan's terminal consumers finish.
// The array stores integers and fingerprints; it owns no graph payloads.
// Projection probing uses a bit mask, which requires a power-of-two cap.
// Reject an incompatible cap at compile time instead of risking a probe cycle.
const _ uint16 = maxDecodeCandidates - 1 // zero is not a power of two

var _ [0]struct{} = [maxDecodeCandidates & (maxDecodeCandidates - 1)]struct{}{}

type assembledProjectionStorage struct {
	table   []assembledProjectionEntry
	kinds   map[string]assembledViewKind
	seen    map[string]int
	decoded map[decodingMemoKey]assembledViewKind
	roots   map[string]bool
	pending []string
}

var assembledProjectionPool = sync.Pool{New: func() any { return &assembledProjectionStorage{} }}

func (m *decodingMemo) releaseProjection() {
	m.reassemblyRecipeCache.release()
	m.reassemblyRecipeCache = nil
	clear(m.reassemblyReplayPayloads)
	clear(m.reassemblyPendingReplay)
	clear(m.reassemblyReplayParents)
	m.reassemblyReplayPayloads = nil
	m.reassemblyPendingReplay = nil
	m.reassemblyReplayParents = nil
	m.reassemblyReplayPayloadCount = 0
	m.reassemblyOrigins = assembledOrigins{}
	if storage := m.assembledProjectionStorage; storage != nil {
		clear(m.assembledProjectionTable)
		storage.table = m.assembledProjectionTable
		storage.kinds = m.reassemblyViewKinds
		storage.seen = m.reassemblySeen
		storage.decoded = m.reassemblyDecoded
		storage.roots = m.reassemblyTextRoots
		storage.pending = m.reassemblyPending[:0]
		// Oversized scans still run completely; only recycled metadata is capped.
		if len(m.reassemblyViewKinds) > maxDecodeCandidates {
			storage.kinds = nil
		}
		if len(m.reassemblySeen) > maxDecodeCandidates {
			storage.seen = nil
		}
		if len(m.reassemblyDecoded) > maxDecodeCandidates {
			storage.decoded = nil
		}
		if len(m.reassemblyTextRoots) > maxDecodeCandidates {
			storage.roots = nil
		}
		if cap(m.reassemblyPending) > maxDecodeCandidates {
			storage.pending = nil
		}
		clear(m.reassemblyViewKinds)
		clear(m.reassemblySeen)
		clear(m.reassemblyDecoded)
		clear(m.reassemblyTextRoots)
		clear(m.reassemblyPending)
		m.reassemblyViewKinds = nil
		m.reassemblySeen = nil
		m.reassemblyDecoded = nil
		m.reassemblyDecodedBytes = 0
		m.reassemblyTextRoots = nil
		m.reassemblyPending = nil
		m.assembledProjectionTable = nil
		m.assembledProjectionStorage = nil
		assembledProjectionPool.Put(storage)
	}
}

func assembledProjectionSlot(key assembledProjection, codec int, slots int) int {
	// Every table has at most 2*maxDecodeCandidates slots. Masking first
	// bounds the conversion; the final mask selects the current table.
	return (int(key.hash&(2*maxDecodeCandidates-1)) ^ codec) & (slots - 1)
}

func (m *decodingMemo) assembledGrowProjection() {
	m.assembledStorage()
	if 2*(m.assembledProjectionEntries+1) <= len(m.assembledProjectionTable) {
		return
	}
	// Sixteen is the first power of two above twice the five RFC alphabets.
	slots := min(2*maxDecodeCandidates, max(16, 2*len(m.assembledProjectionTable)))
	next := make([]assembledProjectionEntry, slots)
	for _, entry := range m.assembledProjectionTable {
		if !entry.ready {
			continue
		}
		at := assembledProjectionSlot(entry.key, int(entry.codec), slots)
		for next[at].ready {
			at = (at + 1) & (slots - 1)
		}
		next[at] = entry
	}
	m.assembledProjectionTable = next
}

func (m *decodingMemo) assembledStorage() {
	if m.assembledProjectionStorage == nil {
		storage, _ := assembledProjectionPool.Get().(*assembledProjectionStorage)
		if storage == nil {
			storage = &assembledProjectionStorage{}
		}
		m.assembledProjectionStorage = storage
		m.assembledProjectionTable = storage.table
		if m.reassemblyViewKinds == nil {
			m.reassemblyViewKinds = storage.kinds
		}
		if m.reassemblySeen == nil {
			m.reassemblySeen = storage.seen
		}
		if m.reassemblyDecoded == nil {
			m.reassemblyDecoded = storage.decoded
		}
		if m.reassemblyTextRoots == nil {
			m.reassemblyTextRoots = storage.roots
		}
		if m.reassemblyPending == nil {
			m.reassemblyPending = storage.pending
		}
	}
}

func (m *decodingMemo) assembledSkip(view int) uint8 {
	if view < 0 || view >= len(m.reassemblyPending) {
		m.markIncomplete()
		return 31
	}
	text := m.pendingText(view)
	bind, isArena := m.lookupArenaWindow(text)
	return m.assembledSkipWithText(view, text, m.pendingTextual(view, text), bind, isArena)
}

func (m *decodingMemo) assembledSkipWithText(view int, text string, textual bool, bind arenaWindowBinding, isArena bool) uint8 {
	if view < 0 || view >= len(m.reassemblyPending) {
		m.markIncomplete()
		return 31
	}
	// Once full, bypass reuse entirely: the caller inspects the whole view.
	if m.assembledProjectionEntries >= maxDecodeCandidates {
		return 0
	}
	// compactTextDLPWhitespace only strips Unicode whitespace and repairs
	// malformed non-ASCII bytes; every RFC 4648 / hex symbol is printable
	// non-whitespace ASCII, so all five codec projections are mathematically
	// identical to its source view.
	if m.compactReady && text == m.compactText {
		if srcID, ok := m.findView(m.compactSource); ok && srcID < view &&
			(!textual || m.textualView(m.compactSource)) {
			for codec := range reassemblyCodecs {
				m.replayKeywords(view, srcID, codec)
			}
			return 31
		}
	}
	// Stripping only ASCII C0/DEL control bytes leaves every RFC 4648 / hex
	// symbol untouched, so all five codec projections are identical to source.
	if m.asciiStripText != "" && text == m.asciiStripText && m.asciiStripSource != text {
		if srcID, ok := m.findView(m.asciiStripSource); ok && srcID < view &&
			(!textual || m.textualView(m.asciiStripSource)) {
			for codec := range reassemblyCodecs {
				m.replayKeywords(view, srcID, codec)
			}
			return 31
		}
	}
	var fingerprint [5]assembledProjection
	if isArena {
		if fp, fpOK := bind.arena.AssembledFingerprint(bind.rawL, bind.rawR); fpOK {
			fingerprint = fp
		} else {
			fingerprint = assembledFingerprint(text)
		}
	} else {
		fingerprint = assembledFingerprint(text)
	}
	var skip uint8
	for codec, key := range fingerprint {
		first := &m.assembledProjectionFirst[codec]
		matches := func(entry assembledProjectionEntry) bool {
			if entry.view < 0 || entry.view >= len(m.reassemblyPending) {
				m.markIncomplete()
				return false
			}
			if textual && !entry.textual {
				return false
			}
			return assembledSameProjection(text, m.pendingText(entry.view), codec)
		}
		if first.ready && first.key == key && matches(*first) {
			m.replayKeywords(view, first.view, codec)
			skip |= 1 << uint(codec)
			continue
		}
		if len(m.assembledProjectionTable) > 0 {
			at := assembledProjectionSlot(key, codec, len(m.assembledProjectionTable))
			for entry := m.assembledProjectionTable[at]; entry.ready; entry = m.assembledProjectionTable[at] {
				if int(entry.codec) == codec && entry.key == key && matches(entry) {
					m.replayKeywords(view, entry.view, codec)
					skip |= 1 << uint(codec)
					break
				}
				at = (at + 1) & (len(m.assembledProjectionTable) - 1)
			}
		}
		if m.incomplete && !m.inbound {
			return 31
		}
		// Exhaustion stops admission only. Every unskipped codec still runs
		// its complete inspection; the reuse index never decides completeness.
		if skip&(1<<uint(codec)) != 0 || m.assembledProjectionEntries >= maxDecodeCandidates {
			continue
		}
		entry := assembledProjectionEntry{key: key, view: view, ready: true, codec: uint8(codec), textual: textual}
		if !first.ready {
			*first = entry
		} else {
			m.assembledGrowProjection()
			at := assembledProjectionSlot(key, codec, len(m.assembledProjectionTable))
			for m.assembledProjectionTable[at].ready {
				at = (at + 1) & (len(m.assembledProjectionTable) - 1)
			}
			m.assembledProjectionTable[at] = entry
		}
		m.assembledProjectionEntries++
	}
	return skip
}
