// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"sort"
)

// Coordinates are decoded-byte offsets in one RFC 4648 codec and phase of
// an exact source view. Sorted disjoint intervals retain holes, so confirming
// a later window cannot pay for an unvisited earlier window.
// One text scan owns one terminal allowance, and a second one for a typed card
// view that differs from the text; see scanTextDLPParts.
type assembledAllowance struct {
	used         int
	charged      map[string]*assembledCharges
	registry     *assembledChargeRegistry
	delta        *assembledDeltaRegistry
	firstText    string
	firstCharges *assembledCharges
	inlineCharge assembledCharges
}

type (
	assembledInterval struct{ start, end int }
	assembledCharges  struct {
		lanes     [5][8][]assembledInterval
		canonical [5]*assembledCharges
		inlineHex [2]assembledInterval
	}
	assembledChargeKey struct {
		projection assembledProjection
		codec      int
	}
	assembledChargeEntry struct {
		source string
		replay *assembledPayload
		// projection is the SHA-256 of a replay entry's codec projection,
		// taken from the bytes registered. A comparison needs only that
		// stream, so it never re-derives the payload.
		projection [sha256.Size]byte
		charges    *assembledCharges
	}
	assembledChargeRegistry struct {
		entries map[assembledChargeKey][]assembledChargeEntry
		size    int
		replays map[*assembledPayload]*assembledCharges
	}
)

func (b *assembledBudget) lookupCharges(text string) *assembledCharges {
	if b.firstCharges != nil && b.firstText == text {
		return b.firstCharges
	}
	return b.charged[text]
}

func (b *assembledBudget) chargesFor(text string) *assembledCharges {
	var replay *assembledPayload
	if b.memo != nil {
		replay = b.memo.replayPayload(text)
	}
	// Most short scans charge at most one distinct non-replay view. Keep that
	// first source inline without allocating maps or computing five-codec
	// fingerprints; promote into the full registry as soon as a second source
	// or a replay payload arrives.
	if b.registry == nil && b.charged == nil && replay == nil {
		if b.firstCharges == nil {
			var c *assembledCharges
			if b.memo != nil && b.memo.assembledAllowance != nil {
				b.memo.assembledAllowance.inlineCharge = assembledCharges{}
				c = &b.memo.assembledAllowance.inlineCharge
			} else {
				c = new(assembledCharges)
			}
			b.firstText = text
			b.firstCharges = c
			return c
		}
		if b.firstText == text {
			return b.firstCharges
		}
	}
	if b.registry == nil {
		b.registry = &assembledChargeRegistry{entries: make(map[assembledChargeKey][]assembledChargeEntry)}
	}
	if b.charged == nil {
		b.charged = make(map[string]*assembledCharges)
	}
	if b.firstCharges != nil {
		b.registerCharges(b.firstText, nil, b.firstCharges)
		b.firstText = ""
		b.firstCharges = nil
	}
	if replay != nil {
		if c := b.registry.replays[replay]; c != nil {
			return c
		}
	}
	if c := b.charged[text]; replay == nil && c != nil {
		return c
	}
	if len(b.charged)+len(b.registry.replays) >= maxDecodeCandidates {
		return nil
	}
	c := new(assembledCharges)
	b.registerCharges(text, replay, c)
	return c
}

func (b *assembledBudget) registerCharges(text string, replay *assembledPayload, c *assembledCharges) {
	var fp [5]assembledProjection
	if b.memo != nil {
		if w, ok := b.memo.lookupArenaWindow(text); ok {
			if afp, fpOK := w.arena.AssembledFingerprint(w.rawL, w.rawR); fpOK {
				fp = afp
			} else {
				fp = assembledFingerprint(text)
			}
		} else {
			fp = assembledFingerprint(text)
		}
	} else {
		fp = assembledFingerprint(text)
	}
	for codec, projection := range fp {
		key := assembledChargeKey{projection, codec}
		var digest [sha256.Size]byte
		digested := false
		for _, entry := range b.registry.entries[key] {
			if entry.replay != nil {
				if !digested {
					digest, digested = assembledProjectionDigest(text, codec), true
				}
				if digest == entry.projection {
					c.canonical[codec] = entry.charges
					break
				}
				continue
			}
			if assembledSameProjection(text, entry.source, codec) {
				c.canonical[codec] = entry.charges
				break
			}
		}
		if c.canonical[codec] == nil && b.registry.size < maxDecodeCandidates {
			entry := assembledChargeEntry{source: text, replay: replay, charges: c}
			if replay != nil {
				entry.source = ""
				if !digested {
					digest = assembledProjectionDigest(text, codec)
				}
				entry.projection = digest
			}
			b.registry.entries[key] = append(b.registry.entries[key], entry)
			b.registry.size++
		}
	}
	if replay == nil {
		b.charged[text] = c
	} else {
		if b.registry.replays == nil {
			b.registry.replays = make(map[*assembledPayload]*assembledCharges)
		}
		b.registry.replays[replay] = c
	}
}

func (b *assembledBudget) charge(c *assembledCharges, codec, phase, offset int) bool {
	if c == nil {
		// A caller without a source registry still pays for each decoded byte.
		if b.used >= maxDecodeTotalBytes {
			b.incomplete = true
			return false
		}
		b.used++
		return true
	}
	if canonical := c.canonical[codec]; canonical != nil {
		c = canonical
	}
	lane := &c.lanes[codec][phase]
	// Complete lanes advance sequentially. Extending the last interval needs
	// no search or merge; holes and revisits keep the general interval path.
	if n := len(*lane); n > 0 && (*lane)[n-1].end == offset {
		if b.used >= maxDecodeTotalBytes {
			b.incomplete = true
			return false
		}
		b.used++
		(*lane)[n-1].end++
		return true
	}

	i := sort.Search(len(*lane), func(i int) bool { return (*lane)[i].end >= offset })
	if i < len(*lane) && (*lane)[i].start <= offset && offset < (*lane)[i].end {
		return true
	}
	if b.used >= maxDecodeTotalBytes {
		b.incomplete = true
		return false
	}
	b.used++
	if i < len(*lane) && (*lane)[i].end == offset {
		(*lane)[i].end++
		if i+1 < len(*lane) && (*lane)[i+1].start == offset+1 {
			(*lane)[i].end = (*lane)[i+1].end
			*lane = append((*lane)[:i+1], (*lane)[i+2:]...)
		}
	} else if i < len(*lane) && (*lane)[i].start == offset+1 {
		(*lane)[i].start--
	} else {
		*lane = append(*lane, assembledInterval{})
		copy((*lane)[i+1:], (*lane)[i:])
		(*lane)[i] = assembledInterval{offset, offset + 1}
	}
	return true
}

// chargeHexPhases charges offsets [0, count0) on hex phase 0 and [0, count1) on
// hex phase 1. Callers ensure b.used+count0+count1 <= maxDecodeTotalBytes; when
// both lanes are empty on a registered source, it records both intervals directly
// and otherwise falls back to exact interleaved per-byte charging.
func (b *assembledBudget) chargeHexPhases(c *assembledCharges, count0, count1 int) bool {
	if c != nil {
		if canonical := c.canonical[0]; canonical != nil {
			c = canonical
		}
		lane0 := &c.lanes[0][0]
		lane1 := &c.lanes[0][1]
		if len(*lane0) == 0 && len(*lane1) == 0 && b.used+count0+count1 <= maxDecodeTotalBytes {
			if count0 > 0 {
				c.inlineHex[0] = assembledInterval{0, count0}
				*lane0 = c.inlineHex[0:1:1]
				b.used += count0
			}
			if count1 > 0 {
				c.inlineHex[1] = assembledInterval{0, count1}
				*lane1 = c.inlineHex[1:2:2]
				b.used += count1
			}
			return true
		}
	}
	total := count0 + count1
	for k := range total {
		if !b.charge(c, 0, k&1, k/2) {
			return false
		}
	}
	return true
}
