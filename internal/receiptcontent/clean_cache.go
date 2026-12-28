// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package receiptcontent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"math/bits"
	"slices"
	"sync"

	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// The four receipts of one request share most of their fragment candidates,
// and the candidates built only from fixed labels repeat on every request.
// A detector bound to one immutable scanner generation returns the same
// result for the same text, so a text it already judged clean needs no
// second call.
const (
	cleanCacheShards = 16
	// DefaultCleanCacheEntries bounds one cache. Each shard keeps at most two
	// generations of this share, so the cache holds at most twice this many
	// 16-byte digests.
	DefaultCleanCacheEntries = 1 << 16

	// cleanTupleRingSize bounds how many recent clean fragment-part tuples
	// are remembered for exact subsequence/multiset skipping.
	cleanTupleRingSize = 256
	// Wider admitted projections still run the full search without tuple reuse.
	maxCleanTupleParts = 64
)

type cleanDigest [16]byte

type cleanTuplePart struct {
	digest cleanDigest
	bridge bool
}

type cleanTupleEntry struct {
	maxSize         int
	withReplacement bool
	parts           []cleanTuplePart
}

type cleanTupleRing struct {
	mu      sync.RWMutex
	entries []cleanTupleEntry
	next    int
}

type cleanShard struct {
	mu        sync.Mutex
	cur, prev map[cleanDigest]struct{}
}

type cleanCache struct {
	key      [32]byte
	perShard int
	shards   [cleanCacheShards]cleanShard
}

// CachedDetector is a detector with a bounded memory of the texts it judged
// clean. It is exact only for a deterministic detector: callers must wrap a
// detector bound to one immutable scanner generation, never an arbitrary
// callback.
//
// Only a result with no match of any kind is remembered, and a remembered
// text returns that same empty clean result, so Detect returns exactly what
// the wrapped detector would. A dirty or warn-carrying result is returned as
// is and not remembered. Texts are keyed by a keyed SHA-256 digest truncated
// to 128 bits; the key is random per cache, so text is never retained and no
// one outside the process can choose a colliding pair.
// FragmentCleanProver is a one-sided sound prover bound to the exact same
// immutable scanner generation as a CachedDetector's detector. When it returns
// true with a live context, every admitted combination in the fragment search
// is guaranteed to return a clean result with zero matches, zero informational
// matches, and zero budget exhaustion.
type FragmentCleanProver func(ctx context.Context, in scanner.ReceiptFragmentProofInput) bool

type CachedDetector struct {
	det            Detector
	fragmentProver FragmentCleanProver
	cache          cleanCache
	tuples         cleanTupleRing
	bridgeTuples   cleanTupleRing
}

// NewCachedDetector wraps det with a clean-result cache of about entries
// texts.
func NewCachedDetector(det Detector, entries int) (*CachedDetector, error) {
	if det == nil {
		return nil, fmt.Errorf("receiptcontent: cached detector requires a detector")
	}
	if entries < cleanCacheShards {
		return nil, fmt.Errorf("receiptcontent: clean cache needs at least %d entries, got %d", cleanCacheShards, entries)
	}
	d := &CachedDetector{det: det, cache: cleanCache{perShard: entries / cleanCacheShards}}
	if _, err := io.ReadFull(rand.Reader, d.cache.key[:]); err != nil {
		return nil, fmt.Errorf("receiptcontent: clean cache key: %w", err)
	}
	return d, nil
}

// SetFragmentCleanProver attaches an optional one-sided sound prover during
// construction before the CachedDetector is shared concurrently. Callers must
// only bind a prover from the exact same immutable scanner generation as det.
func (d *CachedDetector) SetFragmentCleanProver(prover FragmentCleanProver) {
	if d != nil {
		d.fragmentProver = prover
	}
}

// Detect is the cached Detector.
func (d *CachedDetector) Detect(ctx context.Context, text string) scanner.TextDLPResult {
	if ctx.Err() != nil {
		return scanner.TextDLPResult{Incomplete: true}
	}
	c := &d.cache
	key := c.digest(text)
	if c.has(key) {
		return scanner.TextDLPResult{Clean: true}
	}
	res := d.det(ctx, text)
	if ctx.Err() == nil && res.Clean && !res.Incomplete && len(res.Matches) == 0 && len(res.InformationalMatches) == 0 {
		c.add(key)
	}
	return res
}

// Scan runs receiptcontent.Scan with this cache's detector and exact
// clean-subsequence reuse bound to the same immutable scanner generation.
func (d *CachedDetector) Scan(ctx context.Context, p *Projection) (Report, error) {
	if d == nil {
		return Report{}, fmt.Errorf("receiptcontent: cached detector is nil")
	}
	return scanWithCleanCache(ctx, d.Detect, p, d)
}

// ScanContext runs every view of Scan except fragment reconstruction. It is for
// text the caller is about to drop: it finds a kept value that only the dropped
// text marks as a secret. The caller must run Scan on what it keeps.
func (d *CachedDetector) ScanContext(ctx context.Context, p *Projection) (Report, error) {
	if d == nil {
		return Report{}, fmt.Errorf("receiptcontent: cached detector is nil")
	}
	return scanViews(ctx, d.Detect, p, d, true)
}

// matchCleanSubsequence returns the coverage of parts by earlier verified
// clean tuples of at least maxSize.
func (d *CachedDetector) matchCleanSubsequence(parts []string, maxSize int) tupleCoverage {
	if len(parts) < 2 || len(parts) > maxCleanTupleParts {
		return tupleCoverage{}
	}
	return d.tuples.match(d.tupleParts(parts), maxSize)
}

func (d *CachedDetector) recordCleanTuple(parts []string, maxSize int, withReplacement bool) {
	if len(parts) >= 2 && len(parts) <= maxCleanTupleParts {
		d.tuples.record(d.tupleParts(parts), maxSize, withReplacement)
	}
}

func (d *CachedDetector) tupleParts(parts []string) []cleanTuplePart {
	keys := make([]cleanTuplePart, len(parts))
	for i, part := range parts {
		keys[i].digest = d.cache.digest(part)
	}
	return keys
}

// matchCleanBridgeSubsequence is matchCleanSubsequence for the bridged search.
func (d *CachedDetector) matchCleanBridgeSubsequence(cands, bridges []fragmentPiece, bridgeSize int) (primary, alt bridgeCoverage, withReplacement bool) {
	if len(cands)+len(bridges) > maxCleanTupleParts {
		return bridgeCoverage{}, bridgeCoverage{}, false
	}
	parts := d.bridgeTupleParts(cands, bridges)
	covered := d.bridgeTuples.match(parts, bridgeSize)
	split := func(mask uint64) bridgeCoverage {
		if mask == 0 {
			return bridgeCoverage{}
		}
		out := bridgeCoverage{cands: make([]bool, 0, len(cands)), bridges: make([]bool, 0, len(bridges))}
		for i, part := range parts {
			hit := mask&(1<<i) != 0
			if part.bridge {
				out.bridges = append(out.bridges, hit)
			} else {
				out.cands = append(out.cands, hit)
			}
		}
		return out
	}
	return split(covered.primary), split(covered.alt), covered.withReplacement
}

func (d *CachedDetector) recordCleanBridgeTuple(cands, bridges []fragmentPiece, bridgeSize int, withReplacement bool) {
	if len(cands)+len(bridges) <= maxCleanTupleParts {
		d.bridgeTuples.record(d.bridgeTupleParts(cands, bridges), bridgeSize, withReplacement)
	}
}

// The relative position of a bridge and its candidates determines the two
// four-piece orders. Match the interleaved projection, including each role,
// so all subsets of a matched subsequence retain those same orders.
func (d *CachedDetector) bridgeTupleParts(cands, bridges []fragmentPiece) []cleanTuplePart {
	parts := make([]cleanTuplePart, 0, len(cands)+len(bridges))
	for _, candidate := range cands {
		for len(bridges) > 0 && bridges[0].pos < candidate.pos {
			parts = append(parts, cleanTuplePart{digest: d.cache.digest(bridges[0].text), bridge: true})
			bridges = bridges[1:]
		}
		parts = append(parts, cleanTuplePart{digest: d.cache.digest(candidate.text)})
	}
	for _, bridge := range bridges {
		parts = append(parts, cleanTuplePart{digest: d.cache.digest(bridge.text), bridge: true})
	}
	return parts
}

// tupleCoverage marks, by position, the pieces that one or two earlier clean
// tuples cover. A combination is covered when one of the masks holds all of its
// pieces. withReplacement reports whether every tuple used also proved
// combinations that repeat a piece.
type tupleCoverage struct {
	primary, alt    uint64
	withReplacement bool
}

// coverageMask expands a position mask to one flag per piece, nil when empty.
func coverageMask(mask uint64, n int) []bool {
	if mask == 0 {
		return nil
	}
	out := make([]bool, n)
	for i := range out {
		out[i] = mask&(1<<i) != 0
	}
	return out
}

// tupleIndex finds the positions of one piece in a projection without
// comparing it to every other piece. Digests are uniform, so their leading
// bytes serve as the hash.
type tupleIndex struct {
	parts []cleanTuplePart
	slots [2 * maxCleanTupleParts]uint8 // first position + 1
	next  [maxCleanTupleParts]uint8     // next equal position + 1
}

func (x *tupleIndex) slot(p cleanTuplePart) int {
	at := int(p.digest[0]) % len(x.slots)
	for x.slots[at] != 0 && x.parts[x.slots[at]-1] != p {
		at = (at + 1) % len(x.slots)
	}
	return at
}

func (x *tupleIndex) build(parts []cleanTuplePart) {
	x.parts = parts
	for i := len(parts) - 1; i >= 0; i-- {
		at := x.slot(parts[i])
		x.next[i] = x.slots[at]
		x.slots[at] = uint8(i&0xff) + 1
	}
}

// positions returns the indexed positions equal to p that are not yet in used:
// all of them, or only the first when one is set.
func (x *tupleIndex) positions(p cleanTuplePart, used uint64, one bool) uint64 {
	var out uint64
	for at := x.slots[x.slot(p)]; at != 0; at = x.next[at-1] {
		if bit := uint64(1) << (at - 1); used&bit == 0 {
			out |= bit
			if one {
				break
			}
		}
	}
	return out
}

// match returns the best single earlier tuple and, when that leaves pieces
// uncovered, the tuple that best covers combinations holding those pieces.
func (r *cleanTupleRing) match(parts []cleanTuplePart, maxSize int) tupleCoverage {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.entries) == 0 {
		return tupleCoverage{}
	}
	// Sizes 2 and 3 test every permutation (2! and 3!) of both plain and
	// single-bridge combinations, so relative projection order does not change
	// the tested strings and unordered multiset matching is exact. When an entry
	// also proved combinations with replacement (fragment-prover closure), any
	// multiplicity of its member parts is covered. Size 4 tests only forward and
	// reverse projection orders, so it requires an order-preserving subsequence.
	unordered := maxSize <= 3
	var index tupleIndex
	if unordered {
		index.build(parts)
	}
	all := ^uint64(0) >> (64 - len(parts))
	type candidate struct {
		mask            uint64
		withReplacement bool
	}
	var masks [cleanTupleRingSize]candidate
	var best candidate
	better := func(c, than candidate, required uint64) bool {
		cn, tn := bits.OnesCount64(c.mask&required), bits.OnesCount64(than.mask&required)
		if cn != tn {
			return cn > tn
		}
		cn, tn = bits.OnesCount64(c.mask), bits.OnesCount64(than.mask)
		return cn > tn || cn == tn && c.withReplacement && !than.withReplacement
	}
	for i := range r.entries {
		// New projections usually change only the most recent tuple's target.
		entry := &r.entries[(r.next+len(r.entries)-1-i)%len(r.entries)]
		if entry.maxSize < maxSize {
			continue
		}
		var c candidate
		if unordered {
			c.withReplacement = entry.withReplacement
			for _, part := range entry.parts {
				// Without replacement each stored piece vouches for one position,
				// so every marked combination maps to a distinct stored one.
				c.mask |= index.positions(part, c.mask, !entry.withReplacement)
			}
		} else {
			mask, _ := lcsDigestMask(parts, entry.parts)
			for j, ok := range mask {
				if ok {
					c.mask |= 1 << j
				}
			}
		}
		if bits.OnesCount64(c.mask) < 2 {
			continue // no pair to skip
		}
		masks[i] = c
		if better(c, best, 0) {
			best = c
			if best.mask == all && (best.withReplacement || !unordered) {
				break
			}
		}
	}
	coverage := tupleCoverage{primary: best.mask, withReplacement: best.withReplacement}
	if best.mask == 0 || best.mask == all {
		return coverage
	}
	var alt candidate
	for i := range r.entries {
		if c := masks[i]; c.mask&^best.mask != 0 && better(c, alt, ^best.mask) {
			alt = c
		}
	}
	if alt.mask != 0 {
		coverage.alt = alt.mask
		coverage.withReplacement = best.withReplacement && alt.withReplacement
	}
	return coverage
}

func (r *cleanTupleRing) record(parts []cleanTuplePart, maxSize int, withReplacement bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, entry := range r.entries {
		if entry.maxSize >= maxSize && slices.Equal(entry.parts, parts) {
			if !withReplacement || entry.withReplacement {
				return
			}
			if entry.maxSize == maxSize {
				r.entries[i].withReplacement = true
				return
			}
		}
	}
	entry := cleanTupleEntry{maxSize: maxSize, withReplacement: withReplacement, parts: parts}
	if len(r.entries) < cleanTupleRingSize {
		r.entries = append(r.entries, entry)
	} else {
		r.entries[r.next] = entry
	}
	r.next = (r.next + 1) % cleanTupleRingSize
}

// lcsDigestMask finds a longest common order-preserving subsequence between a
// and b, returning a mask over a and its length.
func lcsDigestMask(a, b []cleanTuplePart) ([]bool, int) {
	n, m := len(a), len(b)
	// Fast path: equal-length tuples differing in one or few positions.
	if n == m {
		matched := 0
		for i := range n {
			if a[i] == b[i] {
				matched++
			}
		}
		if matched >= n-1 {
			if matched < 2 {
				return nil, matched
			}
			mask := make([]bool, n)
			for i := range n {
				mask[i] = a[i] == b[i]
			}
			return mask, matched
		}
	}
	// Both dimensions are bounded by maxCleanTupleParts.
	cols := m + 1
	var dp [(maxCleanTupleParts + 1) * (maxCleanTupleParts + 1)]uint16
	for i := n - 1; i >= 0; i-- {
		row := i * cols
		nextRow := (i + 1) * cols
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[row+j] = dp[nextRow+j+1] + 1
			} else if dp[nextRow+j] >= dp[row+j+1] {
				dp[row+j] = dp[nextRow+j]
			} else {
				dp[row+j] = dp[row+j+1]
			}
		}
	}
	length := int(dp[0])
	if length < 2 {
		return nil, length
	}
	mask := make([]bool, n)
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			mask[i] = true
			i++
			j++
		} else if dp[(i+1)*cols+j] >= dp[i*cols+j+1] {
			i++
		} else {
			j++
		}
	}
	return mask, length
}

// Len reports how many clean texts the cache currently remembers.
func (d *CachedDetector) Len() int {
	n := 0
	for i := range d.cache.shards {
		s := &d.cache.shards[i]
		s.mu.Lock()
		n += len(s.cur) + len(s.prev)
		s.mu.Unlock()
	}
	return n
}

func (c *cleanCache) digest(text string) cleanDigest {
	h := sha256.New()
	_, _ = h.Write(c.key[:])
	_, _ = io.WriteString(h, text)
	var sum [sha256.Size]byte
	var d cleanDigest
	copy(d[:], h.Sum(sum[:0]))
	return d
}

func (c *cleanCache) shard(d cleanDigest) *cleanShard {
	return &c.shards[int(d[0])%cleanCacheShards]
}

func (c *cleanCache) has(d cleanDigest) bool {
	s := c.shard(d)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.cur[d]; ok {
		return true
	}
	if _, ok := s.prev[d]; ok {
		s.insertLocked(c.perShard, d) // keep a text in use across a rollover
		return true
	}
	return false
}

func (c *cleanCache) add(d cleanDigest) {
	s := c.shard(d)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.insertLocked(c.perShard, d)
}

// insertLocked adds d to the current generation. A full generation becomes
// the previous one and the oldest is dropped, which bounds memory without
// tracking recency per entry.
func (s *cleanShard) insertLocked(limit int, d cleanDigest) {
	if s.cur == nil {
		s.cur = make(map[cleanDigest]struct{}, limit)
	}
	if len(s.cur) >= limit {
		s.prev, s.cur = s.cur, make(map[cleanDigest]struct{}, limit)
	}
	s.cur[d] = struct{}{}
}
