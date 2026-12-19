// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package receiptcontent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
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
	// are remembered for exact order-preserving subsequence skipping.
	cleanTupleRingSize = 64
	// Wider admitted projections still run the full search without tuple reuse.
	maxCleanTupleParts = 64
)

type cleanDigest [16]byte

type cleanTuplePart struct {
	digest cleanDigest
	bridge bool
}

type cleanTupleEntry struct {
	maxSize int
	parts   []cleanTuplePart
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

// matchCleanSubsequence returns a mask of part indices that map in order to a
// previously verified clean parts tuple of at least maxSize. Every 2..maxSize
// combination whose parts are all marked true is guaranteed clean under this
// immutable scanner generation.
func (d *CachedDetector) matchCleanSubsequence(parts []string, maxSize int) []bool {
	if len(parts) < 2 || len(parts) > maxCleanTupleParts {
		return nil
	}
	return d.tuples.match(d.tupleParts(parts), maxSize)
}

func (d *CachedDetector) recordCleanTuple(parts []string, maxSize int) {
	if len(parts) >= 2 && len(parts) <= maxCleanTupleParts {
		d.tuples.record(d.tupleParts(parts), maxSize)
	}
}

func (d *CachedDetector) tupleParts(parts []string) []cleanTuplePart {
	keys := make([]cleanTuplePart, len(parts))
	for i, part := range parts {
		keys[i].digest = d.cache.digest(part)
	}
	return keys
}

func (d *CachedDetector) matchCleanBridgeSubsequence(cands, bridges []fragmentPiece, bridgeSize int) bridgeCoverage {
	if len(cands)+len(bridges) > maxCleanTupleParts {
		return bridgeCoverage{}
	}
	parts := d.bridgeTupleParts(cands, bridges)
	covered := d.bridgeTuples.match(parts, bridgeSize)
	if covered == nil {
		return bridgeCoverage{}
	}
	mask := bridgeCoverage{cands: make([]bool, 0, len(cands)), bridges: make([]bool, 0, len(bridges))}
	for i, part := range parts {
		if part.bridge {
			mask.bridges = append(mask.bridges, covered[i])
		} else {
			mask.cands = append(mask.cands, covered[i])
		}
	}
	return mask
}

func (d *CachedDetector) recordCleanBridgeTuple(cands, bridges []fragmentPiece, bridgeSize int) {
	if len(cands)+len(bridges) <= maxCleanTupleParts {
		d.bridgeTuples.record(d.bridgeTupleParts(cands, bridges), bridgeSize)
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

func (r *cleanTupleRing) match(parts []cleanTuplePart, maxSize int) []bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var bestMask []bool
	bestLen := 1 // need at least two matched parts to skip any pair
	for i := range r.entries {
		// New projections usually change only the most recent tuple's target.
		entry := r.entries[(r.next+len(r.entries)-1-i)%len(r.entries)]
		if entry.maxSize < maxSize || len(entry.parts) <= bestLen {
			continue
		}
		mask, matched := lcsDigestMask(parts, entry.parts)
		if matched > bestLen {
			bestLen = matched
			bestMask = mask
			if bestLen >= len(parts)-1 {
				break
			}
		}
	}
	return bestMask
}

func (r *cleanTupleRing) record(parts []cleanTuplePart, maxSize int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, entry := range r.entries {
		if entry.maxSize >= maxSize && slices.Equal(entry.parts, parts) {
			return
		}
	}
	entry := cleanTupleEntry{maxSize: maxSize, parts: parts}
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
