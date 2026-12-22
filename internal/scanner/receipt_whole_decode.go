// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/hex"
	"slices"
)

// receiptProofMaxTokenPaths bounds how many combinations one codec walk
// visits. It is above every admitted search of up to about 40 distinct pieces;
// a larger one falls back to enumeration.
const receiptProofMaxTokenPaths = 1 << 17

// receiptProofMaxHexPaths bounds the hex-only combinations visitHexTokens lists.
const receiptProofMaxHexPaths = 4096

// wholeTokenChunk is one graph chunk in one codec's alphabet.
type wholeTokenChunk struct {
	values []byte // symbols before the chunk's first '='
	padded bool   // the chunk has a '='
	after  bool   // a symbol follows that '='
	lead   int    // symbols before the chunk's first byte that is not one
	solid  bool   // the chunk holds nothing else
	same   int    // first chunk with the same projection
}

func projectWholeTokenChunks(chunks []string, codec inertCodec) []wholeTokenChunk {
	table := &inertCodecValues[codec]
	out := make([]wholeTokenChunk, len(chunks))
	first := make(map[string]int, len(chunks))
	for i, chunk := range chunks {
		c := wholeTokenChunk{values: make([]byte, 0, len(chunk)+1), solid: true}
		for j := range len(chunk) {
			if c.solid {
				if table[chunk[j]] < 0 {
					c.solid = false
				} else {
					c.lead++
				}
			}
			if chunk[j] == '=' {
				c.padded = true
			} else if value := table[chunk[j]]; value >= 0 {
				if c.padded {
					c.after = true
					break
				}
				c.values = append(c.values, byte(value&0xff))
			}
		}
		flags := byte(0xf0) // above every symbol value
		for bit, set := range []bool{c.padded, c.after, c.solid} {
			if set {
				flags |= 1 << bit
			}
		}
		key := string(append(slices.Clone(c.values), flags, byte(c.lead>>8&0xff), byte(c.lead&0xff)))
		same, seen := first[key]
		if !seen {
			same = i
			first[key] = i
		}
		c.same = same
		out[i] = c
	}
	return out
}

// wholeTokenWalk visits every combination in the graph and proves the
// separator-stripped token it forms, reading symbols straight from the chunks.
//
// One proof per token also covers the raw decodes of the same combination. A
// complete raw decode has no byte outside its alphabet, so it equals the
// stripped one. Known-value recovery from a raw carrier reads only the symbols
// before the first foreign byte, so that leading part is proved as well when it
// is long enough to recover.
type wholeTokenWalk struct {
	ctx    context.Context
	g      *receiptProofGraph
	codec  inertCodec
	chunks []wholeTokenChunk
	screen *inertViewScan
	// refuted handles a token the screen cannot prove, given its chunks.
	refuted func(path []uint16) bool

	values         []byte
	path           []uint16
	paths          int
	pending, bytes int // most work charged to one combination
}

// wholeTokenState is what a path so far means for the token's decoders.
type wholeTokenState struct {
	padded   bool // saw '='
	interior bool // saw a symbol after it
	lead     int  // symbols before the first foreign byte
	broken   bool // saw a foreign byte
}

func (w *wholeTokenWalk) proves(st wholeTokenState) bool {
	w.screen.reset()
	if !w.screen.inertToken(w.codec, w.values, st.interior, 0) {
		return false
	}
	if st.lead < len(w.values) && w.screen.recovers(w.codec, st.lead) &&
		!w.screen.inertToken(w.codec, w.values[:st.lead], true, 0) {
		return false
	}
	w.pending, w.bytes = max(w.pending, w.screen.pending), max(w.bytes, w.screen.bytes)
	return true
}

func (w *wholeTokenWalk) visit(node int, st wholeTokenState) bool {
	if w.g.final[node] {
		if w.paths++; w.paths > receiptProofMaxTokenPaths || w.paths%256 == 0 && w.ctx.Err() != nil {
			return false
		}
		if !w.proves(st) && !w.refuted(w.path) {
			return false
		}
	}
	edges := w.g.edges[node]
	held := len(w.values)
	for i, e := range edges {
		c := &w.chunks[e.chunk]
		w.path = append(w.path, e.chunk)
		searched := w.g.searches(w.path)
		w.path = w.path[:len(w.path)-1]
		if !searched {
			continue
		}
		if w.g.positions == nil && c.same != int(e.chunk) && sameTokenEdge(edges[:i], w.chunks, e, c.same) {
			continue
		}
		next := st
		next.interior = st.interior || c.after || st.padded && len(c.values) > 0
		next.padded = st.padded || c.padded
		if !st.padded {
			w.values = append(w.values, c.values...)
		}
		if !st.broken {
			next.lead += c.lead
			next.broken = !c.solid
		}
		w.path = append(w.path, e.chunk)
		ok := w.visit(int(e.to), next)
		w.path = w.path[:len(w.path)-1]
		w.values = w.values[:held]
		if !ok {
			return false
		}
	}
	return true
}

// sameTokenEdge reports whether an earlier edge already leads to the same node
// through a chunk with the same projection.
func sameTokenEdge(earlier []receiptProofEdge, chunks []wholeTokenChunk, e receiptProofEdge, same int) bool {
	for _, prior := range earlier {
		if prior.to == e.to && chunks[prior.chunk].same == same {
			return true
		}
	}
	return false
}

// freezePrefix returns the part of text a decoder reads and why it stops, with
// classify returning 1 for a data symbol, 0 for '=' and -1 for anything else.
func freezePrefix(text string, classify func(byte) int8) (string, frozenPrefixKind) {
	padded := false
	for i := range len(text) {
		switch classify(text[i]) {
		case -1:
			return text[:i+1], frozenInvalid
		case 0:
			padded = true
		default:
			if padded {
				return text[:i+1], frozenInteriorPad
			}
		}
	}
	return text, frozenComplete
}

// visitHexTokens visits the separator-stripped hex decode of every combination
// that has one. normalizeHex refuses a text holding any letter past f except
// the radix marker x, so only chunks without one take part, and most graphs
// have none that combine. It returns false when visit does or there are too
// many combinations.
func (g *receiptProofGraph) visitHexTokens(visit func(decoded []byte) bool) bool {
	usable := make([]bool, len(g.chunks))
	for i, chunk := range g.chunks {
		usable[i] = true
		for j := range len(chunk) {
			if inertByteClass[chunk[j]]&inertHexLetter != 0 {
				usable[i] = false
				break
			}
		}
	}
	paths := 0
	path := make([]uint16, 0, receiptProofOrderedPieces)
	var walk func(node int, text string) bool
	walk = func(node int, text string) bool {
		if g.final[node] {
			if paths++; paths > receiptProofMaxHexPaths {
				return false
			}
			if token := normalizeHex(text); token != "" {
				if decoded, err := hex.DecodeString(token); err == nil && !visit(decoded) {
					return false
				}
			}
		}
		for _, e := range g.edges[node] {
			if !usable[e.chunk] {
				continue
			}
			path = append(path, e.chunk)
			ok := !g.searches(path) || walk(int(e.to), text+g.chunks[e.chunk])
			path = path[:len(path)-1]
			if !ok {
				return false
			}
		}
		return true
	}
	return walk(0, "")
}
