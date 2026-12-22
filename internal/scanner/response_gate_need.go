// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import "unicode/utf8"

// responseGateNeed is a floor on any text a gate accepts: every such text has
// at least size bytes and holds, for each bit of bytes, a byte with that low
// six-bit value. It lets a short text skip the gate's literal searches.
type responseGateNeed struct {
	bytes uint64
	size  int
}

// floor derives the need from the gate's own structure. A literal needs all of
// its bytes; "all" needs what every part needs; "any" needs only what each
// branch shares. A distance gate needs one left and one right literal, both
// taken from the folded text with whitespace removed, so their bytes are bytes
// of the folded text.
func (g *responseGate) floor() responseGateNeed {
	switch {
	case g.near != nil:
		left, right := sharedLiteralNeed(g.near.left), sharedLiteralNeed(g.near.right)
		return responseGateNeed{bytes: left.bytes | right.bytes, size: max(left.size, right.size)}
	case g.literal != "":
		literal := g.literal
		if g.hasFold {
			literal = g.folded
		}
		return literalNeed(literal)
	case g.all != nil:
		var need responseGateNeed
		for _, part := range g.all {
			child := part.floor()
			need.bytes |= child.bytes
			need.size = max(need.size, child.size)
		}
		return need
	}
	var need responseGateNeed
	for i, branch := range g.any {
		child := branch.floor()
		if i == 0 {
			need = child
			continue
		}
		need.bytes &= child.bytes
		need.size = min(need.size, child.size)
	}
	return need
}

func literalNeed(literal string) responseGateNeed {
	need := responseGateNeed{size: len(literal)}
	for i := range len(literal) {
		need.bytes |= 1 << (literal[i] & 63)
	}
	return need
}

func sharedLiteralNeed(literals []string) responseGateNeed {
	var need responseGateNeed
	for i, literal := range literals {
		child := literalNeed(literal)
		if i == 0 {
			need = child
			continue
		}
		need.bytes &= child.bytes
		need.size = min(need.size, child.size)
	}
	return need
}

// responseGateHaveMaxText bounds the texts summarized. Longer prose holds
// nearly every letter, so the summary would exclude nothing.
const responseGateHaveMaxText = 512

// responseGateHave describes a short ASCII text and its simple fold together.
// Folding ASCII text only uppercases letters and keeps its length.
type responseGateHave struct {
	bytes uint64
	size  int
	ready bool
}

func newResponseGateHave(content string) responseGateHave {
	if len(content) > responseGateHaveMaxText {
		return responseGateHave{}
	}
	have := responseGateHave{size: len(content), ready: true}
	for i := range len(content) {
		c := content[i]
		if c >= utf8.RuneSelf {
			return responseGateHave{}
		}
		have.bytes |= 1 << (c & 63)
		if c >= 'a' && c <= 'z' {
			have.bytes |= 1 << ((c - ('a' - 'A')) & 63)
		}
	}
	return have
}

func (h responseGateHave) excludes(need *responseGateNeed) bool {
	return h.ready && need != nil && (need.size > h.size || need.bytes&^h.bytes != 0)
}
