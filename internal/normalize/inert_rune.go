// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import "sync/atomic"

// dlpInertMemo remembers DLPInert answers for the Basic Multilingual Plane as
// they are first asked. Building them all up front would cost more than most
// processes ever ask for.
var dlpInertMemo struct {
	known, inert [0x10000 / 64]atomic.Uint64
}

// DLPInert reports whether ForDLP copies r through unchanged wherever it
// appears, so that it separates its neighbours: ForDLP(a+string(r)+b) is
// ForDLP(a)+string(r)+ForDLP(b) for every a and b that are valid UTF-8 or end
// and begin at r. False means unknown for scalars above U+FFFF.
func DLPInert(r rune) bool {
	if r < 0 || r > 0xffff {
		return false
	}
	word, bit := r/64, uint64(1)<<(r%64)
	if dlpInertMemo.known[word].Load()&bit != 0 {
		return dlpInertMemo.inert[word].Load()&bit != 0
	}
	// The same test that marks split points in segmentTable.
	inert := boundaryIsolated(r) && !isDLPStripped(r) && forDLPFull(string(r)) == string(r)
	if inert {
		dlpInertMemo.inert[word].Or(bit)
	}
	dlpInertMemo.known[word].Or(bit) // published after the answer it guards
	return inert
}
