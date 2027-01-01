// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"sync/atomic"
)

// The decoders try the escapes of a text in every combination, so the work grows much
// faster than the text. A section that holds several kinds of them can reach a limit
// although each part of it is quick to read. It is then read again in pieces, and a
// piece that still reaches a limit in smaller ones, with limits that fit their size.
//
// The section itself has been read up to its limit by then, the fewest layers first.
// Pieces overlap by their own length, and an encoded run of up to sectionRunBytes is
// whole in one. So what a piece can cut is a value under several layers of escapes
// that is also longer than the piece and interrupted.

const (
	// sectionPieceBytes is how a section that reaches a limit is divided.
	sectionPieceBytes = 1 << 10
	// densePieceBytes is how a piece that reaches one is divided further, and
	// leastPieceBytes how one of those is.
	densePieceBytes = 256
	leastPieceBytes = 64
	// denseDecodeCandidates and denseDecodeLevels are the limits for those. A text of
	// that size takes no more bytes through the decoders with them than a longer one
	// does with the usual limits.
	denseDecodeCandidates = 1 << 14
	denseDecodeLevels     = 64
	// sectionCandidates and pieceCandidates are the limits for a section and a piece of
	// it. They are lower than those for a whole string, because what goes past them is
	// read again in smaller parts, and that takes less time than to go on.
	sectionCandidates = maxDecodeCandidates / 4
	pieceCandidates   = maxDecodeCandidates / 8
	// densePieces is how many of them one request may have, and sectionRetries how
	// many sections and strings it may have read in pieces.
	densePieces    = 4 << 10
	sectionRetries = 256
)

type decodeCandidatesKey struct{}

// decodeCandidates is the number of decoded texts one walk may have.
func decodeCandidates(ctx context.Context) int {
	if ctx != nil {
		if limit, ok := ctx.Value(decodeCandidatesKey{}).(int); ok {
			return limit
		}
	}
	return maxDecodeCandidates
}

// sectionCounts is what the sections of one request have used up.
type sectionCounts struct {
	atomic.Int32 // sections that can't be finished
	retries      atomic.Int32
	dense        atomic.Int32
}

// spent reports that the request has used up one of its allowances. What it left
// unfinished may be read the next time, so that isn't remembered.
func (c *sectionCounts) spent() bool {
	return c.Load() >= sectionStops || c.retries.Load() > sectionRetries || c.dense.Load() > densePieces
}

// sectionPiece is a piece with its context. wide holds twice as much of it.
// start and end are text's byte bounds within the section passed to readInPieces.
type sectionPiece struct {
	at         int
	start, end int
	wideStart  int
	wideEnd    int
	text, wide string
}

func sectionPieces(text string, size int, yield func(sectionPiece) bool) {
	body := sectionText{text: text}
	body.places()
	body.pieces(0, size, yield)
}

func (t *sectionText) pieces(base, size int, yield func(sectionPiece) bool) {
	text := t.text
	for at := 0; at < len(text); at += size {
		end := min(len(text), at+size)
		pStart, pEnd := t.before(at, size), t.after(end, size)
		wStart, wEnd := t.before(at, 2*size), t.after(end, 2*size)
		if !yield(sectionPiece{
			at:        at,
			start:     base + pStart,
			end:       base + pEnd,
			wideStart: base + wStart,
			wideEnd:   base + wEnd,
			text:      text[pStart:pEnd],
			wide:      text[wStart:wEnd],
		}) {
			return
		}
	}
}

// readInPieces reads a section that reached a limit. read reports whether it finished
// a piece. The result is whether all of the section was read.
func readInPieces(ctx context.Context, section string, counts *sectionCounts, read func(context.Context, sectionPiece) bool) bool {
	if counts.retries.Add(1) > sectionRetries {
		return false
	}
	body := sectionText{text: section}
	body.places()
	dense := context.WithValue(ctx, decodeCandidatesKey{}, denseDecodeCandidates)
	ctx = context.WithValue(ctx, decodeCandidatesKey{}, pieceCandidates)
	type pieceKey struct {
		start, end int
		dense      bool
	}
	// Remember exact slice outcomes within this section so overlapping offsets
	// inside a run up to sectionRunBytes never scan the same slice twice.
	seen := map[pieceKey]bool{{0, len(section), false}: false}
	var divide func(from, to int, sizes []int) bool
	divide = func(from, to int, sizes []int) bool {
		size, rest := sizes[0], sizes[1:]
		if len(rest) > 0 && to-from <= size {
			return divide(from, to, rest)
		}
		all := true
		for at := from; at < to; at += size {
			end := min(to, at+size)
			pStart, pEnd := body.before(at, size), body.after(end, size)
			wStart, wEnd := body.before(at, 2*size), body.after(end, 2*size)
			p := sectionPiece{
				at:        at,
				start:     pStart,
				end:       pEnd,
				wideStart: wStart,
				wideEnd:   wEnd,
				text:      section[pStart:pEnd],
				wide:      section[wStart:wEnd],
			}
			isDense := size < sectionPieceBytes
			if isDense && seen[pieceKey{pStart, pEnd, false}] {
				continue
			}
			key := pieceKey{pStart, pEnd, isDense}
			ok, done := seen[key]
			if !done {
				pieceCtx := ctx
				if isDense {
					pieceCtx = dense
					if counts.dense.Add(1) > densePieces {
						return false
					}
				}
				ok = read(pieceCtx, p)
				seen[key] = ok
			}
			switch {
			case ok:
			case ctx.Err() != nil:
				all = false
			case len(rest) == 0:
				short := sectionPiece{
					at:        p.at,
					start:     -1,
					end:       -1,
					wideStart: -1,
					wideEnd:   -1,
					text:      shortenEscapeChains(p.text),
					wide:      shortenEscapeChains(p.wide),
				}
				pieceCtx := ctx
				if isDense {
					pieceCtx = dense
				}
				all = short.text != p.text && read(pieceCtx, short)
			default:
				all = divide(at, end, rest)
			}
			if !all {
				return false
			}
		}
		return all
	}
	return divide(0, len(section), []int{sectionPieceBytes, densePieceBytes, leastPieceBytes})
}

// escapeChainKept is half of what one decoding of entities takes off.
const escapeChainKept = 8

// shortenEscapeChains shortens an ampersand or a percent sign that was escaped again
// and again. What is left stands for the same character.
func shortenEscapeChains(text string) string {
	return shortenChain(shortenChain(text, "&", "amp;"), "%", "25")
}

func shortenChain(text, first, layer string) string {
	chain := first + strings.Repeat(layer, escapeChainKept+1)
	if !strings.Contains(text, chain) {
		return text
	}
	var out strings.Builder
	for {
		i := strings.Index(text, chain)
		if i < 0 {
			break
		}
		out.WriteString(text[:i+len(chain)-len(layer)])
		for text = text[i+len(chain):]; strings.HasPrefix(text, layer); {
			text = text[len(layer):]
		}
	}
	out.WriteString(text)
	return out.String()
}
