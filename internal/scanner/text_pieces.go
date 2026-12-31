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
	// densePieces is how many of them one request may have, and sectionRetries how
	// many sections and strings it may have read in pieces.
	densePieces    = 4 << 10
	sectionRetries = 256
)

type denseDecodeKey struct{}

// decodeCandidates is the number of decoded texts one walk may have.
func decodeCandidates(ctx context.Context) int {
	if ctx != nil && ctx.Value(denseDecodeKey{}) != nil {
		return denseDecodeCandidates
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
type sectionPiece struct {
	at         int
	text, wide string
}

func sectionPieces(text string, size int, yield func(sectionPiece) bool) {
	body := sectionText{text: text}
	body.places()
	for at := 0; at < len(text); at += size {
		end := min(len(text), at+size)
		if !yield(sectionPiece{at, text[body.before(at, size):body.after(end, size)], text[body.before(at, 2*size):body.after(end, 2*size)]}) {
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
	dense := context.WithValue(ctx, denseDecodeKey{}, true)
	var divide func(text string, sizes []int) bool
	divide = func(text string, sizes []int) bool {
		size, rest := sizes[0], sizes[1:]
		if len(rest) > 0 && len(text) <= size {
			return divide(text, rest)
		}
		body, all := sectionText{text: text}, true
		sectionPieces(text, size, func(p sectionPiece) bool {
			pieceCtx := ctx
			if size < sectionPieceBytes {
				pieceCtx = dense
				if counts.dense.Add(1) > densePieces {
					all = false
					return false
				}
			}
			switch {
			case read(pieceCtx, p):
			case ctx.Err() != nil:
				all = false
			case len(rest) == 0:
				short := sectionPiece{p.at, shortenEntityChains(p.text), shortenEntityChains(p.wide)}
				all = short.text != p.text && read(pieceCtx, short)
			default:
				// The rest of its context belongs to the pieces beside it.
				all = divide(text[body.before(p.at, rest[0]):body.after(min(len(text), p.at+size), rest[0])], rest)
			}
			return all
		})
		return all
	}
	return divide(section, []int{sectionPieceBytes, densePieceBytes, leastPieceBytes})
}

const (
	ampLayer      = "amp;"
	ampLayersKept = 8 // half of what one decoding takes off
)

// shortenEntityChains shortens an ampersand that was escaped again and again. What is
// left stands for the same character.
func shortenEntityChains(text string) string {
	var out strings.Builder
	for {
		i := strings.Index(text, "&"+strings.Repeat(ampLayer, ampLayersKept))
		if i < 0 {
			break
		}
		i += 1 + ampLayersKept*len(ampLayer)
		out.WriteString(text[:i])
		for text = text[i:]; strings.HasPrefix(text, ampLayer); {
			text = text[len(ampLayer):]
		}
	}
	out.WriteString(text)
	return out.String()
}
