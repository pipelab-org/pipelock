// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"sync"

	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
)

type uploadCompressionKey struct{}

type uploadCompressionRead struct {
	digest [32]byte
	depth  int
}

// uploadRead is the reading of one file. entries is set if it ran out of them, to
// how many it could have.
type uploadRead struct {
	fileinspect.Result
	entries int
}

// replaces reports whether r got further than a reading that ran out of entries.
// One that read fewer bytes did not: it ran into a smaller limit.
func (r uploadRead) replaces(known uploadRead) bool {
	return known.EntryLimited && r.ReadBytes >= known.ReadBytes && (!r.EntryLimited || r.entries > known.entries)
}

type uploadCompression struct {
	mu        sync.Mutex
	parent    *uploadCompression
	isolated  bool       // reads here are not the request's
	reading   sync.Mutex // held while a section of this request reads a file
	reads     map[uploadCompressionRead]uploadRead
	remaining int
	unread    compressionIssue
}

// WithHTTPUploadCompression lets HTTP body inspection own delivery policy for
// recognized unreadable attachments. The DLP and injection walks reuse each
// attachment read and both keep their ordinary fail-closed decode limits.
func WithHTTPUploadCompression(ctx context.Context, maxBytes int) (context.Context, func() string) {
	u := &uploadCompression{remaining: min(maxBytes, maxDecodeTotalBytes)}
	return context.WithValue(ctx, uploadCompressionKey{}, u), func() string {
		u.mu.Lock()
		defer u.mu.Unlock()
		return u.unread.reason()
	}
}

func httpUploadCompressionFrom(ctx context.Context) *uploadCompression {
	if ctx == nil {
		return nil
	}
	u, _ := ctx.Value(uploadCompressionKey{}).(*uploadCompression)
	return u
}

func isUploadZIPLimit(r fileinspect.Result) bool {
	return r.Recognized && !r.Complete && r.Limited && !r.EntryLimited && strings.HasSuffix(r.Type, "ZIP")
}

func (u *uploadCompression) lookupLocked(key uploadCompressionRead) (uploadRead, bool) {
	if read, ok := u.reads[key]; ok {
		return read, true
	}
	for p := u.parent; p != nil; p = p.parent {
		p.mu.Lock()
		read, ok := p.reads[key]
		p.mu.Unlock()
		if ok {
			return read, true
		}
	}
	return uploadRead{}, false
}

func (u *uploadCompression) read(ctx context.Context, key uploadCompressionRead, raw []byte, limits fileinspect.Limits, entries int) (fileinspect.Result, bool) {
	left, book, done := u.draw()
	defer done()
	u.mu.Lock()
	defer u.mu.Unlock()
	u.remaining = min(u.remaining, left)
	read, ok := u.reads[key]
	if !ok {
		if inherited, found := u.lookupLocked(key); found {
			read, ok = inherited, true
			if len(u.reads) < maxDecodeCandidates {
				if u.reads == nil {
					u.reads = make(map[uploadCompressionRead]uploadRead)
				}
				u.reads[key] = read
			}
		}
	}
	spent := 0
	if ok && read.EntryLimited && entries > read.entries && limits.MaxBytes >= read.ReadBytes {
		// Read it again with the room there is now. The file is paid for once. A
		// smaller byte limit would only give a shorter reading, and hand back
		// bytes that were spent.
		ok, spent = false, read.ReadBytes
	}
	if ok {
		if read.ReadBytes > limits.MaxBytes {
			kind := read.Type
			if kind == "" {
				kind = fileinspect.PrefixKind(raw)
			}
			limited := fileinspect.Result{
				Type:         kind,
				Recognized:   read.Recognized || len(read.Texts) > 0,
				Limited:      true,
				EntryLimited: read.EntryLimited,
				Texts:        read.Texts,
			}
			zipLimit := isUploadZIPLimit(limited)
			if zipLimit {
				u.unread.record(compressionIssueFor(limited))
			}
			return limited, zipLimit
		}
		return read.Result, isUploadZIPLimit(read.Result)
	}
	kind := fileinspect.PrefixKind(raw)
	if _, known := u.reads[key]; !known && len(u.reads) >= maxDecodeCandidates && kind != "zlib" {
		return fileinspect.Result{Type: kind, Recognized: true, Limited: true}, false
	}
	limits.MaxBytes = max(0, min(limits.MaxBytes, u.remaining+spent))
	read = uploadRead{Result: fileinspect.InspectPrefix(ctx, raw, limits, entries, extract.MaxExtractDepth)}
	if read.EntryLimited {
		read.entries = entries
	}
	u.remaining -= max(0, read.ReadBytes-spent)
	if ctx.Err() != nil {
		return read.Result, false
	}
	zipLimit := isUploadZIPLimit(read.Result)
	if read.Recognized && !read.Complete && (!read.Limited || zipLimit) {
		u.unread.record(compressionIssueFor(read.Result))
	}
	if _, known := u.reads[key]; known || len(u.reads) < maxDecodeCandidates {
		if u.reads == nil {
			u.reads = make(map[uploadCompressionRead]uploadRead)
		}
		u.reads[key] = read
	}
	if read.Recognized {
		book(key, read)
	}
	return read.Result, zipLimit
}

// adopt books the reads of a finished proof, as if the scan had made them: a later
// read of the same bytes is free, and a later attachment finds as much of the limit
// left. It reports false and books nothing when one of them is a real file, was cut
// short by the upload's limit before, or may not fit.
func (u *uploadCompression) adopt(proof *uploadCompression) bool {
	if len(proof.reads) == 0 {
		return true
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	spent, added := 0, 0
	for key, read := range proof.reads {
		if read.Recognized {
			return false
		}
		booked, known := u.lookupLocked(key)
		if known && (booked.Recognized || booked.Limited) {
			return false // the scan would refuse by that read
		}
		if !known {
			spent += read.ReadBytes
			added++
		}
	}
	if added == 0 {
		return true
	}
	if spent >= u.remaining || len(u.reads)+added >= maxDecodeCandidates {
		return false
	}
	u.remaining -= spent
	if u.reads == nil {
		u.reads = make(map[uploadCompressionRead]uploadRead, added)
	}
	for key, read := range proof.reads {
		if _, known := u.reads[key]; !known {
			u.reads[key] = read
		}
	}
	return true
}

func (i compressionIssue) refuses(ctx context.Context) bool {
	return i.kind != "" && (i.limited && !i.uploadZIPLimit || httpUploadCompressionFrom(ctx) == nil)
}
