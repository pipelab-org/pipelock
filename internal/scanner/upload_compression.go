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

type uploadCompression struct {
	mu        sync.Mutex
	reads     map[uploadCompressionRead]fileinspect.Result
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

func (u *uploadCompression) read(ctx context.Context, key uploadCompressionRead, raw []byte, limits fileinspect.Limits, entries int) (fileinspect.Result, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if read, ok := u.reads[key]; ok {
		if read.ReadBytes > limits.MaxBytes {
			kind := read.Type
			if kind == "" {
				kind = fileinspect.PrefixKind(raw)
			}
			limited := fileinspect.Result{
				Type:       kind,
				Recognized: read.Recognized || len(read.Texts) > 0,
				Limited:    true,
				Texts:      read.Texts,
			}
			zipLimit := limited.Recognized && strings.HasSuffix(limited.Type, "ZIP")
			if zipLimit {
				u.unread.record(compressionIssueFor(limited))
			}
			return limited, zipLimit
		}
		return read, read.Recognized && !read.Complete && read.Limited && strings.HasSuffix(read.Type, "ZIP")
	}
	kind := fileinspect.PrefixKind(raw)
	if len(u.reads) >= maxDecodeCandidates && kind != "zlib" {
		return fileinspect.Result{Type: kind, Recognized: true, Limited: true}, false
	}
	limits.MaxBytes = max(0, min(limits.MaxBytes, u.remaining))
	read := fileinspect.InspectPrefix(ctx, raw, limits, entries, extract.MaxExtractDepth)
	u.remaining -= read.ReadBytes
	if ctx.Err() != nil {
		return read, false
	}
	zipLimit := read.Recognized && !read.Complete && read.Limited && strings.HasSuffix(read.Type, "ZIP")
	if read.Recognized && !read.Complete && (!read.Limited || zipLimit) {
		u.unread.record(compressionIssueFor(read))
	}
	if len(u.reads) < maxDecodeCandidates {
		if u.reads == nil {
			u.reads = make(map[uploadCompressionRead]fileinspect.Result)
		}
		u.reads[key] = read
	}
	return read, zipLimit
}

func (u *uploadCompression) recordUnread(issue compressionIssue) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.unread.record(issue)
}

func (i compressionIssue) refuses(ctx context.Context) bool {
	return i.kind != "" && (i.limited && !i.uploadZIPLimit || httpUploadCompressionFrom(ctx) == nil)
}
