// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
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

func (u *uploadCompression) read(ctx context.Context, key uploadCompressionRead, raw []byte, limits fileinspect.Limits, entries int) fileinspect.Result {
	u.mu.Lock()
	defer u.mu.Unlock()
	if read, ok := u.reads[key]; ok {
		if read.ReadBytes > limits.MaxBytes {
			return fileinspect.Result{Type: read.Type, Recognized: read.Recognized, Limited: true}
		}
		return read
	}
	kind := fileinspect.PrefixKind(raw)
	if len(u.reads) >= maxDecodeCandidates && kind != "zlib" {
		return fileinspect.Result{Type: kind, Recognized: true, Limited: true}
	}
	limits.MaxBytes = max(0, min(limits.MaxBytes, u.remaining))
	read := fileinspect.InspectPrefix(ctx, raw, limits, entries, extract.MaxExtractDepth)
	u.remaining -= read.ReadBytes
	if ctx.Err() != nil {
		return read
	}
	if read.Recognized && !read.Complete && !read.Limited {
		u.unread.record(compressionIssueFor(read))
	}
	if len(u.reads) < maxDecodeCandidates {
		if u.reads == nil {
			u.reads = make(map[uploadCompressionRead]fileinspect.Result)
		}
		u.reads[key] = read
	}
	return read
}

func (i compressionIssue) refuses(ctx context.Context) bool {
	return i.kind != "" && (i.limited || httpUploadCompressionFrom(ctx) == nil)
}
