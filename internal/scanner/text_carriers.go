// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"strings"
	"sync"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
)

// A section can hold the first part of a compressed file. Alone that is a file which
// can't be read, and such a file refuses the request. Whether it can be read is a
// question for the whole text.

// textCarriers is the answer for one text, once it was needed.
type textCarriers struct {
	once       sync.Once
	unreadable bool
}

// withoutCutCarriers returns part, a part of the text, without its compressed files,
// if all of those in the whole text can be read. The caller then scans the rest, so
// one that is written in another way, or under more layers, is still found.
func (t *sectionText) withoutCutCarriers(ctx context.Context, part string) (rest string, ok bool) {
	if t.carriers == nil || part == t.text {
		return "", false
	}
	if rest = withoutCarriers(part); rest == part {
		return "", false
	}
	t.carriers.once.Do(func() {
		own, _ := sectionScanContext(ctx)
		walk := compressionWalk{ctx: own}
		walk.expandDLP(nil, t.text, 0, 0)
		t.carriers.unreadable = walk.issue.kind != "" || ctx.Err() != nil
	})
	return rest, !t.carriers.unreadable
}

func withoutCarriers(text string) string {
	var out strings.Builder
	kept := 0
	visitEncodedRunSpans(text, base64.RawStdEncoding.EncodedLen(4), func(run encodedRunSpan) bool {
		raw := decodeCompressionCarrier(run.text)
		if raw == nil {
			raw = decodeCompressionBase32(run.text)
		}
		if raw != nil && fileinspect.PrefixKind(raw) != "" && run.start >= kept {
			out.WriteString(text[kept:run.start])
			out.WriteByte(' ')
			kept = run.end
		}
		return true
	})
	if kept == 0 {
		return text
	}
	out.WriteString(text[kept:])
	return out.String()
}

func isUnreadableFile(m TextDLPMatch) bool {
	return m.PatternName == UninspectableEncodedContentPattern && m.inspectionCompression.kind != ""
}

func isUnreadableFileError(reason string) bool {
	return strings.HasPrefix(reason, injectionInspectionPrefix) && reason != injectionDecodeLimitReason
}
