// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import "context"

// DecodedTextDLPViews exposes only candidates already admitted by the text-DLP
// fixpoint decoder. Upload inspection uses these for existing JSON string
// carriers; it doesn't introduce attachment-field names or another decoder.
func DecodedTextDLPViews(text string) []string {
	decoded := decodeEncodingsFixpoint(text, true)
	views := make([]string, 0, len(decoded))
	for _, d := range decoded {
		views = append(views, d.text)
	}
	return views
}

// DecodedTextUploadViews returns text-decoded candidates without running
// compression readers. HTTP JSON upload inspection uses it to locate archives
// behind a leading stub without double-decompressing wrappers owned by the
// scanner walks or ignoring caller cancellation.
func DecodedTextUploadViews(ctx context.Context, text string) []string {
	if scanContextDone(ctx) {
		return nil
	}
	decoded, _ := decodeEncodingsForScan(text, true, 0, decodeBudgetMode{ctx: ctx, skipCompression: true}, nil)
	views := make([]string, 0, len(decoded))
	for _, d := range decoded {
		views = append(views, d.text)
	}
	return views
}
