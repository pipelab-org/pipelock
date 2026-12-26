// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import "golang.org/x/text/unicode/norm"

// A receipt source span names the normalization that produced its view in
// transform_profile, so a verifier can rebuild that view later. Published
// profiles never change.
const (
	// SpanProfileV1 is the normalization live scanning used through 3.9.
	SpanProfileV1 = "pipelock-transform-v1"
	// SpanProfileV2 maps look-alike letters after removing combining marks and
	// strips the invisible characters Unicode defines.
	SpanProfileV2 = "pipelock-transform-v2"
	// LiveSpanProfile is the profile that matches live scanning. A change to
	// what ForDLP, ForMatching or ForMatchingSpaced return needs a new profile:
	// give the current one its own frozen pipeline, then point this at the new
	// name.
	LiveSpanProfile = SpanProfileV2
)

// spanV1Pipeline pins the live pipeline as it was through 3.9.
var spanV1Pipeline = pipeline{invisible: publishedInvisibleRanges, stripFolded: true}

// SpanProfile rebuilds the views one transform_profile names.
type SpanProfile struct{ p pipeline }

// LookupSpanProfile returns the profile called name. It reports false for a
// name this build does not know, which a verifier must refuse.
func LookupSpanProfile(name string) (SpanProfile, bool) {
	switch name {
	case SpanProfileV1:
		return SpanProfile{spanV1Pipeline}, true
	case SpanProfileV2:
		return SpanProfile{livePipeline}, true
	default:
		return SpanProfile{}, false
	}
}

// ForMatching is the profile's response and injection matching view.
func (v SpanProfile) ForMatching(s string) string { return v.p.matching(s, true) }

// ForMatchingSpaced is ForMatching with invisible characters read as spaces.
func (v SpanProfile) ForMatchingSpaced(s string) string {
	return v.ForMatching(v.p.space(norm.NFKC.String(v.p.space(s))))
}

// ForDLP is the profile's DLP view.
func (v SpanProfile) ForDLP(s string) string { return v.p.dlp(s) }
