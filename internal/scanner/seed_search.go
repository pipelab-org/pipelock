// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/seedprotect"
)

// seedSearch looks for a seed phrase in the views of one text, in the order the
// views are made. The first view with a phrase gives the finding.
//
// Many views of a large body are as large as the body, so a view is tested when
// it is made and then dropped. What stays is a digest per view, and the few views
// whose tag characters still have to be decoded.
type seedSearch struct {
	minWords       int
	verifyChecksum bool
	stopped        func() bool // reports that the scan ends with what it has found

	// Detection depends only on a view's text. Repeated decodes of one token
	// give the same text, which is judged once.
	tested map[[sha256.Size]byte]struct{}
	spaced map[[sha256.Size]byte]struct{} // texts whose spaced view was made
	tagged []string                       // views with tag characters, in order

	found *TextDLPMatch
}

func newSeedSearch(minWords int, verifyChecksum bool, stopped func() bool) *seedSearch {
	return &seedSearch{
		minWords:       minWords,
		verifyChecksum: verifyChecksum,
		stopped:        stopped,
		tested:         make(map[[sha256.Size]byte]struct{}),
		spaced:         make(map[[sha256.Size]byte]struct{}),
	}
}

func firstSeen(seen map[[sha256.Size]byte]struct{}, text string) bool {
	digest := sum256String(text)
	if _, ok := seen[digest]; ok {
		return false
	}
	seen[digest] = struct{}{}
	return true
}

func (s *seedSearch) add(text, encoded, viewLabel string) {
	if s.stopped() || !firstSeen(s.tested, text) {
		return
	}
	if normalize.ContainsTags(text) {
		s.tagged = append(s.tagged, text)
	}
	if s.found != nil {
		return
	}
	spans := seedprotect.DetectSpans(text, s.minWords, s.verifyChecksum)
	if len(spans) == 0 {
		return
	}
	span := spans[0]
	s.found = &TextDLPMatch{
		PatternName: "BIP-39 Seed Phrase",
		Severity:    "critical",
		Encoded:     encoded,
		span: newMatchSpan(
			span.Start,
			span.End,
			viewLabel,
			"BIP-39 Seed Phrase",
			"",
			"",
		),
		// Distinct phrases need distinct identities, or drop accounting
		// collapses two phrases into one finding.
		valueIdentity:    sum256String(text[span.Start:span.End]),
		hasValueIdentity: true,
	}
}

// addSpaced adds the view of text with every invisible character read as a space.
// ForMatching strips zero-width characters, so a phrase whose words they separate
// (U+200B, U+1160, U+3164) would merge into one token. Space-like separators such
// as NBSP survive ForMatching. Compatibility folding can also produce an
// invisible separator, so the check covers both. scanCoreResponse has the same
// pass.
func (s *seedSearch) addSpaced(text, encoded, viewLabel string) {
	// The spaced view is a function of text alone.
	if s.stopped() || !firstSeen(s.spaced, text) || !normalize.ContainsInvisible(text) {
		return
	}
	if spaced := normalize.ForMatchingSpaced(text); spaced != normalize.ForMatching(text) {
		s.add(spaced, encoded, spanViewLabel("invisible_spaced", viewLabel))
	}
}

// takeTagged returns the views with tag characters found so far. Views added
// while those are expanded are not expanded in turn.
func (s *seedSearch) takeTagged() []string {
	tagged := s.tagged
	s.tagged = nil
	return tagged
}
