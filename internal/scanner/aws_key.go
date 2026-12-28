// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// The AWS Access ID pattern only finds candidates. It ignores letter case and
// needs no edge, so chance text in pictures, tokens and prose matches it. The
// code here decides which candidates have the format of an access key ID.
//
// AWS's IAM identifier reference names AKIA for access keys and ASIA for
// temporary ones. The other prefixes in the pattern name users, groups, roles,
// policies and instance profiles, which are not credentials:
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
// The examples AWS publishes are 20 characters long.

const (
	awsKeyIDPrefixLen = 4
	awsKeyIDLen       = 20
)

// awsKeyView says how a view was made from its source.
type awsKeyView uint8

const (
	awsKeyNormalized awsKeyView = iota // ForDLP deleted characters
	awsKeyUnspaced                     // spaces were deleted as well
	// awsKeyURLDecoded is a view in which a plus sign became a space. In base64
	// that puts an edge where there is none.
	awsKeyURLDecoded
	// awsKeyRebuilt is a view the scanner put together from pieces, such as
	// query values or hostname labels. The pieces around a key hide its edges.
	awsKeyRebuilt
)

// awsKeyContext is the text an AWS candidate's view was made from. A pattern
// without one accepts every candidate, so a proof that text is clean, or a join
// that can't show its pieces, never misses a key.
type awsKeyContext struct {
	source  string
	view    awsKeyView
	scanned bool
	keys    map[string]struct{} // the key IDs in source
	runs    map[string]int      // candidate occurrences already present in pieces
	rebuilt map[string]int      // candidate occurrences in the reconstructed view
}

// withAWSKeySource returns p ready to judge candidates in a view of source,
// which is the text before ForDLP or a join deleted anything from it.
func (p *compiledPattern) withAWSKeySource(source string, view awsKeyView, decodes *decodingMemo) *compiledPattern {
	if !p.awsKeyID || decodes != nil && decodes.joinedRequests {
		return p
	}
	pattern := *p
	pattern.awsKey = &awsKeyContext{source: source, view: view}
	return &pattern
}

// withAWSKeyTarget is withAWSKeySource for a URL view. pieces is empty for a
// view that is one component of the URL.
func (p *compiledPattern) withAWSKeyTarget(text, pieces string) *compiledPattern {
	if pieces == "" || pieces == text {
		return p.withAWSKeySource(text, awsKeyNormalized, nil)
	}
	return p.withAWSKeySource(pieces, awsKeyRebuilt, nil)
}

// awsKeyViewOf returns the kind of view an encoding label stands for. changed
// says the source differs from the view by more than normalization.
func awsKeyViewOf(encoding string, changed bool) awsKeyView {
	switch {
	case encoding == "subdomain", encoding == encodingURL && changed:
		return awsKeyRebuilt
	case encoding == encodingURL:
		return awsKeyURLDecoded
	}
	return awsKeyNormalized
}

// acceptsAWSKey reports whether the candidate at view[start:end] is a key ID
// that stands alone in the view, or holds one that stands alone in the source.
// A deleted line break joins a key to the next line, so the view alone can't
// rule a key out. A view that joined words can't rule one in either: they may
// only look like a key.
func (c *awsKeyContext) acceptsAWSKey(view string, start, end int) bool {
	inView := c.view == awsKeyNormalized || c.view == awsKeyURLDecoded
	for i := start; i+awsKeyIDLen <= end; i++ {
		if !isAWSKeyIDPrefix(view[i:end]) {
			continue
		}
		id := view[i : i+awsKeyIDLen]
		if inView && (c.scrambled() || oneLetterCase(id)) && standsAlone(view, i, i+awsKeyIDLen, false, false) {
			return true
		}
		if !c.scanned {
			c.scanned, c.keys = true, awsKeyIDsIn(c.source, c.scrambled())
			if c.view == awsKeyRebuilt {
				c.runs = awsKeyRunCounts(normalize.ForDLP(c.source))
				c.rebuilt = awsKeyRunCounts(view)
			}
		}
		// Only this candidate's presence in a piece can require source edges.
		// An unrelated chance match must not hide a reconstructed key.
		if _, ok := c.keys[id]; ok || c.view == awsKeyRebuilt && c.rebuilt[id] > c.runs[id] {
			return true
		}
	}
	return false
}

// Count every candidate, including overlapping ones. A second occurrence made
// by joining pieces must not be hidden by a complete copy in an opaque run.
func awsKeyRunCounts(text string) map[string]int {
	counts := make(map[string]int)
	for i := 0; i+awsKeyIDLen <= len(text); i++ {
		candidate := text[i : i+awsKeyIDLen]
		if isAWSKeyIDPrefix(candidate) && awsKeyIDRunRe.MatchString(candidate) {
			counts[candidate]++
		}
	}
	return counts
}

// scrambled reports whether a key in scrambled letter case counts in the view.
func (c *awsKeyContext) scrambled() bool { return c.view != awsKeyURLDecoded }

type joinedRequestsKey struct{}

// withJoinedRequests marks the scan of text put together from several requests.
// Its caller reports only what crosses from one request into another, so a key
// needs no edge there.
func withJoinedRequests(ctx context.Context) context.Context {
	return context.WithValue(ctx, joinedRequestsKey{}, true)
}

func scansJoinedRequests(ctx context.Context) bool {
	joined, _ := ctx.Value(joinedRequestsKey{}).(bool)
	return joined
}

// awsKeyIDsIn returns the key IDs that stand alone in text. Spaces, line breaks
// and other characters a view deletes may split the key or stand beside it. So
// may an escaped line break.
//
// A key in scrambled letter case counts only unbroken, and not beside the
// punctuation of base64. A split key needs a digit, because words that follow
// the name of a continent can add up to the length of a key. scrambled is false
// where scrambled case doesn't count at all.
func awsKeyIDsIn(text string, scrambled bool) map[string]struct{} {
	var keys map[string]struct{}
	spaced := normalize.ForDLP(strings.Map(func(r rune) rune {
		if normalize.DroppedByDLP(r) {
			return ' '
		}
		return r
	}, text))
	joined := make([]byte, 0, len(spaced))
	cut := make([]bool, len(spaced)+1)
	for i := 0; i < len(spaced); {
		if n := gapLen(spaced[i:]); n > 0 {
			cut[len(joined)] = true
			i += n
			continue
		}
		joined = append(joined, spaced[i])
		i++
	}
	cut[0], cut[len(joined)] = true, true
	for i := 0; i+awsKeyIDLen <= len(joined); i++ {
		if joined[i]|0x20 != 'a' {
			continue
		}
		end := i + awsKeyIDLen
		if !isAWSKeyIDPrefix(string(joined[i:end])) || !standsAlone(string(joined[max(0, i-1):min(len(joined), end+1)]), min(i, 1), min(i, 1)+awsKeyIDLen, cut[i], cut[end]) {
			continue
		}
		split := false
		for j := i + 1; j < end; j++ {
			split = split || cut[j]
		}
		id := string(joined[i:end])
		if one := oneLetterCase(id); !split && (one || scrambled) || split && one && strings.ContainsAny(id, "0123456789") {
			if keys == nil {
				keys = make(map[string]struct{})
			}
			keys[id] = struct{}{}
		}
	}
	return keys
}

// standsAlone reports whether text[start:end] is made of letters and digits and
// has an edge on both sides. left and right mark an edge the caller knows of.
//
// The ends of the text and punctuation are edges. A key in one letter case also
// ends at a letter in the other case. A key in scrambled case has no such edge,
// and the punctuation of base64 is none for it: random data looks like that.
func standsAlone(text string, start, end int, left, right bool) bool {
	id := text[start:end]
	for i := range len(id) {
		if !isASCIIAlnum(id[i]) {
			return false
		}
	}
	upper, lower := id == strings.ToUpper(id), id == strings.ToLower(id)
	edge := func(b byte) bool {
		switch {
		case b >= '0' && b <= '9':
			return false
		case b >= 'a' && b <= 'z':
			return upper
		case b >= 'A' && b <= 'Z':
			return lower
		}
		return upper || lower || !isBase64Mark(b)
	}
	return (left || start == 0 || edge(text[start-1])) && (right || end == len(text) || edge(text[end]))
}

// gapLen returns the length of the gap text starts with, or 0.
func gapLen(text string) int {
	switch text[0] {
	case ' ':
		return 1
	case '\\':
		// A line break or tab escaped once or more in JSON or source code.
		n := 1
		for n < len(text) && text[n] == '\\' {
			n++
		}
		if n < len(text) && (text[n] == 'n' || text[n] == 'r' || text[n] == 't') {
			return n + 1
		}
	}
	return 0
}

func isAWSKeyIDPrefix(text string) bool {
	return len(text) >= awsKeyIDPrefixLen &&
		(strings.EqualFold(text[:awsKeyIDPrefixLen], "AKIA") || strings.EqualFold(text[:awsKeyIDPrefixLen], "ASIA"))
}

func isASCIIAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b|0x20 >= 'a' && b|0x20 <= 'z'
}

func isBase64Mark(b byte) bool { return b == '+' || b == '/' || b == '-' || b == '_' }

func oneLetterCase(id string) bool {
	return id == strings.ToUpper(id) || id == strings.ToLower(id)
}

// HoldsAWSAccessKeyID reports whether text holds an AWS access key ID that
// stands alone. It is for scans of plain lines, which decode nothing.
func HoldsAWSAccessKeyID(text string) bool { return len(awsKeyIDsIn(text, true)) > 0 }

// IsAWSAccessIDPattern reports whether regex is the built-in AWS Access ID
// pattern, which only finds candidates.
func IsAWSAccessIDPattern(regex string) bool { return regex == config.AWSAccessIDRegex }
