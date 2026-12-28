// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package carddlp

import (
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// URLPattern is the supported scheme-prefixed text URL grammar. Bare dotted
// prose is intentionally excluded. Keep every consumer on this one grammar.
const URLPattern = `(?i)\b(?:https?|wss?|s?ftp|ftps|file)://[^\s"'<>\\]+`

// urlSchemePrefixRE derives from the sole URL grammar and handles non-ASCII
// scheme prefixes (such as Unicode simple-fold ſftp). ASCII prefixes use the
// exact byte matcher below.
var urlSchemePrefixRE = regexp.MustCompile(strings.SplitN(URLPattern, "://", 2)[0] + "://$")

// https is the longest scheme in URLPattern. The grammar parity test checks
// this bound independently, including future edits to that grammar.
const maxURLSchemeRunes = len("https")

var urlTokenStopBytes = func() (stop [256]bool) {
	// Exact RE2 \s ([\t\n\f\r ]) plus "'<>\ from URLPattern's [^\s"'<>\\]+.
	for _, b := range []byte{' ', '\t', '\n', '\f', '\r', '"', '\'', '<', '>', '\\'} {
		stop[b] = true
	}
	return stop
}()

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isASCIITrailByte(b byte) bool {
	return b == '.' || b == ',' || b == ';' || b == ':' || b == ')' || b == ']' || b == '}'
}

func equalFoldASCII(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := range len(lower) {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// matchURLSchemeStart matches urlSchemePrefixRE against text[probeStart:colon+3].
// When text[probeStart:colon] is pure ASCII, it matches directly without invoking
// the regexp engine; any non-ASCII byte falls back to urlSchemePrefixRE.
func matchURLSchemeStart(text string, probeStart, colon int) (int, bool) {
	for i := probeStart; i < colon; i++ {
		if text[i] >= utf8.RuneSelf {
			loc := urlSchemePrefixRE.FindStringIndex(text[probeStart : colon+3])
			if loc == nil {
				return 0, false
			}
			return probeStart + loc[0], true
		}
	}
	// Check exact schemes from URLPattern: https?, wss?, s?ftp, ftps, file.
	// Only ftp is a suffix of another scheme (sftp), and a word byte ('s')
	// before ftp forbids \b unless sftp itself starts at a word boundary.
	avail := colon - probeStart
	if avail >= 5 && equalFoldASCII(text[colon-5:colon], "https") {
		start := colon - 5
		if start == 0 || !isASCIIWordByte(text[start-1]) {
			return start, true
		}
		return 0, false
	}
	if avail >= 4 {
		s4 := text[colon-4 : colon]
		if equalFoldASCII(s4, "http") || equalFoldASCII(s4, "sftp") || equalFoldASCII(s4, "ftps") || equalFoldASCII(s4, "file") {
			start := colon - 4
			if start == 0 || !isASCIIWordByte(text[start-1]) {
				return start, true
			}
			return 0, false
		}
	}
	if avail >= 3 {
		s3 := text[colon-3 : colon]
		if equalFoldASCII(s3, "wss") || equalFoldASCII(s3, "ftp") {
			start := colon - 3
			if start == 0 || !isASCIIWordByte(text[start-1]) {
				return start, true
			}
			return 0, false
		}
	}
	if avail >= 2 && equalFoldASCII(text[colon-2:colon], "ws") {
		start := colon - 2
		if start == 0 || !isASCIIWordByte(text[start-1]) {
			return start, true
		}
	}
	return 0, false
}

// URLSpan locates an embedded URL in the supplied text, using byte offsets.
type URLSpan struct{ Start, End int }

// URLTokenEnd returns where the URL token starting at start ends in text.
func URLTokenEnd(text string, start int) int {
	end := start
	for end < len(text) && !urlTokenStopBytes[text[end]] {
		end++
	}
	return trimURLEnd(text, start, end)
}

// trimURLEnd drops sentence punctuation and unmatched closers from the end of
// the URL token text[start:end].
func trimURLEnd(text string, start, end int) int {
	stop := end
	if end > start && isASCIITrailByte(text[end-1]) {
		var balParen, balBracket, balBrace int
		counted := false
		for end > start {
			last := text[end-1]
			if last == '.' || last == ',' || last == ';' || last == ':' {
				end--
				continue
			}
			if last != ')' && last != ']' && last != '}' {
				break
			}
			if !counted {
				for i := start; i < stop; i++ {
					switch text[i] {
					case ')':
						balParen++
					case '(':
						balParen--
					case ']':
						balBracket++
					case '[':
						balBracket--
					case '}':
						balBrace++
					case '{':
						balBrace--
					}
				}
				counted = true
			}
			if last == ')' && balParen > 0 {
				balParen--
				end--
				continue
			}
			if last == ']' && balBracket > 0 {
				balBracket--
				end--
				continue
			}
			if last == '}' && balBrace > 0 {
				balBrace--
				end--
				continue
			}
			break
		}
	}
	return end
}

// URLSpans extracts URLs, dropping sentence punctuation and unmatched closers.
func URLSpans(text string) []URLSpan {
	var spans []URLSpan
	for at := 0; at < len(text); {
		next := strings.Index(text[at:], "://")
		if next < 0 {
			break
		}
		colon := at + next
		// Keep a full rune of preceding context so the probe cannot invent a
		// word boundary at the beginning of its bounded window.
		probeStart := max(0, colon-(maxURLSchemeRunes+1)*utf8.UTFMax)
		start, ok := matchURLSchemeStart(text, probeStart, colon)
		if !ok {
			at = colon + 1
			continue
		}
		bodyStart := colon + 3
		end := bodyStart
		for end < len(text) && !urlTokenStopBytes[text[end]] {
			end++
		}
		if end == bodyStart {
			at = colon + 1
			continue
		}
		at = end
		end = trimURLEnd(text, start, end)
		spans = append(spans, URLSpan{start, end})
	}
	return spans
}

func visitTextView(text string, yield func(Candidate) bool) bool {
	if VisitCorroborated(text, yield) {
		return true
	}
	if !strings.Contains(text, "://") {
		return false
	}
	for _, span := range URLSpans(text) {
		token := text[span.Start:span.End]
		if Visit(token, true, func(c Candidate) bool {
			c.Start += span.Start
			c.End += span.Start
			return yield(c)
		}) {
			return true
		}
		parsed, err := url.Parse(token)
		if err != nil {
			if _, rest, ok := strings.Cut(token, "?"); ok {
				rawQuery, _, _ := strings.Cut(rest, "#")
				if visitDecodedQueryValues(rawQuery, func(c Candidate) bool {
					c.Start, c.End = span.Start, span.End
					return yield(c)
				}) {
					return true
				}
			}
			continue
		}
		// RFC 3986 percent decoding and URL-ordered query values preserve the
		// existing URL reconstruction contract. Reconstructed spans replace the
		// complete URL because their source bytes may be discontiguous.
		if visitDecodedQueryValues(parsed.RawQuery, func(c Candidate) bool {
			c.Start, c.End = span.Start, span.End
			return yield(c)
		}) {
			return true
		}
		views := []string{parsed.Path, parsed.Fragment}
		if parsed.User != nil {
			views = append(views, parsed.User.Username())
			if pass, ok := parsed.User.Password(); ok {
				views = append(views, pass)
			}
		}
		for _, view := range views {
			if Visit(normalize.ForCardText(view), true, func(c Candidate) bool {
				c.Start, c.End = span.Start, span.End
				return yield(c)
			}) {
				return true
			}
		}
	}
	return false
}

// Scan each decoded field before joining: a neighbouring full card must not
// turn independently valid values into an overlong digit run. The joined view
// retains the established split-query reconstruction contract.
func visitDecodedQueryValues(rawQuery string, yield func(Candidate) bool) bool {
	if rawQuery == "" {
		return false
	}
	var query strings.Builder
	var fields []URLSpan
	for _, pair := range strings.Split(rawQuery, "&") {
		key, value, hasEq := strings.Cut(pair, "=")
		if hasEq {
			decodedName, err := url.QueryUnescape(key)
			if err != nil {
				decodedName = key
			}
			if Visit(normalize.ForCardText(decodedName), true, yield) {
				return true
			}
		} else {
			value = key
		}
		decoded, err := url.QueryUnescape(value)
		if err != nil {
			decoded = value
		}
		decoded = normalize.ForCardText(decoded)
		if Visit(decoded, true, yield) {
			return true
		}
		fields = append(fields, URLSpan{Start: query.Len(), End: query.Len() + len(decoded)})
		query.WriteString(decoded)
	}
	if len(fields) < 2 {
		return false
	}
	fieldIndex := 0
	return Visit(query.String(), true, func(c Candidate) bool {
		// Each field was already visited independently. The joined view owns
		// only candidates spanning fields, including a token without an equals sign.
		// Visit emits candidate starts in order. A monotonic field cursor
		// avoids rescanning every query field for every candidate.
		for fieldIndex < len(fields) && fields[fieldIndex].End <= c.Start {
			fieldIndex++
		}
		if fieldIndex < len(fields) && c.Start >= fields[fieldIndex].Start && c.End <= fields[fieldIndex].End {
			return false
		}
		return yield(c)
	})
}
