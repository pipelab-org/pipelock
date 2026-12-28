// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

const (
	// maskedURLValue replaces a value in a received web address. No credential
	// rule accepts a leading bracket as a value.
	maskedURLValue = "[pipelock:masked]"
	// maskedURLLabel replaces hostname labels and stays a valid label.
	maskedURLLabel = "pipelock-masked"
	// madeUpURLValue stands in for a value to see what a parameter's name trips.
	madeUpURLValue = "abcdefgh12345678"
	// maxMaskedURLs bounds the extra scans one refused result can cause.
	maxMaskedURLs = 512
	// maxURLChecks bounds the scans of addresses and their parts for one text.
	// Request lists of ordinary pages take a few hundred.
	maxURLChecks = 4096
	// maxDomainLabel is the longest label of a registered domain left visible
	// beside masked hostname labels. A longer one could be part of the value.
	maxDomainLabel = 24
	// maxOrdinaryWord is the longest run of letters read as a word, not a value.
	maxOrdinaryWord = 16
)

// relativeURLRe finds where root-relative links start, which page listings print
// without a host. They end where an absolute address would. The first group is
// the slash.
var relativeURLRe = regexp.MustCompile("(?:^|[\\s\"'(])(/)[^\\s\"'()<>/]")

// plainNameRe matches a parameter name too short and simple to hold a value that
// a rule reads across an equals sign, such as a JWT.
var plainNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// openEntityRe finds an HTML character reference that the semicolon after an
// address closes. That semicolon is part of the value, not a stop.
var openEntityRe = regexp.MustCompile(`&#?[0-9A-Za-z]+$`)

// MaskReceivedURLValues replaces the parts of web addresses in received text
// that only look sensitive: a match below critical severity, such as a
// card-shaped ad ID, a token parameter or an encoded hostname. The agent would be
// refused if it sent such an address back, so it loses nothing it could use.
//
// It returns the names of the rules it masked, or none when nothing changed or the
// whole text must be refused: an address holds a critical rule, the core floor or
// an inspection that didn't finish, or the text around it doesn't show that every
// value in it ended there. The result is only a candidate. The caller
// must also refuse with MaskCovers and scan the complete message again.
func (s *Scanner) MaskReceivedURLValues(ctx context.Context, text string) (string, []string) {
	spans := textURLTokens(text)
	spans = append(spans, relativeURLTokens(text)...)
	slices.SortFunc(spans, func(a, b textByteSpan) int { return a.start - b.start })
	var out strings.Builder
	var rules []string
	pos, masked := 0, 0
	checks := new(int)
	for i, span := range spans {
		if span.start < pos {
			continue
		}
		address := text[span.start:span.end]
		found, ok := s.receivedURLRules(ctx, checks, address)
		if !ok {
			return "", nil
		}
		if len(found) == 0 {
			continue
		}
		if masked++; masked > maxMaskedURLs {
			return "", nil
		}
		next := text[span.end:]
		if i+1 < len(spans) && spans[i+1].start >= span.end {
			next = text[span.end:spans[i+1].start]
		}
		replacement, ok := s.maskReceivedURL(ctx, checks, address, found)
		if !ok {
			return "", nil
		}
		if !addressEnds(next) || next != "" && next[0] == ';' && openEntityRe.MatchString(address) || text[span.start] == '/' && !addressStarts(text[:span.start]) {
			return "", nil
		}
		rules = append(rules, found...)
		out.WriteString(text[pos:span.start])
		out.WriteString(replacement)
		pos = span.end
	}
	if masked == 0 {
		return "", nil
	}
	out.WriteString(text[pos:])
	return out.String(), rules
}

func relativeURLTokens(text string) []textByteSpan {
	var spans []textByteSpan
	end := 0
	for _, loc := range relativeURLRe.FindAllStringSubmatchIndex(text, -1) {
		// Parentheses can contain another apparent start. It belongs to the
		// same token; rescanning every suffix would make tokenization quadratic.
		if loc[2] < end {
			continue
		}
		end = carddlp.URLTokenEnd(text, loc[2])
		if end > loc[2]+1 {
			spans = append(spans, textByteSpan{loc[2], end})
		}
	}
	return spans
}

// hardStops can't be part of a value in a web address, and no scan view joins
// text across them.
const (
	hardStops = "\"'()[]{}<>,;|"
	textSpace = " \t\r\n"
)

// addressEnds reports whether next, the text after an address, shows that no
// value in the address goes on in it. Scans join text across line breaks, so
// masking would otherwise deliver the rest of a wrapped card or key. That takes a
// hard stop, the arrow and status of a request list, or a new list item or paragraph that
// opens with one ordinary word and then, on the same line, a stop or a colon and
// a space, where what the label holds reads as page text. Anything else refuses.
// Without a stop between them, at most that one word and the first short word or
// number behind the label could go on from a value.
func addressEnds(next string) bool {
	// The address tokenizer leaves off punctuation at the end.
	if trimmed := strings.TrimLeft(next, ".:"); trimmed == "" || strings.IndexByte(textSpace, trimmed[0]) >= 0 {
		next = trimmed
	}
	rest := strings.TrimLeft(next, textSpace)
	if rest == "" || strings.HasPrefix(rest, "=> [") || strings.IndexByte(hardStops, rest[0]) >= 0 {
		return true
	}
	breaks := strings.Count(next[:len(next)-len(rest)], "\n")
	item, bullet := strings.CutPrefix(rest, "- ")
	if breaks == 0 || breaks == 1 && !bullet {
		return false
	}
	end := strings.IndexFunc(item, func(r rune) bool { return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') })
	if end < 0 {
		// The text or the next address follows the bullet or the word.
		return ordinaryWord(item)
	}
	if end == 0 || !ordinaryWord(item[:end]) {
		return false
	}
	after := strings.TrimLeft(item[end:], " \t")
	if label, ok := strings.CutPrefix(after, ":"); ok {
		if label != "" && strings.IndexByte(textSpace, label[0]) < 0 {
			return false
		}
		label = strings.TrimLeft(label, textSpace+"-")
		if i := strings.IndexAny(label, textSpace+hardStops); i >= 0 {
			label = label[:i]
		}
		return pageText(label)
	}
	return after == "" || strings.IndexByte(hardStops, after[0]) >= 0
}

// addressStarts reports whether the text before a root-relative link can't run
// into it. An absolute address starts with its scheme.
func addressStarts(before string) bool {
	before = strings.TrimRight(before, textSpace)
	return before == "" || strings.IndexByte(hardStops+":", before[len(before)-1]) >= 0
}

// pageText reports whether the first run of characters behind a label is too
// short and plain to be the rest of a key or token: at most 16 bytes, without
// letters and digits mixed in a run of eight or more. Recognized links already
// have their own spans, so addressEnds sees only the text before the next link.
func pageText(run string) bool {
	mixed := strings.ContainsAny(run, "0123456789") && strings.ContainsFunc(run, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' })
	return len(run) <= maxOrdinaryWord && (!mixed || len(run) < 8)
}

// ordinaryWord reports a short word of ASCII letters, capitalized at most once.
func ordinaryWord(word string) bool {
	for i := range len(word) {
		if c := word[i]; (c < 'a' || c > 'z') && (i > 0 || c < 'A' || c > 'Z') {
			return false
		}
	}
	return len(word) <= maxOrdinaryWord
}

// receivedURLRules names the rules that would refuse address, as received or when
// sent back, and reports whether they may be masked at all. Only card rules are
// stricter on sent text, where they join digits across an address. A value only
// that check refuses would stop the next inspected request repeating the address.
func (s *Scanner) receivedURLRules(ctx context.Context, checks *int, address string) (rules []string, maskable bool) {
	if *checks++; *checks > maxURLChecks {
		return nil, false
	}
	received := s.scanTextForDLP(ctx, address, textDLPOptions{})
	if received.Err() != nil || HasInspectionLimit(received.Findings()) {
		return nil, false
	}
	maskableMatch := func(m TextDLPMatch) bool {
		// Check every configured definition with this name. Match deduplication
		// can combine a shipped rule with a customized same-name rule, and the
		// whole-message coverage check only retains their shared display name.
		if s.HasModifiedDLPPattern(m.PatternName) {
			return false
		}
		return m.Severity != config.SeverityCritical && !IsCoreCriticalMatch(m) && !m.IsInspectionLimit()
	}
	for _, match := range received.Findings() {
		if match.PatternName == PartialEncodedContentPattern {
			return nil, false
		}
		if match.IsInformational() {
			continue
		}
		if !maskableMatch(match) {
			return nil, false
		}
		rules = append(rules, match.PatternName)
	}
	sent := s.scanTextForDLP(ctx, address, textDLPOptions{scanSecretLeak: true, patterns: textDLPCardPatterns})
	if sent.Err() != nil {
		return nil, false
	}
	for _, match := range sent.Findings() {
		if match.IsInspectionLimit() {
			return nil, false
		}
		if !match.IsInformational() && maskableMatch(match) {
			rules = append(rules, match.PatternName)
		}
	}
	return rules, true
}

// HasModifiedDLPPattern reports whether a configured definition sharing name
// differs from the shipped rule. Rewriters must check every definition because
// findings may be deduplicated. Synthetic findings have no configured definition.
func (s *Scanner) HasModifiedDLPPattern(name string) bool {
	return slices.ContainsFunc(s.dlpPatterns, func(p *compiledPattern) bool {
		return p.name == name && !p.urlMaskable
	})
}

// allIn reports whether every rule in rules is also in others.
func allIn(rules, others []string) bool {
	return !slices.ContainsFunc(rules, func(rule string) bool { return !slices.Contains(others, rule) })
}

// maskReceivedURL replaces the parts of address that trip found: single path
// segments and parameter values, and the hostname labels before the registered
// domain. When a value reaches across parts, everything after the host goes. One
// that reaches into the registered domain or out of the host can't be masked.
func (s *Scanner) maskReceivedURL(ctx context.Context, checks *int, address string, found []string) (string, bool) {
	origin, rest := "", address
	if i := strings.Index(address, textURLTokenSeparator); i >= 0 {
		end := i + len(textURLTokenSeparator)
		if j := strings.IndexAny(address[end:], "/?#"); j >= 0 {
			origin, rest = address[:end+j], address[end+j:]
		} else {
			origin, rest = address, ""
		}
	}
	covered, ok := s.receivedURLRules(ctx, checks, origin)
	if !ok {
		return "", false
	}
	if len(covered) > 0 {
		masked, labels, ok := maskHostLabels(origin)
		if !ok {
			return "", false
		}
		alone, ok := s.receivedURLRules(ctx, checks, "https://"+labels+".h.invalid")
		if !ok || !allIn(covered, alone) {
			return "", false
		}
		// Another occurrence in the masked labels cannot vouch for one that
		// reaches into the registered domain, userinfo or port left visible.
		start := strings.Index(origin, textURLTokenSeparator) + len(textURLTokenSeparator)
		if s.matchLeavesPart(ctx, origin, []textByteSpan{{start, start + len(labels)}}, covered, false) {
			return "", false
		}
		origin = masked
	}
	parts, inParts, spans, ok := s.maskURLParts(ctx, checks, rest)
	if !ok {
		return "", false
	}
	if !allIn(found, slices.Concat(covered, inParts)) || s.matchLeavesPart(ctx, rest, spans, found, true) {
		after, ok := s.receivedURLRules(ctx, checks, "https://h.invalid"+rest)
		if !ok || !allIn(found, slices.Concat(covered, after)) {
			return "", false
		}
		parts = "/" + maskedURLValue
	}
	for _, masked := range []string{origin + parts, origin + "/" + maskedURLValue} {
		if left, ok := s.receivedURLRules(ctx, checks, masked); !ok || len(left) == 0 {
			return masked, ok
		}
	}
	return "", false
}

// matchLeavesPart reports whether a match of one of rules starts or ends outside
// the masked part it touches, so that masking the part would leave the rest of it.
// A part no match touches as written was only found by decoding, where its value
// ends isn't known, and counts too. Raw positions use shapes only; decoded
// comparisons retain the rule's checksum validation.
// requireLocated is false for host labels, which can be masked solely for the
// hostname entropy detector rather than a regex match.
func (s *Scanner) matchLeavesPart(ctx context.Context, rest string, masked []textByteSpan, rules []string, requireLocated bool) bool {
	located := make([]bool, len(masked))
	for _, p := range s.dlpPatterns {
		if p.re == nil || !slices.Contains(rules, p.name) {
			continue
		}
		for _, loc := range p.re.FindAllStringIndex(rest, -1) {
			for i, part := range masked {
				if loc[0] >= part.end || loc[1] <= part.start {
					continue
				}
				// The credential rule's match includes the separator before the name.
				if loc[0] < part.start-1 || loc[1] > part.end {
					return true
				}
				located[i] = true
			}
		}
	}
	if requireLocated && slices.Contains(located, false) {
		return true
	}
	// With one part covering every suffix byte except its leading delimiters,
	// there is no other part in which a decoded occurrence could leave a tail.
	if len(masked) == 1 && masked[0].end == len(rest) && strings.Trim(rest[:masked[0].start], "/?#&;") == "" {
		return false
	}
	// A shorter raw match can locate a part while decoding exposes a longer
	// occurrence extending beyond it. Rule-name credit cannot prove those
	// occurrences are contained. Reuse the bounded decoder and expand the mask
	// when it reveals different matching text, without guessing raw coordinates.
	cleaned := normalize.ForDLP(rest)
	views, complete := decodeEncodingsForScan(cleaned, true, 0, decodeBudgetMode{ctx: ctx, inbound: true, reportWorkLimits: true, skipCompression: true}, nil)
	if !complete || ctx.Err() != nil {
		return true
	}
	views = append(views, decodedResult{text: cleaned})
	for _, p := range s.dlpPatterns {
		if p.re == nil || !slices.Contains(rules, p.name) {
			continue
		}
		matches := func(text string) []string {
			return slices.DeleteFunc(p.re.FindAllString(text, -1), func(value string) bool {
				return p.validate != nil && !p.validate(value)
			})
		}
		raw := matches(rest)
		for _, view := range views {
			if decoded := matches(normalize.ForDLP(view.text)); len(decoded) > 0 && !slices.Equal(raw, decoded) {
				return true
			}
		}
	}
	return false
}

// maskURLParts judges each path segment and each parameter with its real name,
// so rules that read the name see what the page shows. It returns the rules it
// masked and where the masked parts were. A parameter runs to the next & or ;, as it does for the credential
// rule, so a slash, question mark or hash in it belongs to its value.
func (s *Scanner) maskURLParts(ctx context.Context, checks *int, rest string) (string, []string, []textByteSpan, bool) {
	var out strings.Builder
	var rules []string
	var spans []textByteSpan
	size := len(rest)
	for rest != "" {
		out.WriteByte(rest[0])
		inQuery := rest[0] != '/'
		rest = rest[1:]
		stops, probe := "/?#&;", "https://h.invalid/"
		if inQuery {
			stops, probe = "&;", "https://h.invalid/?"
		}
		end := strings.IndexAny(rest, stops)
		if end < 0 {
			end = len(rest)
		}
		part := rest[:end]
		rest = rest[end:]
		if part == "" {
			continue
		}
		found, ok := s.receivedURLRules(ctx, checks, probe+part)
		if !ok {
			return "", nil, nil, false
		}
		if len(found) == 0 {
			out.WriteString(part)
			continue
		}
		rules = append(rules, found...)
		end = size - len(rest)
		spans = append(spans, textByteSpan{end - len(part), end})
		if name, value, named := strings.Cut(part, "="); inQuery && named && value != "" {
			// A name must always be short and plain. A second occurrence in the
			// value can trip the same rule without the name while the name still
			// holds the beginning of the first occurrence.
			byValue, ok := s.receivedURLRules(ctx, checks, probe+"x="+value)
			if !ok {
				return "", nil, nil, false
			}
			var byName []string
			if plainNameRe.MatchString(name) {
				if byName, ok = s.receivedURLRules(ctx, checks, probe+name+"="+madeUpURLValue); !ok {
					return "", nil, nil, false
				}
			}
			if plainNameRe.MatchString(name) && allIn(found, slices.Concat(byValue, byName)) {
				out.WriteString(name + "=")
			}
		}
		out.WriteString(maskedURLValue)
	}
	return out.String(), rules, spans, true
}

// maskableViews are the text views a look-alike in a web address shows up in: as
// written, and through link decoding. A value only found by decoding or joining
// hex or base64 could go on past the address, so it always refuses.
var maskableViews = []string{"", encodingURL, "subdomain", "whitespace", "html_entity", "quoted_printable"}

// MaskCovers reports whether every enforcing match belongs to a masked rule.
// Whole-message critical and core findings always refuse, including when a
// separate maskable rule happens to have the same name. So does any rule
// Pipelock doesn't ship, since what its values look like isn't known.
func MaskCovers(matches []TextDLPMatch, masked []string) bool {
	return !slices.ContainsFunc(matches, func(m TextDLPMatch) bool {
		if m.PatternName == PartialEncodedContentPattern {
			return true
		}
		return !m.IsInformational() && (m.Severity == config.SeverityCritical || IsCoreCriticalMatch(m) || m.IsInspectionLimit() ||
			m.Bundle != "" || !config.IsShippedDLPPatternName(m.PatternName) || !slices.Contains(maskableViews, m.Encoded) || !slices.Contains(masked, m.PatternName))
	})
}

// maskHostLabels masks the labels before the registered domain and returns them.
func maskHostLabels(origin string) (masked, labels string, ok bool) {
	start := strings.Index(origin, textURLTokenSeparator) + len(textURLTokenSeparator)
	if at := strings.LastIndexByte(origin, '@'); at >= start {
		return "", "", false
	}
	host, port := origin[start:], ""
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host, port = host[:i], host[i:]
	}
	prefix, ok := hostnameEncodedPrefix(host)
	if !ok {
		return "", "", false
	}
	domain := host[len(prefix):]
	if slices.ContainsFunc(strings.Split(domain, "."), func(label string) bool { return len(label) > maxDomainLabel }) {
		return "", "", false
	}
	return origin[:start] + maskedURLLabel + domain + port, prefix, true
}
