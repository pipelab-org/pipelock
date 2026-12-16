// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// appendHostnameCardTargets isolates numeric label runs from nonnumeric sibling
// labels. PSL suffix removal and IP exclusion use the existing hostname helper.
func appendHostnameCardTargets(targets []dlpTarget, hostname string) []dlpTarget {
	prefix, ok := hostnameEncodedPrefix(hostname)
	if !ok {
		return targets
	}
	labels := strings.Split(prefix, ".")
	for start := range labels {
		var digits strings.Builder
		for _, label := range labels[start:] {
			value := strings.ReplaceAll(label, "-", "")
			if value == "" || strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
				break
			}
			digits.WriteString(value)
			if digits.Len() > 19 {
				break
			}
			if digits.Len() >= 14 {
				targets = append(targets, dlpTarget{digits.String(), dlpViewLabel("subdomain_card"), ""})
			}
		}
	}
	return targets
}

func (s *Scanner) textURLCardMatches(ctx context.Context, text string, decodes *decodingMemo) []TextDLPMatch {
	if len(s.dlpCardPatternIndices) == 0 || !strings.Contains(text, textURLTokenSeparator) {
		return nil
	}
	if decodes != nil {
		// URL reconstruction spends scan-local terminal allowance. Its result
		// must not enter the pure decoded-match cache, including an empty result.
		decodes.urlCardWork++
	}
	// URL reconstruction adds card views, not another all-pattern scan. Keep
	// terminal admission on that exact partition while sharing pure decodes.
	if decodes != nil && decodes.cardSource {
		if decodes.urlCardDecodes == nil {
			urlDecodes := textDecodingMemo(decodes.shared, decodes.reassemblyInbound, decodes.assembledAllowance, decodes.reassemblyKindInsensitive)
			urlDecodes.arenaAllowed = decodes.arenaAllowed
			urlDecodes.scanCtx, urlDecodes.scanStop = ctx, decodes.scanStop
			// As for the ordinary card-only pass, decoder work uses inbound
			// accounting; final terminal policy keeps the parent direction.
			urlDecodes.inbound = true
			urlDecodes.reassemblyPlan = decodes.reassemblyPlan
			urlDecodes.reassemblyPatternLimit = textDLPCardPatterns
			urlDecodes.reassemblyPatterns = textDLPCardPatterns
			urlDecodes.reassemblyPatternSelected = true
			urlDecodes.cardText = true
			urlDecodes.receiptCards = decodes.receiptCards
			urlDecodes.receiptDecodes = decodes.receiptDecodes
			urlDecodes.minimumDecodedBytes = carddlp.MinDigits
			decodes.urlCardDecodes = urlDecodes
		}
		return s.textURLCardMatches(ctx, text, decodes.urlCardDecodes)
	}

	var matches []TextDLPMatch
	for _, loc := range textURLTokens(text) {
		if ctx.Err() != nil {
			break
		}
		token := text[loc.start:loc.end]
		var targets []dlpTarget
		if parsed, err := url.Parse(token); err == nil {
			targets = urlDLPTargets(parsed, decodes)
		} else {
			// Malformed escapes (e.g. %ZZ in path) make url.Parse fail; retain
			// raw URL and query-concatenation views so malformed syntax cannot
			// disable embedded-URL card enforcement.
			targets = append(targets, dlpTarget{token, dlpViewLabel("url"), ""})
			if _, rest, ok := strings.Cut(token, "?"); ok {
				rawQuery, _, _ := strings.Cut(rest, "#")
				targets = appendQueryConcatTargets(targets, "", rawQuery, decodes)
			}
		}

		for _, target := range targets {
			if !mayHaveMinASCIIDigitsAfterForDLP(target.text, carddlp.MinDigits) {
				continue
			}
			view := normalize.ForDLP(target.text)
			// This partition contains only Luhn validators, all of which need
			// MinDigits ASCII digits. Decoded and reconstructed targets above
			// remain independent; a short raw target cannot hide a longer one.
			if !hasMinimumASCIIDigits(view, carddlp.MinDigits) {
				continue
			}
			for _, id := range s.dlpCardPatternIndices {
				p := *s.dlpPatterns[id]
				p.cardURL = true
				p.cardReceipt = decodes != nil && decodes.receiptCards
				var example textByteSpan
				pattern := p.withPublicExamples(view, &example)
				start, end, found := pattern.matchSpanWithDecodes(view, target.text, decodes)
				if example.end > 0 {
					matches = append(matches, p.textDLPFinding(view, "url", example.start, example.end, true))
				}
				if found {
					matches = append(matches, p.textDLPFinding(view, "url", start, end, false))
				}
			}
		}
	}
	return matches
}

// mayHaveMinASCIIDigitsAfterForDLP reports whether normalize.ForDLP(text) could
// contain at least minimum ASCII digits. ASCII bytes never turn non-digits into
// digits under ForDLP, and malformed UTF-8 bytes or U+FFFD normalize to U+FFFD.
// Any other valid non-ASCII rune (such as fullwidth/Arabic digits) admits conservatively.
func mayHaveMinASCIIDigitsAfterForDLP(text string, minimum int) bool {
	if minimum <= 0 {
		return true
	}
	digits := 0
	for i := 0; i < len(text); {
		b := text[i]
		if b >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(text[i:])
			if r != utf8.RuneError {
				return true
			}
			i += size
			continue
		}
		if b >= '0' && b <= '9' {
			digits++
			if digits >= minimum {
				return true
			}
		}
		i++
	}
	return false
}

// textURLTokens is the sole embedded-URL tokenizer, shared by card, hostname,
// and userinfo scanning. Sentence punctuation is removed only when unbalanced.
func textURLTokens(text string) []textByteSpan {
	var tokens []textByteSpan
	for _, loc := range carddlp.URLSpans(text) {
		tokens = append(tokens, textByteSpan{loc.Start, loc.End})
	}
	return tokens
}
