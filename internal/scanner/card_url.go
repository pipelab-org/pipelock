// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"net/url"
	"strings"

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
	locs := textURLTokens(text)
	if len(locs) == 0 {
		return nil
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
			// URL targets are longer than one segment, so only whole URLs use
			// the screen; inertTextLen stays zero and decode never consults it.
			urlDecodes.inert = decodes.inert
			decodes.urlCardDecodes = urlDecodes
		}
		return s.textURLCardMatchesForTokens(ctx, text, locs, decodes.urlCardDecodes)
	}

	return s.textURLCardMatchesForTokens(ctx, text, locs, decodes)
}

func (s *Scanner) textURLCardMatchesForTokens(ctx context.Context, text string, locs []textByteSpan, decodes *decodingMemo) []TextDLPMatch {
	var matches []TextDLPMatch
	var cleanTargets map[string]struct{}
	dedupClean := !s.hasDLPKeywords()
	for _, loc := range locs {
		if ctx.Err() != nil {
			break
		}
		if decodes != nil && decodes.cardText && decodes.inert.cardCleanURL(ctx, text[loc.start:loc.end], decodes) {
			continue
		}
		matches = append(matches, s.textURLCardTokenMatches(ctx, text[loc.start:loc.end], decodes, &cleanTargets, dedupClean)...)
	}
	return matches
}

func (s *Scanner) textURLCardTokenMatches(ctx context.Context, token string, decodes *decodingMemo, cleanTargets *map[string]struct{}, dedupClean bool) []TextDLPMatch {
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

	var matches []TextDLPMatch
	for _, target := range targets {
		if dedupClean && cleanTargets != nil && *cleanTargets != nil {
			if _, seen := (*cleanTargets)[target.text]; seen {
				continue
			}
		}
		if !mayHaveCardDigitsAfterForDLP(target.text) {
			continue
		}
		view := normalize.ForDLP(target.text)
		// This partition contains only Luhn validators, all of which need
		// MinDigits ASCII digits. Decoded and reconstructed targets above
		// remain independent; a short raw target cannot hide a longer one.
		if !hasMinimumASCIIDigits(view, carddlp.MinDigits) {
			continue
		}
		before := len(matches)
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
		if dedupClean && cleanTargets != nil && len(matches) == before && ctx.Err() == nil {
			if *cleanTargets == nil {
				*cleanTargets = make(map[string]struct{}, len(targets))
			}
			(*cleanTargets)[target.text] = struct{}{}
		}
	}
	return matches
}

// mayHaveCardDigitsAfterForDLP reports whether normalize.ForDLP(text) could
// contain at least carddlp.MinDigits ASCII digits.
func mayHaveCardDigitsAfterForDLP(text string) bool {
	return normalize.ForDLPMayHaveMinASCIIDigits(text, carddlp.MinDigits)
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
