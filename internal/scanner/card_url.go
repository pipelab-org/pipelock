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
	if decodes != nil && (decodes.cardSource || decodes.readableOnly) {
		if decodes.urlCardDecodes == nil {
			urlDecodes := textDecodingMemo(decodes.shared, decodes.reassemblyInbound, decodes.assembledAllowance, decodes.reassemblyKindInsensitive)
			urlDecodes.arenaAllowed = decodes.arenaAllowed
			urlDecodes.scanCtx, urlDecodes.scanStop = ctx, decodes.scanStop
			// As for the ordinary card-only pass, decoder work uses inbound
			// accounting; final terminal policy keeps the parent direction.
			urlDecodes.inbound = true
			urlDecodes.reassemblyPlan = s.reassemblyPlan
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
		matches = append(matches, s.textURLCardTokenMatches(ctx, text, loc, decodes, &cleanTargets, dedupClean)...)
	}
	return matches
}

func (s *Scanner) textURLCardTokenMatches(ctx context.Context, text string, loc textByteSpan, decodes *decodingMemo, cleanTargets *map[string]struct{}, dedupClean bool) []TextDLPMatch {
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

	// Receipts keep every join. So does outbound text, where the sender can
	// choose how to split a card.
	var joins *inboundURLCardJoins
	if decodes != nil && decodes.reassemblyInbound && !decodes.receiptCards {
		joins = &inboundURLCardJoins{text: text, loc: loc, targets: targets}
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
			var example, joined textByteSpan
			// Only the built-in card rule shares the written-card grammar. An
			// operator's own Luhn rule keeps enforcing every URL view.
			if joins != nil && p.builtInCreditCard && p.keywords == nil {
				prior := p.skipSpan
				p.skipSpan = func(start, end int) bool {
					if prior != nil && prior(start, end) {
						return true
					}
					if !joins.unrelated(view[start:end]) {
						return false
					}
					if joined.end == 0 {
						joined = textByteSpan{start, end}
					}
					return true
				}
			}
			pattern := p.withPublicExamples(view, &example)
			start, end, found := pattern.matchSpanWithDecodes(view, target.text, decodes)
			if example.end > 0 {
				matches = append(matches, p.textDLPFinding(view, "url", example.start, example.end, true))
			}
			if joined.end > 0 {
				matches = append(matches, p.textDLPFinding(view, "url", joined.start, joined.end, true))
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

// inboundURLCardJoins separates a card a received URL contains from one that
// only exists after joining the URL's unrelated values. Received URLs carry
// many numeric identifiers, and about one join in ten passes the checksum.
// Joined candidates stay on record as informational findings, like a card
// assembled only from separate JSON numbers.
type inboundURLCardJoins struct {
	text    string
	loc     textByteSpan
	targets []dlpTarget

	ready   bool
	payment bool                // payment context: every join keeps enforcing
	written map[string]struct{} // digits some component presents as one number
}

// unrelated reports whether candidate exists only as a join.
func (j *inboundURLCardJoins) unrelated(candidate string) bool {
	if !j.ready {
		j.ready = true
		j.resolve()
	}
	if j.payment {
		return false
	}
	_, written := j.written[cardDigits(candidate)]
	return !written
}

func (j *inboundURLCardJoins) resolve() {
	token := j.text[j.loc.start:j.loc.end]
	decoded := normalize.ForCardText(IterativeDecode(token))
	if carddlp.Corroborated(j.text, carddlp.Candidate{Start: j.loc.start, End: j.loc.end}) ||
		carddlp.Corroborated(decoded, carddlp.Candidate{End: len(decoded)}) {
		j.payment = true
		return
	}
	j.written = make(map[string]struct{})
	// The matcher drops control characters that card text keeps as boundaries.
	// Reading both forms keeps a disagreement on the enforcing side.
	record := func(view string) {
		for _, form := range [...]string{normalize.ForCardText(view), normalize.ForDLP(view)} {
			carddlp.VisitWrittenURL(form, func(c carddlp.Candidate) bool {
				j.written[c.Digits] = struct{}{}
				return false
			})
		}
	}
	for _, target := range j.targets {
		if !joinedURLView(target.viewLabel) {
			record(target.text)
		}
	}
	_, rest, _ := strings.Cut(token, "?")
	rawQuery, _, _ := strings.Cut(rest, "#")
	var values strings.Builder
	for _, pair := range rawQuerySecurityPairs(rawQuery) {
		value := IterativeDecode(pair.value)
		if carddlp.CorroboratedKey(IterativeDecode(pair.key)) && strings.ContainsAny(normalize.ForCardText(value), "0123456789") {
			j.payment = true
			return
		}
		// The parameter boundary survives as punctuation, so a standard card
		// grouping spread across parameters is still one written card.
		values.WriteByte('&')
		values.WriteString(value)
	}
	record(values.String())
	// The path/query concatenation used for matching deletes the seam. Keep a
	// separator between the path and the values so a standard grouping that
	// crosses that seam stays written, while two identifier halves do not.
	if parsed, err := url.Parse(token); err == nil && parsed.Path != "" && parsed.Path != "/" && values.Len() > 0 {
		record(IterativeDecode(parsed.Path) + values.String())
	}
}

// joinedURLView reports views built by removing the boundaries between values.
// A decoded spelling of the path/query concatenation is not one of those views:
// the decoder wrote a number, and dropping it would let a split card through.
func joinedURLView(label string) bool {
	if strings.Contains(label, "noise_stripped") || strings.Contains(label, "subdomain_card") {
		return true
	}
	if strings.Contains(label, "path_query_concat_") {
		return false
	}
	return strings.Contains(label, "query_concat")
}

func cardDigits(candidate string) string {
	return strings.Map(func(r rune) rune {
		if r < '0' || r > '9' {
			return -1
		}
		return r
	}, candidate)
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
