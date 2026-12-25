// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"

	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// corroboratedCardMatches only adds enforcing evidence. It preserves labels
// omitted from typed card joins without admitting unlabelled number joins.
func (s *Scanner) corroboratedCardMatches(text string) []TextDLPMatch {
	// On unescaped ASCII the raw digit count bounds every candidate.
	// ForCardText only removes controls, IntegralView never evaluates
	// exponents, and each keyed run joins disjoint values. This pass
	// consumes no decode or assembly allowance.
	if !strings.Contains(text, "\\") && asciiText(text) && !hasMinimumASCIIDigits(text, carddlp.MinDigits) {
		return nil
	}
	return s.scanAllCorroboratedCards(text)
}

func (s *Scanner) scanAllCorroboratedCards(text string) []TextDLPMatch {
	matches := s.scanCorroboratedCardView(text, "")
	if json.Valid([]byte(text)) {
		atoms := extract.AllStringsFromJSONResult(json.RawMessage(text)).Atoms
		for _, atom := range atoms {
			if atom.Key || atom.ContextKey == "" {
				continue
			}
			source := atom.Card
			if atom.Number {
				source = atom.Text
			}
			matches = append(matches, s.scanCorroboratedCardView(source, atom.ContextKey)...)
		}
		extract.VisitKeyedCardRuns(atoms, func(key string, run jsonnumber.CardRun) bool {
			if carddlp.CorroboratedKey(key) {
				matches = append(matches, s.scanCorroboratedCardView(run.Digits, key)...)
			}
			return false
		})
	}
	return matches
}

func (s *Scanner) scanCorroboratedCardView(text, key string) []TextDLPMatch {
	if asciiText(text) && !hasMinimumASCIIDigits(text, carddlp.MinDigits) {
		return nil
	}
	keyCorroborated := key != "" && carddlp.CorroboratedKey(key)
	if !keyCorroborated && !carddlp.MayBeCorroborated(text) {
		return nil
	}
	text = normalize.ForCardText(text)
	var matches []TextDLPMatch
	for _, idx := range s.dlpCardPatternIndices {
		p := s.dlpPatterns[idx]
		if !p.cardPrefixRetry {
			continue
		}
		carddlp.VisitWithKey(text, key, func(c carddlp.Candidate) bool {
			if c.PublicExample || (!keyCorroborated && !carddlp.Corroborated(text, c)) || !p.accepts(text, c.Start, c.End) {
				return false
			}
			m := p.textDLPFinding(text, "", c.Start, c.End, false)
			m.CardConfidence = "high"
			m.keywordGated = true
			matches = append(matches, m)
			return true
		})
	}
	return matches
}

// cardLiteralProof records unchanged intervals once per normalized view.
// Queries follow candidate order and advance one cursor, so total mapping work
// is linear. Removed runes split intervals even when they emit no view bytes.
type cardLiteralProof struct {
	spans             []textByteSpan
	length            int
	cursor, lastStart int
	valid, unchanged  bool
}

func newCardLiteralProof(source, view string) *cardLiteralProof {
	proof := &cardLiteralProof{length: len(view), lastStart: -1}
	if source == view {
		proof.valid = true
		proof.unchanged = true
		return proof
	}
	if normalize.ForCardText(source) != view {
		return proof
	}
	var projected strings.Builder
	start, open := 0, false
	for at := 0; at < len(source); {
		_, size := utf8.DecodeRuneInString(source[at:])
		raw := source[at : at+size]
		folded := raw
		if size != 1 || source[at] < 0x20 || source[at] == 0x7f {
			folded = normalize.ForCardText(raw)
		}
		if raw == folded {
			if !open {
				start = projected.Len()
				open = true
			}
		} else if open {
			proof.spans = append(proof.spans, textByteSpan{start, projected.Len()})
			open = false
		}
		projected.WriteString(folded)
		at += size
	}
	if open {
		proof.spans = append(proof.spans, textByteSpan{start, projected.Len()})
	}
	proof.valid = projected.String() == view
	return proof
}

func (p *cardLiteralProof) literal(c carddlp.Candidate) bool {
	if !p.valid || c.Start < 0 || c.End <= c.Start || c.End > p.length {
		return false
	}
	if p.unchanged {
		return true
	}
	if c.Start < p.lastStart {
		return false
	}
	p.lastStart = c.Start
	for p.cursor < len(p.spans) && p.spans[p.cursor].end <= c.Start {
		p.cursor++
	}
	return p.cursor < len(p.spans) && p.spans[p.cursor].start <= c.Start && c.End <= p.spans[p.cursor].end
}

// ApplyReceiptCardPolicy adds the strict plaintext floor without weakening
// any supplied detector finding. Decoded views use ScanTextForReceiptDLP.
func ApplyReceiptCardPolicy(text string, result TextDLPResult) TextDLPResult {
	for _, match := range result.Matches {
		if match.genericCard && !match.IsInformational() {
			return result
		}
	}
	if match, found := strictReceiptCardMatch(text, ""); found {
		result.Matches = append(result.Matches[:len(result.Matches):len(result.Matches)], match)
		result.Clean = false
	}
	return result
}

func mayContainStrictReceiptCardASCII(text string) bool {
	run := 0
	totalDigits := 0
	hasBackslash := false
	for i := 0; i < len(text); {
		b := text[i]
		if b >= utf8.RuneSelf {
			// Malformed UTF-8 bytes and literal U+FFFD normalize to U+FFFD under
			// ForCardText, which never contributes digits or JSON escape syntax
			// and breaks strict digit runs. Any other valid non-ASCII rune admits
			// conservatively (fullwidth/Arabic digits, invisibles, Unicode dashes).
			r, size := utf8.DecodeRuneInString(text[i:])
			if r != utf8.RuneError {
				return true
			}
			run = 0
			i += size
			continue
		}
		if b >= '0' && b <= '9' {
			run++
			totalDigits++
			if run >= carddlp.MinDigits {
				return true
			}
			i++
			continue
		}
		if b == '\\' {
			hasBackslash = true
			run = 0
			i++
			continue
		}
		// ForCardText strips C0 controls (except \t\n\r, which are strict
		// controlSeparators) and 0x7f; separator bytes bridge strict runs.
		if run > 0 && (b < ' ' || b == 0x7f || b == ' ' || b == '-' || b == '.' || b == '/' || b == '_' || b == ',') {
			i++
			continue
		}
		run = 0
		i++
	}
	if !hasBackslash || !receiptCardJSONCandidateAfterControls(text) {
		return false
	}
	// Non-\u JSON escapes (\n, \r, \t, \b, \f, \/) can bridge existing digits
	// but cannot create digits; only \uXXXX escapes can introduce digits.
	return totalDigits >= carddlp.MinDigits || strings.Contains(text, `\u`)
}

// receiptCardJSONCandidateAfterControls mirrors receiptCardJSONCandidate on the
// ASCII result of normalize.ForCardText, which strips C0 controls (except
// \t\n\r) and 0x7f before strictReceiptCardMatchNormalized trims and parses JSON.
func receiptCardJSONCandidateAfterControls(text string) bool {
	start := 0
	for start < len(text) && (text[start] <= ' ' || text[start] == 0x7f) {
		start++
	}
	end := len(text)
	for end > start && (text[end-1] <= ' ' || text[end-1] == 0x7f) {
		end--
	}
	if end-start < 2 {
		return false
	}
	first, last := text[start], text[end-1]
	return (first == '{' && last == '}') || (first == '[' && last == ']') || (first == '"' && last == '"')
}

func strictReceiptCardMatch(text, encoding string) (TextDLPMatch, bool) {
	if !mayContainStrictReceiptCardASCII(text) {
		return TextDLPMatch{}, false
	}
	return strictReceiptCardMatchNormalized(normalize.ForCardText(text), encoding)
}

func strictReceiptCardMatchNormalized(text, encoding string) (TextDLPMatch, bool) {
	// ForCardText is not idempotent, and VisitStrict reports offsets into the
	// view it normalizes again. Scan and slice that same twice-normalized view.
	view := normalize.ForCardText(text)
	var candidate carddlp.Candidate
	found := carddlp.VisitStrictNormalized(view, func(c carddlp.Candidate) bool { candidate = c; return true })
	fromJSON := false
	if !found && receiptCardJSONCandidate(text) && json.Valid([]byte(text)) {
		for _, atom := range extract.AllStringsFromJSONOrderedResult(json.RawMessage(text)).Atoms {
			atomView := normalize.ForCardText(normalize.ForCardText(atom.Text))
			if carddlp.VisitStrictNormalized(atomView, func(c carddlp.Candidate) bool { candidate = c; return true }) {
				view = atomView
				found = true
				fromJSON = true
				break
			}
		}
	}
	if !found {
		return TextDLPMatch{}, false
	}
	viewLabel := dlpViewLabel(encoding)
	if fromJSON {
		viewLabel = spanViewLabel("json_value", viewLabel)
	}
	const pattern = "Credit Card Number"
	return TextDLPMatch{
		genericCard: true, cardPrefixRetry: true, PatternName: pattern, Severity: config.SeverityHigh, CardConfidence: "high", Encoded: encoding,
		valueIdentity: sha256.Sum256([]byte(view[candidate.Start:candidate.End])), hasValueIdentity: true,
		span: newMatchSpan(candidate.Start, candidate.End, viewLabel, pattern, "", ""),
	}, true
}

// Only containers, strings and numbers can contribute numeric text to the
// JSON view. A boolean or null cannot produce a card candidate.
func receiptCardJSONCandidate(text string) bool {
	text = strings.TrimLeft(text, " \t\r\n")
	if text == "" {
		return false
	}
	switch text[0] {
	case '{', '[', '"':
		return true
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		// A numeric JSON root cannot contain prose or wrapper syntax.
		// The JSON parser still validates its grammar.
		for _, b := range []byte(text[1:]) {
			if !isASCIIDigit(b) && !strings.ContainsRune("eE+-. \t\r\n", rune(b)) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
