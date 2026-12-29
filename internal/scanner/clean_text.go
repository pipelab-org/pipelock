// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// A text scan runs every detector over the text, over each view its escapes
// produce, and over every decode of the whole text, of its segments and of the
// targets of its URLs. For ordinary short text all of that ends in the same
// verdict: clean, with nothing to report. cleanText proves that verdict
// directly.
//
// Contract: when cleanText returns true, scanning the same text as its
// own card view under policy returns a clean, complete result without findings,
// informational matches or warnings. When it returns
// false nothing is known and the caller runs the scan. It covers printable
// ASCII and field whitespace. cleanView checks raw seeds and segments and
// queues the joined spelling when ForDLP strips a control byte.
// The views that escapes produce may hold any other bytes.
//
// Each step below overapproximates one detector pass. The automata are the
// fragment prover's and accept a superset of what their patterns match; the
// decode screens are the inert screens. TestCleanTextMatchesScan holds the
// whole to the real scan.

const (
	// The root can contain separators. Only its packed outputs must fit
	// the recursive screen, and the work-accounting boundary still applies.
	cleanTextMaxBytes = inertSegmentTextLimit - 1
	// cleanTextMaxViews bounds the escape-decoded views of one text.
	cleanTextMaxViews = 12
	// These tags are outside the others in the verdict store.
	inertHostCacheTag       = 0xf7
	inertCardSourceCacheTag = 0xf8
)

// cleanTextPolicy is what the card checks of an embedded URL depend on.
type cleanTextPolicy struct{ receipt, inbound bool }

// cleanField checks both projections with all detectors, a superset of
// the separate non-card and card passes. The ordinary scan additionally
// checks the original for corroboration and reconstructs typed runs. Leave
// any such run to that scan, including its classification and accounting.
func (v *inertVerdicts) cleanField(ctx context.Context, text, cards string, policy cleanTextPolicy) bool {
	if v == nil || len(cards) > cleanTextMaxBytes || hidesAWSKey(ctx, text) {
		return false
	}
	// Two dense projections would require two first-level decode walks.
	// Recovery likewise needs a separate walk for partial codec prefixes.
	// Keep both cases on the packed screen or decline before matching.
	if (v.c.hasSecrets || text != cards) && (!fitsCleanRoot(text, inertTokenMaxSymbols) || text != cards && !fitsCleanRoot(cards, inertTokenMaxSymbols)) {
		return false
	}
	if text != cards && (!v.cleanText(ctx, cards, policy) || len(v.c.s.corroboratedCardMatches(text)) != 0) {
		return false
	}
	return v.cleanText(ctx, text, policy)
}

// Even the widest codec uses six bits per symbol. Stop at the first
// symbol that would exceed the existing token screen, before matching.
func fitsCleanRoot(text string, limit int) bool {
	if len(text) <= limit {
		return true
	}
	symbols := 0
	for i := range len(text) {
		if inertByteClass[text[i]]&inertSymbol != 0 {
			symbols++
			if symbols > limit {
				return false
			}
		}
	}
	return true
}

func (v *inertVerdicts) cleanText(ctx context.Context, text string, policy cleanTextPolicy) bool {
	if v == nil || len(text) == 0 || len(text) > cleanTextMaxBytes || httpUploadCompressionFrom(ctx) != nil {
		return false
	}
	// For dense text allow one ordinary decode step before returning to
	// the packed screen. Bound that step to two tokens worth of symbols;
	// larger fields rarely fit the next screen and would pay twice.
	if !fitsCleanRoot(text, 2*inertTokenMaxSymbols) {
		return false
	}
	c := v.c
	if c.plan.minNormalizedMatchLen <= 0 || c.hasSecrets && (c.knownMin <= 0 || c.plan.secretPlan == nil) {
		return false
	}
	if len(jsonnumber.BoundaryCardRuns(text)) != 0 || !c.cleanNumberRuns(text) {
		return false
	}
	var stored [cleanTextMaxViews]string
	views := append(stored[:0], text)
	add := func(view string) bool {
		if slices.Contains(views, view) {
			return true
		}
		if len(views) == cleanTextMaxViews || len(view) > cleanTextMaxBytes {
			return false
		}
		views = append(views, view)
		return true
	}
	for i := range len(text) {
		if b := text[i]; b > 0x7e || b < 0x20 && b != '\r' && b != '\n' && b != '\t' && b != '\x1f' {
			return false
		}
	}
	for i := 0; i < len(views); i++ {
		if ctx.Err() != nil || !v.cleanView(ctx, views[i], policy, add) {
			return false
		}
	}
	return ctx.Err() == nil
}

// cleanNumberRuns covers the card checks that join numbers across JSON syntax.
// Elsewhere cleanCardRuns already bounds every digit run.
func (c *inertSegments) cleanNumberRuns(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || trimmed[0] != '{' && trimmed[0] != '[' {
		return true
	}
	// Too few digits preclude a number run, but even a digit-free
	// document can cross the extractor depth bound, and a few digits are
	// enough for an exponent past the number budget.
	if !hasMinimumASCIIDigits(text, carddlp.MinDigits) && !hasLongExponent(text) &&
		strings.Count(text, "[")+strings.Count(text, "{") <= extract.MaxExtractDepth {
		return true
	}
	runs, limit := jsonnumber.CardRunsWithLimit(text, extract.MaxExtractDepth)
	return limit == jsonnumber.CardRunWithinBudget && len(runs) == 0 && len(c.s.corroboratedCardMatches(text)) == 0
}

// hasLongExponent reports whether some number may have an exponent past the
// budget of jsonnumber, 10000: one of five digits or more.
func hasLongExponent(text string) bool {
	for i := 1; i < len(text); i++ {
		if text[i]|0x20 != 'e' || text[i-1] < '0' || text[i-1] > '9' {
			continue
		}
		digits := text[i+1:]
		if digits != "" && (digits[0] == '+' || digits[0] == '-') {
			digits = digits[1:]
		}
		if len(digits) >= 5 && !strings.ContainsFunc(digits[:5], func(r rune) bool { return r < '0' || r > '9' }) {
			return true
		}
	}
	return false
}

// cleanView proves one view and hands every view its escapes
// produce to add.
func (v *inertVerdicts) cleanView(ctx context.Context, view string, policy cleanTextPolicy, add func(string) bool) bool {
	c, plan := v.c, v.c.plan
	var has [128]bool
	// Patterns, cards and URLs are matched on normalized text, decodes start
	// from the view as it is. Escapes can spell bytes the two differ in, so
	// such a view brings in its normalized form and is only decoded itself.
	matched, folded := true, false
	for i, r := range view {
		switch {
		case r < utf8.RuneSelf:
			has[r] = true
			matched = matched && r >= 0x20 && r != 0x7f
		case r != utf8.RuneError:
			matched, folded = false, true // may normalize to ASCII
		default:
			matched = matched && strings.HasPrefix(view[i:], "\uFFFD")
		}
	}
	// Raw base64 recovery skips line breaks, unlike leadingRunsInert.
	if c.hasSecrets && (has['\r'] || has['\n']) {
		return false
	}
	if !matched {
		normalized := normalize.ForDLP(view)
		if normalize.ContainsTags(view) || normalized == view || !add(normalized) {
			return false
		}
	}
	// Matching: the text itself, without the dots that can split a value over
	// hostname labels, and without its spaces.
	if matched && (!c.cleanPatterns(view) || !c.cleanCardRuns(view) ||
		has['.'] && !c.cleanPatterns(removeHostnameDots(view))) {
		return false
	}
	compact, spaced := view, has[' '] || !matched
	if spaced {
		if compact = compactTextDLPWhitespace(view); matched && !c.cleanPatterns(compact) {
			return false
		}
	}
	if c.hasSecrets && !plan.secretPlan.cleanText(view) || !plan.canaries.clean(view) || c.s.seedEnabled && c.s.textRunsHaveSeed(view) {
		return false
	}
	// Escapes: every textual decoder the scan applies, using the decoder.
	if has['\\'] {
		return false // JSON escapes
	}
	if has['&'] {
		if decoded, converged := decodeHTMLEntitiesChecked(view); !converged || decoded != view && !add(decoded) {
			return false
		}
	}
	if has['%'] || has['+'] {
		sources := []string{view}
		if has['%'] {
			sources = append(sources, invalidPercentEscapeViews(view)...)
		}
		for _, source := range sources {
			for _, decoded := range []string{IterativeDecode(source), iterativePercentDecode(source)} {
				if decoded != view && !add(decoded) {
					return false
				}
			}
		}
	}
	if hasTextEncoding(view) || hasUniformByteGlueRun(view) {
		for _, decoded := range textEncodingViews(view) {
			if !add(decoded.text) {
				return false
			}
		}
	}
	// Binary decodes: of the whole view, then of each piece between encoding
	// delimiters.
	if !v.cleanWhole(ctx, view, matched || folded) || !cleanSplitHex(view) || !v.cleanPieces(ctx, view, len(view)) ||
		spaced && !v.cleanPieces(ctx, compact, -1) {
		return false
	}
	return !matched || !has[':'] || !strings.Contains(view, textURLTokenSeparator) || v.cleanURLs(ctx, view, policy)
}

// cleanWhole proves every binary decode of a whole view.
//
// The stripped decodes and terminal lanes read codec symbols only. symbols is
// false for a view whose normalized form, proved separately, has the same ones.
// Only what depends on the other bytes is then checked: a wrapper's first bytes,
// the runs a raw decoder reads and the digits behind a radix prefix.
func (v *inertVerdicts) cleanWhole(ctx context.Context, view string, symbols bool) bool {
	c := v.c
	screen, _ := c.screens.Get().(*inertViewScan)
	screen.uncharged = true
	screen.concrete = func(decoded string) bool {
		_, _, _, clean := c.s.verifySingleDecodedViewClean(ctx, c.plan, decoded, "", c.hasSecrets, c.knownMin, c.s.seedEnabled)
		return clean
	}
	defer func() {
		screen.concrete, screen.uncharged = nil, false
		c.screens.Put(screen)
	}()
	if !symbols {
		return screen.provesRuns(view)
	}
	return screen.provesWhole(view) && (c.s.reassemblyPlan.terminalQuiet(view, textDLPAllPatterns) ||
		!c.s.reassemblyPlan.admitsAssembledView(view) || c.cleanTerminal(ctx, view))
}

// cleanTerminal runs the terminal reassembly of one view.
func (c *inertSegments) cleanTerminal(ctx context.Context, view string) bool {
	memo := textDecodingMemo(nil, false, &assembledAllowance{}, c.s.reassemblyPlan.kindInsensitive)
	defer memo.releaseTextDecodingMemo()
	memo.scanCtx, memo.scanStop = ctx, true
	memo.receiptCards = true
	memo.reassemblyPlan = c.s.reassemblyPlan
	memo.reassemblyPatterns = textDLPAllPatterns
	memo.reassemblyPatternSelected = true
	memo.reassemblyObserve(view)
	result := finishAssembled(TextDLPResult{Clean: true}, memo)
	return result.Clean && !result.Incomplete && len(result.Matches) == 0 && len(result.InformationalMatches) == 0 &&
		!memo.inspectionIncomplete() && !memo.reassemblyIncomplete && ctx.Err() == nil
}

// provesRuns is the part of provesWhole that a view does not share with its
// normalized form.
func (v *inertViewScan) provesRuns(view string) bool {
	v.reset()
	raw := []byte(view)
	if v.hasSecrets && !fitsCleanRoot(view, inertTokenMaxSymbols) || decodedViewIsWrapper(raw) || !v.carriesNoWrapper(view) {
		return false
	}
	return v.leadingRunsInert(view, inertTriggers{plusSlash: true, dashUnder: true}) && v.provesPrefixedHex(view)
}

// provesPrefixedHex proves the hex decode of a view that holds radix prefixes. Its
// normalized form can keep other digits: "0x4\nf" reads as 04f, and without the
// line break as 4f.
func (v *inertViewScan) provesPrefixedHex(view string) bool {
	return !strings.ContainsAny(view, "xX") || v.inertMarkedHex(view, 0)
}

// provesWhole is provesCarrier for a view whose textual escapes the caller
// decodes and proves on its own.
func (v *inertViewScan) provesWhole(view string) bool {
	v.reset()
	// Keep the card-only URL source proof on its original storage bound.
	if v.cardsOnly && len(view) > inertViewMaxBytes {
		return false
	}
	if !fitsCleanRoot(view, inertTokenMaxSymbols) {
		// Use the scanner's exact first step for all binary alphabets.
		// cleanView owns textual transforms, and cleanWhole checks the
		// terminal root. All children share the same counters. No prefix
		// recovery, compressed carriers or receipt-only screens here.
		if v.hasSecrets || v.concrete == nil || !fitsCleanRoot(view, 2*inertTokenMaxSymbols) || decodedViewIsWrapper([]byte(view)) || !v.carriesNoWrapper(view) {
			return false
		}
		var buf [16]decodedResult
		for _, d := range decodeEncodingsByClass(buf[:0], view, 0, decoderClasses(view)) {
			if !v.inert([]byte(d.text), 1) {
				return false
			}
		}
		return true
	}
	// Keep the root symbols separate from all recursive scratch levels.
	var root [inertTokenMaxSymbols]byte
	symbols := root[:0]
	raw := []byte(view)
	var triggers inertTriggers
	for i, b := range raw {
		class := inertByteClass[b]
		if class&inertSymbol != 0 {
			symbols = append(symbols, b)
		}
		triggers.hexLetter = triggers.hexLetter || class&inertHexLetter != 0
		if class&inertTrigger != 0 {
			_ = triggers.note(raw, i) // escapes are the caller's
		}
	}
	if decodedViewIsWrapper(raw) || !v.carriesNoWrapper(view) {
		return false
	}
	return v.leadingRunsInert(view, triggers) && v.inertSymbols(raw, symbols, triggers, 0)
}

// cleanPieces proves the decodes of every segment of view, except one of length
// whole, which cleanWhole has proved. A text without its whitespace has none: it
// can be one segment and hold encoded runs that no text with whitespace has.
func (v *inertVerdicts) cleanPieces(ctx context.Context, view string, whole int) bool {
	clean := true
	walkTextDLPSegments(view, func(piece string, _ int) bool {
		if len(piece) == whole || len(piece) < dlpMinSegmentLen && len(piece) < v.c.s.minEnvSecretLen {
			return true
		}
		// Compaction can form a single token larger than a decoded
		// view. Check its own spelling too, including all textual escapes.
		if len(piece) > inertViewMaxBytes {
			clean = onlyReplaced(piece) && !strings.ContainsAny(piece, "+%&\\") &&
				!hasTextEncoding(piece) && !hasUniformByteGlueRun(piece) && v.cleanWhole(ctx, piece, true)
		} else {
			clean = v.inert(ctx, piece)
		}
		return clean
	})
	return clean
}

// cleanURLs proves the hostname, userinfo and card checks of every embedded URL.
func (v *inertVerdicts) cleanURLs(ctx context.Context, view string, policy cleanTextPolicy) bool {
	for _, loc := range textURLTokens(view) {
		if !v.cleanURL(ctx, view[loc.start:loc.end], policy) {
			return false
		}
	}
	return true
}

func (v *inertVerdicts) cleanURL(ctx context.Context, token string, policy cleanTextPolicy) bool {
	parsed, err := url.Parse(token)
	if err != nil || parsed.User != nil {
		return false
	}
	if host := parsed.Hostname(); host != "" && !v.remembered(ctx, inertHostCacheTag, host, func() bool {
		return v.c.s.checkSubdomainEntropy(host).Allowed
	}) {
		return false
	}
	return len(v.c.s.dlpCardPatternIndices) == 0 || v.cardFreeURL(ctx, token, parsed) ||
		v.cleanURLCards(ctx, token, policy.receipt, policy.inbound)
}

// cardFreeURL proves that no target urlDLPTargets builds from one URL has
// enough digits for a card. A card's digits have no letter between them.
//
// Except for the joined query values, every target the URL spells is part of
// the URL or of its unescaped form with some punctuation removed, which brings
// no two letters' digits together. The other targets are decodes of the sources
// listed here. URLs that carry a DNS message keep the concrete check.
func (v *inertVerdicts) cardFreeURL(ctx context.Context, token string, parsed *url.URL) bool {
	for _, spelled := range []string{token, parsed.String()} {
		if !cardFreeDigits(spelled) || strings.ContainsAny(spelled, "%+") &&
			(!cardFreeDigits(normalize.QueryUnescapePartial(spelled)) || !cardFreeDigits(IterativeDecode(spelled)) || !cardFreeDigits(iterativePercentDecode(spelled))) {
			return false
		}
	}
	host := parsed.Hostname()
	if !v.cardFreeSource(ctx, host) || !v.cardFreeSource(ctx, parsed.Fragment) || !v.cardFreeSource(ctx, parsed.EscapedFragment()) {
		return false
	}
	if prefix, ok := hostnameEncodedPrefix(host); ok && !v.cardFreeSource(ctx, removeHostnameDots(prefix)) {
		return false
	}
	for _, segment := range urlPathDecodeSegments(parsed.Path, parsed.EscapedPath()) {
		if len(segment) >= 10 && !v.cardFreeSource(ctx, segment) {
			return false
		}
	}
	for _, pair := range rawQuerySecurityPairs(parsed.RawQuery) {
		if pair.hasValue && IterativeDecode(pair.key) == dnsQueryParam {
			return false
		}
		// cardFreeSource follows the escapes of each itself.
		if !v.cardFreeSource(ctx, pair.key) || !v.cardFreeSource(ctx, pair.value) {
			return false
		}
	}
	if parsed.RawQuery == "" {
		return true
	}
	joined := orderedQueryConcat(parsed.RawQuery)
	if !cardFreeDigits(joined) || !v.cardFreeSource(ctx, joined) {
		return false
	}
	paths := []string{parsed.Path}
	if decoded := IterativeDecode(parsed.Path); decoded != parsed.Path {
		paths = append(paths, decoded)
	}
	for _, path := range paths {
		if seam := stripURLNoise(path) + joined; !cardFreeDigits(seam) || !v.cardFreeSource(ctx, seam) {
			return false
		}
	}
	return true
}

// cardFreeSource proves that no decode of source, or of a segment of it, has
// enough digits for a card, and that terminal reassembly admits none of them.
func (v *inertVerdicts) cardFreeSource(ctx context.Context, source string) bool {
	if !cardDecodeMayFit(source, carddlp.MinDigits) {
		return true
	}
	for i := range len(source) {
		if source[i] == '\\' {
			return false
		}
	}
	if !onlyReplaced(source) {
		return false
	}
	return v.remembered(ctx, inertCardSourceCacheTag, source, func() bool {
		if strings.IndexByte(source, '&') >= 0 && !htmlUnchanged(source) {
			return false
		}
		// The views escapes produce are sources too.
		follow := func(view string) bool {
			return view == source || cardFreeDigits(view) && v.cardFreeSource(ctx, view)
		}
		if strings.ContainsAny(source, "%+") {
			for _, view := range invalidPercentEscapeViews(source) {
				if view != source {
					return false // a malformed escape delimits further sources
				}
			}
			if !follow(normalize.QueryUnescapePartial(source)) || !follow(IterativeDecode(source)) || !follow(iterativePercentDecode(source)) {
				return false
			}
		}
		if hasTextEncoding(source) || hasUniformByteGlueRun(source) {
			for _, view := range textEncodingViews(source) {
				if !follow(view.text) {
					return false
				}
			}
		}
		clean := v.c.cardFreeDecodes(source)
		if clean {
			walkTextDLPSegments(source, func(segment string, _ int) bool {
				clean = segment == source || v.cardFreeSource(ctx, segment)
				return clean
			})
		}
		return clean
	})
}

func (c *inertSegments) cardFreeDecodes(text string) bool {
	screen, _ := c.cards.Get().(*inertViewScan)
	defer c.cards.Put(screen)
	return screen.provesWhole(text) && (c.s.reassemblyPlan.terminalQuiet(text, textDLPCardPatterns) || !screen.admits(text))
}

// cardFreeDigits reports that no run of text without an ASCII letter has enough
// digits for a card.
func cardFreeDigits(text string) bool {
	digits := 0
	for i := range len(text) {
		switch b := text[i]; {
		case b >= '0' && b <= '9':
			if digits++; digits >= carddlp.MinDigits {
				return false
			}
		case isASCIIAlphaByte(b):
			digits = 0
		}
	}
	return onlyReplaced(text) // another rune may normalize to a digit
}

// onlyReplaced reports that text holds no rune outside ASCII except U+FFFD and
// malformed bytes, which normalize to it.
func onlyReplaced(text string) bool {
	for i := range len(text) {
		if text[i] < utf8.RuneSelf {
			continue
		}
		for _, r := range text[i:] {
			if r >= utf8.RuneSelf && r != utf8.RuneError {
				return false
			}
		}
		return true
	}
	return true
}

func (c *inertSegments) cleanPatterns(view string) bool {
	lazy, _ := c.lazy.Get().(*lazyDFAs)
	if lazy == nil {
		lazy = &lazyDFAs{}
	}
	defer c.lazy.Put(lazy)
	return c.plan.cleanPatterns(view, lazy)
}

// matchesNothing is cleanPatterns for a view that holds a literal of some pattern.
// The pattern screen tries each one where it stands, which is mostly enough.
func (p *receiptFragmentPlan) matchesNothing(view string, lazy *lazyDFAs) bool {
	if p.screen != nil {
		state := p.screen.start()
		hits := p.screen.read(view, &state)
		if p.screen.clean(view, hits, p.screen.accepted(&state), false, func(*compiledPattern, int, int) bool { return true }, func(*compiledPattern) bool { return false }) &&
			p.cleanWIF(view) && (!p.checkIBAN || cleanIBAN(view)) {
			return true
		}
	}
	return p.cleanPatterns(view, lazy)
}

// cleanPatterns reports that no pattern outside the card class matches view.
func (p *receiptFragmentPlan) cleanPatterns(view string, lazy *lazyDFAs) bool {
	var stored [16]*receiptPatternProof
	proofs := stored[:0]
	if p.hasPrefixAC {
		state := uint32(0)
		for i := range len(view) {
			value := receiptLowerASCIIValues[view[i]]
			if value < 0 { // no literal holds U+FFFD
				state = 0
				continue
			}
			state = p.prefixAC.step(state, value)
			if state&literalAutomatonOutBit == 0 {
				continue
			}
			for _, id := range p.prefixAC.out[state&literalAutomatonStateMask] {
				patterns := p.prefixProofs[id].patterns
				if len(patterns) == 0 {
					return false
				}
				for _, proof := range patterns {
					if !slices.Contains(proofs, proof) {
						proofs = append(proofs, proof)
					}
				}
			}
		}
	}
	for _, proof := range proofs {
		dfas := proof.automata()
		if len(dfas) == 0 {
			return false
		}
		for i := range dfas {
			if !dfas[i].rejects(view, lazy) {
				return false
			}
		}
	}
	for i := range p.alwaysDFAs {
		// cleanCardRuns proves the card class.
		if dfa := &p.alwaysDFAs[i]; !dfa.card && !dfa.rejects(view, lazy) {
			return false
		}
	}
	return p.cleanWIF(view) && (!p.checkIBAN || cleanIBAN(view))
}

// rejects reports that the automaton's pattern cannot match anywhere in view,
// which is normalized. Characters outside ASCII are all read as U+FFFD.
func (d *receiptAlwaysDFA) rejects(view string, lazy *lazyDFAs) bool {
	if len(d.states) == 0 {
		return lazy.rejects(d.prog, view)
	}
	state := receiptDFAStart
	for i := range len(view) {
		column := int(view[i])
		if column >= utf8.RuneSelf {
			if !utf8.RuneStart(view[i]) {
				continue // read with the first byte of its character
			}
			column = receiptDFAReplace
		}
		if state = d.states[state][column]; state == receiptDFAMaybe {
			return false
		}
	}
	return d.states[state][receiptDFAEnd] != receiptDFAMaybe
}

// cleanWIF checks each Base58 run long enough for a Bitcoin private key with
// the pattern and its checksum.
func (p *receiptFragmentPlan) cleanWIF(view string) bool {
	if len(p.wifPatterns) == 0 {
		return true
	}
	start := 0
	for i := range len(view) + 1 { // the last step ends the open run
		if i < len(view) && receiptBase58Byte[view[i]] {
			continue
		}
		if i-start >= bitcoinWIFMinLen {
			for _, pattern := range p.wifPatterns {
				if _, _, found := pattern.matchSpan(view[start:i]); found {
					return false
				}
			}
		}
		start = i + 1
	}
	return true
}

// cleanIBAN reports that no word token has a country code, that country's length and
// the check digits of an account number.
func cleanIBAN(view string) bool {
	word := func(b byte) bool { return isASCIIAlphanumeric(b) || b == '_' }
	start := 0
	for i := range len(view) + 1 { // the last step ends the open run
		if i < len(view) && word(view[i]) {
			continue
		}
		if token := view[start:i]; len(token) >= 15 && len(token) <= 34 && isASCIIAlphaByte(token[0]) && isASCIIAlphaByte(token[1]) {
			country := [2]byte{asciiUpperByte(token[0]), asciiUpperByte(token[1])}
			if length, known := ibanCountryLengths[string(country[:])]; known && length == len(token) && validateMod97(token) {
				return false
			}
		}
		start = i + 1
	}
	return true
}

// cleanCardRuns reports that no card number can be read from view. Digits
// separated by anything but letters may belong together, so each such run long
// enough for a card is checked with every card rule.
func (c *inertSegments) cleanCardRuns(view string) bool {
	return cleanCardSpans(view, c.s.interiorCardSpanClean)
}

// cleanTrafficCards is cleanCardRuns without the rules that only receipts have,
// which find a card number inside any longer row of digits. Every generic card rule
// of an eligible plan enumerates candidates with carddlp and none matches its
// expression (compileReceiptFragmentPlan). Payment words around a candidate only
// admit more separators, so ask for those whatever the text says.
func (c *inertSegments) cleanTrafficCards(view string) bool {
	found := func(carddlp.Candidate) bool { return true }
	return cleanCardSpans(view, func(span string) bool {
		return !carddlp.Visit(span, false, found) && !carddlp.VisitWithKey(span, "card", found)
	})
}

func cleanCardSpans(view string, clean func(span string) bool) bool {
	digits, start := 0, 0
	for i := range len(view) + 1 { // the last step ends the open run
		switch {
		case i == len(view) || isASCIIAlphaByte(view[i]):
			if digits >= carddlp.MinDigits && !clean(view[start:i]) {
				return false
			}
			digits, start = 0, i+1
		case view[i] >= '0' && view[i] <= '9':
			digits++
		}
	}
	return true
}

// cleanSplitHex reports that no two neighbouring segments join into a hex run
// decodeSplitHexRuns would decode.
func cleanSplitHex(view string) bool {
	joined, fields := 0, 0
	start := 0
	for i := range len(view) + 1 { // the last step ends the open run
		if i < len(view) && !encodingDelimiters[view[i]] && view[i] != '#' {
			continue
		}
		if field := view[start:i]; field != "" {
			if isHexText(field) {
				fields++
				joined += len(field)
				if fields > 1 && joined >= 10 {
					return false
				}
			} else {
				fields, joined = 0, 0
			}
		}
		start = i + 1
	}
	return true
}

// knownValueState is where the automata for known values stand between two parts
// of a text.
type knownValueState [5]uint32

// cleanText reports that view holds no known secret, whole, partial or encoded.
func (sp *receiptSecretPhase0Plan) cleanText(view string) bool {
	return sp.resume(&knownValueState{}, view)
}

// resume continues over text and reports that no known secret ends in it.
func (sp *receiptSecretPhase0Plan) resume(state *knownValueState, text string) bool {
	return (!sp.hasDirect || !automatonHits(&sp.directAC, &receiptLowerASCIIValues, text, nil, &state[0])) &&
		(!sp.hasStd64 || !automatonHits(&sp.std64AC, &receiptExactASCIIValues, text, &encodedTokenBytes[encodedTokenBase64Std], &state[1])) &&
		(!sp.hasURL64 || !automatonHits(&sp.url64AC, &receiptExactASCIIValues, text, &encodedTokenBytes[encodedTokenBase64URL], &state[2])) &&
		(!sp.hasStd32 || !automatonHits(&sp.std32AC, &receiptExactASCIIValues, text, &encodedTokenBytes[encodedTokenBase32], &state[3])) &&
		(!sp.hasHex || !automatonHits(&sp.hexNoZeroAC, &receiptLowerASCIIValues, text, &receiptHexNoZeroBytes, &state[4]))
}

// receiptHexNoZeroBytes keeps the digits proveProjectedACGraphClean compares.
var receiptHexNoZeroBytes = func() (keep [256]bool) {
	for i := range keep {
		b := byte(i & 0xff)
		keep[i] = isHexDigitByte(b) && b != '0'
	}
	return keep
}()

// automatonHits reports whether ac, continuing from state, reaches an output on
// text, reading only the bytes in keep when it is set.
func automatonHits(ac *literalAutomaton[int], values *[256]int16, text string, keep *[256]bool, state *uint32) bool {
	at := *state
	for i := range len(text) {
		b := text[i]
		if keep != nil && !keep[b] {
			continue
		}
		value := values[b]
		if value < 0 {
			continue
		}
		if at = ac.step(at, value); at&literalAutomatonOutBit != 0 {
			return true
		}
	}
	*state = at
	return false
}
