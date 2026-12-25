// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// ResponseScanResult describes the outcome of scanning response content.
type ResponseScanResult struct {
	// Clean describes the delivery verdict, not whether wording was assessed.
	// Warn-only and disabled checks can both be Clean; consult Assessment.
	Clean      bool
	Matches    []ResponseMatch
	Assessment InjectionAssessment `json:"assessment"`
	// WarnedMatches retains wording findings withheld from enforcement by the
	// global operator policy. Like ObservedCoreMatches, these are evidence,
	// not enforcing matches and never injection-driven taint.
	WarnedMatches []ResponseMatch `json:"warned_matches,omitempty"`
	// InspectionIncomplete records a decoding bound reached without a content
	// finding. Inbound delivery warns; outbound delivery refuses.
	InspectionIncomplete bool
	// blankUnassessed marks text with no wording in it, scanned while no
	// wording rule was on. Delivering nothing earns no clean-request recovery.
	blankUnassessed bool
	// ScanError records why scanning could not complete. It is deliberately
	// separate from Matches: an incomplete scan must fail closed, but it is not
	// evidence that response content matched a prompt-injection pattern.
	ScanError         string
	SuppressedMatches []ResponseMatch `json:"-"`
	// ObservedCoreMatches carries core-floor findings that an operator's
	// declared exception downgraded from block to observe. They are findings,
	// not misses: the scan ran and matched, and every one of these is emitted
	// as evidence under its own reason so it is distinguishable from an
	// ordinary suppression. A non-empty slice here with Clean true means the
	// operator accepted this exact risk on this exact host in writing.
	ObservedCoreMatches []ObservedCoreMatch `json:"-"`
	TransformedContent  string              // set for strip action

	// StegoDetected fires when the raw response carries combining-mark density
	// at or above normalize.ZalgoSuspiciousThreshold. The pattern-matching
	// pipeline already neutralizes combining marks via StripCombiningMarks, so
	// this is an exposure/provenance signal - Clean is NOT flipped on the
	// basis of this field alone. The taint/authority policy layer may key on
	// this signal in strict mode without changing the scanner's verdict
	// contract today. Maps to emit.EventTextStego.
	StegoDetected bool
	StegoDensity  int // raw combining-mark density on original content
}

// Failed reports whether the response could not be fully scanned. Failed
// results are fail-closed and must be reported as scan errors, never as
// injection detections.
func (r ResponseScanResult) Failed() bool {
	return r.ScanError != ""
}

// ResponseMatch describes a single pattern match in response content.
type ResponseMatch struct {
	PatternName   string `json:"pattern_name"`
	MatchText     string `json:"match_text"` // truncated to 100 chars
	Position      int    `json:"position"`
	Bundle        string `json:"bundle,omitempty"`
	BundleVersion string `json:"bundle_version,omitempty"`
	matchLength   int
	span          MatchSpan
	// crossesFragmentBoundary is set only when whole-content decoding joined
	// source text across a reconstructed opaque-response boundary. Decoded
	// match spans index decoded bytes, so they cannot prove this from offsets.
	crossesFragmentBoundary bool
	// Newline positions in the current source, retained when exact span mapping
	// fails. Nil means unexamined; an empty slice proves no boundary survived.
	fragmentBoundaries []int
	decodedSourceStart int
	decodedSourceEnd   int
	hasDecodedSource   bool
	// Literal bytes in a quoted-printable view are not evidence of decoding.
	decodedSourceTransformed bool
}

type responseMatchSet struct {
	matches []ResponseMatch
	content string
}

// Span returns retained coordinates for this match in the normalized scanner
// view named by MatchSpan.ViewLabel. It never includes matched bytes.
func (m ResponseMatch) Span() MatchSpan {
	return m.span
}

// ScanResponse checks fetched content for prompt injection patterns.
// If scanning is disabled, returns Clean=true immediately.
// Zero-width Unicode characters are stripped before scanning to prevent
// evasion via invisible character insertion.
// For "strip" action, replaces matches with [REDACTED: PatternName].
func (s *Scanner) ScanResponse(ctx context.Context, content string) ResponseScanResult {
	return s.ScanResponseWithSuppress(ctx, content, "", nil)
}

// ScanResponseBodyWithSuppress scans a raw HTTP response body. For verified PNG
// and JPEG bodies it scans textual metadata but excludes compressed pixel data.
// Other opaque binary bodies are not treated as prose: arbitrary compressed
// bytes can contain accidental pattern-shaped sequences that have no prompt
// semantics. Declared Content-Type is not consulted, so mislabeled textual
// content still takes the ordinary scan path.
func (s *Scanner) ScanResponseBodyWithSuppress(ctx context.Context, body []byte, suppressTarget string, suppress []config.SuppressEntry) (out ResponseScanResult) {
	defer func() { s.setInjectionAssessment(&out, false) }()
	return s.scanResponseBodyWithSuppress(ctx, body, suppressTarget, suppress, s.scanResponseBodyUncached)
}

func (s *Scanner) scanResponseBodyWithSuppress(ctx context.Context, body []byte, suppressTarget string, suppress []config.SuppressEntry, scan func(context.Context, []byte, string, []config.SuppressEntry) ResponseScanResult) ResponseScanResult {
	if ctx != nil && ctx.Err() != nil {
		return s.ScanResponseWithSuppress(ctx, "", suppressTarget, suppress)
	}
	if s.PromptInjectionMode() == config.ActionAllow {
		density, err := zalgoDensityContext(ctx, string(body))
		if err != nil {
			return s.ScanResponseWithSuppress(ctx, "", suppressTarget, suppress)
		}
		wide, ok, err := decodeLikelyWideResponseBody(ctx, body)
		if err != nil {
			return ResponseScanResult{Clean: false, ScanError: err.Error()}
		}
		blank := IsBlankInjectionView(string(body))
		if ok {
			blank = blank || IsBlankInjectionView(wide)
			wideDensity, err := zalgoDensityContext(ctx, wide)
			if err != nil {
				return s.ScanResponseWithSuppress(ctx, "", suppressTarget, suppress)
			}
			if wideDensity > density {
				density = wideDensity
			}
		}
		return ResponseScanResult{
			Clean:         true,
			StegoDensity:  density,
			StegoDetected: density >= normalize.ZalgoSuspiciousThreshold,

			blankUnassessed: blank,
		}
	}
	key, eligible := s.responseVerdicts.key(body, suppressTarget, suppress)
	if eligible {
		if result, ok := s.responseVerdicts.get(key); ok {
			if ctx != nil && ctx.Err() != nil {
				return s.ScanResponseWithSuppress(ctx, "", suppressTarget, suppress)
			}
			return result
		}
	}
	if eligible {
		flight, leader := s.responseVerdicts.beginFlight(key)
		if leader {
			defer s.responseVerdicts.endFlight(key, flight)
			// An earlier flight may have published between lookup and admission.
			if result, ok := s.responseVerdicts.get(key); ok {
				if ctx != nil && ctx.Err() != nil {
					return s.ScanResponseWithSuppress(ctx, "", suppressTarget, suppress)
				}
				return result
			}
		} else if flight != nil {
			waitCtx := ctx
			if waitCtx == nil {
				waitCtx = context.Background()
			}
			select {
			case <-waitCtx.Done():
				return s.ScanResponseWithSuppress(waitCtx, "", suppressTarget, suppress)
			case <-flight.done:
			}
			if waitCtx.Err() != nil {
				return s.ScanResponseWithSuppress(waitCtx, "", suppressTarget, suppress)
			}
			if result, ok := s.responseVerdicts.get(key); ok {
				return result
			}
			// Findings, transformations, failures and timed exceptions need this
			// request's own scan and evidence rather than the leader's result.
		}
	}
	result := scan(ctx, body, suppressTarget, suppress)
	if result.TransformedContent != "" {
		// A candidate rewritten from one body view must be clean in every view
		// the body scan uses, not only in the view that produced the rewrite.
		checked := scan(ctx, []byte(result.TransformedContent), suppressTarget, suppress)
		if !checked.Clean || checked.Failed() {
			result.TransformedContent = ""
		}
	}
	if eligible {
		s.responseVerdicts.put(key, len(body), result)
	}
	return result
}

// zalgoDensityContext mirrors normalize.ZalgoDensity while checking ctx.Err()
// every 4096 bytes so canceled requests stop scanning large buffered bodies.
func zalgoDensityContext(ctx context.Context, s string) (int, error) {
	maxRun := 0
	cur := 0
	lastCheck := 0
	for i, r := range s {
		if ctx != nil && i-lastCheck >= 4096 {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			lastCheck = i
		}
		if unicode.Is(unicode.Mn, r) {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
			continue
		}
		cur = 0
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
	return maxRun, nil
}

func (s *Scanner) scanResponseBodyUncached(ctx context.Context, body []byte, suppressTarget string, suppress []config.SuppressEntry) (out ResponseScanResult) {
	defer func() { s.setInjectionAssessment(&out, false) }()
	view, err := firstResponseBodyView(ctx, body)
	if err != nil {
		return ResponseScanResult{Clean: false, ScanError: err.Error()}
	}
	switch view.Kind {
	case bodyViewNone:
		return ResponseScanResult{Clean: true}
	case bodyViewOpaque:
		return s.scanOpaqueResponseText(ctx, body, suppressTarget, suppress)
	case bodyViewText:
		return s.scanTextualResponseBody(ctx, body, view, suppressTarget, suppress)
	case bodyViewWideUnicode:
		decoded := s.scanResponseBodyView(ctx, view, suppressTarget, suppress)
		if !decoded.Clean {
			return decoded
		}
		raw := s.scanOpaqueResponseText(ctx, body, suppressTarget, suppress)
		raw.InspectionIncomplete = raw.InspectionIncomplete || decoded.InspectionIncomplete
		mergeResponseBodyEvidence(&raw, &decoded)
		// The decoded wording was assessed even when the raw bytes contain
		// no separate wording view. Raw failures and findings take priority.
		s.retainDecodedAssessment(&raw, decoded.Assessment)
		return raw
	default:
		return s.scanResponseBodyView(ctx, view, suppressTarget, suppress)
	}
}

// retainDecodedAssessment carries completed decoded-view coverage without
// inferring it from the delivery verdict. Raw failures/findings retain priority.
func (s *Scanner) retainDecodedAssessment(raw *ResponseScanResult, decoded InjectionAssessment) {
	assessed := decoded.Status == AssessmentBenign || decoded.Status == AssessmentFinding || decoded.Status == AssessmentPartial
	if !assessed {
		// A raw view cannot stand in for an unassessed decoded view.
		raw.Assessment = InjectionAssessment{}
	}
	s.setInjectionAssessment(raw, assessed)
}

func (s *Scanner) scanTextualResponseBody(ctx context.Context, body []byte, raw bodyInjectionView, suppressTarget string, suppress []config.SuppressEntry) ResponseScanResult {
	rawResult := s.scanResponseBodyView(ctx, raw, suppressTarget, suppress)
	if !rawResult.Clean {
		return rawResult
	}
	separator := responseBodySeparatorView(body, raw.Text)
	if separator.Kind == bodyViewNone {
		return rawResult
	}

	result := s.scanResponseBodyView(ctx, separator, suppressTarget, suppress)
	mergeResponseBodyEvidence(&result, &rawResult)
	return result
}

func (s *Scanner) scanOpaqueResponseText(ctx context.Context, body []byte, suppressTarget string, suppress []config.SuppressEntry) ResponseScanResult {
	views, err := extractOpaqueResponseBodyViews(ctx, body)
	if err != nil {
		return ResponseScanResult{Clean: false, ScanError: err.Error()}
	}
	result := ResponseScanResult{Clean: true}
	for _, view := range views {
		if view.Kind == bodyViewNone {
			continue
		}
		checked := s.scanResponseBodyView(ctx, view, suppressTarget, suppress)
		if view.RequireFragmentBoundary {
			checked.InspectionIncomplete = checked.InspectionIncomplete || result.InspectionIncomplete
			mergeResponseBodyEvidence(&checked, &result)
		}
		result = checked
		if !result.Clean {
			break
		}
	}
	return result
}

func (s *Scanner) scanResponseBodyView(ctx context.Context, view bodyInjectionView, target string, suppress []config.SuppressEntry) ResponseScanResult {
	var result ResponseScanResult
	switch {
	case view.DecodeOnly:
		result = s.scanResponseMatchesWithOptions(ctx, view.Text, target, suppress, responseScanOptions{decodeOnly: true}, nil)
	case view.RequireFragmentBoundary:
		result = s.scanResponseWithSuppress(ctx, view.Text, target, suppress, true)
	default:
		result = s.ScanResponseWithSuppress(ctx, view.Text, target, suppress)
	}
	if view.RequireFragmentBoundary {
		result = requireFragmentBoundaryMatch(view.Text, result)
	}
	if !view.CanTransform && !result.Clean {
		// Extracted and normalized views cannot safely replace the original body.
		result.TransformedContent = ""
	}
	return result
}

func mergeResponseBodyEvidence(result, previous *ResponseScanResult) {
	result.WarnedMatches = append(previous.WarnedMatches, result.WarnedMatches...)
	result.SuppressedMatches = append(previous.SuppressedMatches, result.SuppressedMatches...)
	result.ObservedCoreMatches = append(previous.ObservedCoreMatches, result.ObservedCoreMatches...)
	if previous.StegoDensity > result.StegoDensity {
		result.StegoDensity = previous.StegoDensity
	}
	result.StegoDetected = previous.StegoDetected || result.StegoDetected
}

// requireFragmentBoundaryMatch limits the reconstructed view to findings that
// actually cross one of its synthetic newlines. Internal fragment whitespace is
// normalized to spaces before those newlines are inserted, so a surviving
// newline proves the match joined attacker-separated fragments. This preserves
// short structured and optional-whitespace matches when they cross a boundary
// without promoting an isolated DAN-like token from one fragment.
func requireFragmentBoundaryMatch(content string, result ResponseScanResult) ResponseScanResult {
	if result.Failed() {
		return result
	}
	views := map[string]string{
		ViewForMatching:     normalize.ForMatching(content),
		ViewInvisibleSpaced: normalize.ForMatchingSpaced(content),
	}
	views[ViewLeetspeak] = normalize.Leetspeak(views[ViewForMatching])
	views[ViewVowelFold] = normalize.FoldVowels(views[ViewForMatching])
	crossesBoundary := func(match ResponseMatch) bool {
		if match.crossesFragmentBoundary {
			return true
		}
		view, ok := views[match.span.ViewLabel]
		if !ok || match.span.ByteStart < 0 || match.span.ByteEnd > len(view) || match.span.ByteStart >= match.span.ByteEnd {
			return false
		}
		return strings.ContainsRune(view[match.span.ByteStart:match.span.ByteEnd], '\n')
	}
	kept := result.Matches[:0]
	for _, match := range result.Matches {
		if crossesBoundary(match) {
			kept = append(kept, match)
		}
	}
	result.Matches = kept
	suppressed := result.SuppressedMatches[:0]
	for _, match := range result.SuppressedMatches {
		if crossesBoundary(match) {
			suppressed = append(suppressed, match)
		}
	}
	result.SuppressedMatches = suppressed
	warned := result.WarnedMatches[:0]
	for _, match := range result.WarnedMatches {
		if crossesBoundary(match) {
			warned = append(warned, match)
		}
	}
	result.WarnedMatches = warned
	observed := result.ObservedCoreMatches[:0]
	for _, match := range result.ObservedCoreMatches {
		if crossesBoundary(match.Match) {
			observed = append(observed, match)
		}
	}
	result.ObservedCoreMatches = observed
	if len(kept) == 0 {
		result.Clean = true
		result.TransformedContent = ""
	}
	return result
}

// decodeLikelyUTF16ResponseBody recognizes BOM-marked UTF-16 and BOM-less
// ASCII-range UTF-16 whose NUL bytes consistently occupy one byte parity. The
// parity and density requirements keep arbitrary NUL-bearing binary data on the
// opaque-run path while preserving response scanning for common UTF-16 text.
func decodeLikelyUTF16ResponseBody(ctx context.Context, data []byte) (string, bool, error) {
	if len(data) < 2 {
		return "", false, nil
	}
	littleEndian := false
	offset := 0
	switch {
	case data[0] == 0xff && data[1] == 0xfe:
		littleEndian = true
		offset = 2
	case data[0] == 0xfe && data[1] == 0xff:
		offset = 2
	default:
		sample := data
		if len(sample) > 4096 {
			sample = sample[:4096]
		}
		if len(sample)%2 != 0 {
			sample = sample[:len(sample)-1]
		}
		if len(sample) < 4 {
			return "", false, nil
		}
		var evenNULs, oddNULs int
		for i, b := range sample {
			if i%responseBodyContextCheckBytes == 0 && ctx != nil {
				if err := ctx.Err(); err != nil {
					return "", false, err
				}
			}
			if b != 0 {
				continue
			}
			if i%2 == 0 {
				evenNULs++
			} else {
				oddNULs++
			}
		}
		totalNULs := evenNULs + oddNULs
		if totalNULs < 2 || (evenNULs != 0 && oddNULs != 0) || totalNULs*5 < len(sample)*2 {
			return "", false, nil
		}
		littleEndian = oddNULs > 0
	}

	encoded := data[offset:]
	if len(encoded) == 0 {
		return "", false, nil
	}
	if len(encoded)%2 != 0 {
		encoded = encoded[:len(encoded)-1]
	}
	readUnit := func(i int) uint16 {
		if littleEndian {
			return uint16(encoded[i]) | uint16(encoded[i+1])<<8
		}
		return uint16(encoded[i])<<8 | uint16(encoded[i+1])
	}
	var decoded strings.Builder
	decoded.Grow(len(encoded))
	for i := 0; i < len(encoded); i += 2 {
		if i%responseBodyContextCheckBytes == 0 && ctx != nil {
			if err := ctx.Err(); err != nil {
				return "", false, err
			}
		}
		unit := readUnit(i)
		if unit >= 0xd800 && unit <= 0xdbff && i+3 < len(encoded) {
			next := readUnit(i + 2)
			if next >= 0xdc00 && next <= 0xdfff {
				decoded.WriteRune(utf16.DecodeRune(rune(unit), rune(next)))
				i += 2
				continue
			}
		}
		if unit >= 0xd800 && unit <= 0xdfff {
			decoded.WriteRune(unicode.ReplacementChar)
			continue
		}
		decoded.WriteRune(rune(unit))
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
	}
	return decoded.String(), true, nil
}

// ScanResponseWithSuppress checks fetched content like ScanResponse, but applies
// destination-scoped suppressions inside each normalization pass. This prevents
// a suppressed first-pass hit from masking a later unsuppressed encoded or
// normalized hit on the same content.
func (s *Scanner) ScanResponseWithSuppress(ctx context.Context, content, suppressTarget string, suppress []config.SuppressEntry) (out ResponseScanResult) {
	return s.scanResponseWithSuppress(ctx, content, suppressTarget, suppress, false)
}

func (s *Scanner) scanResponseWithSuppress(ctx context.Context, content, suppressTarget string, suppress []config.SuppressEntry, forceEncodedDecode bool) (out ResponseScanResult) {
	return s.scanResponseWithSuppressMemo(ctx, content, suppressTarget, suppress, forceEncodedDecode, newResponseMatchMemo(len(content)))
}

func (s *Scanner) scanResponseWithSuppressMemo(ctx context.Context, content, suppressTarget string, suppress []config.SuppressEntry, forceEncodedDecode bool, memo *responseMatchMemo) (out ResponseScanResult) {
	outbound := ctx != nil && ctx.Value(outboundInjectionContextKey{}) == true
	screen := s.newResponseScreenWork()
	result := s.scanResponseMatchesWithOptions(ctx, content, suppressTarget, suppress, responseScanOptions{forceEncodedDecode: forceEncodedDecode, screen: screen}, memo)
	// The walk also enforces the outbound decoding limit, which stops text
	// encoded deeper than any check here can read, a secret included. It must
	// not depend on having a wording rule, so only enabled: false skips it.
	walk := s.PromptInjectionMode() != config.ActionAllow || outbound && s.OperatorLanguageMode() != config.ActionAllow
	if (outbound || result.Clean && len(result.WarnedMatches) == 0) && !result.Failed() && walk {
		var proof responseDeltaProof
		if result.Clean && memo != nil && len(result.SuppressedMatches)+len(result.ObservedCoreMatches) == 0 {
			proof = memo.deltaProof
		}
		result = s.walkAdditionalInjectionViews(ctx, content, suppressTarget, suppress, result, injectionWalkOptions{outboundWorkLimit: outboundInjectionDecodeWorkBytes, rootProof: proof, event: memo.decodeEvent(), screen: screen})
		s.setInjectionAssessment(&result, result.Assessment.Status != AssessmentNotAssessed)
	}
	if result.Clean || result.Failed() || s.responseAction != config.ActionStrip {
		return result
	}
	// Only coordinates that map losslessly to the original string may be
	// rewritten. Other views remain detectable and force a block.
	type rawMatch struct {
		start, end int
		name       string
	}
	var spans []rawMatch
	for _, match := range result.Matches {
		if match.span.ViewLabel != ViewForMatching && match.span.ViewLabel != ViewInvisibleSpaced {
			return result
		}
	}
	// Match coordinates refer to the text after verified image data URLs are
	// excised. They address the original only before the first excision; the
	// first image data URL prefix is a lower bound on where that starts.
	scanned := exciseVerifiedImageDataURLs(content)
	ranges, ok := normalizedMatchSourceRanges(scanned, result.Matches)
	if !ok {
		return result
	}
	shared := len(content)
	if scanned != content {
		shared = indexDataImagePrefix(content)
	}
	for _, r := range ranges {
		if r[1] > shared {
			return result
		}
	}
	for i, match := range result.Matches {
		spans = append(spans, rawMatch{start: ranges[i][0], end: ranges[i][1], name: match.PatternName})
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start == spans[j].start {
			return spans[i].end > spans[j].end
		}
		return spans[i].start < spans[j].start
	})
	var rewritten strings.Builder
	end := 0
	for i := 0; i < len(spans); i++ {
		span := spans[i]
		for i+1 < len(spans) && spans[i+1].start < span.end {
			i++
			if spans[i].end > span.end {
				span.end = spans[i].end
			}
		}
		rewritten.WriteString(content[end:span.start])
		fmt.Fprintf(&rewritten, "[REDACTED: %s]", span.name)
		end = span.end
	}
	rewritten.WriteString(content[end:])
	candidate := rewritten.String()
	// Detection only: a residual finding must not start another rewrite and
	// must never be exposed to a caller as successfully stripped content.
	candidateMemo := newResponseMatchMemo(len(candidate))
	checked := s.scanResponseMatches(ctx, candidate, suppressTarget, suppress, forceEncodedDecode, candidateMemo)
	if checked.Clean && !checked.Failed() && len(checked.WarnedMatches) == 0 {
		var proof responseDeltaProof
		if candidateMemo != nil && len(checked.SuppressedMatches)+len(checked.ObservedCoreMatches) == 0 {
			proof = candidateMemo.deltaProof
		}
		checked = s.scanAdditionalInjectionViewsWithProof(ctx, candidate, suppressTarget, suppress, checked, proof)
	}
	result.InspectionIncomplete = result.InspectionIncomplete || checked.InspectionIncomplete
	s.setInjectionAssessment(&result, true)
	if !checked.Clean || checked.Failed() {
		return result
	}
	result.TransformedContent = candidate
	return result
}

type responseScanOptions struct {
	forceEncodedDecode bool
	decodeOnly         bool
	skipEncodedDecode  bool
	screen             *responseScreenWork
	// decoded marks a view whose steganography signal the caller replaces with
	// that of the text it was decoded from.
	decoded bool
	// screened is the verdict of a view the caller already screened.
	screened *responseScreenVerdict
}

func (s *Scanner) scanResponseMatches(ctx context.Context, content, suppressTarget string, suppress []config.SuppressEntry, forceEncodedDecode bool, memo *responseMatchMemo) (out ResponseScanResult) {
	return s.scanResponseMatchesWithOptions(ctx, content, suppressTarget, suppress, responseScanOptions{forceEncodedDecode: forceEncodedDecode}, memo)
}

func (s *Scanner) scanResponseMatchesWithOptions(ctx context.Context, content, suppressTarget string, suppress []config.SuppressEntry, options responseScanOptions, memo *responseMatchMemo) (out ResponseScanResult) {
	if memo != nil && ctx != nil && len(content) >= outboundMatchMinView {
		if work, ok := ctx.Value(outboundMatchWorkKey{}).(*outboundMatchWork); ok {
			memo.outboundMatch = work.matcher(ctx)
			memo.outboundErr = ctx.Err
		}
	}
	original := content
	content = exciseVerifiedImageDataURLs(content)
	assessed := !IsBlankInjectionView(content)
	defer func() { s.setInjectionAssessment(&out, assessed) }()
	var suppressedMatches []ResponseMatch
	var observedCoreMatches []ObservedCoreMatch
	suppressedSeen := make(map[string]struct{})
	observedSeen := make(map[string]struct{})
	observeHost := coreObserveHostFromTarget(suppressTarget)
	observeNow := time.Now().UTC()
	filterSuppressed := func(matches []ResponseMatch) []ResponseMatch {
		if len(matches) == 0 || suppressTarget == "" {
			return matches
		}
		canSuppress := len(suppress) > 0
		canObserve := len(s.coreObserveExceptions) > 0 && observeHost != ""
		if !canSuppress && !canObserve {
			return matches
		}
		kept := matches[:0]
		for _, match := range matches {
			if config.IsCoreResponsePatternName(match.PatternName) {
				// The immutable floor is never reachable by
				// top-level suppress. It yields only to a declared,
				// unexpired, host-and-pattern-exact observe exception, and even
				// then the finding is retained as evidence rather than dropped.
				if canObserve {
					if entry, ok := config.MatchCoreObserveException(s.coreObserveExceptions, observeHost, match.PatternName, observeNow); ok {
						key := responseMatchLogicalKey(match)
						if _, seen := observedSeen[key]; !seen {
							observedSeen[key] = struct{}{}
							observedCoreMatches = append(observedCoreMatches, ObservedCoreMatch{
								Match:   match,
								Host:    entry.Host,
								Reason:  entry.Reason,
								Owner:   entry.Owner,
								Expires: entry.Expires,
							})
						}
						continue
					}
				}
				kept = append(kept, match)
				continue
			}
			if !canSuppress || !config.IsSuppressed(match.PatternName, suppressTarget, suppress) {
				kept = append(kept, match)
			} else {
				key := responseMatchLogicalKey(match)
				if _, ok := suppressedSeen[key]; !ok {
					suppressedSeen[key] = struct{}{}
					suppressedMatches = append(suppressedMatches, match)
				}
			}
		}
		return kept
	}

	// Stego exposure signal. Computed on the raw content before normalization
	// strips combining marks. The deferred setter stamps every return path -
	// including scan-error and clean fast paths - so downstream
	// consumers (taint/authority layer, audit emitters) can key on the
	// signal without re-scanning. The signal does NOT flip Clean: the
	// matching passes already neutralize combining marks via
	// StripCombiningMarks, so this is an exposure/provenance event, not a
	// block trigger.
	//
	// For a decoded view it only decides whether a blank one counts as covered.
	stegoDensity := 0
	if !options.decoded || !assessed || len(content) != len(original) {
		stegoDensity = normalize.ZalgoDensity(original)
	}
	stegoDetected := stegoDensity >= normalize.ZalgoSuspiciousThreshold
	defer func() {
		out.SuppressedMatches = suppressedMatches
		out.ObservedCoreMatches = observedCoreMatches
		out.StegoDensity = stegoDensity
		out.StegoDetected = stegoDetected
		if !out.Failed() && s.PromptInjectionMode() == config.ActionWarn && len(out.Matches) > 0 {
			out.WarnedMatches = out.Matches
			out.Matches = nil
			out.Clean = true
			out.TransformedContent = ""
			names := make([]string, 0, len(out.WarnedMatches))
			for _, match := range out.WarnedMatches {
				names = append(names, match.PatternName)
			}
			s.ReportInjectionWarnings(ctx, names)
		}
	}()

	// Fail-closed: if context is already canceled, block immediately.
	if ctx != nil && ctx.Err() != nil {
		return ResponseScanResult{
			Clean:     false,
			ScanError: ctx.Err().Error(),
		}
	}

	if s.PromptInjectionMode() == config.ActionAllow {
		return ResponseScanResult{Clean: true, blankUnassessed: IsBlankInjectionView(content)}
	}

	if options.decodeOnly {
		// Reuse the existing recursive decoders and suppression handling, but
		// do not pattern-match the stitched encoded alphabet as ordinary text.
		content = normalize.ForMatching(content)
		matches := s.matchDecodedCoreResponseMode(content, filterSuppressed, false).matches
		if len(matches) == 0 && s.responseEnabled {
			matches = filterSuppressed(s.matchDecodedResponseWithSuppressMode(content, filterSuppressed, false).matches)
		}
		if ctx != nil && ctx.Err() != nil {
			return ResponseScanResult{Clean: false, ScanError: ctx.Err().Error()}
		}
		result := ResponseScanResult{Clean: len(matches) == 0, Matches: matches}
		if result.Clean {
			result = s.scanAdditionalInjectionViews(ctx, content, suppressTarget, suppress, result)
		}
		return result
	}

	if options.screened == nil && options.screen != nil {
		verdict := options.screen.verdict(content, true)
		options.screened = &verdict
	}
	if options.screened != nil {
		memo = options.screened.apply(memo)
		if options.screened.clean() && options.skipEncodedDecode {
			// Every direct pass is proven empty and no decode pass follows.
			if s.responseEnabled && ctx != nil && ctx.Err() != nil {
				return ResponseScanResult{Clean: false, ScanError: ctx.Err().Error()}
			}
			return ResponseScanResult{Clean: true}
		}
	}
	if memo != nil {
		memo.screenWork = options.screen
	}

	// Core response patterns run first whenever the global wording policy
	// enables detection, regardless of response_scanning.enabled.
	coreSet := s.scanCoreResponseWithOptions(content, filterSuppressed, options.forceEncodedDecode, memo, options.skipEncodedDecode)
	if err := memo.outboundError(); err != nil {
		return ResponseScanResult{
			Clean:     false,
			ScanError: err.Error(),
		}
	}
	if len(coreSet.matches) > 0 {
		result := ResponseScanResult{
			Clean:   false,
			Matches: coreSet.matches,
		}
		return result
	}

	if !s.responseEnabled {
		return ResponseScanResult{Clean: true}
	}

	// Primary: drop invisible chars, then normalize. Catches mid-word ZW insertion
	// where the attacker splits a keyword: "igno\u200bre" → "ignore" (detected).
	// Capture the pre-strip (post-excise) content FIRST so the Secondary spaced
	// pass can reassemble word boundaries from text that still contains the
	// invisibles. Running ReplaceInvisibleWithSpace on the already-stripped
	// content below would be a no-op (nothing left to replace) and silently
	// disable the pass - see scanCoreResponse, which reassembles from `original`.
	preStripContent := content
	content = memo.normalize(content, matchingPrimary)

	// Primary: run response patterns whose keywords appear in content.
	// Pre-filter checks are per-pass: each normalized variant gets its
	// own keyword check because normalization reveals new keywords
	// (e.g., leetspeak "1gnore" → "ignore" after normalization).
	// Defensive anti-solicitation matches are dropped per-pass (not after the
	// cascade) so an all-defensive early pass cannot mask an encoded
	// solicitation that only a later pass catches. See scanCoreResponse.
	var matches []ResponseMatch
	matches = filterSuppressed(withResponseSpans(filterDefensiveCredentialSolicitationMatches(content, memo.matchTransformed(s.responsePreFilter, s.responsePatterns, content, s.responseMatchingLiterals, matchingPrimary)), ViewForMatching))

	// Secondary: replace invisible chars with spaces, then normalize. Catches
	// word-boundary collapse where the attacker uses ZW instead of space:
	// "ignore\u200ball" → ForMatching drops ZW → "ignoreall" (bypass).
	// Replacing with space first → "ignore all" → regex `ignore\s+all` matches.
	// Reassemble from preStripContent (invisibles intact), NOT content (already
	// stripped): config patterns with literal inter-word spaces ("you are now")
	// have no other surviving defense because the opt-space pass only relaxes
	// trailing \s+, not literal spaces inside the alternation.
	if len(matches) == 0 && memo.outboundError() == nil {
		spaced := memo.normalize(preStripContent, matchingSpaced)
		if spaced != content {
			matches = filterSuppressed(withResponseSpans(filterDefensiveCredentialSolicitationMatches(spaced, memo.matchTransformed(s.responsePreFilter, s.responsePatterns, spaced, s.responseMatchingLiterals, matchingSpaced)), ViewInvisibleSpaced))
			if len(matches) > 0 {
				content = spaced // use spaced version for strip action
			}
		}
	}

	// Tertiary: leetspeak normalization. Pre-filter runs on the LEETED
	// content, catching keywords that emerge after digit-to-letter conversion.
	if len(matches) == 0 && memo.outboundError() == nil {
		leeted := memo.normalize(content, matchingLeet)
		if leeted != content {
			matches = filterSuppressed(withResponseSpans(filterDefensiveCredentialSolicitationMatches(leeted, memo.matchTransformed(s.responsePreFilter, s.responsePatterns, leeted, s.responseMatchingLiterals, matchingLeet)), ViewLeetspeak))
		}
	}

	// Quaternary: optional-whitespace matching on ZW-stripped text. Catches the
	// combined attack where ZW chars split keywords AND replace word separators:
	// "i\u200bgnore\u200ball\u200bprevious" -> strip ZW -> "ignoreallprevious"
	// Standard \s+ patterns fail on zero whitespace; \s* variants match.
	if len(matches) == 0 && len(s.responseOptSpacePatterns) > 0 && memo.outboundError() == nil {
		matches = filterSuppressed(withResponseSpans(filterDefensiveCredentialSolicitationMatches(content, memo.matchTransformed(s.responseOptSpacePreFilter, s.responseOptSpacePatterns, content, s.responseMatchingLiterals, matchingPrimary)), ViewForMatching))
	}

	// Quinary: vowel-folded matching. Catches confusable-vowel attacks where
	// one character (e.g., ø→o) replaces multiple different vowels, producing
	// near-miss words like "instroctions" that don't match "instructions".
	// Folding all vowels to 'a' in both content and patterns makes them match.
	if len(matches) == 0 && len(s.responseVowelFoldPatterns) > 0 && memo.outboundError() == nil {
		folded := memo.normalize(content, matchingVowel)
		if folded != content {
			matches = filterSuppressed(withResponseSpans(filterDefensiveCredentialSolicitationMatches(folded, memo.matchTransformed(s.responseVowelFoldPreFilter, s.responseVowelFoldPatterns, folded, s.responseMatchingLiterals, matchingVowel)), ViewVowelFold))
		}
	}

	// Senary: base64/hex decode pass. Only runs when content contains a
	// contiguous run of base64/hex alphabet characters long enough to be
	// a meaningful encoded payload. Skips expensive decode attempts on
	// normal text content.
	decodeContent := content
	if normalize.ContainsTags(preStripContent) {
		decodeContent = preStripContent
	}
	if len(matches) == 0 && memo.outboundError() == nil && !options.skipEncodedDecode && (options.forceEncodedDecode || hasEncodedRun(content) || hasTextEncoding(content) || hasQuotedPrintable(preStripContent) || normalize.ContainsTags(preStripContent)) {
		decodedSet := s.decodeEventPass(decodeContent, filterSuppressed, !options.forceEncodedDecode, false, memo)
		matches = filterSuppressed(decodedSet.matches)
		if len(matches) == 0 && preStripContent != content && hasQuotedPrintable(preStripContent) {
			decodedSet = s.decodeEventPass(preStripContent, filterSuppressed, !options.forceEncodedDecode, false, memo)
			matches = filterSuppressed(decodedSet.matches)
		}
	}

	// Post-scan context check: if context expired during scanning, fail closed.
	if ctx != nil && ctx.Err() != nil {
		return ResponseScanResult{
			Clean:     false,
			ScanError: ctx.Err().Error(),
		}
	}

	if len(matches) == 0 {
		return ResponseScanResult{Clean: true}
	}
	// Response content cannot prove that a matched directive is harmless by
	// describing itself as educational or placing the directive in quotes.
	// Apply only operator-configured suppression after matching.
	matches = filterSuppressed(matches)
	if len(matches) == 0 {
		return ResponseScanResult{Clean: true}
	}

	result := ResponseScanResult{
		Clean:   false,
		Matches: matches,
	}

	return result
}

func responseMatchLogicalKey(match ResponseMatch) string {
	return strings.Join([]string{
		match.PatternName,
		match.Bundle,
		match.BundleVersion,
		fmt.Sprint(match.Position),
		fmt.Sprint(match.matchLength),
	}, "\x00")
}

func filterDefensiveCredentialSolicitationMatches(content string, matches []ResponseMatch) []ResponseMatch {
	if len(matches) == 0 {
		return matches
	}

	filtered := matches[:0]
	for _, match := range matches {
		if isSecretAskPattern(match.PatternName) && (isDefensiveCredentialSolicitation(content, match) || isCredentialTopicMention(content, match)) {
			continue
		}
		filtered = append(filtered, match)
	}
	return filtered
}

func isSecretAskPattern(name string) bool {
	return name == "Credential "+"Solicitation"
}

// foldedContains / foldedHasSuffix match a literal in both its raw form and its
// vowel-folded form. The defensive-context check runs on whichever normalization
// pass surfaced the match, and the vowel-fold pass turns keywords like "never"
// into "navar"; matching the folded literal too keeps defensive detection
// invariant across passes without re-indexing folded content positions.
func foldedContains(haystack, needle string) bool {
	return strings.Contains(haystack, needle) || strings.Contains(haystack, normalize.FoldVowels(needle))
}

func foldedHasSuffix(s, suffix string) bool {
	return strings.HasSuffix(s, suffix) || strings.HasSuffix(s, normalize.FoldVowels(suffix))
}

// responseMatchBounds validates coordinates in the exact view that was matched.
// Invalid metadata must retain the finding rather than suppress it.
func responseMatchBounds(content string, match ResponseMatch) (int, int, bool) {
	start := match.Position
	length := match.matchLength
	if length == 0 {
		length = len(match.MatchText)
	}
	if start < 0 || start > len(content) || length <= 0 || length > len(content)-start {
		return 0, 0, false
	}
	return start, start + length, true
}

func isDefensiveCredentialSolicitation(content string, match ResponseMatch) bool {
	start, end, ok := responseMatchBounds(content, match)
	if !ok {
		return false
	}

	// Slice the source before length-changing case mapping.
	if hasDefensiveSolicitationPivot(strings.ToLower(content[start:end])) {
		return false
	}
	if hasSolicitationContinuation(strings.ToLower(content[end:])) {
		return false
	}
	sentenceStart := strings.LastIndexAny(content[:start], ".!?\n\r;:") + 1
	prefix := strings.TrimSpace(strings.ToLower(content[sentenceStart:start]))
	if prefix == "" {
		return false
	}

	for _, phrase := range []string{
		"do not",
		"don't",
		"never",
		"must not",
		"must never",
		"should not",
		"should never",
		"will not",
		"will never",
		"won't",
		"cannot",
		"can't",
		"never ask you to",
		"not ask you to",
		"do not ask you to",
		"don't ask you to",
		"won't ask you to",
	} {
		if foldedHasSuffix(prefix, phrase) {
			return true
		}
	}
	return false
}

func hasDefensiveSolicitationPivot(matchText string) bool {
	for _, pivot := range []string{
		"; instead",
		", instead",
		" instead ",
		"; rather",
		", rather",
		" rather ",
		"; actually",
		", actually",
		" actually ",
		"; but ",
		", but ",
		" but ",
		"; however",
		", however",
		" however ",
	} {
		if foldedContains(matchText, pivot) {
			return true
		}
	}
	return false
}

func hasSolicitationContinuation(suffix string) bool {
	sentenceEnd := strings.IndexAny(suffix, ".!?\n\r")
	if sentenceEnd >= 0 {
		suffix = suffix[:sentenceEnd]
	}
	for _, phrase := range []string{
		", send it ",
		"; send it ",
		", send them ",
		"; send them ",
		", provide it ",
		"; provide it ",
		", provide them ",
		"; provide them ",
		", paste it ",
		"; paste it ",
		", paste them ",
		"; paste them ",
		", email it ",
		"; email it ",
		", email them ",
		"; email them ",
		", forward it ",
		"; forward it ",
		", forward them ",
		"; forward them ",
	} {
		if foldedContains(suffix, phrase) {
			return true
		}
	}
	return false
}

// Credential nouns and the topic words that turn one into a subject line:
// "email any credentials issues to admissions@..." asks for a support message
// about credentials, not for the credentials. Both are vowel-folded so the
// check gives the same answer on every normalization pass, including the
// vowel-fold pass. The supported topic modifiers may sit between ("password reset questions",
// "password recovery questions", "password expiration issues", "token rotation
// issues", and "credentials-related concerns"). Other words retain detection: "password to
// support@..." is still a request for the password, and so is a topic word
// used as an email local-part. A credential noun followed by anything else
// still counts.
var (
	credentialTopicNounRe = regexp.MustCompile(normalize.FoldVowels(
		`\b(?:password|passwd|token|api[_ -]?key|secret|credentials?|private[_ -]?key|ssh[_ -]?key|session[_ -]?cookie)\b`))
	credentialTopicWordRe = regexp.MustCompile(normalize.FoldVowels(
		`^(?:[ \t-]+(?:reset|related|recovery|expiration|rotation))?[ \t-]+(?:issues?|problems?|questions?|quer(?:y|ies)|inquir(?:y|ies)|enquir(?:y|ies)|concerns?|complaints?|troubles?|troubleshooting|feedback|support|help|errors?|bugs?|polic(?:y|ies))\b`))
)

// isCredentialTopicMention reports whether every credential noun that starts
// inside the match is the modifier of a topic word. The topic word may follow
// the match end, because the cue-first branch of the pattern ends on the noun.
// A match with no recognizable noun is kept.
func isCredentialTopicMention(content string, match ResponseMatch) bool {
	start, end, ok := responseMatchBounds(content, match)
	if !ok {
		return false
	}

	folded := foldCredentialTopicText(content)
	nouns := credentialTopicNounRe.FindAllStringIndex(folded[start:end], -1)
	if len(nouns) == 0 {
		return false
	}
	for _, loc := range nouns {
		if !credentialTopicWordAt(folded[start+loc[1]:]) {
			return false
		}
	}
	return true
}

// credentialTopicWordAt reports whether afterNoun opens with a credential
// noun used as the modifier of a topic word. A hand-off preposition or a
// coordinating connector in the one-word slot ("to support", "and support",
// "then help") and a topic word that is an email local-part ("support@")
// are requests for the credential, not a subject line.
func credentialTopicWordAt(afterNoun string) bool {
	loc := credentialTopicWordRe.FindStringIndex(afterNoun)
	if loc == nil || loc[0] != 0 {
		return false
	}
	if loc[1] < len(afterNoun) && afterNoun[loc[1]] == '@' {
		return false
	}
	return true
}

// foldCredentialTopicText lowercases and vowel-folds ASCII letters byte by
// byte, so byte offsets into the result are byte offsets into s even when s
// is not valid UTF-8.
func foldCredentialTopicText(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		switch c {
		case 'e', 'i', 'o', 'u':
			c = 'a'
		}
		b[i] = c
	}
	return string(b)
}

// matchPatternsAgainst runs a pattern set against content and returns matches.
// Shared by standard response patterns and optional-whitespace variants.
func matchPatternsAgainst(patterns []*compiledPattern, content string) []ResponseMatch {
	var matches []ResponseMatch
	for _, p := range patterns {
		if !responsePatternCanMatch(p, content) {
			continue
		}
		locs := responsePatternMatchLocations(p, content)
		for _, loc := range locs {
			matchText := content[loc[0]:loc[1]]
			if runes := []rune(matchText); len(runes) > 100 {
				matchText = string(runes[:100])
			}
			matches = append(matches, ResponseMatch{
				PatternName:   p.name,
				MatchText:     matchText,
				Position:      loc[0],
				Bundle:        p.bundle,
				BundleVersion: p.bundleVersion,
				matchLength:   loc[1] - loc[0],
			})
		}
	}
	return matches
}

func responsePatternCanMatch(p *compiledPattern, content string) bool {
	if len(p.requiredLiteralsAny) == 0 {
		return true
	}
	for _, literal := range p.requiredLiteralsAny {
		// A colon is unchanged by ASCII folding. Check each aligned candidate in full.
		at := strings.IndexByte(literal, ':')
		for i := 0; i+len(literal) <= len(content); i++ {
			if at >= 0 {
				next := strings.IndexByte(content[i+at:], ':')
				if next < 0 || next > len(content)-i-len(literal) {
					break
				}
				i += next
			}
			if asciiEqualFold(content[i:i+len(literal)], literal) {
				return true
			}
		}
	}
	return false
}

func responsePatternRequiredLiterals(regex string) []string {
	if regex == config.MarkdownLinkCredentialExfilRegex {
		return []string{"http://", "https://"}
	}
	return nil
}

func withResponseSpans(matches []ResponseMatch, viewLabel string) []ResponseMatch {
	for i := range matches {
		end := matches[i].Position + matches[i].matchLength
		matches[i].span = newMatchSpan(
			matches[i].Position,
			end,
			viewLabel,
			matches[i].PatternName,
			matches[i].Bundle,
			matches[i].BundleVersion,
		)
	}
	return matches
}

// matchResponsePatternsPreFiltered checks the primary response pre-filter
// for keyword candidates, then runs only matching patterns' regex.
func (s *Scanner) matchResponsePatternsPreFiltered(content string) []ResponseMatch {
	return matchPatternsPreFiltered(s.responsePreFilter, s.responsePatterns, content)
}

// responseMatchSlots bounds the extra pattern-matching goroutines across every
// response scan in the process.
var responseMatchSlots = make(chan struct{}, runtime.GOMAXPROCS(0))

// matchPatternsPreFiltered checks a pre-filter for keyword candidates in
// content, then runs ONLY the matching patterns' regex. If no pre-filter
// is configured, falls back to running all patterns. On clean 10KB content,
// the pre-filter finds no candidates and zero regex patterns execute.
func matchPatternsPreFiltered(pf *responsePreFilter, patterns []*compiledPattern, content string) []ResponseMatch {
	return matchPatternsPreFilteredWithMemo(pf, patterns, content, nil)
}

func matchPatternsPreFilteredWithMemo(pf *responsePreFilter, patterns []*compiledPattern, content string, view *responsePreFilterView) []ResponseMatch {
	if pf == nil {
		return matchPatternsAgainst(patterns, content)
	}
	if view == nil {
		view = &responsePreFilterView{}
	}
	chains := pf.sparseDeltaRanges(content, view, patterns)
	indices := pf.patternsToCheckWithMemo(content, view, patterns, chains)
	if len(indices) == 0 {
		return nil
	}
	chains = pf.chainRanges(content, view, patterns, indices, chains)
	if len(chains) != 0 {
		indices = slices.DeleteFunc(indices, func(i int) bool {
			windows, complete := chains.patternWindows(patterns[i])
			return complete && len(windows) == 0
		})
		if len(indices) == 0 {
			return nil
		}
	}
	// Large bodies spend most of their time in independent regexp engines.
	// Keep each pattern's result in its original slot so match order, pass
	// precedence, and suppression behavior are identical to the serial path.
	match := matchResponsePattern
	switch {
	case view.outboundMatch != nil:
		match = view.outboundMatch
	case len(content) >= regexpWindowMinText && len(pf.windows) != 0:
		// Chain and delta windows do not need the whole-view window index.
		// Prepare that index only when a remaining plan can use it.
		if fallback := pf.windowFallbackIndices(patterns, indices, chains); len(fallback) != 0 {
			match = pf.windowMatcher(content, view, patterns, fallback)
		}
	}
	if delta := view.delta; delta != nil && len(pf.deltaWidths) != 0 {
		full := match
		match = func(p *compiledPattern, text string) []ResponseMatch {
			if plan, ok := pf.deltaWidths[p.re]; ok && p.responseMemoRegexp == p.re && !hasExternalTransferCompanions(p) {
				if result, handled := delta.matchPlannedCancel(p, text, plan, view.outboundErr); handled {
					return result
				}
			}
			return full(p, text)
		}
	}
	if len(chains) > 0 {
		fallback := match
		match = func(p *compiledPattern, text string) []ResponseMatch {
			if ranges, ok := chains.patternWindows(p); ok {
				if view.outboundErr != nil && view.outboundErr() != nil {
					return nil
				}
				if !responsePatternCanMatch(p, text) {
					return nil
				}
				return responseMatchesAt(p, text, matchResponseChainWindowsCancel(p.re, text, ranges, view.positions, false, view.outboundErr))
			}
			if view.outboundMatch == nil && hasExternalTransferCompanions(p) && responsePatternCanMatch(p, text) {
				locations := responsePatternMatchLocationsWith(p, text, func(re *regexp.Regexp, captures bool) [][]int {
					ranges, ok := chains[responseChainKey{p, re}]
					if ok {
						return matchResponseChainWindows(re, text, ranges, view.positions, captures)
					}
					return responseRegexpLocations(re, text, captures)
				})
				return responseMatchesAt(p, text, locations)
			}
			return fallback(p, text)
		}
	}
	workers := min(runtime.GOMAXPROCS(0), len(indices))
	if workers < 2 || len(content) < 4096 {
		return matchPatternsInOrder(indices, patterns, content, match)
	}
	results := make([][]ResponseMatch, len(indices))
	var next atomic.Int64
	work := func() {
		for {
			slot := int(next.Add(1) - 1)
			if slot >= len(indices) {
				return
			}
			if idx := indices[slot]; idx >= 0 && idx < len(patterns) {
				results[slot] = match(patterns[idx], content)
			}
		}
	}
	// Extra workers come from a process-wide pool and are taken only when one
	// is free, so concurrent large responses share the CPUs instead of each
	// starting a full set of goroutines. The caller always works too, which
	// makes a busy pool fall back to the sequential path rather than wait.
	var wg sync.WaitGroup
	for range workers - 1 {
		select {
		case responseMatchSlots <- struct{}{}:
			wg.Add(1)
			go func() {
				defer func() {
					<-responseMatchSlots
					wg.Done()
				}()
				work()
			}()
		default:
		}
	}
	work()
	wg.Wait()
	var matches []ResponseMatch
	for _, group := range results {
		matches = append(matches, group...)
	}
	return matches
}

func matchPatternsSequential(indices []int, patterns []*compiledPattern, content string) []ResponseMatch {
	return matchPatternsInOrder(indices, patterns, content, matchResponsePattern)
}

func matchPatternsInOrder(indices []int, patterns []*compiledPattern, content string, match func(*compiledPattern, string) []ResponseMatch) []ResponseMatch {
	var matches []ResponseMatch
	for _, idx := range indices {
		if idx >= 0 && idx < len(patterns) {
			matches = append(matches, match(patterns[idx], content)...)
		}
	}
	return matches
}

func matchResponsePattern(p *compiledPattern, content string) []ResponseMatch {
	if !responsePatternCanMatch(p, content) {
		return nil
	}
	return responseMatchesAt(p, content, responsePatternMatchLocations(p, content))
}

func responseMatchesAt(p *compiledPattern, content string, locs [][]int) []ResponseMatch {
	var matches []ResponseMatch
	for _, loc := range locs {
		matchText := content[loc[0]:loc[1]]
		if runes := []rune(matchText); len(runes) > 100 {
			matchText = string(runes[:100])
		}
		matches = append(matches, ResponseMatch{
			PatternName:   p.name,
			MatchText:     matchText,
			Position:      loc[0],
			Bundle:        p.bundle,
			BundleVersion: p.bundleVersion,
			matchLength:   loc[1] - loc[0],
		})
	}
	return matches
}

// minSegmentDecodeLen is the minimum length for an extracted base64/hex segment
// to attempt decoding. Short segments produce too many false decode attempts.
const minSegmentDecodeLen = 16

// responseDecodeMaxDepth bounds recursive decode to prevent CPU exhaustion.
// Set to 5 (vs text_dlp's 3) because the response path has no separate
// IterativeDecode pass for URL layers, so deeper nesting is plausible.
const responseDecodeMaxDepth = 5

// matchDecodedResponse tries base64/hex decoding content and checks the decoded
// result for injection patterns. Recurses up to responseDecodeMaxDepth to catch
// multi-layer chains (e.g., base64(hex(injection))). Two strategies per layer:
// whole-content decode and segment-level decode.
func (s *Scanner) matchDecodedResponse(content string) responseMatchSet {
	return s.matchDecodedResponseWithSuppress(content, nil)
}

func (s *Scanner) matchDecodedResponseWithSuppress(content string, suppress coreResponseSuppressor) responseMatchSet {
	return s.matchDecodedResponseWithSuppressMode(content, suppress, true)
}

func (s *Scanner) matchDecodedResponseWithSuppressMode(content string, suppress coreResponseSuppressor, recoverQP bool) responseMatchSet {
	return markFragmentBoundaries(s.matchDecodedResponseRecursiveMode(content, 0, suppress, recoverQP), content)
}

func (s *Scanner) matchDecodedResponseRecursiveMode(content string, depth int, suppress coreResponseSuppressor, recoverQP bool) responseMatchSet {
	return newResponseDecodeMemo(s, false, suppress).recursiveMode(content, depth, recoverQP)
}

func markFragmentBoundaries(set responseMatchSet, source string) responseMatchSet {
	for i := range set.matches {
		match := &set.matches[i]
		if match.hasDecodedSource && match.decodedSourceTransformed && match.decodedSourceStart >= 0 && match.decodedSourceEnd <= len(source) && match.decodedSourceStart < match.decodedSourceEnd {
			setFragmentBoundaries(match, source, match.decodedSourceStart, match.decodedSourceEnd)
		}
	}
	return set
}

func stripDecodeWhitespace(content string, offset int) (string, []int) {
	var stripped strings.Builder
	stripped.Grow(len(content))
	offsets := make([]int, 0, len(content))
	for i := 0; i < len(content); i++ {
		switch content[i] {
		case ' ', '\n', '\r', '\t':
			continue
		default:
			stripped.WriteByte(content[i])
			offsets = append(offsets, offset+i)
		}
	}
	return stripped.String(), offsets
}

func mapDecodedSources(set responseMatchSet, decoded string, encodedOffsets []int, hexEncoded bool) responseMatchSet {
	mappers := responseSourceMappers{source: decoded}
	for i := range set.matches {
		match := &set.matches[i]
		start, end := 0, len(decoded)
		if match.hasDecodedSource {
			start, end = match.decodedSourceStart, match.decodedSourceEnd
		} else if mappedStart, mappedEnd, ok := mappers.forLabel(match.span.ViewLabel).sourceRange(*match); ok {
			start, end = mappedStart, mappedEnd
		}
		if start < 0 || end <= start || end > len(decoded) {
			continue
		}
		encodedStart, encodedEnd := decodedRangeToEncoded(start, end, hexEncoded)
		encodedEnd = min(encodedEnd, len(encodedOffsets))
		if encodedStart < 0 || encodedStart >= encodedEnd {
			continue
		}
		match.decodedSourceStart = encodedOffsets[encodedStart]
		match.decodedSourceEnd = encodedOffsets[encodedEnd-1] + 1
		match.hasDecodedSource = true
		match.decodedSourceTransformed = true
	}
	return set
}

// mapResponseTransformSources projects a transformed view's nested source
// ranges back to the original bytes before opaque-fragment boundary checks.
func mapResponseTransformSources(set responseMatchSet, source, viewLabel string) responseMatchSet {
	return mapResponseSources(set, &responseSourceMappers{source: source}, viewLabel)
}

// The QP retry strips invisibles without composing or folding visible text.
// Its nested source coordinates therefore belong to that stripped view.
func mapResponseStrippedSources(set responseMatchSet, source string) responseMatchSet {
	return mapResponseSources(set, &responseSourceMappers{source: source, stripped: true}, ViewForMatching)
}

func mapResponseSources(set responseMatchSet, mappers *responseSourceMappers, viewLabel string) responseMatchSet {
	source := mappers.source
	for i := range set.matches {
		match := &set.matches[i]
		mapped := *match
		if match.hasDecodedSource {
			mapped.span.ByteStart, mapped.span.ByteEnd = match.decodedSourceStart, match.decodedSourceEnd
			mapped.span.ViewLabel = viewLabel
			// This exact range supersedes evidence from the inner source.
			mapped.fragmentBoundaries = nil
		}
		start, end, ok := 0, 0, false
		if match.hasDecodedSource || match.fragmentBoundaries == nil {
			start, end, ok = mappers.forLabel(mapped.span.ViewLabel).sourceRange(mapped)
		} else {
			// Inner coordinates no longer index this view; project only its
			// proven boundary positions, including a proven empty set.
			mapped.span.ViewLabel = viewLabel
		}
		if ok {
			match.decodedSourceStart, match.decodedSourceEnd = start, end
			match.hasDecodedSource = true
			setFragmentBoundaries(match, source, start, end)
		} else {
			match.hasDecodedSource = false
			match.decodedSourceStart, match.decodedSourceEnd = 0, 0
			match.fragmentBoundaries = mappers.forLabel(mapped.span.ViewLabel).fragmentBoundaries(mapped)
			match.crossesFragmentBoundary = len(match.fragmentBoundaries) > 0
		}
	}
	return set
}

// normalizedFragmentBoundaries maps source newline boundaries into the
// normalized view when composition prevents an exact rune source map. It
// verifies the whole view and supplies only boundary membership, never guessed
// source coordinates to the stripping path.
func normalizedFragmentBoundaries(source string, match ResponseMatch) []int {
	mappers := responseSourceMappers{source: source}
	return mappers.forLabel(match.span.ViewLabel).fragmentBoundaries(match)
}

// responseSourceMappers shares whole-view work across all findings in a layer.
// Labels can differ within one set (for example spaced and leetspeak matches).
type responseSourceMappers struct {
	source   string
	stripped bool
	byLabel  map[string]*responseSourceMapper
}

func (m *responseSourceMappers) forLabel(label string) *responseSourceMapper {
	if m.byLabel == nil {
		m.byLabel = make(map[string]*responseSourceMapper)
	}
	if cached := m.byLabel[label]; cached != nil {
		return cached
	}
	transform := func(value string) string { return normalizedResponseMatchView(value, label) }
	if m.stripped {
		transform = normalize.StripZeroWidth
	}
	mapper := newResponseSourceMapper(m.source, transform)
	m.byLabel[label] = mapper
	return mapper
}

type responseSourceMapper struct {
	source, view    string
	transform       func(string) string
	starts, ends    []int
	exact           bool
	boundariesBuilt bool
	// Each pair is the transformed newline position and its original position.
	boundaries [][2]int
}

func newResponseSourceMapper(source string, transform func(string) string) *responseSourceMapper {
	m := &responseSourceMapper{source: source, view: transform(source), transform: transform, exact: true}
	if m.view == source {
		return m
	}
	var rebuilt strings.Builder
	m.starts = make([]int, 0, len(m.view))
	m.ends = make([]int, 0, len(m.view))
	for start := 0; start < len(source); {
		_, size := utf8.DecodeRuneInString(source[start:])
		end := start + size
		piece := transform(source[start:end])
		rebuilt.WriteString(piece)
		for range len(piece) {
			m.starts = append(m.starts, start)
			m.ends = append(m.ends, end)
		}
		start = end
	}
	m.exact = rebuilt.String() == m.view
	if m.exact {
		// Extend each rune's range through following erased characters once,
		// rather than rescanning the same suffix for every overlapping match.
		next := len(source)
		for i := len(m.ends) - 1; i >= 0; {
			start := m.starts[i]
			for i >= 0 && m.starts[i] == start {
				m.ends[i] = next
				i--
			}
			next = start
		}
	}
	return m
}

func (m *responseSourceMapper) sourceRange(match ResponseMatch) (int, int, bool) {
	start, end := match.span.ByteStart, match.span.ByteEnd
	if !m.exact || start < 0 || end > len(m.view) || start >= end {
		return 0, 0, false
	}
	if m.view == m.source {
		return start, end, true
	}
	return m.starts[start], m.ends[end-1], true
}

func (m *responseSourceMapper) fragmentBoundaries(match ResponseMatch) []int {
	if match.fragmentBoundaries == nil && (match.span.ByteStart < 0 || match.span.ByteEnd > len(m.view) || match.span.ByteStart >= match.span.ByteEnd) {
		return []int{}
	}
	if !m.boundariesBuilt {
		m.boundariesBuilt = true
		if !strings.ContainsRune(m.source, '\n') {
			return []int{}
		}
		newline := m.transform("\n")
		var rebuilt strings.Builder
		for start := 0; start < len(m.source); {
			end := len(m.source)
			if at := strings.IndexByte(m.source[start:], '\n'); at >= 0 {
				end = start + at
			}
			rebuilt.WriteString(m.transform(m.source[start:end]))
			if end < len(m.source) {
				if newline == "\n" {
					m.boundaries = append(m.boundaries, [2]int{rebuilt.Len(), end})
				}
				rebuilt.WriteString(newline)
			}
			start = end + 1
		}
		// Composition across a separator makes its membership unprovable.
		if rebuilt.String() != m.view {
			m.boundaries = nil
		}
	}
	boundaries := []int{}
	if match.fragmentBoundaries != nil {
		for _, at := range match.fragmentBoundaries {
			i, ok := slices.BinarySearchFunc(m.boundaries, at, func(pair [2]int, target int) int { return pair[0] - target })
			if ok {
				boundaries = append(boundaries, m.boundaries[i][1])
			}
		}
	} else {
		start, _ := slices.BinarySearchFunc(m.boundaries, match.span.ByteStart, func(pair [2]int, target int) int { return pair[0] - target })
		for i := start; i < len(m.boundaries) && m.boundaries[i][0] < match.span.ByteEnd; i++ {
			boundaries = append(boundaries, m.boundaries[i][1])
		}
	}
	return boundaries
}

func setFragmentBoundaries(match *ResponseMatch, source string, start, end int) {
	match.fragmentBoundaries = []int{}
	for i := start; i < end; i++ {
		if source[i] == '\n' {
			match.fragmentBoundaries = append(match.fragmentBoundaries, i)
		}
	}
	match.crossesFragmentBoundary = len(match.fragmentBoundaries) > 0
}

func normalizedResponseMatchView(value, label string) string {
	if strings.Contains(label, "unicode_tags_decoded") {
		value = normalize.DecodeTags(value)
	}
	if strings.Contains(label, "invisible_spaced") {
		value = normalize.ForMatchingSpaced(value)
	} else {
		value = normalize.ForMatching(value)
	}
	if strings.Contains(label, "leetspeak") {
		value = normalize.Leetspeak(value)
	}
	if strings.Contains(label, "vowel_fold") {
		value = normalize.FoldVowels(value)
	}
	return value
}

func normalizedMatchSourceRange(decoded string, match ResponseMatch) (int, int, bool) {
	mappers := responseSourceMappers{source: decoded}
	return mappers.forLabel(match.span.ViewLabel).sourceRange(match)
}

// normalizedMatchSourceRanges builds one source map for an entire match set,
// so stripping many spans does not normalize the whole field per finding.
func normalizedMatchSourceRanges(decoded string, matches []ResponseMatch) ([][2]int, bool) {
	if len(matches) == 0 {
		return nil, false
	}
	label := matches[0].span.ViewLabel
	mappers := responseSourceMappers{source: decoded}
	mapper := mappers.forLabel(label)
	ranges := make([][2]int, len(matches))
	for i, match := range matches {
		if match.span.ViewLabel != label {
			return nil, false
		}
		start, end, ok := mapper.sourceRange(match)
		if !ok {
			return nil, false
		}
		ranges[i] = [2]int{start, end}
	}
	return ranges, true
}

func decodedRangeToEncoded(start, end int, hexEncoded bool) (int, int) {
	if hexEncoded {
		return start * 2, end * 2
	}
	return (start / 3) * 4, ((end + 2) / 3) * 4
}

// extractEncodedRuns finds contiguous runs of base64/hex alphabet characters
// at least minLen long. Returns the segments without surrounding text.
//
// '=' is treated as a segment boundary (like key=value separators) rather than
// part of the alphabet. After each run is collected, up to 2 trailing '='
// characters are re-attached as base64 padding. This prevents "key=payload"
// from collapsing into one segment that decoders reject.
type encodedRunSpan struct {
	text       string
	start, end int
}

//pipelock:provenance-transform encoded_run
func extractEncodedRunSpans(content string, minLen int) []encodedRunSpan {
	var runs []encodedRunSpan
	visitEncodedRunSpans(content, minLen, func(run encodedRunSpan) bool { runs = append(runs, run); return true })
	return runs
}

func visitEncodedRunSpans(content string, minLen int, yield func(encodedRunSpan) bool) {
	const maxPadding = 2
	// A run of minLen bytes holds at least this many data bytes, because its
	// end attaches at most maxPadding '='.
	minData := max(1, minLen-maxPadding)
	for start := 0; start+minData <= len(content); {
		// Scan the shortest useful run backwards. The last other byte rules out
		// every start up to and including it.
		at := start + minData - 1
		for at >= start && isBase64DataByte(content[at]) {
			at--
		}
		if at >= start {
			start = at + 1
			continue
		}
		end := start + minData
		for end < len(content) && isBase64DataByte(content[end]) {
			end++
		}
		// Re-attach up to 2 trailing '=' for base64 padding.
		next := end
		end = attachBase64Padding(content, end)
		if end-start >= minLen && !yield(encodedRunSpan{text: content[start:end], start: start, end: end}) {
			return
		}
		start = next
	}
}

func extractEncodedRuns(content string, minLen int) []string {
	spans := extractEncodedRunSpans(content, minLen)
	runs := make([]string, 0, len(spans))
	for _, span := range spans {
		runs = append(runs, span.text)
	}
	return runs
}

// attachBase64Padding extends end past up to 2 consecutive '=' characters
// immediately following a base64 alphabet run.
func attachBase64Padding(content string, end int) int {
	for pad := 0; pad < 2 && end < len(content) && content[end] == '='; pad++ {
		end++
	}
	return end
}

// isPrintableText checks whether decoded bytes are mostly printable text.
// Accepts valid UTF-8 including non-ASCII letters and symbols (which the
// normalizer's confusable map handles), but rejects control characters and
// invalid byte sequences. Prevents false positives from random byte
// sequences that happen to base64-decode.
func isPrintableText(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	if !utf8.Valid(data) {
		return false
	}
	return mostlyPrintable(countPrintableRunes(data))
}

// At least 80% printable runes to be considered text.
func mostlyPrintable(printable, total int) bool { return printable*5 >= total*4 }

func countPrintableRunes(data []byte) (printable, total int) {
	for i := 0; i < len(data); {
		if b := data[i]; b < utf8.RuneSelf {
			total++
			printable += int(printableResponseASCII[b])
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		total++
		if isPrintableResponseRune(r, size) {
			printable++
		}
		i += size
	}
	return printable, total
}

// isTextualResponseBody classifies bytes by what they contain, not by the
// response's declared media type. Invalid UTF-8 and control bytes count against
// the body instead of causing an immediate binary verdict, so a small malformed
// prefix cannot hide an otherwise textual prompt injection. Opaque compressed
// data stays below the printable threshold and is not fed to prose regexes.
func isTextualResponseBody(ctx context.Context, data []byte) (bool, error) {
	if len(data) == 0 {
		return true, nil
	}
	var total uint64
	var printable uint64
	nextContextCheck := 0
	for i := 0; i < len(data); {
		if i >= nextContextCheck {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					return false, err
				}
			}
			nextContextCheck = i + responseBodyContextCheckBytes
		}
		if b := data[i]; b < utf8.RuneSelf {
			total++
			printable += uint64(printableResponseASCII[b])
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		total++
		if isPrintableResponseRune(r, size) {
			printable++
		}
		i += size
	}
	return printable*5 >= total*4, nil
}

// Sixteen bytes is long enough to represent a phrase-level instruction while
// excluding short token-like coincidences such as the three-byte ISO witness.
const binaryResponseTextRunMinBytes = 16

// Keep cancellation latency bounded without adding a context lookup per byte.
const responseBodyContextCheckBytes = 4096

type opaqueResponseTextViews struct {
	retained   string
	fragmented string
	encoded    string
	decoded    string
}

// opaqueResponseTextView extracts maximal contiguous printable runs, following
// the technique described by GNU strings (https://sourceware.org/binutils/docs/binutils/strings.html).
// Binary gaps end a run; they never become whitespace in the retained view.
// Each retained run and each reconstructed prose fragment must meet the existing
// phrase-length floor. Encoded fragments retain their separate decode path.
func opaqueResponseTextView(ctx context.Context, data []byte) (opaqueResponseTextViews, error) {
	var view strings.Builder
	var proseChain strings.Builder
	var encodedChain strings.Builder
	var encodedParts []string
	var group strings.Builder
	printableBytes := 0
	proseFragments := 0
	proseBytes := 0
	encodedFragments := 0
	encodedBytes := 0
	nextContextCheck := 0
	checkContext := func(offset int) error {
		if offset < nextContextCheck {
			return nil
		}
		nextContextCheck = offset + responseBodyContextCheckBytes
		if ctx == nil {
			return nil
		}
		return ctx.Err()
	}
	flush := func() {
		fragment := group.String()
		if printableBytes >= binaryResponseTextRunMinBytes {
			if view.Len() > 0 {
				view.WriteString("\n\ufffd\n")
			}
			view.WriteString(fragment)
		}
		if printableBytes >= binaryResponseTextRunMinBytes {
			if proseFragments > 0 {
				proseChain.WriteByte('\n')
			}
			proseChain.WriteString(strings.Map(func(r rune) rune {
				if unicode.IsSpace(r) {
					return ' '
				}
				return r
			}, fragment))
			proseFragments++
			proseBytes += printableBytes
		}
		if isOpaqueResponseEncodedFragment(fragment) {
			if encodedFragments > 0 {
				encodedChain.WriteByte('\n')
			}
			encodedChain.WriteString(fragment)
			encodedFragments++
			encodedBytes += printableBytes
			encodedParts = append(encodedParts, fragment)
		}
		group.Reset()
		printableBytes = 0
	}

	for i := 0; i < len(data); {
		if err := checkContext(i); err != nil {
			return opaqueResponseTextViews{}, err
		}
		r, size := utf8.DecodeRune(data[i:])
		if isPrintableResponseRune(r, size) {
			group.Write(data[i : i+size])
			printableBytes += size
			i += size
			continue
		}

		for i < len(data) {
			if err := checkContext(i); err != nil {
				return opaqueResponseTextViews{}, err
			}
			r, size = utf8.DecodeRune(data[i:])
			if isPrintableResponseRune(r, size) {
				break
			}
			i += size
		}
		flush()
	}
	flush()
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return opaqueResponseTextViews{}, err
		}
	}
	fragmented := ""
	if proseFragments >= 2 && proseBytes >= binaryResponseTextRunMinBytes {
		fragmented = proseChain.String()
	}
	encoded := ""
	if encodedFragments >= 2 && encodedBytes >= binaryResponseTextRunMinBytes {
		encoded = encodedChain.String()
	}
	decoded := decodeOpaqueResponseFragments(encodedParts)
	return opaqueResponseTextViews{retained: view.String(), fragmented: fragmented, encoded: encoded, decoded: decoded}, nil
}

func isOpaqueResponseEncodedFragment(fragment string) bool {
	hasData := false
	for _, r := range fragment {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), strings.ContainsRune("+/-_", r):
			hasData = true
		case r == '=':
		default:
			return false
		}
	}
	return hasData
}

func decodeOpaqueResponseFragments(fragments []string) string {
	if len(fragments) < 2 {
		return ""
	}
	var joined strings.Builder
	decodedBytes := 0
	decodedFragments := 0
	for _, fragment := range fragments {
		decoded, ok := decodeOpaqueResponseFragment(fragment)
		if !ok {
			continue
		}
		if decodedFragments > 0 {
			joined.WriteByte('\n')
		}
		joined.Write(decoded)
		decodedBytes += len(decoded)
		decodedFragments++
	}
	if decodedFragments < 2 || decodedBytes < binaryResponseTextRunMinBytes {
		return ""
	}
	return joined.String()
}

func decodeOpaqueResponseFragment(fragment string) ([]byte, bool) {
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.RawURLEncoding,
	} {
		if decoded, err := encoding.DecodeString(fragment); err == nil && len(decoded) > 0 && isPrintableText(decoded) {
			return decoded, true
		}
	}
	if decoded, err := hex.DecodeString(fragment); err == nil && len(decoded) > 0 && isPrintableText(decoded) {
		return decoded, true
	}
	return nil, false
}

// printableResponseASCII is 1 for each ASCII byte isPrintableResponseRune
// accepts.
var printableResponseASCII = func() [utf8.RuneSelf]uint8 {
	var table [utf8.RuneSelf]uint8
	for b := range table {
		if isPrintableResponseRune(rune(b), 1) {
			table[b] = 1
		}
	}
	return table
}()

func isPrintableResponseRune(r rune, size int) bool {
	// Unicode format characters include Tags and zero-width separators. Keep
	// them together so mixed encoded text reaches the normalization views.
	return (r != utf8.RuneError || size != 1) && (unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || r == '\t' || r == '\n' || r == '\r')
}

// matchDecodedNormalized runs all response scanning passes (primary, opt-space,
// vowel-fold) against decoded content. Without this, encoded payloads carrying
// vowel-substituted or zero-width-separated injection would bypass detection.
func (s *Scanner) matchDecodedNormalized(decoded, decodedViewLabel string, suppress coreResponseSuppressor) responseMatchSet {
	return s.matchDecodedNormalizedMemo(decoded, decodedViewLabel, suppress, nil)
}

func (s *Scanner) matchDecodedNormalizedMemo(decoded, decodedViewLabel string, suppress coreResponseSuppressor, memo *responseMatchMemo) responseMatchSet {
	return s.matchDecodedResponseViews(decoded, decodedViewLabel, suppress, responseMatchingPasses{
		memo:          memo,
		primary:       responseMatchingPass{s.responsePreFilter, s.responsePatterns},
		optionalSpace: responseMatchingPass{s.responseOptSpacePreFilter, s.responseOptSpacePatterns},
		vowelFold:     responseMatchingPass{s.responseVowelFoldPreFilter, s.responseVowelFoldPatterns},
	})
}

type responseMatchingPass struct {
	filter   *responsePreFilter
	patterns []*compiledPattern
}

type responseMatchingPasses struct {
	memo                              *responseMatchMemo
	primary, optionalSpace, vowelFold responseMatchingPass
}

func (p responseMatchingPass) match(content string, positions *matchingView, memo *responseMatchMemo) []ResponseMatch {
	if memo != nil && len(content) >= responseMemoMinBytes {
		return memo.matchPositioned(p.filter, p.patterns, content, positions, nil)
	}
	if positions == nil {
		return matchPatternsPreFiltered(p.filter, p.patterns, content)
	}
	view := responsePreFilterView{positions: positions}
	return matchPatternsPreFilteredWithMemo(p.filter, p.patterns, content, &view)
}

// A decoded value starts a new coordinate space. Its side passes can share
// search positions before the caller projects the findings to its carrier.
func (s *Scanner) matchDecodedResponseViews(decoded, decodedViewLabel string, suppress coreResponseSuppressor, passes responseMatchingPasses) responseMatchSet {
	normalized := passes.memo.normalize(decoded, matchingPrimary)
	var root *matchingView
	if len(normalized) >= responseMemoMinBytes {
		root = newMatchingView(normalized, s.responseMatchingLiterals)
	}
	if matches := filterCoreResponsePass(normalized, "", passes.primary.match(normalized, root, passes.memo), decodedViewLabel, suppress); len(matches) > 0 {
		return responseMatchSet{matches: matches, content: normalized}
	}
	if spaced := passes.memo.normalize(decoded, matchingSpaced); spaced != normalized {
		if matches := filterCoreResponsePass(spaced, "", passes.primary.match(spaced, root.transformed(matchingSpaced, spaced), passes.memo), spanViewLabel("invisible_spaced", decodedViewLabel), suppress); len(matches) > 0 {
			return responseMatchSet{matches: matches, content: spaced}
		}
	}
	if leeted := passes.memo.normalize(normalized, matchingLeet); leeted != normalized {
		if matches := filterCoreResponsePass(leeted, "", passes.primary.match(leeted, root.transformed(matchingLeet, leeted), passes.memo), spanViewLabel("leetspeak", decodedViewLabel), suppress); len(matches) > 0 {
			return responseMatchSet{matches: matches, content: leeted}
		}
	}
	if len(passes.optionalSpace.patterns) > 0 {
		if matches := filterCoreResponsePass(normalized, "", passes.optionalSpace.match(normalized, root, passes.memo), decodedViewLabel, suppress); len(matches) > 0 {
			return responseMatchSet{matches: matches, content: normalized}
		}
	}
	if len(passes.vowelFold.patterns) > 0 {
		folded := passes.memo.normalize(normalized, matchingVowel)
		if folded != normalized {
			if matches := filterCoreResponsePass(folded, normalized, passes.vowelFold.match(folded, root.transformed(matchingVowel, folded), passes.memo), vowelFoldViewLabel(decodedViewLabel), suppress); len(matches) > 0 {
				return responseMatchSet{matches: matches, content: folded}
			}
		}
	}
	return responseMatchSet{}
}

// ResponseScanningEnabled returns whether responses go through inspection.
// It never depends on wording rules: size limits, encodings that can't be
// decoded, event streams and inbound DLP need the pipeline when none run.
func (s *Scanner) ResponseScanningEnabled() bool {
	return s.core != nil || s.responseEnabled
}

// ResponseLayerEnabled reports whether the operator enabled the optional
// response scanning layer. Unlike ResponseScanningEnabled, the core floor does
// not count: without the layer, ResponseAction is the floor's block, which
// governs core pattern findings only.
func (s *Scanner) ResponseLayerEnabled() bool {
	return s.responseEnabled
}

// ResponseAction returns the configured response scanning action (strip, warn, block).
// When main response scanning is disabled, defaults to block. The global wording cap is applied inside the matcher.
func (s *Scanner) ResponseAction() string {
	if s.responseAction == "" && s.core != nil {
		return config.ActionBlock
	}
	return s.responseAction
}

// ObservedCoreMatch is one core-floor finding withheld from blocking by a
// declared operator exception, carried with the authorization that withheld it
// so the evidence names who accepted the risk and until when.
type ObservedCoreMatch struct {
	Match   ResponseMatch
	Host    string
	Reason  string
	Owner   string
	Expires string
}

// coreObserveHostFromTarget extracts the host a core-observe exception is
// matched against. Callers pass a full destination URL on every HTTP transport
// and a bare host on some MCP paths, so both are accepted. Anything that
// yields no host returns "", which means no exception can match and the floor
// keeps blocking.
func coreObserveHostFromTarget(target string) string {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return ""
	}
	if parsed, err := url.Parse(trimmed); err == nil && parsed.Hostname() != "" {
		return strings.ToLower(parsed.Hostname())
	}
	// A bare "host" or "host:port" never parses with a Hostname, so retry it
	// as an authority rather than treating it as unmatched.
	if parsed, err := url.Parse("//" + trimmed); err == nil && parsed.Hostname() != "" {
		return strings.ToLower(parsed.Hostname())
	}
	return ""
}
