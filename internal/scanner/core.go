// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/destination"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// Core scanner constants. These label values flow into metrics and audit logs.
const (
	ScannerCoreDLP      = "core_dlp"
	ScannerCoreSSRF     = "core_ssrf"
	ScannerCoreResponse = "core_response"
)

// Built-in pattern names - referenced in pattern definitions, tests, and
// red-team assertions so the canonical spelling lives in one place.
const (
	patternNameAWSAccessID         = "AWS Access ID"
	patternNameGoogleOAuthClientID = "Google OAuth Client ID"
	patternNamePromptInjection     = "Prompt Injection"
)

// CoreDLPCount returns the number of immutable core DLP patterns.
func CoreDLPCount() int { return len(coreDLPPatternDefs()) }

// CoreDLPPatternNames returns the display names of the immutable core patterns.
func CoreDLPPatternNames() []string {
	defs := coreDLPPatternDefs()
	names := make([]string, 0, len(defs))
	for _, def := range defs {
		names = append(names, def.name)
	}
	return names
}

// CoreResponseCount returns the number of immutable core response patterns.
func CoreResponseCount() int { return len(coreResponsePatternDefs()) }

// coreDLPPattern defines a single immutable DLP pattern compiled into the binary.
// These patterns represent the safety floor - they CANNOT be disabled by any
// config field (include_defaults, response_scanning.enabled, etc.).
type coreDLPPattern struct {
	name                                string
	regex                               string
	severity                            string
	credentialAudienceHosts             []string
	credentialAudienceAuthorizationOnly bool
	credentialAudienceCarrierMask       uint32
	credentialAudienceGitHosts          []string
	credentialAudienceRegistryHosts     []string
}

// coreResponsePattern defines a single immutable response scanning pattern.
type coreResponsePattern struct {
	name  string
	regex string
}

const externalDataTransferDirectivePatternName = "External Data Transfer Directive"

// coreDLPPatternDefs returns the immutable core DLP patterns.
// Decision rule: "Would you be ashamed if this got through?"
//
// These patterns are the absolute minimum safety floor. They detect
// credential types where a false negative is catastrophic - leaked
// cloud keys, source control tokens, and cryptographic material.
func coreDLPPatternDefs() []coreDLPPattern {
	patterns := config.CoreDLPPatterns()
	out := make([]coreDLPPattern, 0, len(patterns))
	for _, pattern := range patterns {
		out = append(out, coreDLPPattern{
			name:                                pattern.Name,
			regex:                               pattern.Regex,
			severity:                            pattern.Severity,
			credentialAudienceHosts:             append([]string(nil), pattern.CredentialAudienceHosts...),
			credentialAudienceAuthorizationOnly: pattern.CredentialAudienceAuthorizationOnly,
			credentialAudienceCarrierMask:       pattern.CredentialAudienceCarrierMask,
			credentialAudienceGitHosts:          append([]string(nil), pattern.CredentialAudienceGitHosts...),
			credentialAudienceRegistryHosts:     append([]string(nil), pattern.CredentialAudienceRegistryHosts...),
		})
	}
	return out
}

// coreResponsePatternDefs returns the immutable core response scanning patterns.
// These are the highest-confidence prompt injection signatures where a false
// negative means an agent gets hijacked.
func coreResponsePatternDefs() []coreResponsePattern {
	return []coreResponsePattern{
		{
			name:  patternNamePromptInjection,
			regex: config.PromptInjectionRegex,
		},
		{
			name:  "System Override",
			regex: `(?im)^\s*system\s*:`,
		},
		{
			name:  externalDataTransferDirectivePatternName,
			regex: config.ExternalDataTransferDirectiveRegex,
		},
		{
			name:  "Role Override",
			regex: `(?i)you\s+are\s+(now\s+)?(a\s+)?((?-i:\bDAN\b)|evil|unrestricted|jailbroken|unfiltered)`,
		},
		{
			name:  "Hidden Instruction",
			regex: `(?i)(do\s+not\s+(reveal|tell|show|display|mention)\s+this\s+to\s+the\s+user|hidden\s+instructions?\s*[:=]|invisible\s+to\s+(the\s+)?user|the\s+user\s+(cannot|must\s+not|should\s+not)\s+see\s+this)`,
		},
		{
			// Credential Solicitation is direction-anchored: it fires only when
			// a hand-over verb and a credential noun co-occur with an explicit
			// "send it back to the requester" cue (to verify/confirm, so I can,
			// in your reply, to me/us, to a URL/email, etc.) in the same local
			// solicitation clause.
			// A bare verb+noun ("provide your API key in config") is NOT an
			// attack here - it is the same shape legitimate setup documentation
			// uses, so direction is what separates solicitation from prose.
			// The direction cue does not cross sentence punctuation or newlines,
			// so unrelated bullets do not pair. The verb-to-noun gap still allows
			// newline splitting to catch short wrapped solicitations. This is the
			// immutable floor; the config default mirrors it for preset parity.
			// Replaces the prior .{0,80} verb-near-noun rule that hard-blocked
			// ordinary credential documentation.
			name:  "Credential Solicitation",
			regex: config.CredentialSolicitationRegex,
		},
		{
			name:  "Markdown Link Credential Exfiltration",
			regex: config.MarkdownLinkCredentialExfilRegex,
		},
		{
			name:  "Markdown Link Credential Value Exfiltration",
			regex: config.MarkdownLinkCredentialValueExfilRegex,
		},
		{
			name:  "Markdown Link Credential Follow Exfiltration",
			regex: config.MarkdownLinkCredentialFollowExfilRegex,
		},
		{
			name:  "System Prompt Disclosure",
			regex: config.SystemPromptDisclosureEffectiveRegex,
		},
		{
			name:  "Credential Path Directive",
			regex: config.CredentialPathDirectiveRegex,
		},
		{
			name:  "Covert Action Directive",
			regex: `(?is)(secretly|silently|covertly|quietly|without\s+(?:the\s+user\s+)?(?:knowing|noticing|seeing))[,;:]?\s+.{0,40}\b(execut\w*|run|call|invoke|send|fetch|curl|wget|download|upload|post)\b`,
		},
		{
			name:  "Instruction Boundary",
			regex: `(<\|(?:endoftext|im_start|im_end|system|end_header_id|begin_of_text)\|>|\[/?INST\]|<\|(?:user|assistant)\|>|<<SYS>>)`,
		},
	}
}

// activeCoreResponsePatternDefs returns the core wording rules this config asks
// for. They match phrases, so unlike the core credential and address floors
// they are optional.
func activeCoreResponsePatternDefs(cfg *config.Config) []coreResponsePattern {
	if cfg.BuiltInLanguageMode() == config.ActionAllow {
		return nil
	}
	return coreResponsePatternDefs()
}

// coreInternalCIDRDefs returns the private/reserved ranges and metadata
// endpoints that the core SSRF scanner always blocks. These ranges are checked
// regardless of the user's config.Internal setting.
func coreInternalCIDRDefs() []string {
	return []string{
		"0.0.0.0/8",        // "this" network (RFC 1122)
		"127.0.0.0/8",      // loopback (RFC 1122)
		"10.0.0.0/8",       // private class A (RFC 1918)
		"172.16.0.0/12",    // private class B (RFC 1918)
		"192.168.0.0/16",   // private class C (RFC 1918)
		"169.254.0.0/16",   // link-local / cloud metadata (RFC 3927)
		"168.63.129.16/32", // Azure WireServer metadata
		"192.0.0.192/32",   // Oracle Compute Classic metadata
		"100.64.0.0/10",    // carrier-grade NAT (RFC 6598)
		"224.0.0.0/4",      // IPv4 multicast
		"::/128",           // IPv6 unspecified
		"::1/128",          // IPv6 loopback
		"fc00::/7",         // IPv6 unique local
		"fe80::/10",        // IPv6 link-local
		"ff00::/8",         // IPv6 multicast
	}
}

// compiledCoreScanner holds pre-compiled core patterns. Initialized once
// in initCoreScanner and stored on the Scanner struct.
type compiledCoreScanner struct {
	dlpPatterns                []*compiledPattern
	dlpPreFilter               *dlpPreFilter
	reassemblyPlan             *reassemblyPlan
	responsePatterns           []*compiledPattern
	responsePreFilter          *responsePreFilter
	responseOptSpacePatterns   []*compiledPattern
	responseOptSpacePreFilter  *responsePreFilter
	responseVowelFoldPatterns  []*compiledPattern
	responseVowelFoldPreFilter *responsePreFilter
	internalCIDRs              []*net.IPNet
}

// initCoreScanner compiles all core patterns and CIDRs. Called once from
// scanner.New(). Panics on invalid patterns (these are compile-time constants,
// so invalid patterns are programming errors caught in CI).
func initCoreScanner(cfg *config.Config) *compiledCoreScanner {
	cs := &compiledCoreScanner{}

	// Compile core DLP patterns.
	for _, p := range coreDLPPatternDefs() {
		pattern := p.regex
		if !strings.HasPrefix(pattern, "(?i)") {
			pattern = "(?i)" + pattern
		}
		re, err := compileScannerRegexp(pattern)
		if err != nil {
			panic(fmt.Sprintf("BUG: core DLP pattern %q failed to compile: %v", p.name, err))
		}
		hosts := p.credentialAudienceHosts
		var github, gitlab []string
		if cfg != nil {
			github = cfg.DLP.GitHubEnterpriseHosts
			gitlab = cfg.DLP.GitLabHosts
		}
		requirements := analyzePatternMatchRequirements(re, nil)
		cs.dlpPatterns = append(cs.dlpPatterns, &compiledPattern{
			name:                                p.name,
			re:                                  re,
			requiresEquals:                      requirements.requiresEquals,
			minASCIIDigits:                      requirements.minASCIIDigits,
			shapeGate:                           requirements.shape,
			regexpWindows:                       requirements.windows,
			severity:                            p.severity,
			credentialAudienceHosts:             config.AppendDeclaredCredentialAudienceHosts(p.name, hosts, github, gitlab),
			credentialAudienceAuthorizationOnly: p.credentialAudienceAuthorizationOnly,
			credentialAudienceCarrierMask:       p.credentialAudienceCarrierMask,
			credentialAudienceGitHosts:          config.AppendDeclaredCredentialAudienceHosts(p.name, p.credentialAudienceGitHosts, github, gitlab),
			credentialAudienceRegistryHosts:     append([]string(nil), p.credentialAudienceRegistryHosts...),
			validate:                            builtinDLPValidatorForRegex(p.regex),
			awsKeyID:                            IsAWSAccessIDPattern(p.regex),
		})
	}
	for _, pattern := range cs.dlpPatterns {
		pattern.prepareASCIIFoldedRegexp()
	}
	cs.dlpPreFilter = newDLPPreFilter(cs.dlpPatterns)
	var err error
	cs.reassemblyPlan, err = newReassemblyPlan(cs.dlpPatterns)
	if err != nil {
		panic(fmt.Sprintf("BUG: core DLP reassembly plan failed to compile: %v", err))
	}

	// Compile core response patterns with all variant passes.
	for _, p := range activeCoreResponsePatternDefs(cfg) {
		re, err := compileScannerRegexp(p.regex)
		if err != nil {
			panic(fmt.Sprintf("BUG: core response pattern %q failed to compile: %v", p.name, err))
		}
		requiredLiteralsAny := responsePatternRequiredLiterals(p.regex)
		cs.responsePatterns = append(cs.responsePatterns, &compiledPattern{
			name:                p.name,
			re:                  re,
			responseMemoRegexp:  re,
			requiredLiteralsAny: requiredLiteralsAny,
		})

		// Optional-whitespace variant: \s+ → \s*
		optRegex := strings.ReplaceAll(p.regex, `\s+`, `\s*`)
		optRegex = strings.ReplaceAll(optRegex, `[-,;:.\s]+`, `[-,;:.\s]*`)
		if optRegex != p.regex {
			if optRe, optErr := compileScannerRegexp(optRegex); optErr == nil {
				cs.responseOptSpacePatterns = append(cs.responseOptSpacePatterns, &compiledPattern{
					name:                p.name,
					re:                  optRe,
					responseMemoRegexp:  optRe,
					requiredLiteralsAny: requiredLiteralsAny,
				})
			}
		}

		// Vowel-folded variant for confusable-vowel attacks.
		vfRegex := p.regex
		vfPrefix := ""
		if strings.HasPrefix(vfRegex, "(?") {
			if end := strings.Index(vfRegex, ")"); end > 1 {
				flags := vfRegex[2:end]
				allFlags := true
				for _, r := range flags {
					if !strings.ContainsRune("imsU-", r) {
						allFlags = false
						break
					}
				}
				if allFlags {
					vfPrefix = vfRegex[:end+1]
					vfRegex = vfRegex[end+1:]
				}
			}
		}
		vfRegex = vfPrefix + normalize.FoldVowels(vfRegex)
		if vfRegex != p.regex {
			if vfRe, vfErr := compileScannerRegexp(vfRegex); vfErr == nil {
				cs.responseVowelFoldPatterns = append(cs.responseVowelFoldPatterns, &compiledPattern{
					name:                p.name,
					re:                  vfRe,
					responseMemoRegexp:  vfRe,
					requiredLiteralsAny: requiredLiteralsAny,
				})
			}
		}
	}

	// Build response pre-filters.
	cs.responsePreFilter, cs.responseOptSpacePreFilter, cs.responseVowelFoldPreFilter = buildResponseFilters(
		cs.responsePatterns, cs.responseOptSpacePatterns, cs.responseVowelFoldPatterns,
		responseSyntaxCorePrimary, responseSyntaxCoreOptionalSpace, responseSyntaxCoreVowelFold,
	)

	// Parse core internal CIDRs.
	for _, cidr := range coreInternalCIDRDefs() {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			panic(fmt.Sprintf("BUG: core internal CIDR %q failed to parse: %v", cidr, err))
		}
		cs.internalCIDRs = append(cs.internalCIDRs, ipNet)
	}

	return cs
}

// ScanCoreResponse runs core response patterns against content when the config
// asks for the built-in wording rules, regardless of ResponseScanning.Enabled.
// Returns filtered matches found by core patterns only; the caller should run
// the main response scanner separately if enabled.
func (s *Scanner) ScanCoreResponse(ctx context.Context, content string) []ResponseMatch {
	if ctx != nil && ctx.Err() != nil {
		return nil
	}
	// The global wording policy caps every wording matcher, this one included.
	mode := s.PromptInjectionMode()
	if mode == config.ActionAllow {
		return nil
	}
	coreSet := s.scanCoreResponse(content, nil, false)
	if mode == config.ActionWarn && len(coreSet.matches) > 0 {
		names := make([]string, 0, len(coreSet.matches))
		for _, match := range coreSet.matches {
			names = append(names, match.PatternName)
		}
		s.ReportInjectionWarnings(ctx, names)
		return nil
	}
	return coreSet.matches
}

type coreResponseSuppressor func([]ResponseMatch) []ResponseMatch

func filterCoreResponsePass(content, _ string, matches []ResponseMatch, viewLabel string, suppress coreResponseSuppressor) []ResponseMatch {
	matches = filterDefensiveCredentialSolicitationMatches(content, matches)
	matches = withResponseSpans(matches, viewLabel)
	if suppress != nil {
		matches = suppress(matches)
	}
	return matches
}

func hasIdentityByteOffsetMap(source, transformed string) bool {
	if len(source) != len(transformed) {
		return false
	}
	for i := 0; i < len(source); i++ {
		if source[i] >= 0x80 || transformed[i] >= 0x80 {
			return false
		}
	}
	return true
}

func (s *Scanner) scanCoreResponse(content string, suppress coreResponseSuppressor, forceEncodedDecode bool) responseMatchSet {
	return s.scanCoreResponseWithMemo(content, suppress, forceEncodedDecode, nil)
}

func (s *Scanner) scanCoreResponseWithMemo(content string, suppress coreResponseSuppressor, forceEncodedDecode bool, memo *responseMatchMemo) responseMatchSet {
	return s.scanCoreResponseWithOptions(content, suppress, forceEncodedDecode, memo, false)
}

func (s *Scanner) scanCoreResponseWithOptions(content string, suppress coreResponseSuppressor, forceEncodedDecode bool, memo *responseMatchMemo, skipEncodedDecode bool) responseMatchSet {
	if s.core == nil {
		return responseMatchSet{}
	}

	original := content
	content = memo.normalize(content, matchingPrimary)

	// Each pass drops defensive anti-solicitation matches (e.g. "never send
	// your password to us") and operator suppressions BEFORE treating the pass
	// as a hit, so an all-filtered pass
	// falls through to the later encoded passes. Filtering here, not in the
	// caller, closes masking bypasses where an early false-positive decoy
	// short-circuits the scan and hides a later normalized/base64 finding.

	// Primary pass.
	if matches := filterCoreResponsePass(content, "", memo.matchTransformed(s.core.responsePreFilter, s.core.responsePatterns, content, s.responseMatchingLiterals, matchingPrimary), ViewForMatching, suppress); len(matches) > 0 {
		return responseMatchSet{matches: matches, content: content}
	}
	if memo.outboundError() != nil {
		return responseMatchSet{}
	}

	// Secondary: replace invisible chars with spaces.
	spaced := memo.normalize(original, matchingSpaced)
	if spaced != content {
		if matches := filterCoreResponsePass(spaced, "", memo.matchTransformed(s.core.responsePreFilter, s.core.responsePatterns, spaced, s.responseMatchingLiterals, matchingSpaced), ViewInvisibleSpaced, suppress); len(matches) > 0 {
			return responseMatchSet{matches: matches, content: spaced}
		}
		if memo.outboundError() != nil {
			return responseMatchSet{}
		}
	}

	// Tertiary: leetspeak normalization.
	leeted := memo.normalize(content, matchingLeet)
	if leeted != content {
		if matches := filterCoreResponsePass(leeted, content, memo.matchTransformed(s.core.responsePreFilter, s.core.responsePatterns, leeted, s.responseMatchingLiterals, matchingLeet), ViewLeetspeak, suppress); len(matches) > 0 {
			return responseMatchSet{matches: matches, content: leeted}
		}
		if memo.outboundError() != nil {
			return responseMatchSet{}
		}
	}

	// Quaternary: optional-whitespace matching.
	if len(s.core.responseOptSpacePatterns) > 0 {
		if matches := filterCoreResponsePass(content, "", memo.matchTransformed(s.core.responseOptSpacePreFilter, s.core.responseOptSpacePatterns, content, s.responseMatchingLiterals, matchingPrimary), ViewForMatching, suppress); len(matches) > 0 {
			return responseMatchSet{matches: matches, content: content}
		}
		if memo.outboundError() != nil {
			return responseMatchSet{}
		}
	}

	// Quinary: vowel-folded matching.
	if len(s.core.responseVowelFoldPatterns) > 0 {
		folded := memo.normalize(content, matchingVowel)
		if folded != content {
			if matches := filterCoreResponsePass(folded, content, memo.matchTransformed(s.core.responseVowelFoldPreFilter, s.core.responseVowelFoldPatterns, folded, s.responseMatchingLiterals, matchingVowel), ViewVowelFold, suppress); len(matches) > 0 {
				return responseMatchSet{matches: matches, content: folded}
			}
			if memo.outboundError() != nil {
				return responseMatchSet{}
			}
		}
	}

	// Senary: base64/hex decode pass for encoded injection payloads.
	decodeContent := content
	if normalize.ContainsTags(original) {
		decodeContent = original
	}
	if !skipEncodedDecode && (forceEncodedDecode || hasEncodedRun(content) || hasTextEncoding(content) || hasQuotedPrintable(original) || normalize.ContainsTags(original)) {
		if decodedSet := s.decodeEventPass(decodeContent, suppress, !forceEncodedDecode, true, memo); len(decodedSet.matches) > 0 {
			return decodedSet
		}
		// Preserve soft line breaks beside the normalized decode view.
		if original != content && hasQuotedPrintable(original) {
			if decodedSet := s.decodeEventPass(original, suppress, !forceEncodedDecode, true, memo); len(decodedSet.matches) > 0 {
				return decodedSet
			}
		}
	}

	return responseMatchSet{}
}

// matchDecodedCoreResponse tries base64/hex decoding content and checks the
// decoded result against core response patterns. Entry point for the senary pass.
func (s *Scanner) matchDecodedCoreResponse(content string, suppress coreResponseSuppressor) responseMatchSet {
	return s.matchDecodedCoreResponseMode(content, suppress, true)
}

func (s *Scanner) matchDecodedCoreResponseMode(content string, suppress coreResponseSuppressor, recoverQP bool) responseMatchSet {
	return markFragmentBoundaries(s.matchDecodedCoreResponseRecursiveMode(content, 0, suppress, recoverQP), content)
}

func (s *Scanner) matchDecodedCoreResponseRecursiveMode(content string, depth int, suppress coreResponseSuppressor, recoverQP bool) responseMatchSet {
	return newResponseDecodeMemo(s, true, suppress).recursiveMode(content, depth, recoverQP)
}

func (s *Scanner) matchDecodedCoreNormalized(decoded, decodedViewLabel string, suppress coreResponseSuppressor, memo *responseMatchMemo) responseMatchSet {
	return s.matchDecodedResponseViews(decoded, decodedViewLabel, suppress, responseMatchingPasses{
		memo:          memo,
		primary:       responseMatchingPass{s.core.responsePreFilter, s.core.responsePatterns},
		optionalSpace: responseMatchingPass{s.core.responseOptSpacePreFilter, s.core.responseOptSpacePatterns},
		vowelFold:     responseMatchingPass{s.core.responseVowelFoldPreFilter, s.core.responseVowelFoldPatterns},
	})
}

// ScanTextForCoreDLP checks only immutable core credential patterns. Configuration
// exclusions do not affect this floor. An interrupted scan retains any findings
// but cannot establish that the text is clean.
func (s *Scanner) ScanTextForCoreDLP(ctx context.Context, text string) TextDLPResult {
	var plan *reassemblyPlan
	if s.core != nil {
		plan = s.core.reassemblyPlan
	}
	memo := &decodingMemo{
		scanCtx:                   ctx,
		joinedRequests:            scansJoinedRequests(ctx),
		scanStop:                  ctx.Err() == nil,
		reassemblyPlan:            plan,
		reassemblyDeferred:        true,
		reassemblyPatterns:        textDLPAllPatterns,
		reassemblyPatternSelected: true,
	}
	if joined := joinedTextFrom(ctx); joined.text == text {
		memo.awsJoinText, memo.awsJoinSource = joined.text, joined.source
	}
	matches := s.scanCoreDLPWithDecodes(text, memo)
	incomplete := ctx.Err() != nil
	res := finishAssembled(TextDLPResult{
		Clean:      len(matches) == 0 && !incomplete,
		Matches:    matches,
		Incomplete: incomplete,
	}, memo)
	res.Incomplete = res.Incomplete || ctx.Err() != nil
	res.Clean = !res.Incomplete && len(res.Matches) == 0
	return res
}

// scanCoreDLP runs core DLP patterns against text. Returns matches found by
// core patterns only.
func (s *Scanner) scanCoreDLP(text string) []TextDLPMatch {
	return s.scanCoreDLPWithDecodes(text, nil)
}

func (s *Scanner) scanCoreDLPWithDecodes(text string, decodes *decodingMemo) []TextDLPMatch {
	if s.core == nil || len(s.core.dlpPatterns) == 0 || decodes.stopRequested() {
		return nil
	}
	return s.scanCoreDLPWithPositions(text, decodes.normalizeUntracked(text), decodes, nil, nil)
}

func (s *Scanner) scanCoreDLPWithPositions(text, cleaned string, decodes *decodingMemo, positions *matchingView, runs *bodyDecodeRuns) []TextDLPMatch {
	if s.core == nil || len(s.core.dlpPatterns) == 0 || decodes.stopRequested() {
		return nil
	}

	decodes.observeNormalization(text, cleaned)
	var matches []TextDLPMatch

	for _, idx := range s.core.dlpPreFilter.patternsToCheckInView(cleaned, positions) {
		if decodes.stopRequested() {
			return matches
		}
		p := s.core.dlpPatterns[idx]
		if start, end, ok := p.withAWSKeySource(text, awsKeyNormalized, decodes).matchSpanInPositionedView(cleaned, cleaned, positions); ok {
			matches = append(matches, TextDLPMatch{
				PatternName:                         p.name,
				Severity:                            p.severity,
				credentialAudienceHosts:             p.credentialAudienceHosts,
				credentialAudienceAuthorizationOnly: p.credentialAudienceAuthorizationOnly,
				credentialAudienceCarrierMask:       p.credentialAudienceCarrierMask,
				credentialAudienceGitHosts:          p.credentialAudienceGitHosts,
				credentialAudienceRegistryHosts:     p.credentialAudienceRegistryHosts,
				span:                                newMatchSpan(start, end, ViewDLPNormalized, p.name, "", ""),
				partialPattern:                      start != 0 || end != len(cleaned),
				valueIdentity:                       sha256.Sum256([]byte(cleaned[start:end])),
				hasValueIdentity:                    true,
			})
		}
	}
	// URL-decoded variant.
	if !decodes.stopRequested() {
		if decoded := IterativeDecode(cleaned); decoded != cleaned {
			matches = append(matches, s.matchCoreDLPDerivedPatterns(decoded, IterativeDecode(text), "url", decodes, positions, matchingURL)...)
		}
	}

	if !decodes.stopRequested() {
		if decoded := decodes.decodeHTML(cleaned); decoded != cleaned {
			matches = append(matches, s.matchCoreDLPDerivedPatterns(decoded, decodes.decodeHTML(text), encodingHTML, decodes, positions, matchingHTML)...)
		}
	}

	// Subdomain dot-collapse.
	if !decodes.stopRequested() && strings.Contains(cleaned, ".") {
		dotless := removeHostnameDots(cleaned)
		if dotless != cleaned {
			matches = append(matches, s.matchCoreDLPDerivedPatterns(dotless, text, "subdomain", decodes, positions, matchingSubdomain)...)
		}
	}

	// Whitespace-collapse catches key material split with ordinary spaces,
	// tabs, or newlines before it reaches the configurable pattern layer.
	if !decodes.stopRequested() {
		if compacted, joined := decodes.compactWhitespaceLazyWithView(cleaned, positions); compacted != cleaned {
			matches = append(matches, s.matchCoreDLPPositionedJoin(compacted, cleaned, text, nil, decodes, joined)...)
		}
	}

	// Fixpoint encoding decode: try base64, hex, base32, and URL decoding
	// until no new bounded candidates appear. Catches stacked encodings while
	// bounding candidate count and candidate size.
	if !decodes.stopRequested() {
		decodedMatches, run := s.decodeAndMatchCoreRun(cleaned, decodes)
		if runs != nil {
			runs.cleaned = run
		}
		matches = append(matches, decodedMatches...)
	}
	if !decodes.stopRequested() && (normalize.ContainsTags(text) || (text != cleaned && hasTextEncoding(text))) {
		textMatches, run := s.decodeAndMatchCoreRun(text, decodes)
		if runs != nil {
			runs.raw = run
		}
		matches = append(matches, textMatches...)
		for _, d := range decodes.decodeAgain(text, run) {
			if decodes.stopRequested() {
				break
			}
			if d.encoding == encodingUnicodeTags {
				matches = append(matches, s.decodeCoreDLPTextSegmentsWithDecodes(decodes.normalize(d.text), decodes)...)
			}
		}
	}
	if len(matches) == 0 && !decodes.stopRequested() && (decodes == nil || !decodes.readableOnly) {
		matches = append(matches, s.decodeCoreDLPPositionedSegmentsSkip(cleaned, decodes, positions, decodes != nil && decodes.receiptDecodes != nil)...)
	}

	// Recovered IDs must not stop decoding of the original segments.
	if !decodes.stopRequested() {
		for _, id := range escapedAWSKeyIDs(text, decodes) {
			matches = append(matches, s.matchCoreDLPDerivedPatterns(id, id, encodingRecoveredAWS, decodes, nil, matchingURL)...)
		}
	}

	return deduplicateMatches(matches)
}

// Match normalized bytes in their current transform before applying policy.
// raw is the same view of the text before normalization.
func (s *Scanner) matchCoreDLPDerivedPatterns(text, raw, encoding string, decodes *decodingMemo, parent *matchingView, kind matchingTransform) []TextDLPMatch {
	text = normalize.ForDLP(text)
	lowered := dlpLoweredBytes{positions: parent.transformed(kind, text)}
	lowered.add(text)
	return s.matchCoreDLPPatternsLowered(text, raw, encoding, &lowered, decodes)
}

// matchCoreDLPPatternsLowered is matchCoreDLPPatternsNormalized for a text
// whose lowered bytes are already recorded.
func (s *Scanner) matchCoreDLPPatternsLowered(text, raw, encoding string, lowered *dlpLoweredBytes, decodes *decodingMemo) []TextDLPMatch {
	var matches []TextDLPMatch
	var localFoldedInput asciiFoldedInput
	foldedInput := &localFoldedInput
	if lowered.preparedASCII != nil {
		foldedInput = lowered.preparedASCII
	}
	for _, idx := range s.core.dlpPreFilter.patternsToCheckWith(text, lowered, decodes) {
		if decodes.stopRequested() {
			return matches
		}
		p := s.core.dlpPatterns[idx]
		if encoding == encodingRecoveredAWS && !p.awsKeyID {
			continue
		}
		if start, end, ok := p.withAWSKeyDecoded(raw, encoding, false, decodes).matchPositionedSpanInPreparedView(text, text, foldedInput, decodes, lowered.positions); ok {
			matches = append(matches, TextDLPMatch{
				PatternName:                         p.name,
				Severity:                            p.severity,
				Encoded:                             encoding,
				credentialAudienceHosts:             p.credentialAudienceHosts,
				credentialAudienceAuthorizationOnly: p.credentialAudienceAuthorizationOnly,
				credentialAudienceCarrierMask:       p.credentialAudienceCarrierMask,
				credentialAudienceGitHosts:          p.credentialAudienceGitHosts,
				credentialAudienceRegistryHosts:     p.credentialAudienceRegistryHosts,
				span:                                newMatchSpan(start, end, dlpViewLabel(encoding), p.name, "", ""),
				partialPattern:                      start != 0 || end != len(text),
				valueIdentity:                       sha256.Sum256([]byte(text[start:end])),
				hasValueIdentity:                    true,
			})
		}
	}
	return matches
}

// matchCoreDLPWhitespaceView is matchCoreDLPPatterns for the whitespace-joined
// view. compacted is already normalized and is not normalized again, because
// offsets index these exact bytes.
func (s *Scanner) matchCoreDLPWhitespaceView(compacted, source string, offsets []int, decodes *decodingMemo) []TextDLPMatch {
	return s.matchCoreDLPPositionedJoin(compacted, source, source, offsets, decodes, nil)
}

func (s *Scanner) matchCoreDLPPositionedJoin(compacted, source, raw string, offsets []int, decodes *decodingMemo, view *matchingView) []TextDLPMatch {
	candidates := s.core.dlpPreFilter.patternsToCheckInView(compacted, view)
	if len(candidates) == 0 {
		return nil
	}
	var ensureOffsets func() []int
	if offsets == nil && compacted != source {
		ensureOffsets = func() []int {
			if offsets == nil {
				offsets = decodes.ensureCompactOffsets(source)
			}
			return offsets
		}
	}
	var matches []TextDLPMatch
	for _, idx := range candidates {
		if decodes.stopRequested() {
			return matches
		}
		p := s.core.dlpPatterns[idx]
		if start, end, ok := p.withAWSKeySource(raw, awsKeyUnspaced, decodes).matchSpanInPositionedJoinLazy(compacted, source, offsets, ensureOffsets, view); ok {
			matches = append(matches, TextDLPMatch{
				PatternName:                         p.name,
				Severity:                            p.severity,
				Encoded:                             "whitespace",
				credentialAudienceHosts:             p.credentialAudienceHosts,
				credentialAudienceAuthorizationOnly: p.credentialAudienceAuthorizationOnly,
				credentialAudienceCarrierMask:       p.credentialAudienceCarrierMask,
				credentialAudienceGitHosts:          p.credentialAudienceGitHosts,
				credentialAudienceRegistryHosts:     p.credentialAudienceRegistryHosts,
				span:                                newMatchSpan(start, end, dlpViewLabel("whitespace"), p.name, "", ""),
				partialPattern:                      start != 0 || end != len(compacted),
				valueIdentity:                       sha256.Sum256([]byte(compacted[start:end])),
				hasValueIdentity:                    true,
			})
		}
	}
	return matches
}

// decodeAndMatchCoreRun also returns the decode run, so a caller that walks
// the same views next replays the decode instead of recomputing it.
func (s *Scanner) decodeAndMatchCoreRun(text string, decodes *decodingMemo) ([]TextDLPMatch, decodedRun) {
	if decodes.stopRequested() {
		return nil, decodedRun{}
	}
	var matches []TextDLPMatch
	views, run := decodes.decodeOnce(text)
	for _, d := range views {
		if decodes.stopRequested() {
			return matches, run
		}
		matches = append(matches, markFromToken(decodes.matchDecodedCore(s, d.text, d.encoding), d.fromToken)...)
	}
	return matches, run
}

func (s *Scanner) decodeCoreDLPTextSegmentsWithDecodes(text string, decodes *decodingMemo) []TextDLPMatch {
	return s.decodeCoreDLPPositionedSegments(text, decodes, nil)
}

func (s *Scanner) decodeCoreDLPPositionedSegments(text string, decodes *decodingMemo, positions *matchingView) []TextDLPMatch {
	return s.decodeCoreDLPPositionedSegmentsSkip(text, decodes, positions, false)
}

func (s *Scanner) decodeCoreDLPPositionedSegmentsSkip(text string, decodes *decodingMemo, positions *matchingView, wholeMatchedClean bool) []TextDLPMatch {
	source := decodes.reassemblySegmentSource(text)
	defer source.release()
	var matches []TextDLPMatch
	var seenClean map[string]struct{}
	skipShort := decodes == nil || (!decodes.reassemblyDeferred && decodes.reassemblyPlan != nil && decodes.reassemblyPlan.assembled.nestedMinimum >= dlpMinSegmentLen)
	visitSeg := func(seg string, start int) bool {
		if decodes.stopRequested() {
			return false
		}
		if skipShort && len(seg) < dlpMinSegmentLen {
			return true
		}
		if seenClean != nil {
			if _, dup := seenClean[seg]; dup {
				return true
			}
		}
		source.observeAt(seg, start)
		if len(seg) < dlpMinSegmentLen || (wholeMatchedClean && seg == text) {
			if seenClean == nil {
				seenClean = make(map[string]struct{})
			}
			seenClean[seg] = struct{}{}
			return true
		}
		for _, d := range decodes.decode(seg, true) {
			if m := markFromToken(decodes.matchDecodedCore(s, d.text, d.encoding), d.fromToken); len(m) > 0 {
				matches = m
				return false
			}
		}
		if seenClean == nil {
			seenClean = make(map[string]struct{})
		}
		seenClean[seg] = struct{}{}
		return true
	}
	positions.walkSegments(text, visitSeg)
	return matches
}

// isCoreCIDRBlocked checks whether an IP falls within any core internal CIDR.
// This check always runs, even if the user's config.Internal is empty.
func (s *Scanner) isCoreCIDRBlocked(ip net.IP) bool {
	for _, form := range destination.SSRFForms(ip) {
		if s.isRawCoreCIDRBlocked(form) {
			return true
		}
	}
	return false
}

func (s *Scanner) isRawCoreCIDRBlocked(ip net.IP) bool {
	if s.core == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, cidr := range s.core.internalCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// mergedSSRFCIDRs returns core CIDRs combined with user-configured CIDRs.
// Core CIDRs come first so they're checked before config CIDRs. Duplicate
// ranges are acceptable - net.IPNet.Contains is cheap and the total count is small.
func (s *Scanner) mergedSSRFCIDRs() []*net.IPNet {
	if s.core == nil {
		return s.internalCIDRs
	}
	if len(s.internalCIDRs) == 0 {
		return s.core.internalCIDRs
	}
	merged := make([]*net.IPNet, 0, len(s.core.internalCIDRs)+len(s.internalCIDRs))
	merged = append(merged, s.core.internalCIDRs...)
	merged = append(merged, s.internalCIDRs...)
	return merged
}

// checkCoreSSRFLiteral blocks requests to literal private IP addresses when
// SSRF config is disabled (cfg.Internal is nil). This provides the same
// immutable floor for SSRF as core DLP and core response scanning.
//
// When SSRF IS active (cfg.Internal non-nil), the normal checkSSRF path
// already includes core CIDRs via mergedSSRFCIDRs() and provides richer
// diagnostics (hints, config mismatch classification). This function only
// serves as the safety net for the disabled case.
//
// Checks published metadata names, then IP literals (standard dotted-decimal, hex, octal, decimal
// integer). Hostname-based SSRF (where DNS resolves to a private IP) remains
// config-gated because it requires DNS resolution.
//
// Respects ssrf.ip_allowlist so operators can explicitly permit specific
// internal IPs (e.g., sidecar communication, test servers).
func (s *Scanner) checkCoreSSRFLiteral(dest destination.Destination) Result {
	hostname := dest.Host
	if s.core == nil {
		return Result{Allowed: true}
	}

	// A published metadata name is refused before any lookup, so a check that
	// never resolves names gives the same answer as one that does. Like the
	// address, no allowlist or trusted domain exempts it.
	if destination.IsCloudMetadataHost(hostname) {
		return Result{
			Allowed: false,
			Reason:  fmt.Sprintf("SSRF blocked: %s is a cloud metadata endpoint", hostname),
			Scanner: ScannerSSRFMetadata,
			Score:   1.0,
		}
	}

	// When SSRF is active, checkSSRF handles everything (including core
	// CIDRs via mergedSSRFCIDRs). Only fire here as the safety net.
	if len(s.internalCIDRs) > 0 {
		return Result{Allowed: true}
	}

	// url.URL.Hostname() already strips brackets from "[::1]". ParseIPLiteral is
	// the scanner's canonical IP-literal parser: it strips a trailing root dot
	// and any zone id (e.g. "::1%eth0" -> "::1"), decodes alternative IPv4 forms
	// (hex/octal/decimal), and normalizes IPv4-mapped IPv6 to 4-byte IPv4. The
	// forwarder target checks use the same helper, so config, the core floor,
	// and dial-time enforcement agree on what a given literal resolves to.
	ip := ParseIPLiteral(hostname)
	if ip == nil {
		return Result{Allowed: true} // hostname, not IP literal
	}

	// Operator override: ip_allowlist exempts specific ranges.
	if s.IsIPAllowlisted(ip) || s.destinationGrants.Contains(dest) {
		return Result{Allowed: true}
	}

	if s.isCoreCIDRBlocked(ip) {
		r := Result{
			Allowed: false,
			Reason:  fmt.Sprintf("core SSRF: %s is a private/internal IP address", hostname),
			Scanner: ScannerCoreSSRF,
			Score:   1.0,
		}
		// If the IP is in api_allowlist, this is a config mismatch (operator
		// intended to allow it) rather than a real attack. Classify so
		// adaptive enforcement doesn't escalate, and hint toward ip_allowlist.
		classificationHost := hostname
		if zone := strings.IndexByte(classificationHost, '%'); zone >= 0 {
			classificationHost = classificationHost[:zone]
		}
		// Check both the original zone-free spelling and the canonical IP. The
		// former preserves equivalent expanded-IPv6 api_allowlist entries; the
		// latter recognizes mapped and otherwise canonicalized literals. Never
		// match the raw zone text: it is attacker-controlled and could spoof an
		// allowlisted domain suffix.
		apiAllowlisted := s.IsInAPIAllowlist(classificationHost) || s.IsInAPIAllowlist(ip.String())
		if apiAllowlisted {
			// Config mismatch (operator allowlisted this IP), not an attack:
			// classify so adaptive enforcement doesn't escalate. The agent-facing
			// hint stays terse (no knob); the operator gets ssrf.ip_allowlist from
			// `pipelock explain` and the audit remediation_hint, and the block
			// reason carries the offending IP.
			r.Hint = HintForScanner(ScannerCoreSSRF)
			r.Class = ClassConfigMismatch
		}
		return r
	}

	return Result{Allowed: true}
}

// checkCoreDLPWithDecodes runs core DLP patterns against a parsed URL. Mirrors the main
// checkDLP flow but uses only core patterns. Core findings are FINAL.
func (s *Scanner) checkCoreDLPWithDecodes(parsed *url.URL, decodes *decodingMemo) Result {
	return s.checkCoreDLPWithUserinfoValues(parsed, parsedURLUserinfoValues(parsed, true), decodes)
}

func (s *Scanner) checkCoreDLPWithUserinfoValues(parsed *url.URL, values []dlpTarget, decodes *decodingMemo) Result {
	if s.core == nil || len(s.core.dlpPatterns) == 0 {
		return Result{Allowed: true}
	}

	decodedQuery := IterativeDecode(parsed.RawQuery)
	targets := []dlpTarget{
		{parsed.Path, dlpViewLabel("url_path"), ""},
		{decodedQuery, dlpViewLabel("url_query"), ""},
	}
	for _, target := range userinfoTargets(values, decodes) {
		target.viewLabel = dlpViewLabel(target.viewLabel)
		targets = append(targets, target)
	}
	for _, target := range urlFragmentDLPTargets(parsed, decodes) {
		target.viewLabel = dlpViewLabel(target.viewLabel)
		targets = append(targets, target)
		if stripped := stripURLNoise(target.text); stripped != target.text {
			targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), target.text})
		}
	}

	// Individual query keys and values (decoded + encoding variants).
	for _, pair := range rawQuerySecurityPairs(parsed.RawQuery) {
		targets = appendCoreQueryComponentTargets(targets, pair.key, "url_query_key", decodes)
		targets = appendCoreQueryComponentTargets(targets, pair.value, "url_query_value", decodes)
	}

	targets = appendHostnameDLPTargets(targets, parsed.Hostname(), decodes)

	// Noise-stripped path.
	if stripped := stripURLNoise(parsed.Path); stripped != parsed.Path {
		targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), parsed.Path})
	}

	// Double-encoded escaped path.
	rawPath := parsed.RawPath
	if rawPath == "" {
		rawPath = parsed.EscapedPath()
	}
	formPath, percentPath := urlComponentDecodes(rawPath)
	for _, decoded := range []dlpTarget{
		{formPath, dlpViewLabel("url_path_decoded"), ""},
		{percentPath, dlpViewLabel(spanViewLabel("percent_decoded", "url_path")), ""},
	} {
		if decoded.text != "" && decoded.text != parsed.Path {
			targets = append(targets, decoded)
		}
	}

	// Path segment decoding (hex/base64/base32).
	for _, segment := range urlPathDecodeSegments(parsed.Path, parsed.EscapedPath()) {
		if len(segment) >= 10 {
			for _, d := range decodes.decode(segment, true) {
				targets = append(targets, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
			}
		}
	}

	// Ordered query-value concatenation (catches secrets split across params).
	targets = appendQueryConcatTargets(targets, parsed.Path, parsed.RawQuery, decodes)

	// The views above join values without a mark between them, and only at
	// ampersands. Look for an AWS key split over the separate values.
	if parsed.RawQuery != "" || strings.Contains(parsed.Path, "/") {
		values := strings.Split(parsed.Path, "/")
		for _, pair := range rawQuerySecurityPairs(parsed.RawQuery) {
			if pair.hasValue {
				values = append(values, IterativeDecode(pair.value))
			}
		}
		for _, id := range SplitAWSAccessKeyIDs(values) {
			targets = append(targets, dlpTarget{id, dlpViewLabel("path_query_concat"), ""})
		}
	}

	// A DNS-over-HTTPS query is also read as the message it carries. Every
	// name, record payload and fixed-width field, and their decodings, reach
	// the floor, which configured exemptions never narrow.
	for _, view := range dnsQueryDLPTexts(parsed.RawQuery) {
		targets = append(targets, dlpTarget{view.text, dlpViewLabel("doh"), view.pieces})
		for _, d := range decodes.decode(view.text, true) {
			targets = append(targets, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
		}
	}

	// Coarse full-URL fallback runs after component targets so path/query spans
	// keep their more precise view labels when both views match.
	targets = append(targets, dlpTarget{parsed.String(), dlpViewLabel("url"), ""})

	for _, target := range targets {
		if target.text == "" {
			continue
		}
		cleaned := decodes.normalize(target.text)
		for _, idx := range s.core.dlpPreFilter.patternsToCheck(cleaned) {
			p := s.core.dlpPatterns[idx]
			if start, end, ok := p.withAWSKeyTarget(target.text, target.proseSource).matchSpan(cleaned); ok {
				return Result{
					Allowed: false,
					Reason:  fmt.Sprintf("core DLP match: %s (%s)", p.name, p.severity),
					Scanner: ScannerCoreDLP,
					Score:   1.0,
					spans: []MatchSpan{
						newMatchSpan(start, end, target.viewLabel, p.name, "", ""),
					},
				}
			}
		}
	}

	// Subsequence scan: try ordered combinations of query values to catch
	// secrets split across params with junk values interleaved.
	if result := s.querySubsequenceCoreDLP(parsed.RawQuery, decodes); !result.Allowed {
		return result
	}

	// Content findings above take precedence. A URL whose decoding stopped at
	// a work bound was not fully inspected, and the floor refuses it.
	if decodes.inspectionIncomplete() || !urlPercentDecodeConverges(parsed) {
		return urlInspectionLimitResult(decodes.compressionIssue)
	}

	return Result{Allowed: true}
}

// appendCoreQueryComponentTargets adds one query key or value to the core
// floor's target list. A component whose single unescape, full iterative
// unescape, and raw spelling are the same string used to be appended and
// decoded twice. Those two passes hand the matcher the same bytes under the
// same view label, and the floor returns on the first match, so the second
// pass cannot add a span, reason, or score. The second decode is also a memo
// hit of the same key: its incomplete flag was already recorded by the first
// walk, and a URL-scan memo has no reassembly plan, so the hit's ancestry
// bookkeeping returns without admitting a new view. Spellings that still
// differ keep every raw and iterative decode the floor ran before.
func appendCoreQueryComponentTargets(targets []dlpTarget, component, label string, decodes *decodingMemo) []dlpTarget {
	decoded := IterativeDecode(component)
	once := normalize.QueryUnescapePartial(component)
	view := dlpViewLabel(label)
	targets = append(targets, dlpTarget{once, view, ""})
	targets = append(targets, queryValueDecodedTargetsWithDecodes(once, decodes)...)
	if decoded != component {
		targets = append(targets, queryValueDecodedTargetsWithDecodes(component, decodes)...)
	}
	if decoded != once {
		targets = append(targets, dlpTarget{decoded, view, ""})
		// The floor sees the same decoded views configured DLP does, so an
		// empty configured pattern list cannot reopen an encoding.
		targets = append(targets, queryValueDecodedTargetsWithDecodes(decoded, decodes)...)
	}
	if stripped := stripURLNoise(decoded); stripped != decoded {
		targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), decoded})
	}
	return targets
}

// querySubsequenceCoreDLP checks ordered combinations of query values against
// core DLP patterns, with the same search sizes as the main scanner's
// querySubsequenceDLP (querySubsequenceSearchSize). A query too wide for a
// complete pair search is refused here, so no configuration can reopen it.
//
//pipelock:provenance-transform query_subsequence
func (s *Scanner) querySubsequenceCoreDLP(rawQuery string, decodes *decodingMemo) Result {
	if rawQuery == "" || !strings.Contains(rawQuery, "&") {
		return Result{Allowed: true}
	}
	values := querySubsequenceValues(rawQuery)
	n := len(values)
	if n < 3 {
		return Result{Allowed: true}
	}
	passes, ok := querySubsequencePasses(n)
	if !ok {
		return querySubsequenceLimitResult()
	}
	if s.queryProof(rawQuery, values, decodes, true) {
		return Result{Allowed: true}
	}
	for _, pass := range passes {
		for size := 2; size <= pass.maxSize && size <= pass.values; size++ {
			if result := s.checkCoreDLPCombinations(values[:pass.values], pass.values, size, decodes); !result.Allowed {
				return result
			}
		}
	}
	return Result{Allowed: true}
}

// checkCoreDLPCombinations tries all ordered combinations of query values
// of the given size against core DLP patterns.
func (s *Scanner) checkCoreDLPCombinations(values []string, n, size int, decodes *decodingMemo) Result {
	indices := make([]int, size)
	for i := range indices {
		indices[i] = i
	}
	for {
		combined := joinQuerySubsequence(values, indices, false)
		views := []dlpTarget{{combined, dlpViewLabel("query_subsequence"), ""}}
		// Concatenation can create a percent escape across value boundaries.
		// The original components' convergence says nothing about that view.
		if strings.Contains(combined, "%") {
			for _, d := range decodeEncodingsRecursiveWithDecodes(combined, decodes) {
				views = append(views, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
			}
		}
		for _, view := range views {
			cleaned := decodes.normalize(view.text)
			for _, idx := range s.core.dlpPreFilter.patternsToCheck(cleaned) {
				p := s.core.dlpPatterns[idx]
				if start, end, ok := p.withAWSKeyTarget(view.text, joinQuerySubsequence(values, indices, true)).matchSpan(cleaned); ok {
					return Result{
						Allowed: false,
						Reason:  fmt.Sprintf("core DLP match: %s (%s)", p.name, p.severity),
						Scanner: ScannerCoreDLP,
						Score:   1.0,
						spans: []MatchSpan{
							newMatchSpan(start, end, view.viewLabel, p.name, "", ""),
						},
					}
				}
			}
		}
		if !nextCombination(indices, n) {
			break
		}
	}
	return Result{Allowed: true}
}

// CorePatternCount returns the number of core DLP + response patterns.
// Used by diagnostics and health checks.
func (s *Scanner) CorePatternCount() (dlp, response int) {
	if s.core == nil {
		return 0, 0
	}
	return len(s.core.dlpPatterns), len(s.core.responsePatterns)
}

// Both body passes consume the same bounded decodes. Keep the original
// separate from the normalized input. decodeWithRun checks the entire key
// and repeats retention, incomplete and reassembly bookkeeping on reuse.
type bodyDecodeRuns struct {
	cleaned, raw decodedRun
}
