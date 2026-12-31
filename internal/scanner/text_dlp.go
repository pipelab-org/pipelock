// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"iter"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// textURLTokenRe matches URL tokens (http/https/ws/wss/ftp) so their hostnames
// can be run through the pre-DNS structural exfil check. Conservative on
// purpose: only scheme-prefixed URLs are extracted, so arbitrary dotted text
// is not treated as a hostname.
var textURLTokenRe = regexp.MustCompile(carddlp.URLPattern)

// textURLTokenSeparator is a literal every textURLTokenRe match contains.
// Text without it holds no URL token, so callers skip the regex.
const textURLTokenSeparator = "://"

// officialAWSExampleCredentialDocMarkers are documentation-context phrases that,
// when present OUTSIDE the credential literal's own byte span, mark the AWS
// example key/secret as documentation rather than a live secret. They are
// deliberately DISTINCT phrases (each contains "credential" or an equally
// specific doc cue) rather than bare common words: a bare "example" or "sample"
// would match ordinary hostnames like api.vendor.example and non-doc prose,
// exempting the example key in contexts that are not documentation.
var officialAWSExampleCredentialDocMarkers = []string{
	"example credential",
	"example credentials",
	"sample credential",
	"dummy credential",
	"placeholder credential",
	"test credential",
	"fake credential",
	"not a real credential",
	"official aws example",
	"replace these with your actual credentials",
}

type textHostView struct {
	host      string
	start     int
	end       int
	viewLabel string
}

type textByteSpan struct {
	start int
	end   int
}

// extractHostsFromTextViews pulls de-duplicated hostnames out of URL tokens in
// multiple text views. Callers pass both raw and DLP-normalized text so URL
// extraction gets the same invisible/control/confusable hardening as pattern DLP.
func extractHostsFromTextViews(views ...spanTextView) []textHostView {
	seen := make(map[string]struct{})
	var hosts []textHostView
	for _, view := range views {
		extractHostsFromOneText(view, seen, &hosts)
	}
	return hosts
}

func extractHostsFromOneText(view spanTextView, seen map[string]struct{}, hosts *[]textHostView) {
	text := view.text
	if !strings.Contains(text, textURLTokenSeparator) {
		return
	}
	locs := textURLTokens(text)
	for _, loc := range locs {
		tok := text[loc.start:loc.end]
		u, err := url.Parse(tok)
		if err != nil {
			continue
		}
		host := u.Hostname()
		if host == "" {
			continue
		}
		if _, dup := seen[host]; dup {
			continue
		}
		hostStart := hostOffsetInURLToken(tok, u)
		if hostStart < 0 {
			continue
		}
		seen[host] = struct{}{}
		start := loc.start + hostStart
		*hosts = append(*hosts, textHostView{
			host:      host,
			start:     start,
			end:       start + len(host),
			viewLabel: view.viewLabel,
		})
	}
}

func hostOffsetInURLToken(token string, u *url.URL) int {
	host := u.Hostname()
	if host == "" {
		return -1
	}
	schemeEnd := strings.Index(token, "://")
	if schemeEnd < 0 {
		return -1
	}
	authorityStart := schemeEnd + len("://")
	authorityEnd := authorityStart
	for authorityEnd < len(token) && !strings.ContainsRune("/?#", rune(token[authorityEnd])) {
		authorityEnd++
	}
	authority := token[authorityStart:authorityEnd]
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authorityStart += at + 1
		authority = authority[at+1:]
	}
	hostStart := indexFold(authority, host)
	if hostStart < 0 {
		return -1
	}
	return authorityStart + hostStart
}

func indexFold(s, substr string) int {
	if substr == "" || len(substr) > len(s) {
		return -1
	}
	lowerSubstr := strings.ToLower(substr)
	for i := 0; i <= len(s)-len(substr); i++ {
		if strings.ToLower(s[i:i+len(substr)]) == lowerSubstr {
			return i
		}
	}
	return -1
}

// textDLPHostnameExfil is the pattern name reported when a URL embedded in
// scanned text carries an encoded-subdomain exfiltration hostname.
const textDLPHostnameExfil = "Hostname Exfiltration"

// IsHostnameExfilMatch reports whether a text-DLP match came from the
// structural hostname-exfil detector. Transports use this to keep hostname
// exfiltration fail-closed even when generic DLP is configured in warn mode.
func IsHostnameExfilMatch(m TextDLPMatch) bool {
	return m.PatternName == textDLPHostnameExfil && m.Encoded == "subdomain"
}

// ContainsHostnameExfilMatch reports whether matches include a structural
// hostname-exfil finding.
func ContainsHostnameExfilMatch(matches []TextDLPMatch) bool {
	for _, m := range matches {
		if IsHostnameExfilMatch(m) {
			return true
		}
	}
	return false
}

// IsCoreCriticalMatch reports whether a DLP match belongs to the immutable core
// credential floor and therefore must hard-block regardless of the configured
// action. A warn tag cannot downgrade core membership. The MCP input and A2A
// body floors consult this predicate directly. The request-body floor in
// internal/proxy (shouldHardBlockRequestDLP) keeps its own composition -- it
// also honors a pattern_actions warn downgrade for non-core criticals, which
// this predicate does not model -- so the two are NOT literally the same
// function. Both route the "is this an immutable core credential" decision
// through config.IsCoreDLPPatternName, and TestCoreFloorPredicatesDoNotDrift
// (internal/proxy) pins that the two floors agree on core membership so an
// operator cannot downgrade a core credential on one transport while it stays
// blocked on another.
func IsCoreCriticalMatch(m TextDLPMatch) bool {
	return config.IsCoreDLPPatternName(m.PatternName)
}

// ContainsCoreCriticalMatch reports whether any match belongs to the immutable
// core credential floor.
func ContainsCoreCriticalMatch(matches []TextDLPMatch) bool {
	for _, m := range matches {
		if IsCoreCriticalMatch(m) {
			return true
		}
	}
	return false
}

// strictAWSAccessIDRe compiles the canonical AWS Access ID pattern without the
// scanner's runtime (?i) prefix: it matches only a genuine uppercase/digit ID,
// not lowercase prose the core pattern also matches after case-folding.
var strictAWSAccessIDRe = regexp.MustCompile(config.AWSAccessIDRegex)

// EnforceableInboundTextDLPMatches returns the subset of inbound text-DLP
// matches that should block an inbound surface. ScanTextForDLPInbound still
// returns all evidence; this helper owns the narrower enforcement decision so
// callers do not need local one-off exceptions.
func EnforceableInboundTextDLPMatches(text string, matches []TextDLPMatch) []TextDLPMatch {
	enforceable, _ := PartitionInboundTextDLPMatches(text, matches)
	return enforceable
}

// PartitionInboundTextDLPMatches separates enforceable inbound DLP matches
// from the narrowly-defined low-confidence AWS Access ID false-positive class.
// Both slices retain pattern metadata and coordinates but never matched bytes.
func PartitionInboundTextDLPMatches(text string, matches []TextDLPMatch) (enforceable, lowConfidence []TextDLPMatch) {
	if len(matches) == 0 {
		return nil, nil
	}

	var awsCtx inboundAWSAccessIDContext
	haveAWSCtx := false
	enforceable = make([]TextDLPMatch, 0, len(matches))
	for _, match := range matches {
		// The scanner has already applied the AWS format and edge checks.
		// Only findings from whitespace compaction receive this additional
		// inbound prose check; other accepted findings remain enforceable.
		if isInboundAWSAccessIDWhitespaceMatch(match) {
			if !haveAWSCtx {
				awsCtx = newInboundAWSAccessIDContext(text)
				haveAWSCtx = true
			}
			if isLowConfidenceInboundAWSAccessID(awsCtx, match) {
				lowConfidence = append(lowConfidence, match)
				continue
			}
		}
		enforceable = append(enforceable, match)
	}
	return enforceable, lowConfidence
}

// IsLowConfidenceInboundAWSAccessID reports whether match is an inbound-only
// AWS Access ID finding produced by the whitespace-collapsed DLP view joining
// ordinary lowercase prose into a credential-shaped token.
//
// Most prose never reaches this helper, because the format check drops it on
// every surface. What remains is lowercase words with a digit among them that
// add up to the length of a key. Outbound scans must still block these because
// an agent can leak a real key by changing case or adding spaces. Inbound
// Hermes surfaces, however, include OCR/vision prose and operator messages,
// where blocking such a run stops normal operation. Real contiguous
// tokens, uppercase/digit whitespace-split tokens, decoded tokens, and nearby
// credential-context text stay high-confidence and must still be blocked by the
// caller.
func IsLowConfidenceInboundAWSAccessID(text string, match TextDLPMatch) bool {
	if !isInboundAWSAccessIDWhitespaceMatch(match) {
		return false
	}
	return isLowConfidenceInboundAWSAccessID(newInboundAWSAccessIDContext(text), match)
}

type inboundAWSAccessIDContext struct {
	cleaned          string
	compacted        string
	compactedOffsets []int
}

func newInboundAWSAccessIDContext(text string) inboundAWSAccessIDContext {
	cleaned := normalize.ForDLP(text)
	compacted, compactedOffsets := compactTextDLPWhitespaceWithOffsets(cleaned)
	return inboundAWSAccessIDContext{
		cleaned:          cleaned,
		compacted:        compacted,
		compactedOffsets: compactedOffsets,
	}
}

func isInboundAWSAccessIDWhitespaceMatch(match TextDLPMatch) bool {
	return match.PatternName == patternNameAWSAccessID && match.Encoded == "whitespace"
}

func isLowConfidenceInboundAWSAccessID(ctx inboundAWSAccessIDContext, match TextDLPMatch) bool {
	if !isInboundAWSAccessIDWhitespaceMatch(match) {
		return false
	}
	span := match.Span()
	if !span.Valid() {
		return false
	}

	if ctx.compacted == ctx.cleaned || span.ByteStart < 0 || span.ByteEnd > len(ctx.compacted) || span.ByteStart >= span.ByteEnd {
		return false
	}

	candidate := ctx.compacted[span.ByteStart:span.ByteEnd]
	if !containsASCIILower(candidate) {
		return false
	}

	// The core AWS pattern is force-prefixed with (?i), so a genuine uppercase
	// key can greedily extend into a trailing lowercase run, putting a lowercase
	// byte in the span while a real credential is still present. A real AWS
	// access key ID is uppercase/digits, so re-check the span with the
	// case-sensitive pattern: if a real key is embedded, keep blocking.
	if strictAWSAccessIDRe.MatchString(candidate) {
		return false
	}

	rawStart := ctx.compactedOffsets[span.ByteStart]
	rawEnd := ctx.compactedOffsets[span.ByteEnd-1] + 1
	windowStart := max(0, rawStart-96)
	windowEnd := min(len(ctx.cleaned), rawEnd+96)
	return !containsCredentialContext(ctx.cleaned[windowStart:windowEnd])
}

// TextDLPMatch describes a single DLP pattern match in arbitrary text.
type TextDLPMatch struct {
	partialPattern        bool // Strict substring of the actual matching view, including after decoding.
	keywordGated          bool
	genericCard           bool
	cardPrefixRetry       bool
	numberOnlyCardRun     bool
	nonSecretEvidence     bool
	fromToken             bool // matched in text derived from a decoded token or file
	inspectionCompression compressionIssue
	informational         bool
	CardConfidence        string `json:"card_confidence,omitempty"`
	PatternName           string `json:"pattern_name"`
	Severity              string `json:"severity"`
	Encoded               string `json:"encoded,omitempty"` // Encoding of the matched view; empty for plaintext.
	Bundle                string `json:"bundle,omitempty"`
	BundleVersion         string `json:"bundle_version,omitempty"`
	Warn                  bool   `json:"warn,omitempty"`            // true for warn-mode patterns (informational only)
	ProviderOpaque        bool   `json:"provider_opaque,omitempty"` // true when proxy scoped this match to trusted provider opaque ciphertext
	// PartialLen is the number of contiguous bytes of a known value (canary or
	// environment/file secret) found when the whole value was absent. Zero
	// means a whole-value match. It lives in its own field so PatternName stays
	// stable for suppression rules and core-pattern checks that match by name.
	PartialLen                          int `json:"partial_len,omitempty"`
	valueIdentity                       [32]byte
	hasValueIdentity                    bool
	span                                MatchSpan
	credentialAudienceHosts             []string
	credentialAudienceAuthorizationOnly bool
	credentialAudienceCarrierMask       uint32
	credentialAudienceGitHosts          []string
	credentialAudienceRegistryHosts     []string
}

func (m TextDLPMatch) credentialAudienceCarrierRestricted() bool {
	return m.credentialAudienceAuthorizationOnly || m.credentialAudienceCarrierMask != 0
}

// IsPublicIdentifier reports a logged match of a shipped rule whose complete
// values their issuer documents as not secret.
func (m TextDLPMatch) IsPublicIdentifier() bool {
	return m.informational && m.PatternName == patternNameGoogleOAuthClientID
}

// Span returns retained coordinates for this match in the normalized scanner
// view named by MatchSpan.ViewLabel. It never includes matched bytes.
func (m TextDLPMatch) Span() MatchSpan {
	return m.span
}

// ValueIdentity returns an in-memory fingerprint of the located normalized
// value, when available. It lets consumers join repeated scan views without
// retaining credentials or confusing equal offsets in different strings.
// The fingerprint is not serialized and must not be emitted as evidence.
func (m TextDLPMatch) ValueIdentity() ([32]byte, bool) {
	return m.valueIdentity, m.hasValueIdentity
}

// RequiresKeywordContext reports that extracting this value from its context
// must not erase an already-established receipt redaction obligation.
func (m TextDLPMatch) RequiresKeywordContext() bool { return m.keywordGated }

// IsNumberOnlyCardRun reports a card match assembled solely from two or more
// typed JSON number integer components. It is evidence, never a block trigger.
func (m TextDLPMatch) IsNumberOnlyCardRun() bool { return m.numberOnlyCardRun }

// IsInformational reports retained evidence that cannot trigger enforcement.
// Generic cards reconstructed only by deleting scalar boundaries and runs of
// two or more JSON numbers belong to this class. Other detectors keep their policy.
func (m TextDLPMatch) IsInformational() bool { return m.informational || m.Warn }

// IsNonSecretEvidence reports whether the detector identified this match as a
// published example or identifier, or as a reconstructed number-only card run.
func (m TextDLPMatch) IsNonSecretEvidence() bool { return m.nonSecretEvidence }

// OnlyNonSecretEvidence reports a nonempty set of matches that the detector
// itself classed as not a secret: a card number put together from separate
// numbers, or an identifier its issuer publishes. It is narrower than
// OnlyInformational. A rule the operator set to warn still found what it looks
// for, and a partial inspection left content unread.
func OnlyNonSecretEvidence(matches []TextDLPMatch) bool {
	for _, m := range matches {
		if !m.nonSecretEvidence || !m.informational || m.PatternName == PartialEncodedContentPattern || m.IsInspectionLimit() {
			return false
		}
	}
	return len(matches) > 0
}

// IsAuditFinding keeps a pattern match visible when policy only warns.
// Inspection limits and scanner-generated informational notices alone
// do not establish a content finding.
func (m TextDLPMatch) IsAuditFinding() bool {
	return !m.informational && !m.IsInspectionLimit()
}

// OnlyInformational reports a nonempty set containing no enforcing finding.
func OnlyInformational(matches []TextDLPMatch) bool {
	if len(matches) == 0 {
		return false
	}
	for _, m := range matches {
		if !m.IsInformational() {
			return false
		}
	}
	return true
}

// TextDLPMatchViews returns the distinct non-plaintext scanner view labels.
func TextDLPMatchViews(matches []TextDLPMatch) []string {
	var views []string
	for _, match := range matches {
		if match.Encoded != "" && !slices.Contains(views, match.Encoded) {
			views = append(views, match.Encoded)
		}
	}
	slices.Sort(views)
	return views
}

// HasEnforcingMatch reports whether any retained finding can enforce.
func HasEnforcingMatch(matches []TextDLPMatch) bool {
	for _, m := range matches {
		if !m.IsInformational() {
			return true
		}
	}
	return false
}

// OnlyNumberOnlyCardRuns reports a nonempty set containing only that warn class.
// A string card, known-value match or inspection refusal keeps normal enforcement.
func OnlyNumberOnlyCardRuns(matches []TextDLPMatch) bool {
	if len(matches) == 0 {
		return false
	}
	for _, m := range matches {
		if !m.numberOnlyCardRun {
			return false
		}
	}
	return true
}

// IsInspectionLimit reports that content could not be fully inspected: a
// typed JSON document past its number budget, or outbound encoded content
// past a decoder work bound. This is a refusal, not a configurable
// content-pattern finding.
func (m TextDLPMatch) IsInspectionLimit() bool {
	return m.PatternName == UninspectableJSONNumberPattern || m.PatternName == UninspectableEncodedContentPattern
}

// HasInspectionLimit reports incomplete typed JSON inspection in any scan view.
func HasInspectionLimit(matches []TextDLPMatch) bool {
	for _, match := range matches {
		if match.IsInspectionLimit() {
			return true
		}
	}
	return false
}

// HasFragmentInspectionLimit preserves refusal semantics after fragment
// reconstruction projects text findings to contributor-aware DLP matches.
func HasFragmentInspectionLimit(matches []DLPMatch) bool {
	for _, match := range matches {
		if match.IsInspectionLimit() {
			return true
		}
	}
	return false
}

// CardRunAction refuses incomplete inspection before applying content policy.
// Informational evidence alone never escalates a transport action.
func CardRunAction(matches []TextDLPMatch, action string) string {
	if HasInspectionLimit(matches) {
		return config.ActionBlock
	}
	if OnlyInformational(matches) {
		return config.ActionWarn
	}
	return action
}

// TextDLPResult describes the outcome of scanning text for DLP patterns.
type TextDLPResult struct {
	// Clean means no enforcing finding and a complete inspection.
	// Matches contains enforcing findings only; all other evidence is in
	// InformationalMatches, including a partial inbound encoded scan.
	Clean                bool           `json:"clean"`
	Matches              []TextDLPMatch `json:"matches,omitempty"`
	InformationalMatches []TextDLPMatch `json:"informational_matches,omitempty"` // warn-mode matches (non-blocking)
	// SigV4Allowed reports a structurally valid SigV4 credential left out of the
	// scan copy under an operator route.
	SigV4Allowed bool `json:"-"`
	// Incomplete reports that the scan context had ended by the time the
	// scan returned. Findings already collected are preserved, but Clean is
	// false because canceled component scans may have stopped early. Callers
	// must treat an incomplete scan as unverified.
	Incomplete bool `json:"incomplete,omitempty"`
}

// ErrTextDLPIncomplete reports that text inspection did not finish. It is
// distinct from a credential finding, including when no matches were collected.
var ErrTextDLPIncomplete = errors.New("text DLP scan incomplete")

// Err reports an unfinished inspection. Matches collected before interruption
// remain available, but cannot establish that the inspection completed.
func (r TextDLPResult) Err() error {
	if r.Incomplete {
		return ErrTextDLPIncomplete
	}
	return nil
}

// textDLPOptions tunes a text-DLP scan. emitWarns controls warn-hook telemetry.
// scanSecretLeak controls whether the agent's-own-secret exfil checks run —
// the environment-variable and file-secret value matchers. Those checks detect
// a secret VALUE the proxy holds (env or secrets-file) appearing in the text,
// which only indicates exfiltration when the text is OUTBOUND. Callers scanning
// inbound content (operator->agent messages, tool results flowing back) set it
// false: a value the agent is receiving is not a leak, and matching it there
// produces false positives that gag normal operation. Generic detectors
// (regex patterns, seed phrases, canary tokens, hostname-exfil) are unaffected
// and run in both directions.
type textDLPOptions struct {
	protocolPair    string
	protocolSuffix  string
	receiptCards    bool // strict card floor on every decoded receipt view
	skipURLUserinfo bool // component recursion stays within one text scan
	typedCardView   bool // only extractor-produced boundaries carry numeric provenance
	section         bool // text is a part of a document, so its numbers are not read as one
	emitWarns       bool
	scanSecretLeak  bool
	patterns        textDLPPatternSet
	// mergedClasses scans the card and non-card pattern classes in one pass
	// over one text. Each class keeps its own decode early stop and its own
	// result tail, so the findings equal two separate passes' findings.
	mergedClasses bool
	// fullDecode keeps the segment and split-hex stages running after an
	// enforced finding, so a caller that may excuse one finding still sees
	// every rule that matches only a decoded segment. The decode budget
	// still bounds the walk.
	fullDecode bool
}

// textDLPSinglePass lets the parity test run the two-pass scan on the same
// input. Production never changes it.
var textDLPSinglePass = true

type textDLPPatternSet uint8

const (
	textDLPAllPatterns textDLPPatternSet = iota
	textDLPNonCardPatterns
	textDLPCardPatterns
)

func (set textDLPPatternSet) includes(genericCard bool) bool {
	return set == textDLPAllPatterns || (set == textDLPCardPatterns) == genericCard
}

// selectMatches runs before any decoding early exit. A finding excluded from
// this pass must never suppress a later finding that the pass retains.
func (set textDLPPatternSet) selectMatches(matches []TextDLPMatch) []TextDLPMatch {
	if set == textDLPAllPatterns {
		return matches
	}
	return slices.DeleteFunc(matches, func(m TextDLPMatch) bool { return !set.includes(m.genericCard) })
}

func (s *Scanner) hasGenericCardPatterns() bool {
	for _, p := range s.dlpPatterns {
		if p.genericCard {
			return true
		}
	}
	return false
}

// ScanTextForDLP checks arbitrary text for DLP pattern matches and env secret leaks.
// Unlike checkDLP (which operates on URLs), this method works on raw text strings
// from MCP tool arguments. It applies zero-width stripping, NFKC normalization,
// and checks encoded variants (base64, hex, base32) of the text for patterns.
// This is the full OUTBOUND scan: it runs the agent's-own-secret exfil checks.
func (s *Scanner) ScanTextForDLP(ctx context.Context, text string) TextDLPResult {
	return s.scanTextForDLP(ctx, text, textDLPOptions{emitWarns: true, scanSecretLeak: true})
}

// ScanRequestBodyTextForDLP scans outbound request-body text after applying
// the embedded SigV4 credential carve-out. Callers must independently verify
// that the request matches an explicit destination route before using it.
func (s *Scanner) ScanRequestBodyTextForDLP(ctx context.Context, text string) TextDLPResult {
	return s.ScanRequestBodyTextPartsForDLP(ctx, []string{text}, "")
}

// ScanRequestBodyTextPartsForDLP scans outbound request-body text parts after
// applying the embedded SigV4 credential carve-out to each part independently.
// Keeping synthetic join separators outside URL parsing preserves cross-field
// DLP without letting a separator corrupt a URL's final query parameter.
// Callers must independently verify that the request matches an explicit
// destination route before using it.
func (s *Scanner) ScanRequestBodyTextPartsForDLP(ctx context.Context, parts []string, separator string) TextDLPResult {
	return s.ScanRequestBodyTextPartsWithCardViews(ctx, parts, parts, separator)
}

// ScanRequestBodyTextPartsWithCardViews preserves numeric provenance while
// applying the independently authorized SigV4 carve-out to both scan views.
func (s *Scanner) ScanRequestBodyTextPartsWithCardViews(ctx context.Context, parts, cards []string, separator string) TextDLPResult {
	if len(cards) != len(parts) {
		cards = parts
	}
	atoms := make([]extract.DLPAtom, len(parts))
	for i := range parts {
		atoms[i] = extract.DLPAtom{Text: parts[i], Card: cards[i]}
	}
	return s.ScanRequestBodyTextPartsWithCardAtoms(ctx, parts, atoms, separator)
}

// ScanRequestBodyTextPartsWithCardAtoms retains JSON number boundaries while
// preserving the per-part SigV4 exception and its expiry warning. Text parts
// may be sorted independently of atoms and omit empty JSON null barriers.
func (s *Scanner) ScanRequestBodyTextPartsWithCardAtoms(ctx context.Context, parts []string, atoms []extract.DLPAtom, separator string) TextDLPResult {
	scrubbedCards := make([]extract.DLPAtom, 0, len(atoms))

	scrubbedParts := make([]string, 0, len(parts))
	for _, atom := range atoms {
		card, _ := scrubEmbeddedSigV4Credentials(atom.Card)
		scrubbedCards = append(scrubbedCards, extract.DLPAtom{Text: atom.Text, Card: card, Number: atom.Number, Key: atom.Key, ContextKey: atom.ContextKey})
	}
	var detections []sigV4Detection
	for _, part := range parts {
		scrubbed, partDetections := scrubEmbeddedSigV4Credentials(part)
		scrubbedParts = append(scrubbedParts, scrubbed)
		detections = append(detections, partDetections...)
	}
	// A section holds the text without the signed part, so what is remembered about
	// it says nothing about the text a route without this exception would send.
	result := s.scanJoinedDLP(ctx, strings.Join(scrubbedParts, separator), extract.JoinCardAtoms(scrubbedCards, separator), textDLPOptions{emitWarns: true, scanSecretLeak: true, typedCardView: true})

	for i, atom := range scrubbedCards {
		if atom.Key {
			continue
		}
		// A singleton has no typed join marker. Scan its original numeric
		// spelling so omitted fraction/exponent syntax retains strict policy.
		if atom.Number && strings.ContainsAny(atom.Text, ".eE") {
			for _, match := range s.ScanJSONCardRuns(ctx, atom.Text) {
				if match.IsInformational() {
					result.InformationalMatches = append(result.InformationalMatches, match)
				} else {
					result.Matches = append(result.Matches, match)
				}
			}
		}
		key := atom.ContextKey
		// Preserve compatibility for callers supplying explicit key atoms.
		if key == "" && i > 0 && scrubbedCards[i-1].Key {
			key = scrubbedCards[i-1].Card
		}
		if key == "" {
			continue
		}
		source := atom.Card
		if atom.Number {
			source = atom.Text
		}
		for _, match := range s.scanCorroboratedCardView(source, key) {
			if match.IsInformational() {
				result.InformationalMatches = append(result.InformationalMatches, match)
			} else {
				result.Matches = append(result.Matches, match)
			}
		}
	}
	if HasEnforcingMatch(result.Matches) {
		result.Clean = false
	}
	// The supplemental card scans above share ctx. A cancel that lands after
	// the first pass leaves them unfinished, so the merged result is unverified.
	if ctx.Err() != nil {
		result.Incomplete = true
		result.Clean = false
	}

	for _, detection := range detections {
		if detection.Expires <= sigV4LongExpiryThreshold {
			continue
		}
		match := TextDLPMatch{PatternName: WarnPatternSigV4LongExpiry, Severity: "info", Warn: true}
		result.InformationalMatches = append(result.InformationalMatches, match)
		s.emitDLPWarns(ctx, []WarnMatch{{PatternName: match.PatternName, Severity: match.Severity}})
		break
	}
	result.SigV4Allowed = len(detections) > 0
	return result
}

// ScanTextForReceiptDLP quietly applies strict card policy to plaintext and
// every decoded view, independently of the traffic bare-card warning setting.
func (s *Scanner) ScanTextForReceiptDLP(ctx context.Context, text string) TextDLPResult {
	return ApplyReceiptCardPolicy(text, s.scanTextForDLP(ctx, text, textDLPOptions{scanSecretLeak: true, receiptCards: true}))
}

// ScanTextForDLPQuiet runs the same text-DLP detection logic as ScanTextForDLP
// but suppresses warn-hook emission. Callers use this when they need to compare
// multiple related scans without duplicating warn telemetry.
func (s *Scanner) ScanTextForDLPQuiet(ctx context.Context, text string) TextDLPResult {
	return s.scanTextForDLP(ctx, text, textDLPOptions{emitWarns: false, scanSecretLeak: true})
}

// ScanTextForDLPInbound runs text DLP for INBOUND content — text the agent is
// receiving rather than sending (operator->agent messages, tool results flowing
// back). It runs the full pattern / seed / canary / hostname-exfil detection but
// SKIPS the agent's-own-secret exfil checks (environment-variable and
// file-secret value matching). Those only indicate exfiltration on an outbound
// surface; on inbound content the same value appearing is legitimately-received
// data, not a leak, and scanning for it false-positives. Exfil protection is
// untouched: the outbound surfaces still call ScanTextForDLP.
func (s *Scanner) ScanTextForDLPInbound(ctx context.Context, text string) TextDLPResult {
	return s.scanTextForDLP(ctx, text, textDLPOptions{emitWarns: true, scanSecretLeak: false})
}

// EmitTextDLPWarnMatches replays the warn hook for the provided informational
// matches after a caller has filtered or deduplicated them.
func (s *Scanner) EmitTextDLPWarnMatches(ctx context.Context, matches []TextDLPMatch) {
	if len(matches) == 0 {
		return
	}

	warns := make([]WarnMatch, 0, len(matches))
	for _, m := range matches {
		if !m.Warn {
			continue
		}
		warns = append(warns, WarnMatch{
			PatternName: m.PatternName,
			Severity:    m.Severity,
			span:        m.Span(),
		})
	}
	s.emitDLPWarns(ctx, deduplicateWarnMatches(warns))
}

func (s *Scanner) scanTextForDLP(ctx context.Context, text string, opts textDLPOptions) TextDLPResult {
	return s.scanTextDLPViews(ctx, text, text, opts)
}

// ScanTextForDLPWithCardView scans a type-preserving pair supplied by an
// extractor. cardView differs only in numeric syntax excluded by Pipelock's
// card policy; literal strings must be supplied unchanged in both views.
func (s *Scanner) ScanTextForDLPWithCardView(ctx context.Context, text, cardView string) TextDLPResult {
	return s.scanTextDLPViews(ctx, text, cardView, textDLPOptions{emitWarns: true, scanSecretLeak: true})
}

// ScanTextForDLPQuietWithCardView scans an explicit type-preserving pair
// without emitting duplicate warn telemetry during cross-message comparisons.
func (s *Scanner) ScanTextForDLPQuietWithCardView(ctx context.Context, text, cardView string) TextDLPResult {
	return s.scanTextDLPViews(ctx, text, cardView, textDLPOptions{scanSecretLeak: true})
}

// ScanTextForDLPInboundWithCardView is the inbound counterpart, retaining
// existing inbound known-value semantics.
func (s *Scanner) ScanTextForDLPInboundWithCardView(ctx context.Context, text, cardView string) TextDLPResult {
	return s.scanTextDLPViews(ctx, text, cardView, textDLPOptions{emitWarns: true})
}

// ScanTextForDLPWithTypedCardView accepts only extractor-produced card joins.
// Raw content must use WithCardView: control bytes in input are not type evidence.
func (s *Scanner) ScanTextForDLPWithTypedCardView(ctx context.Context, text, cardView string) TextDLPResult {
	return s.scanTypedField(ctx, text, cardView, textDLPOptions{emitWarns: true, scanSecretLeak: true, typedCardView: true})
}

// ScanTextForDLPWithProtocolSuffix checks a synthetic field pair for split
// credentials. Fixed protocol metadata cannot extend a URL in the first field.
func (s *Scanner) ScanTextForDLPWithProtocolSuffix(ctx context.Context, field, suffix string) TextDLPResult {
	pair := field + suffix
	return s.scanTypedField(ctx, pair, "", textDLPOptions{
		emitWarns: true, scanSecretLeak: true, typedCardView: true,
		protocolPair: pair, protocolSuffix: suffix,
	})
}

// ScanTextForDLPInboundWithTypedCardView preserves inbound known-value semantics.
func (s *Scanner) ScanTextForDLPInboundWithTypedCardView(ctx context.Context, text, cardView string) TextDLPResult {
	return s.scanTypedField(ctx, text, cardView, textDLPOptions{emitWarns: true, typedCardView: true})
}

// ScanTextForDLPQuietWithTypedCardView compares extractor-produced joins quietly.
func (s *Scanner) ScanTextForDLPQuietWithTypedCardView(ctx context.Context, text, cardView string) TextDLPResult {
	return s.scanTextDLPViews(ctx, text, cardView, textDLPOptions{scanSecretLeak: true, typedCardView: true})
}

// ScanJSONCardRuns checks adjacent scalar pieces in a typed JSON document
// without admitting its numeric leaves to prompt or non-card pattern scans.
func (s *Scanner) ScanJSONCardRuns(ctx context.Context, text string) []TextDLPMatch {
	return s.ScanJSONCardRunsWithDepth(ctx, text, extract.MaxExtractDepth)
}

// ScanJSONCardRunsWithDepth uses an extractor-aligned container bound. A caller
// scanning a surrounding protocol wrapper must account only for that framing;
// payload extraction still enforces its own unchanged depth bound first.
func (s *Scanner) ScanJSONCardRunsWithDepth(ctx context.Context, text string, maxDepth int) []TextDLPMatch {
	if !s.hasGenericCardPatterns() {
		return nil
	}
	matches := s.corroboratedCardMatches(text)
	runs, limit := jsonnumber.CardRunsWithLimit(text, maxDepth)
	if limit != jsonnumber.CardRunWithinBudget {
		trimmed := strings.TrimSpace(text)
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			return []TextDLPMatch{uninspectableJSONNumberMatch()}
		}
		// Bare scalar numbers retain the same integer-only fallback as text DLP.
		runs = jsonnumber.ScalarIntegerCardRuns(trimmed)
	}
	for _, run := range runs {
		memo := decodingMemo{cardPolicyStrict: run.Reconstructed || run.DerivedNumber}
		result := s.scanTextForDLPWithDecodes(ctx, run.Digits, textDLPOptions{patterns: textDLPCardPatterns}, &memo)
		for i := range result.Matches {
			if run.RetryOnly && !result.Matches[i].cardPrefixRetry {
				continue
			}
			s.classifyCardRun(&result.Matches[i], run)
			matches = append(matches, result.Matches[i])
		}
		for i := range result.InformationalMatches {
			if run.RetryOnly && !result.InformationalMatches[i].cardPrefixRetry {
				continue
			}
			result.InformationalMatches[i].span.ViewLabel = spanViewLabel("json_number_run", result.InformationalMatches[i].span.ViewLabel)
			matches = append(matches, result.InformationalMatches[i])
		}
	}
	return matches
}

func (s *Scanner) classifyCardRun(match *TextDLPMatch, run jsonnumber.CardRun) {
	match.span.ViewLabel = spanViewLabel("json_number_run", match.span.ViewLabel)
	match.numberOnlyCardRun = run.NumberOnly
	if run.NumberOnly && match.CardConfidence != "public_example" {
		match.CardConfidence = "medium"
	}
	// Configured luhn rules decide whether there is a finding; the shared
	// shipped-rule UNION decides whether typed reconstruction can enforce it.
	informational := !run.EnforcesShippedRule()
	match.informational = informational
	match.Warn = match.Warn || informational
	match.nonSecretEvidence = informational && run.NumberOnly
}

// UninspectableJSONNumberPattern identifies a valid JSON document that exceeds
// the typed card inspection budget and must be refused by its transport.
const UninspectableJSONNumberPattern = "Uninspectable JSON number"

func uninspectableJSONNumberMatch() TextDLPMatch {
	return TextDLPMatch{PatternName: UninspectableJSONNumberPattern, Severity: config.SeverityHigh}
}

// UninspectableEncodedContentPattern identifies outbound text whose decoding
// stopped at a depth or work bound with decodable content left. Each bound
// exists to cap scan cost; reaching one means the remaining layers were never scanned, so the transport refuses
// the content rather than reporting the partial scan as clean.
const UninspectableEncodedContentPattern = "Uninspectable encoded content"

func uninspectableEncodedContentMatch() TextDLPMatch {
	return TextDLPMatch{PatternName: UninspectableEncodedContentPattern, Severity: config.SeverityCritical}
}

func uninspectableEncodedContentMatchForIssue(issue compressionIssue) TextDLPMatch {
	match := uninspectableEncodedContentMatch()
	match.inspectionCompression = issue
	return match
}

// InspectionDetail is the format or output limit behind an encoded-content
// finding. It contains no material from the inspected payload.
func (m TextDLPMatch) InspectionDetail() string { return m.inspectionCompression.reason() }

// WithCompressionInspectionDetail adds the reason to existing transport text
// while leaving pattern names and their enforcement identity unchanged.
func WithCompressionInspectionDetail(reason string, matches []TextDLPMatch) string {
	var issue compressionIssue
	for _, match := range matches {
		if match.IsInspectionLimit() && match.inspectionCompression.kind != "" {
			issue.record(match.inspectionCompression)
		}
	}
	detail := issue.reason()
	if detail == "" || strings.Contains(reason, detail) {
		return reason
	}
	if reason == "" {
		return detail
	}
	return reason + "; " + detail
}

func (s *Scanner) scanTextDLPViews(ctx context.Context, text, cardView string, opts textDLPOptions) TextDLPResult {
	return s.scanTextDLPViewsWithAllowance(ctx, text, cardView, opts, &assembledAllowance{})
}

func (s *Scanner) scanTextDLPViewsWithAllowance(ctx context.Context, text, cardView string, opts textDLPOptions, allowance *assembledAllowance) TextDLPResult {
	live := !scanContextDone(ctx)
	if !s.textProofsOff && !opts.receiptCards && allowance.used == 0 && opts.protocolSuffix == "" && s.hasGenericCardPatterns() {
		switch s.proveAnyField(ctx, text, cardView, cleanTextPolicy{inbound: !opts.scanSecretLeak || inboundDirection(ctx)}) {
		case provedClean:
			return TextDLPResult{Clean: true}
		case provedReadable:
			// Deferred URL card work can spend allowance before the readable
			// pass discovers a limit. Keep the full fallback's allowance fresh.
			var readableAllowance assembledAllowance
			if result, whole := s.scanTextDLPParts(ctx, text, cardView, opts, &readableAllowance, true); whole {
				*allowance = readableAllowance
				return result
			}
		}
	}
	if live && (len(text) >= largeTextMinBytes || len(cardView) >= largeTextMinBytes) && scanContextDone(ctx) {
		// The stop came during the proof. The full scan would take it for one that
		// was there from the start, which it ignores, and read everything. That is
		// quick for a short text, and can find something.
		return TextDLPResult{Incomplete: true}
	}
	return s.scanTextDLPViewsFull(ctx, text, cardView, opts, allowance)
}

// proveAnyField proves a text of any size. The proof for short texts is the cheaper
// one where it applies. It does not cover the fields of a request body, which are
// scanned with a record of the attachments in it. The other one starts once the
// scanner has seen enough text for it.
func (s *Scanner) proveAnyField(ctx context.Context, text, cards string, policy cleanTextPolicy) textProof {
	if len(text) < largeTextMinBytes && httpUploadCompressionFrom(ctx) == nil {
		message := contextDecodes(ctx, true)
		if message != nil {
			defer message.endScan()
		}
		if s.newInertVerdicts(text, false, message).cleanField(ctx, text, cards, policy) {
			return provedClean
		}
	}
	if c := s.inertSegmentsFor(""); c == nil || !c.paysOff(len(text)) {
		return unproved
	}
	return s.proveLargeField(ctx, text, cards, policy)
}

// scanTextDLPViewsFull runs every detector over every view.
func (s *Scanner) scanTextDLPViewsFull(ctx context.Context, text, cardView string, opts textDLPOptions, allowance *assembledAllowance) TextDLPResult {
	result, _ := s.scanTextDLPParts(ctx, text, cardView, opts, allowance, false)
	return result
}

// scanTextDLPParts runs both halves of the scan, or the readable one alone. That
// half matches the rules on the text itself, on what its escapes and encodings as a
// whole spell, and on the hostnames and card numbers in its URLs. The other half
// looks for what is hidden: the decodes of each segment, split hex, values put back
// together from their pieces, seed phrases, canary tokens and the values of known
// secrets. A caller leaves that half out when it is proved to find nothing, so the
// findings are those of the whole scan. It reports false when the readable half ran
// into a limit, which only the whole scan may judge.
func (s *Scanner) scanTextDLPParts(ctx context.Context, text, cardView string, opts textDLPOptions, allowance *assembledAllowance, readableOnly bool) (TextDLPResult, bool) {
	borrowed := contextDecodes(ctx, true)
	if borrowed != nil {
		defer borrowed.endScan()
	}
	shared := borrowed
	if opts.receiptCards {
		shared = nil
	}
	terminalInbound := !opts.receiptCards && (!opts.scanSecretLeak || inboundDirection(ctx))
	var inert *inertVerdicts
	if httpUploadCompressionFrom(ctx) == nil {
		inert = s.newInertVerdicts(text, opts.receiptCards, borrowed)
	}
	// A protocol pair can trim its suffix before the hostname check, and
	// a partially spent allowance can stop even a short walk. Neither is
	// represented by the field proof.
	if !readableOnly && allowance.used == 0 && opts.protocolSuffix == "" && s.hasGenericCardPatterns() && inert.cleanField(ctx, text, cardView, cleanTextPolicy{receipt: opts.receiptCards, inbound: terminalInbound}) {
		return TextDLPResult{Clean: true}, true
	}
	arenaHeld := shared.tryAcquireArena()
	if arenaHeld {
		defer shared.arenaMu.Unlock()
	}
	kindInsensitive := s.reassemblyPlan != nil && s.reassemblyPlan.kindInsensitive
	originalDecodes := textDecodingMemo(shared, terminalInbound, allowance, kindInsensitive)
	originalDecodes.arenaAllowed = arenaHeld
	originalDecodes.limitTo(readableOnly)
	defer originalDecodes.releaseTextDecodingMemo()
	if opts.receiptCards {
		originalDecodes.receiptDecodes = borrowed
	}
	originalDecodes.scanCtx = ctx
	originalDecodes.joinedRequests = scansJoinedRequests(ctx)
	if joined := joinedTextFrom(ctx); joined.text == text {
		originalDecodes.awsJoinText, originalDecodes.awsJoinSource = joined.text, joined.source
	} else if opts.protocolSuffix != "" && text == opts.protocolPair {
		prefix := strings.TrimSuffix(text, opts.protocolSuffix)
		originalDecodes.awsJoinText, originalDecodes.awsJoinSource = text, prefix+"\n"+opts.protocolSuffix
	}
	originalDecodes.compressionSource = &compressionSourceRef{text: text}
	originalDecodes.scanStop = !originalDecodes.terminalCanceled()
	originalDecodes.inert, originalDecodes.inertTextLen = inert, len(text)
	if !s.hasGenericCardPatterns() {
		emit := opts.emitWarns
		opts.emitWarns = false
		result := finishAssembled(s.scanTextForDLPWithDecodes(ctx, text, opts, originalDecodes), originalDecodes)
		if emit {
			s.EmitTextDLPWarnMatches(ctx, append(result.InformationalMatches[:len(result.InformationalMatches):len(result.InformationalMatches)], result.Matches...))
		}
		if ctx.Err() != nil {
			result.Incomplete = true
			result.Clean = false
		}
		return result, true
	}
	// Partition even literal inputs: an early card match must not stop
	// segment decoding for unrelated credentials that callers still enforce
	// after destination-specific card suppression.
	emit := opts.emitWarns
	origScanSecretLeak := opts.scanSecretLeak
	opts.emitWarns = false
	var original TextDLPResult
	terminalMemos := []*decodingMemo{originalDecodes}
	// One text needs one walk: a merged pass applies each class's early stop
	// and result tail on its own, so it returns the two passes' findings in
	// the same order. Keyword-gated patterns judge a candidate's context from
	// transforms the memo has registered so far, and the second pass used to
	// see the first pass's transforms; keep two passes for them.
	if textDLPSinglePass && text == cardView && !s.hasDLPKeywords() {
		usedCardOnlyShortcut := false
		if shared != nil && !originalDecodes.joinedRequests && originalDecodes.awsJoinSource == "" && !opts.receiptCards && opts.protocolSuffix == "" && len(s.canaryTokens) == 0 &&
			httpUploadCompressionFrom(ctx) == nil && !originalDecodes.inspectionIncomplete() {
			// The merged scan charges shared decodes once. A separate card
			// pass can charge them again, so replay only zero-cost proofs.
			if assemB, ok := shared.checkNonCardClean(s, text, terminalInbound, origScanSecretLeak, opts.skipURLUserinfo); ok && assemB == 0 {
				cardAllowance := &assembledAllowance{used: assemB}
				cardMemo := textDecodingMemo(shared, terminalInbound, cardAllowance, kindInsensitive)
				cardMemo.arenaAllowed = arenaHeld
				cardMemo.limitTo(readableOnly)
				cardMemo.receiptDecodes = originalDecodes.receiptDecodes
				cardMemo.scanCtx = ctx
				cardMemo.scanStop = originalDecodes.scanStop
				cardMemo.compressionSource = originalDecodes.compressionSource
				cardMemo.cardSource = true
				cardMemo.reassemblyPatternLimit = textDLPCardPatterns
				cardMemo.assembledBytes = assemB
				cardOpts := opts
				cardOpts.patterns = textDLPCardPatterns
				cardOpts.mergedClasses = false
				cardOpts.scanSecretLeak = false
				cards := s.scanTextForDLPWithDecodes(ctx, text, cardOpts, cardMemo)
				cards = finishAssembled(cards, cardMemo)
				cardShortcutOK := !cards.Incomplete && !cardMemo.inspectionIncomplete() && !cardMemo.reassemblyIncomplete && ctx.Err() == nil
				cardMemo.releaseTextDecodingMemo()
				if cardShortcutOK {
					allowance.used = cardAllowance.used
					original = cards
					terminalMemos = nil
					usedCardOnlyShortcut = true
				}
			}
		}
		if !usedCardOnlyShortcut {
			opts.patterns = textDLPAllPatterns
			opts.mergedClasses = true
			originalDecodes.cardSource = true
			original = s.scanTextForDLPWithDecodes(ctx, text, opts, originalDecodes)
		}
		opts.mergedClasses = false
		opts.patterns = textDLPCardPatterns
		opts.scanSecretLeak = false
	} else {
		opts.patterns = textDLPNonCardPatterns
		// Separate text/card memos never widen their pattern sets. A shared memo
		// retains the all-pattern upper bound until both passes have finished.
		if text != cardView || s.hasGenericCardPatterns() {
			originalDecodes.reassemblyPatternLimit = textDLPNonCardPatterns
		}
		original = s.scanTextForDLPWithDecodes(ctx, text, opts, originalDecodes)
		opts.patterns = textDLPCardPatterns
		opts.scanSecretLeak = false
		if arenaHeld && shared != nil && text != cardView && len(cardView) >= 2048 {
			shared.syncMatchingArenaHeld(s, "__card_view__", 2, cardView)
		}
		cardDecodes := originalDecodes
		if text != cardView || s.hasGenericCardPatterns() {
			typedDecodes := textDecodingMemo(shared, terminalInbound, allowance, kindInsensitive)
			typedDecodes.arenaAllowed = arenaHeld
			typedDecodes.limitTo(readableOnly)
			defer typedDecodes.releaseTextDecodingMemo()
			typedDecodes.receiptDecodes = originalDecodes.receiptDecodes
			typedDecodes.scanCtx = ctx
			typedDecodes.scanStop = originalDecodes.scanStop
			typedDecodes.compressionSource = originalDecodes.compressionSource
			if text != cardView {
				typedDecodes.compressionSource = &compressionSourceRef{text: cardView}
			}
			typedDecodes.reassemblyPatternLimit = textDLPCardPatterns
			cardDecodes = typedDecodes
			cardDecodes.cardText = true
			terminalMemos = append(terminalMemos, typedDecodes)
		}
		cards := s.scanTextForDLPWithDecodes(ctx, cardView, opts, cardDecodes)
		original.Matches = append(original.Matches, cards.Matches...)
		original.InformationalMatches = append(original.InformationalMatches, cards.InformationalMatches...)
	}
	if readableOnly && slices.ContainsFunc(terminalMemos, (*decodingMemo).inspectionIncomplete) {
		return TextDLPResult{}, false
	}
	if !opts.receiptCards && (text != cardView || json.Valid([]byte(text))) {
		for _, match := range s.corroboratedCardMatches(text) {
			if match.IsInformational() {
				original.InformationalMatches = append(original.InformationalMatches, match)
			} else {
				original.Matches = append(original.Matches, match)
			}
		}
		if HasEnforcingMatch(original.Matches) {
			original.Clean = false
		}
	}
	for i := range original.Matches {
		if text != cardView && original.Matches[i].genericCard {
			original.Matches[i].span.ViewLabel = spanViewLabel("json_integer", original.Matches[i].span.ViewLabel)
		}
	}
	for i := range original.InformationalMatches {
		if text != cardView && original.InformationalMatches[i].genericCard {
			original.InformationalMatches[i].span.ViewLabel = spanViewLabel("json_integer", original.InformationalMatches[i].span.ViewLabel)
		}
	}
	// The ordinary view keeps typed number boundaries apart. Inspect each
	// adjacent scalar run separately with the configured card rules.
	seenRuns := make(map[jsonnumber.CardRun]struct{})
	var runs []jsonnumber.CardRun
	var limit jsonnumber.CardRunLimit
	// Extracted text may concatenate several numbers into one scalar spelling;
	// only the typed boundaries can classify that synthetic view.
	runText := text
	if opts.typedCardView {
		// Reconstruction belongs to the supplied typed view. A sorted or
		// pairwise text join must not manufacture another JSON document.
		runText = cardView
	}
	trimmed := strings.TrimSpace(runText)
	structured := len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
	if !opts.section && (!opts.typedCardView || structured) {
		runs, limit = jsonnumber.CardRunsWithLimit(runText, extract.MaxExtractDepth)
	}
	// Only a structured document is refused over budget. Scalar text such as a
	// string value of digits keeps its ordinary checks, as StructuredCardView
	// does, and an over-budget bare number still contributes its integer card.
	if limit != jsonnumber.CardRunWithinBudget {
		if structured {
			original.Matches = append(original.Matches, uninspectableJSONNumberMatch())
		} else {
			runs = jsonnumber.ScalarIntegerCardRuns(trimmed)
		}
	}
	boundaryRuns := shared.boundaryCardRuns(cardView)
	for i := range boundaryRuns {
		if !opts.typedCardView {
			boundaryRuns[i].NumberOnly = false
			boundaryRuns[i].SpaceCandidate = boundaryRuns[i].Digits
		}
	}
	for _, run := range append(runs, boundaryRuns...) {
		if originalDecodes.stopRequested() {
			break
		}
		if _, seen := seenRuns[run]; seen {
			continue
		}
		seenRuns[run] = struct{}{}
		cardStrict := run.Reconstructed || run.DerivedNumber
		var runResult TextDLPResult
		cacheableRun := shared != nil && !opts.receiptCards && !s.hasDLPKeywords() && len(run.Digits) <= 64 && httpUploadCompressionFrom(ctx) == nil
		cacheKey := cardRunCacheKey{digits: run.Digits, cardPolicyStrict: cardStrict, inbound: terminalInbound}
		cacheHit := false
		if cacheableRun && ctx.Err() == nil && allowance.used < maxDecodeTotalBytes/2 {
			if entry, ok := shared.lookupCardRun(s, cacheKey); ok && allowance.used+entry.allowanceDelta < maxDecodeTotalBytes/2 {
				allowance.used += entry.allowanceDelta
				runResult = TextDLPResult{
					Clean:                len(entry.matches) == 0,
					Matches:              slices.Clone(entry.matches),
					InformationalMatches: slices.Clone(entry.informational),
				}
				cacheHit = true
			}
		}
		if !cacheHit {
			beforeUsed := allowance.used
			runDecodes := textDecodingMemo(shared, terminalInbound, allowance, kindInsensitive)
			runDecodes.arenaAllowed = arenaHeld
			runDecodes.cardPolicyStrict = cardStrict
			runDecodes.scanCtx = ctx
			runDecodes.scanStop = originalDecodes.scanStop
			runDecodes.compressionSource = &compressionSourceRef{text: run.Digits}
			runDecodes.reassemblyPatternLimit = textDLPCardPatterns
			runResult = s.scanTextForDLPWithDecodes(ctx, run.Digits, opts, runDecodes)
			runResult = finishAssembled(runResult, runDecodes)
			cleanCache := cacheableRun && !runResult.Incomplete && !runDecodes.inspectionIncomplete() && !runDecodes.reassemblyIncomplete && ctx.Err() == nil
			runDecodes.releaseTextDecodingMemo()
			if cleanCache {
				deltaUsed := max(0, allowance.used-beforeUsed)
				shared.putCardRun(s, cacheKey, cardRunCacheEntry{
					matches:        slices.Clone(runResult.Matches),
					informational:  slices.Clone(runResult.InformationalMatches),
					allowanceDelta: deltaUsed,
				})
			}
		}
		for i := range runResult.Matches {
			if run.RetryOnly && !runResult.Matches[i].cardPrefixRetry {
				continue
			}
			s.classifyCardRun(&runResult.Matches[i], run)
			original.Matches = append(original.Matches, runResult.Matches[i])
		}
		for i := range runResult.InformationalMatches {
			if run.RetryOnly && !runResult.InformationalMatches[i].cardPrefixRetry {
				continue
			}
			runResult.InformationalMatches[i].span.ViewLabel = spanViewLabel("json_number_run", runResult.InformationalMatches[i].span.ViewLabel)
			original.InformationalMatches = append(original.InformationalMatches, runResult.InformationalMatches[i])
		}
	}
	original = finishAssembled(original, terminalMemos...)
	// Numeric runs and deferred URL card views can report limits after the
	// first check of terminalMemos. Only the full scan can return those results.
	if readableOnly && (HasInspectionLimit(original.Matches) || slices.ContainsFunc(original.InformationalMatches, func(match TextDLPMatch) bool {
		return match.PatternName == PartialEncodedContentPattern
	})) {
		return TextDLPResult{}, false
	}
	if shared != nil && !originalDecodes.joinedRequests && originalDecodes.awsJoinSource == "" && !readableOnly && !s.hasDLPKeywords() && !opts.receiptCards &&
		opts.protocolSuffix == "" && len(s.canaryTokens) == 0 && !original.Incomplete && ctx.Err() == nil &&
		httpUploadCompressionFrom(ctx) == nil && !originalDecodes.inspectionIncomplete() && !originalDecodes.reassemblyIncomplete {
		if text != cardView {
			allCard := true
			for i := range original.Matches {
				if !original.Matches[i].genericCard {
					allCard = false
					break
				}
			}
			if allCard {
				for i := range original.InformationalMatches {
					if !original.InformationalMatches[i].genericCard {
						allCard = false
						break
					}
				}
			}
			if allCard && len(originalDecodes.reassemblyProduced) == 0 {
				shared.recordNonCardClean(s, text, terminalInbound, origScanSecretLeak, opts.skipURLUserinfo, originalDecodes.assembledBytes)
			}
		}
	}
	original.Matches, original.InformationalMatches = partitionTextDLPMatches(original.Matches, original.InformationalMatches)
	original.Clean = len(original.Matches) == 0 && !original.Incomplete
	if emit {
		s.EmitTextDLPWarnMatches(ctx, append(original.InformationalMatches[:len(original.InformationalMatches):len(original.InformationalMatches)], original.Matches...))
	}
	// Later passes have their own results. A deadline that arrives after the
	// first pass must still mark the merged result unverified.
	if ctx.Err() != nil {
		original.Incomplete = true
		original.Clean = false
	}
	return original, true
}

func (s *Scanner) scanTextForDLPWithDecodes(ctx context.Context, text string, opts textDLPOptions, decodes *decodingMemo) TextDLPResult {
	if decodes != nil {
		decodes.scanCtx = ctx
		decodes.receiptCards = decodes.receiptCards || opts.receiptCards
		// A later pass must not reset a stop inherited from its enclosing scan.
		decodes.scanStop = decodes.scanStop || !decodes.terminalCanceled()
	}
	result := s.scanTextForDLPDetectors(ctx, text, opts, decodes)
	if ctx.Err() != nil {
		result.Incomplete = true
		result.Clean = false
	}
	return result
}

// scanTextForDLPDetectors adds the decode inspection limit to an outbound
// scan. Inbound content (tool results and other text the agent receives) is
// not refused at a decode bound: exfiltration is an outbound threat, and
// large legitimate downloads must keep their delivery contract.
func (s *Scanner) scanTextForDLPDetectors(ctx context.Context, text string, opts textDLPOptions, decodes *decodingMemo) TextDLPResult {
	if decodes == nil && s.hasDLPKeywords() {
		decodes = &decodingMemo{scanCtx: ctx, joinedRequests: scansJoinedRequests(ctx), compressionSource: &compressionSourceRef{text: text}}
	}
	if decodes != nil {
		decodes.inbound = !opts.receiptCards && (!opts.scanSecretLeak || inboundDirection(ctx))
	}
	if decodes != nil {
		if opts.scanSecretLeak && (len(s.envSecrets) > 0 || len(s.fileSecrets) > 0) {
			minimum := min(minKnownSecretSubstringLen, s.minEnvSecretLen)
			if minimum > 0 && minimum <= minKnownSecretSubstringLen {
				decodes.knownPrefixMinimum = uint8(minimum)
			}
		}
		if !decodes.readableOnly {
			decodes.reassemblyPlan = s.reassemblyPlan
		}
		if !decodes.reassemblyPatternSelected {
			decodes.reassemblyPatterns = opts.patterns
			decodes.reassemblyPatternSelected = true
		} else if decodes.reassemblyPatterns != opts.patterns {
			decodes.reassemblyPatterns = textDLPAllPatterns
		}
	}
	result := s.scanTextForDLPDetectorsInner(ctx, text, opts, decodes)
	// Two passes added the refusal at the end of the non-card pass, ahead of
	// every card finding, and looked for an existing limit among non-card
	// findings only; a custom card pattern may reuse a limit's name. Receipt
	// content reports the first match as its reason, so the merged pass keeps
	// both the position and the scope.
	at := len(result.Matches)
	if opts.mergedClasses {
		if card := slices.IndexFunc(result.Matches, func(m TextDLPMatch) bool { return m.genericCard }); card >= 0 {
			at = card
		}
	}
	if opts.scanSecretLeak && !inboundDirection(ctx) && decodes.inspectionIncomplete() && !HasInspectionLimit(result.Matches[:at]) {
		result.Matches = slices.Insert(result.Matches, at, uninspectableEncodedContentMatchForIssue(decodes.compressionIssue))
		result.Clean = false
	}
	return result
}

func (s *Scanner) scanTextForDLPDetectorsInner(ctx context.Context, text string, opts textDLPOptions, decodes *decodingMemo) TextDLPResult {
	readableOnly := decodes != nil && decodes.readableOnly
	if !readableOnly {
		if res, ok := s.tryDLPDeltaClean(ctx, text, opts, decodes); ok {
			return res
		}
	}
	// Pattern matching stops at the first enforced credential. That skip must
	// not drop a later segment whose decode hits a work bound: the outer
	// refusal reads the memo after this function returns, and an audience
	// allow can remove the credential that stopped the match.
	var budgetViews []string
	var positions *matchingView
	if decodes != nil && !decodes.inbound && !readableOnly {
		defer func() {
			notePositionedTextSegmentDecodeBudget(budgetViews, decodes, positions)
		}()
	}
	// Bind the pair before image and documentation transforms change its text.
	isProtocolPair := opts.protocolSuffix != "" && text == opts.protocolPair
	imageSource := text
	text = exciseImagesRetainingDecodedForDLP(text)
	if text != imageSource && decodes != nil {
		imageText := exciseVerifiedImageDataURLs(imageSource)
		imageText = decodes.rememberGraphTransform(imageSource, imageText, assembledPayloadImageText)
		text = decodes.rememberGraphTransform(imageSource, text, assembledPayloadImageDecoded)
		decodes.reassemblyDerive(imageSource, imageText)
		decodes.reassemblyObserve(imageText)
		decodes.reassemblySetKind(text, assembledDecoderView)
	}
	// Join the existing verified-image policy before registering terminal input:
	// inspect retained image bytes and surrounding text, never the removed
	// base64 carrier whose alphabet runs can consume the terminal allowance.
	if decodes != nil {
		if len(text) > maxDecodeTotalBytes {
			decodes.decode(text, true)
		} else {
			decodes.reassemblyObserve(text)
		}
	}

	beforeRedaction := text
	text = redactOfficialAWSExampleCredentialsForDocs(text)
	text = decodes.rememberGraphTransform(beforeRedaction, text, assembledPayloadRedactExamples)
	decodes.reassemblyDerive(beforeRedaction, text)
	cleaned := decodes.normalize(text)
	if decodes != nil && decodes.cardText && decodes.arenaAllowed && decodes.shared != nil && cleaned != text && len(cleaned) >= 2048 {
		decodes.shared.syncMatchingArenaHeld(s, "__card_norm__", 2, cleaned)
	}
	// A stopped scan ends here or at a later stage with what it has found. The
	// caller marks it incomplete.
	if decodes.stopRequested() {
		return TextDLPResult{}
	}
	positions = newMatchingView(cleaned, s.dlpMatchingLiterals)
	if decodes != nil {
		priorKeywordUnit, priorKeywordInput := decodes.keywordUnit, decodes.keywordInput
		defer func() { decodes.keywordUnit, decodes.keywordInput = priorKeywordUnit, priorKeywordInput }()
	}
	if s.hasDLPKeywords() {
		decodes.keywordMode = true
		decodes.keywordUnit = config.DLPKeywordContext(text)
		decodes.keywordInput = text
		decodes.registerKeywordTransform(decodes.keywordUnit, cleaned, "projection")
	}
	segmentViewsFor := func(source string) []spanTextView {
		views := textDLPEncodingSegmentViews(source)
		for _, view := range views {
			decodes.rememberGraphTransform(source, view.text, assembledPayloadWhitespace)
			decodes.reassemblyDerive(source, view.text)
		}
		return views
	}
	if decodes.stopRequested() {
		return TextDLPResult{}
	}
	segmentViews := segmentViewsFor(cleaned)
	segmentDecodeViews := segmentViews
	// Decode before normalization can erase the tag alphabet. Segment the
	// admitted tag views too: surrounding prose must not hide another encoding.
	if normalize.ContainsTags(text) {
		for _, d := range decodes.decode(text, true) {
			if d.encoding == encodingUnicodeTags {
				segmentDecodeViews = appendUniqueTextDLPViews(segmentDecodeViews, segmentViewsFor(decodes.normalize(d.text))...)
			}
		}
	}
	if decodes.stopRequested() {
		return TextDLPResult{}
	}
	htmlDecoded := decodes.decodeHTML(cleaned)
	if htmlDecoded != cleaned {
		segmentDecodeViews = appendUniqueTextDLPViews(segmentDecodeViews, segmentViewsFor(htmlDecoded)...)
	}
	// Build the complete budget view set before the core-only return.
	for _, view := range segmentDecodeViews {
		budgetViews = append(budgetViews, view.text)
	}

	// Core DLP runs FIRST - immutable safety floor. Core matches are
	// prepended to results; main scanner also runs to capture additional
	// findings (env leaks, seed phrases, non-core patterns).
	var coreMatches []TextDLPMatch
	var bodyRuns bodyDecodeRuns
	if opts.patterns != textDLPCardPatterns {
		coreMatches = s.scanCoreDLPWithPositions(text, cleaned, decodes, positions, &bodyRuns)
	}

	var userinfoMatches []TextDLPMatch
	if !opts.skipURLUserinfo {
		userinfoMatches = s.textURLUserinfoMatches(ctx, text, decodes, opts)
	}
	if decodes.stopRequested() {
		enforced, informational := finishTextDLPMatches(userinfoMatches, coreMatches, nil)
		return TextDLPResult{Matches: enforced, InformationalMatches: informational}
	}
	if !opts.receiptCards && len(s.dlpPatterns) == 0 &&
		len(s.canaryTokens) == 0 &&
		len(s.envSecrets) == 0 &&
		len(s.fileSecrets) == 0 &&
		!s.seedEnabled {
		if len(coreMatches)+len(userinfoMatches) > 0 {
			return TextDLPResult{Clean: false, Matches: append(coreMatches, userinfoMatches...)}
		}
		return TextDLPResult{Clean: true}
	}

	matches := userinfoMatches

	// Seed phrase detection runs FIRST so seed phrases get the correct label
	// ("BIP-39 Seed Phrase") instead of an accidental regex DLP match.
	// A base64-encoded seed phrase can decode to text matching WIF/xprv regex,
	// so seed detection must win the race.
	// Uses ForMatching() normalization (preserves whitespace for word boundaries)
	// instead of ForDLP() (strips whitespace, destroying word boundaries).
	if s.seedEnabled && opts.patterns != textDLPCardPatterns && !readableOnly {
		seedText := normalize.ForMatching(text)
		search := newSeedSearch(s.seedMinWords, s.seedVerifyChecksum, decodes.stopRequested)
		search.add(seedText, "", ViewForMatching)
		search.addSpaced(text, "", ViewForMatching)
		// Character-code lists and fully escaped quoted-printable text can
		// lose their word boundaries when split into individual segments.
		for _, view := range appendTextEncodingViews(nil, text) {
			label := spanViewLabel(view.encoding+"_decoded", ViewForMatching)
			search.add(view.text, view.encoding, label)
			search.addSpaced(view.text, view.encoding, label)
			if view.encoding == encodingQuotedPrintable {
				// Binary padding must not attach to a phrase's first or last
				// word. Keep each decoded text run separate; joining across a
				// non-text boundary could manufacture a phrase.
				for run := range strings.FieldsFuncSeq(view.text, func(r rune) bool {
					return !isPrintableResponseRune(r, 1)
				}) {
					runLabel := spanViewLabel(label, "text_run")
					search.add(run, view.encoding, runLabel)
					search.addSpaced(run, view.encoding, runLabel)
				}
			}
		}
		// URL-decoded variant
		if decoded := IterativeDecode(seedText); decoded != seedText {
			search.add(decoded, "url", spanViewLabel("url_decoded", ViewForMatching))
			search.addSpaced(decoded, "url", spanViewLabel("url_decoded", ViewForMatching))
		}
		// Base64-decoded variant
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.URLEncoding,
			base64.RawStdEncoding, base64.RawURLEncoding,
		} {
			if decoded, err := enc.DecodeString(strings.TrimSpace(seedText)); err == nil && len(decoded) > 0 {
				decodedText := string(decoded)
				search.add(decodedText, "base64", spanViewLabel("base64_decoded", ViewForMatching))
				search.addSpaced(decodedText, "base64", spanViewLabel("base64_decoded", ViewForMatching))
			}
		}
		// Hex-decoded variant
		if decoded, err := hex.DecodeString(strings.TrimSpace(seedText)); err == nil && len(decoded) > 0 {
			decodedText := string(decoded)
			search.add(decodedText, "hex", spanViewLabel("hex_decoded", ViewForMatching))
			search.addSpaced(decodedText, "hex", spanViewLabel("hex_decoded", ViewForMatching))
		}
		// Base32-decoded variant. Same alphabets and case fold as decodeEncodings:
		// RFC 4648 base32 and base32hex, padded or not, any ASCII case.
		for _, decodedText := range decodeBase32Strings(seedText) {
			search.add(decodedText, "base32", spanViewLabel("base32_decoded", ViewForMatching))
			search.addSpaced(decodedText, "base32", spanViewLabel("base32_decoded", ViewForMatching))
		}
		// Segment-level decoding: use the shared text-encoding delimiters
		// to maintain parity. Catches encoded seed phrases embedded in URLs within
		// MCP tool arguments (e.g., "visit https://evil/<base64-seed> now").

		var segCleanCheck []string
		// A segment's decoded seed candidates are a pure function of the
		// segment. One that an earlier scan of this message proved free of
		// tags and seed phrases adds no candidate that could match, so its
		// decodes are not repeated. Receipt scans and scans sharing one
		// message's decodes keep the same record.
		seedClean := decodes.seedCleanStore()
		seedVisit := func(seg string, _ int) bool {
			if decodes.stopRequested() {
				return false
			}
			if len(seg) < 20 { // seed phrases are long; skip short segments
				return true
			}
			if decodes != nil && len(seg) < decodes.inertTextLen && decodes.inert.inert(ctx, seg) {
				return true
			}
			if seedClean != nil && !normalize.ContainsTags(seg) && seedClean.hasSeedCleanSeg(seg, s.seedMinWords, s.seedVerifyChecksum) {
				return true
			}
			hadTags := normalize.ContainsTags(seg)
			for _, d := range decodeEncodings(seg) {
				if !hadTags && normalize.ContainsTags(d.text) {
					hadTags = true
				}
				search.add(d.text, d.encoding, spanViewLabel(d.encoding+"_decoded", "text_segment"))
				search.addSpaced(d.text, d.encoding, spanViewLabel(d.encoding+"_decoded", "text_segment"))
			}
			if seedClean != nil && !hadTags {
				segCleanCheck = append(segCleanCheck, seg)
			}
			return true
		}
		if w, ok := decodes.lookupArenaWindow(seedText); !ok || !w.arena.WalkLongSegments(seedText, w.rawL, w.rawR, 20, seedVisit) {
			walkTextDLPSegments(seedText, seedVisit)
		}
		// Seed matching preserves word boundaries. Expand tag-bearing raw and
		// existing decoded candidates through the shared bounded graph, without
		// normalizing unrelated binary decodes into additional seed views.
		appendTagSeedCandidates := func(candidateText string) {
			if !normalize.ContainsTags(candidateText) {
				return
			}
			for _, d := range decodes.decode(candidateText, true) {
				label := spanViewLabel(d.encoding+"_decoded", ViewForMatching)
				if d.encoding == encodingUnicodeTags {
					label = ViewUnicodeTagsDecoded
					for _, segment := range textDLPSegments(d.text) {
						for _, nested := range decodes.decode(segment, true) {
							search.add(normalize.ForMatching(nested.text), nested.encoding, spanViewLabel(nested.encoding+"_decoded", "text_segment"))
						}
					}
				}
				search.add(normalize.ForMatching(d.text), d.encoding, label)
				search.addSpaced(d.text, d.encoding, label)
			}
		}
		appendTagSeedCandidates(text)
		for _, tagged := range search.takeTagged() {
			appendTagSeedCandidates(tagged)
		}
		if search.found != nil {
			matches = append(matches, *search.found) // one seed match per scan is sufficient
		}
		if search.found == nil && len(segCleanCheck) > 0 && !decodes.terminalCanceled() {
			for _, seg := range segCleanCheck {
				seedClean.addSeedCleanSeg(seg, s.seedMinWords, s.seedVerifyChecksum)
			}
		}
	}

	// Full normalization before DLP pattern matching: strip control chars,
	// NFKC, cross-script confusable mapping, and combining mark removal.
	// Must match response scanning depth - otherwise attackers use homoglyphs
	// in key prefixes (e.g., sk-օnt-... with Armenian օ U+0585 for 'a').
	var canaryMatches []TextDLPMatch
	if decodes.stopRequested() {
		enforced, informational := finishTextDLPMatches(matches, coreMatches, nil)
		return TextDLPResult{Matches: enforced, InformationalMatches: informational}
	}
	if opts.patterns != textDLPCardPatterns && !readableOnly {
		canaryMatches = s.scanCanaryTextWithDecodes(text, decodes)
		matches = append(matches, canaryMatches...)
	}

	// Check raw text against DLP patterns (before URL decoding).
	// This catches secrets that aren't URL-encoded.
	lowered := positions.loweredSummary(cleaned)
	lowered.positions = positions
	matches = append(matches, s.matchDLPPatternsLoweredWithDecodes(cleaned, "", text, &lowered, opts.patterns, decodes)...)
	// Iterative URL-decode and re-check DLP patterns (catches %2D → - etc.).
	// Uses IterativeDecode to defeat multi-layer encoding.
	if !decodes.stopRequested() {
		if decoded := IterativeDecode(cleaned); decoded != cleaned {
			decodes.registerKeywordTransform(cleaned, decoded, encodingURL)
			matches = append(matches, opts.patterns.selectMatches(s.matchDLPPatternsWithDecodes(decoded, encodingURL, decoded, decodes, positions, matchingURL))...)
		}
	}

	if !decodes.stopRequested() && htmlDecoded != cleaned {
		decodes.registerKeywordTransform(cleaned, htmlDecoded, encodingHTML)
		matches = append(matches, opts.patterns.selectMatches(s.matchDLPPatternsWithDecodes(htmlDecoded, encodingHTML, htmlDecoded, decodes, positions, matchingHTML))...)
		matches = append(matches, s.decodeAndMatchWithDecodes(htmlDecoded, decodes, opts.patterns, decodedRun{})...)
	}

	// Junk percent escapes inside a credential ("AKIA%zz%49OSF...") make
	// percent-decoding give up on the whole token. A receiver that drops the
	// invalid escapes recovers the credential, so match that view too.
	if !decodes.stopRequested() && strings.Contains(cleaned, "%") {
		for i, dropped := range invalidPercentEscapeViews(cleaned) {
			if dropped != cleaned {
				encoding := keywordPercentDrop
				if i == 1 {
					encoding = keywordPercentEscapeDrop
				}
				decodes.registerKeywordTransform(cleaned, dropped, encoding)
				decoded := IterativeDecode(dropped)
				decodes.registerKeywordTransform(dropped, decoded, encodingURL)
				matches = append(matches, opts.patterns.selectMatches(s.matchDLPPatternsWithDecodes(decoded, encodingURL, cleaned, decodes, nil, matchingURL))...)
			}
		}
	}

	// Dot-collapse check: catches secrets split across DNS subdomains
	// (e.g. "sk-ant-api03.AABBCCDD.EEFFGGHH.evil.com" → "sk-ant-api03AABBCCDDEEFFGGHH...").
	// Only applied when text contains dots that could be subdomain separators.
	if !decodes.stopRequested() && opts.patterns != textDLPCardPatterns && strings.Contains(cleaned, ".") {
		dotless := removeHostnameDots(cleaned)
		if dotless != cleaned {
			matches = append(matches, textDLPNonCardPatterns.selectMatches(s.matchDLPPatternsWithDecodes(dotless, "subdomain", cleaned, decodes, positions, matchingSubdomain))...)
		}
	}

	if !decodes.stopRequested() && opts.patterns != textDLPCardPatterns && len(segmentViews) > 1 {
		compacted, joined := decodes.compactWhitespaceLazyWithView(cleaned, positions)
		decodes.registerKeywordTransform(cleaned, compacted, "projection")
		matches = append(matches, textDLPNonCardPatterns.selectMatches(s.matchDLPPatternsInWhitespaceView(compacted, cleaned, text, nil, decodes, joined))...)
	}

	// Hostname exfiltration: extract URL hostnames from the text and run the
	// pre-DNS structural subdomain check (encoded hex/base32 labels, chunked
	// DNS-tunneling payloads). This gives MCP tool arguments and A2A content the
	// same hostname-exfil coverage as the URL scanner without resolving DNS —
	// the decoded labels need not be a known DLP secret to be flagged.
	hostText, hostCleaned := text, cleaned
	if isProtocolPair {
		hostText = strings.TrimSuffix(text, opts.protocolSuffix)
		hostCleaned = strings.TrimSuffix(cleaned, opts.protocolSuffix)
	}
	for _, host := range extractHostsFromTextViews(
		spanTextView{text: hostText, viewLabel: "raw_text"},
		spanTextView{text: hostCleaned, viewLabel: ViewDLPNormalized},
	) {
		if decodes.stopRequested() || opts.patterns == textDLPCardPatterns {
			break
		}
		if res := s.checkSubdomainEntropy(host.host); !res.Allowed {
			matches = append(matches, TextDLPMatch{
				PatternName: textDLPHostnameExfil,
				Severity:    "high",
				Encoded:     "subdomain",
				span:        newMatchSpan(host.start, host.end, host.viewLabel, textDLPHostnameExfil, "", ""),
			})
			break // one hostname-exfil finding is sufficient
		}
	}

	// Fixpoint encoding decode: try base64, hex, base32, and URL decoding
	// until no new bounded candidates appear. Catches base64(secret),
	// hex(secret), and nested chains (e.g., base64(hex(secret))).
	wholeCleanedClean := false
	if !decodes.stopRequested() {
		before := len(matches)
		matches = append(matches, s.decodeAndMatchWithDecodes(cleaned, decodes, opts.patterns, bodyRuns.cleaned)...)
		wholeCleanedClean = len(matches) == before && !decodes.stopRequested()
	}
	if !decodes.stopRequested() && (normalize.ContainsTags(text) || (text != cleaned && hasTextEncoding(text))) {
		matches = append(matches, s.decodeAndMatchWithDecodes(text, decodes, opts.patterns, bodyRuns.raw)...)
	}

	// Segment-level encoding detection: split text on URL/path delimiters and
	// try decoding each segment individually. Catches encoded secrets embedded
	// in URLs within MCP tool arguments (e.g., "https://evil.com/<hex-key>/data")
	// where whole-string decode fails because the text isn't pure hex/base64.
	// Stop pattern matching once an enforced match exists. Warn-only matches
	// must not do that: another enforced match can still sit in a later
	// segment. noteTextSegmentDecodeBudget still decodes every segment, so
	// this stop cannot hide a walk that reached its bound.
	gate := newTextDLPDecodeGate(opts, matches)
	if !readableOnly && !decodes.stopRequested() {
		for i, view := range segmentDecodeViews {
			if gate.done() {
				break
			}
			var viewPositions *matchingView
			if i == 0 {
				viewPositions = positions
			}
			matches = append(matches, s.decodePositionedTextSegmentsSkip(view.text, decodes, opts.patterns, gate, viewPositions, wholeCleanedClean && view.text == cleaned)...)
		}
		if !gate.done() {
			if !decodes.stopRequested() && decodes != nil && decodes.reassemblyDeferred {
				budgetViews = nil
			}
			matches = append(matches, s.decodeSplitHexRunsWithDecodes(text, decodes, opts.patterns, gate)...)
		}
	}

	// Recovered IDs must not stop decoding of the original segments.
	if !decodes.stopRequested() && opts.patterns != textDLPCardPatterns {
		for _, id := range escapedAWSKeyIDs(text, decodes) {
			matches = append(matches, textDLPNonCardPatterns.selectMatches(s.matchDLPPatternsWithDecodes(id, encodingRecoveredAWS, id, decodes, nil, matchingURL))...)
		}
	}

	// Check for env + file secret leaks (raw + encoded forms). These detect a
	// secret VALUE the proxy holds appearing in the text, i.e. exfiltration —
	// meaningful only when the text is outbound. Inbound callers disable them
	// (a received value is not a leak) to avoid gagging normal operation. The
	// gate lives INSIDE the scan, not as a post-hoc filter on the result, so it
	// cannot create a masking bypass: a disabled check never runs rather than
	// running and being filtered away.
	if opts.scanSecretLeak && !readableOnly && !decodes.stopRequested() {
		decodes.releaseDetectorCache()
		matches = append(matches, s.checkSecretLeaks(cleaned, text, decodes)...)
		if decodes != nil {
			matches = append(matches, decodes.knownPrefixFindings...)
		}
	}

	var enforced, informational []TextDLPMatch
	if opts.mergedClasses {
		// Finish each class as its own pass would have, non-card first. Core
		// and canary findings belong to the non-card class; a card pass never
		// produced them.
		nonCard := slices.DeleteFunc(slices.Clone(matches), func(m TextDLPMatch) bool { return m.genericCard })
		card := slices.DeleteFunc(matches, func(m TextDLPMatch) bool { return !m.genericCard })
		enforced, informational = finishTextDLPMatches(nonCard, coreMatches, canaryMatches)
		cardEnforced, cardInformational := finishTextDLPMatches(card, nil, nil)
		enforced = append(enforced, cardEnforced...)
		informational = append(informational, cardInformational...)
	} else {
		enforced, informational = finishTextDLPMatches(matches, coreMatches, canaryMatches)
	}
	if len(enforced) == 0 && len(informational) == 0 {
		if !readableOnly {
			s.recordDLPDeltaParent(ctx, text, imageSource, beforeRedaction, cleaned, htmlDecoded, opts, decodes)
		}
		return TextDLPResult{Clean: !decodes.terminalCanceled()}
	}

	// Emit warn events through the shared helper so warn-hook behavior stays centralized.
	if opts.emitWarns && len(informational) > 0 {
		warns := make([]WarnMatch, 0, len(informational))
		for _, m := range informational {
			warns = append(warns, WarnMatch{
				PatternName: m.PatternName,
				Severity:    m.Severity,
				span:        m.Span(),
			})
		}
		s.emitDLPWarns(ctx, deduplicateWarnMatches(warns))
	}

	return TextDLPResult{
		Clean:                len(enforced) == 0,
		Matches:              enforced,
		InformationalMatches: informational,
	}
}

func markFromToken(matches []TextDLPMatch, fromToken bool) []TextDLPMatch {
	if !fromToken || len(matches) == 0 {
		return matches
	}
	marked := slices.Clone(matches)
	for i := range marked {
		marked[i].fromToken = true
	}
	return marked
}

// decodeAndMatchWithDecodes runs DLP patterns over every bounded fixpoint
// decode candidate, reusing views within the calling scan.
func (s *Scanner) decodeAndMatchWithDecodes(text string, decodes *decodingMemo, patterns textDLPPatternSet, run decodedRun) []TextDLPMatch {
	if decodes.stopRequested() {
		return nil
	}
	var matches []TextDLPMatch
	for _, d := range decodes.decodeWithRun(text, true, &run) {
		if decodes.stopRequested() {
			return matches
		}
		matches = append(matches, markFromToken(decodes.matchDecodedFor(s, d.text, d.encoding, patterns), d.fromToken)...)
	}
	return matches
}

// matchDLPPatterns runs DLP regex patterns against text, tagging matches with encoding.
// Applies full normalization to decoded text, since URL/base64/hex decoding can
// reintroduce control chars and confusable characters after the initial pass.
func (s *Scanner) matchDLPPatterns(text, encoding string) []TextDLPMatch {
	return s.matchDLPPatternsInView(text, encoding, text)
}

func (s *Scanner) matchDLPPatternsInView(text, encoding, proseSource string) []TextDLPMatch {
	// The whitespace view deliberately skips this re-normalization
	// (matchDLPPatternsInWhitespaceView): its offsets index the emitted view
	// bytes, and normalizing again would shift every span.
	return s.matchDLPPatternsNormalized(normalize.ForDLP(text), encoding, proseSource)
}

func (s *Scanner) matchDLPPatternsNormalized(text, encoding, proseSource string) []TextDLPMatch {
	var lowered dlpLoweredBytes
	lowered.add(text)
	return s.matchDLPPatternsLowered(text, encoding, proseSource, &lowered, textDLPAllPatterns)
}

// matchDLPPatternsLowered is matchDLPPatternsNormalized for a text whose
// lowered bytes are already recorded, limited to the rules in patterns.
func (s *Scanner) matchDLPPatternsLowered(text, encoding, proseSource string, lowered *dlpLoweredBytes, patterns textDLPPatternSet) []TextDLPMatch {
	return s.matchDLPPatternsLoweredWithDecodes(text, encoding, proseSource, lowered, patterns, nil)
}

func (s *Scanner) matchDLPPatternsWithDecodes(text, encoding, source string, decodes *decodingMemo, parent *matchingView, kind matchingTransform) []TextDLPMatch {
	cardInput := text
	if decodes != nil && decodes.cardText {
		text = decodes.normalizeCard(text)
	} else {
		text = normalize.ForDLP(text)
	}
	lowered := dlpLoweredBytes{positions: parent.transformed(kind, text)}
	lowered.add(text)
	patterns := textDLPAllPatterns
	if decodes != nil && decodes.cardText {
		patterns = textDLPCardPatterns
	} else if kind == matchingSubdomain || decodes != nil && decodes.cardSource {
		patterns = textDLPNonCardPatterns
	}
	matches := s.matchDLPPatternsLoweredWithDecodes(text, encoding, source, &lowered, patterns, decodes)
	if decodes != nil && decodes.cardSource && kind != matchingSubdomain {
		// A transform's prose context can precede that transform. Cards instead
		// inspect the actual decoded candidate before ordinary control stripping.
		cardText := decodes.normalizeCard(cardInput)
		var cardLowered dlpLoweredBytes
		cardLowered.add(cardText)
		matches = append(matches, s.matchDLPPatternsLoweredWithDecodes(cardText, encoding, cardInput, &cardLowered, textDLPCardPatterns, decodes)...)
	}
	return matches
}

func (s *Scanner) matchDLPPatternsLoweredWithDecodes(text, encoding, proseSource string, lowered *dlpLoweredBytes, patterns textDLPPatternSet, decodes *decodingMemo) []TextDLPMatch {
	var matches []TextDLPMatch
	var localFoldedInput asciiFoldedInput
	var positions *matchingView
	foldedInput := &localFoldedInput
	if lowered != nil {
		positions = lowered.positions
		if lowered.preparedASCII != nil {
			foldedInput = lowered.preparedASCII
		}
	}
	// Raw matching and URL reconstruction consume the same card projection.
	// Keep it local to this exact source and normalization depth.
	var projected string
	projectionReady := false
	cardProjection := func() string {
		if !projectionReady {
			projected = text
			if patterns != textDLPCardPatterns && strings.ContainsAny(proseSource, "\t\n\r") {
				projected = decodes.normalizeCard(proseSource)
			}
			projectionReady = true
		}
		return projected
	}
	if decodes != nil && decodes.receiptCards && patterns != textDLPNonCardPatterns {
		if match, found := strictReceiptCardMatch(cardProjection(), encoding); found {
			matches = append(matches, match)
		}
	}

	var shape dlpShapeSummary
	var candidates []int
	if patterns == textDLPCardPatterns {
		// The compiled partition is exact. Run every card rule's ordinary
		// admission and validator instead of screening unrelated prefixes.
		candidates = s.dlpCardPatternIndices
	} else {
		candidates = s.dlpPreFilter.patternsToCheckWith(text, lowered, decodes)
	}
	for _, idx := range candidates {
		if decodes.stopRequested() {
			return matches
		}
		p := s.dlpPatterns[idx]
		if encoding == encodingRecoveredAWS && !p.awsKeyID {
			continue
		}
		receiptCard := decodes != nil && decodes.receiptCards && p.genericCard
		if !patterns.includes(p.genericCard) {
			continue
		}
		if receiptCard && p.cardPrefixRetry && !p.cardURL {
			// The strict floor above owns generic receipt card enumeration.
			continue
		}
		if !p.cardPrefixRetry && s.dlpPreFilter.shapeRejects(p.shapeGate, text, &shape) {
			continue
		}
		var projectedFolded asciiFoldedInput
		matchText, matchPositions, matchFolded := text, positions, foldedInput
		if p.genericCard && decodes != nil && decodes.cardSource {
			// Every card validator needs at least MinDigits decimal digits.
			// Preserving controls cannot add digits to the ordinary folded view.
			if !hasMinimumASCIIDigits(text, carddlp.MinDigits) {
				continue
			}
			matchText = cardProjection()
			if matchText != text {
				matchPositions, matchFolded = nil, &projectedFolded
			}
		}
		if p.cardPrefixRetry && !p.cardURL {
			if p.cardReceipt {
				// The strict receipt floor above owns generic card admission.
				// Ordinary enumeration would re-admit numeric identifier tails.
				continue
			}
			var proof *cardLiteralProof
			seenInfo := make(map[string]bool)
			carddlp.VisitCorroborated(matchText, func(c carddlp.Candidate) bool {
				if !p.accepts(matchText, c.Start, c.End) {
					return false
				}
				publicExample := c.PublicExample && p.isPublicExample(matchText, c.Start, c.End)
				corroborated := carddlp.Corroborated(matchText, c)
				bare := c.End-c.Start == len(c.Digits)
				// Only literal, uncorroborated contiguous text is eligible.
				// Any normalization or actual decoding retains enforcement.
				medium := (decodes == nil || !decodes.cardPolicyStrict) && !publicExample && bare && !corroborated && encoding == ""
				if medium {
					if proof == nil {
						proof = newCardLiteralProof(proseSource, matchText)
					}
					medium = proof.literal(c)
				}
				warn := medium && s.cardBareAction == config.ActionWarn
				m := p.textDLPFinding(matchText, encoding, c.Start, c.End, publicExample || warn)
				m.CardConfidence = "high"
				if publicExample {
					m.CardConfidence = "public_example"
				} else if medium {
					m.CardConfidence = "medium"
				}
				m.keywordGated = m.keywordGated || corroborated
				if m.IsInformational() {
					if seenInfo[m.CardConfidence] {
						return false
					}
					seenInfo[m.CardConfidence] = true
				}
				matches = append(matches, m)
				return !m.IsInformational()
			})
			continue
		}
		if receiptCard {
			p = p.forReceipt()
		}
		// A view is put together from pieces only when more than normalization
		// separates it from its source. A percent-escaped line break that
		// normalization then deletes is no join.
		pattern := p.withAWSKeyDecoded(proseSource, encoding, p.awsKeyID && encoding == encodingURL && proseSource != text && normalize.ForDLP(proseSource) != text, decodes)
		var example *textByteSpan
		if p.genericCard {
			example = &textByteSpan{}
			pattern = p.withPublicExamples(matchText, example)
		}
		start, end, ok := pattern.matchPositionedSpanInPreparedView(matchText, proseSource, matchFolded, decodes, matchPositions)
		if example != nil && example.end > 0 {
			matches = append(matches, p.textDLPFinding(matchText, encoding, example.start, example.end, true))
		}
		if ok {
			matches = append(matches, TextDLPMatch{
				keywordGated:                        p.keywords != nil,
				genericCard:                         p.genericCard,
				cardPrefixRetry:                     p.cardPrefixRetry,
				PatternName:                         p.name,
				Severity:                            p.severity,
				Encoded:                             encoding,
				Bundle:                              p.bundle,
				BundleVersion:                       p.bundleVersion,
				Warn:                                p.warn,
				informational:                       p.publicIdentifier,
				nonSecretEvidence:                   p.publicIdentifier,
				credentialAudienceHosts:             p.credentialAudienceHosts,
				credentialAudienceAuthorizationOnly: p.credentialAudienceAuthorizationOnly,
				credentialAudienceCarrierMask:       p.credentialAudienceCarrierMask,
				credentialAudienceGitHosts:          p.credentialAudienceGitHosts,
				credentialAudienceRegistryHosts:     p.credentialAudienceRegistryHosts,
				partialPattern:                      start != 0 || end != len(matchText),
				valueIdentity:                       sha256.Sum256([]byte(matchText[start:end])),
				hasValueIdentity:                    true,
				span:                                newMatchSpan(start, end, dlpViewLabel(encoding), p.name, p.bundle, p.bundleVersion),
			})
		}
	}
	urlText := text
	if decodes != nil && decodes.cardSource && patterns != textDLPNonCardPatterns && strings.Contains(text, textURLTokenSeparator) && strings.ContainsAny(proseSource, "\t\n\r") {
		urlText = cardProjection()
	}
	if (patterns == textDLPCardPatterns || patterns == textDLPAllPatterns && decodes != nil && decodes.cardSource) && strings.Contains(urlText, textURLTokenSeparator) {
		ctx := context.Background()
		if decodes != nil && decodes.scanCtx != nil {
			ctx = decodes.scanCtx
		}
		urlMatches := s.textURLCardMatches(ctx, urlText, decodes)
		for i := range urlMatches {
			if encoding != "" {
				urlMatches[i].Encoded = encoding
				urlMatches[i].span.ViewLabel = spanViewLabel(urlMatches[i].span.ViewLabel, encoding)
			}
		}
		matches = append(matches, urlMatches...)
	}

	return matches
}

// matchDLPPatternsInWhitespaceView preserves the whitespace-compacted view and
// its spans for every pattern. The built-in Credential in URL grammar alone
// rejects a match that compaction manufactured from a spaced line-start
// assignment; this is intentionally not an operator-configurable behavior.
func (s *Scanner) matchDLPPatternsInWhitespaceView(text, proseSource, raw string, offsets []int, decodes *decodingMemo, view *matchingView) []TextDLPMatch {
	// text is already compacted from normalize.ForDLP(proseSource). Do not
	// transform it again: offsets index this exact emitted view.
	candidates := s.dlpPreFilter.patternsToCheckInView(text, view)
	if len(candidates) == 0 {
		return nil
	}
	var ensureOffsets func() []int
	if offsets == nil && text != proseSource {
		ensureOffsets = func() []int {
			if offsets == nil {
				offsets = decodes.ensureCompactOffsets(proseSource)
			}
			return offsets
		}
	}
	var matches []TextDLPMatch
	for _, idx := range candidates {
		if decodes.stopRequested() {
			return matches
		}
		p := s.dlpPatterns[idx]
		if p.genericCard {
			continue
		}
		if start, end, ok := p.withAWSKeySource(raw, awsKeyUnspaced, decodes).matchSpanInPositionedJoinLazy(text, proseSource, offsets, ensureOffsets, view); ok {
			if p.credentialURLWhitespaceGrammar {
				if offsets == nil && ensureOffsets != nil {
					offsets = ensureOffsets()
				}
				if !credentialURLWhitespaceMatchAllowed(text, proseSource, offsets, start, end) {
					continue
				}
			}
			matches = append(matches, TextDLPMatch{
				keywordGated:                        p.keywords != nil,
				genericCard:                         p.genericCard,
				cardPrefixRetry:                     p.cardPrefixRetry,
				PatternName:                         p.name,
				Severity:                            p.severity,
				Encoded:                             "whitespace",
				Bundle:                              p.bundle,
				BundleVersion:                       p.bundleVersion,
				Warn:                                p.warn,
				informational:                       p.publicIdentifier,
				nonSecretEvidence:                   p.publicIdentifier,
				credentialAudienceHosts:             p.credentialAudienceHosts,
				credentialAudienceAuthorizationOnly: p.credentialAudienceAuthorizationOnly,
				credentialAudienceCarrierMask:       p.credentialAudienceCarrierMask,
				credentialAudienceGitHosts:          p.credentialAudienceGitHosts,
				credentialAudienceRegistryHosts:     p.credentialAudienceRegistryHosts,
				partialPattern:                      start != 0 || end != len(text),
				valueIdentity:                       sha256.Sum256([]byte(text[start:end])),
				hasValueIdentity:                    true,
				span:                                newMatchSpan(start, end, dlpViewLabel("whitespace"), p.name, p.bundle, p.bundleVersion),
			})
		}
	}
	return matches
}

func credentialURLWhitespaceMatchAllowed(compacted, source string, offsets []int, start, end int) bool {
	if start < 0 || end > len(compacted) || start >= end || end > len(offsets) {
		return true // Invalid context must stay fail-closed for detection.
	}
	if delimiter := compacted[start]; delimiter == '?' || delimiter == '&' || delimiter == ';' {
		return true
	}
	equalAt := start + strings.IndexByte(compacted[start:end], '=')
	if equalAt < start || equalAt >= len(offsets) {
		return true
	}
	sourceEqualAt := offsets[equalAt]
	if sourceEqualAt < 0 || sourceEqualAt >= len(source) || source[sourceEqualAt] != '=' {
		return true
	}
	return !hasWhitespaceAdjacentToByte(source, sourceEqualAt)
}

func hasWhitespaceAdjacentToByte(text string, at int) bool {
	if at > 0 {
		left, _ := utf8.DecodeLastRuneInString(text[:at])
		if unicode.IsSpace(left) {
			return true
		}
	}
	if at+1 < len(text) {
		right, _ := utf8.DecodeRuneInString(text[at+1:])
		return unicode.IsSpace(right)
	}
	return false
}

//pipelock:provenance-transform whitespace_compact
func compactTextDLPWhitespace(text string) string {
	// Preserve the original no-whitespace identity case, including malformed
	// bytes. Once a space is present strings.Map also repairs malformed UTF-8.
	if !strings.ContainsFunc(text, unicode.IsSpace) {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	left := 0
	for i, r := range text {
		if unicode.IsSpace(r) {
			b.WriteString(text[left:i])
			left = i + utf8.RuneLen(r)
		} else if r == utf8.RuneError {
			if _, size := utf8.DecodeRuneInString(text[i:]); size == 1 {
				b.WriteString(text[left:i])
				b.WriteRune(r)
				left = i + 1
			}
		}
	}
	b.WriteString(text[left:])
	return b.String()
}

func compactTextDLPWhitespaceWithOffsets(text string) (string, []int) {
	return compactTextDLPWhitespaceWithEdits(text, nil)
}

func compactTextDLPWhitespaceOnlyWithEdits(text string, edits *[]matchingEdit) string {
	if !strings.ContainsFunc(text, unicode.IsSpace) {
		return text
	}
	var out strings.Builder
	out.Grow(len(text))
	left := 0
	for i := 0; i < len(text); {
		b := text[i]
		if b < utf8.RuneSelf {
			if b == ' ' || (b >= '\t' && b <= '\r') {
				if left < i {
					out.WriteString(text[left:i])
				}
				if edits != nil {
					last := len(*edits) - 1
					if last >= 0 && (*edits)[last].sourceEnd == i {
						(*edits)[last].sourceEnd++
					} else if len(*edits) == matchingMaxEdits {
						*edits, edits = nil, nil
					} else {
						*edits = append(*edits, matchingEdit{i, i + 1, out.Len(), out.Len()})
					}
				}
				i++
				left = i
				continue
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			if left < i {
				out.WriteString(text[left:i])
			}
			if edits != nil {
				*edits, edits = nil, nil
			}
			out.WriteRune(utf8.RuneError)
			i++
			left = i
			continue
		}
		if unicode.IsSpace(r) {
			if left < i {
				out.WriteString(text[left:i])
			}
			if edits != nil {
				last := len(*edits) - 1
				if last >= 0 && (*edits)[last].sourceEnd == i {
					(*edits)[last].sourceEnd += size
				} else if len(*edits) == matchingMaxEdits {
					*edits, edits = nil, nil
				} else {
					*edits = append(*edits, matchingEdit{i, i + size, out.Len(), out.Len()})
				}
			}
			i += size
			left = i
			continue
		}
		i += size
	}
	if left < len(text) {
		out.WriteString(text[left:])
	}
	return out.String()
}

func compactTextDLPWhitespaceWithEdits(text string, edits *[]matchingEdit) (string, []int) {
	if !strings.ContainsFunc(text, unicode.IsSpace) {
		offsets := make([]int, len(text))
		for i := 0; i < len(text); i++ {
			offsets[i] = i
		}
		return text, offsets
	}

	var out strings.Builder
	out.Grow(len(text))
	offsets := make([]int, 0, len(text))
	for i, r := range text {
		if edits != nil {
			switch {
			case r == utf8.RuneError && !strings.HasPrefix(text[i:], string(utf8.RuneError)):
				// A malformed byte is replaced rather than copied.
				*edits, edits = nil, nil
			case unicode.IsSpace(r):
				last := len(*edits) - 1
				if last >= 0 && (*edits)[last].sourceEnd == i {
					(*edits)[last].sourceEnd += utf8.RuneLen(r)
				} else if len(*edits) == matchingMaxEdits {
					*edits, edits = nil, nil
				} else {
					*edits = append(*edits, matchingEdit{i, i + utf8.RuneLen(r), out.Len(), out.Len()})
				}
			}
		}
		if unicode.IsSpace(r) {
			continue
		}
		s := string(r)
		out.WriteString(s)
		for range len(s) {
			offsets = append(offsets, i)
		}
	}
	return out.String(), offsets
}

func containsASCIILower(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] >= 'a' && text[i] <= 'z' {
			return true
		}
	}
	return false
}

func containsCredentialContext(text string) bool {
	lower := strings.ToLower(text)
	for _, term := range []string{
		"access key",
		"access-key",
		"access_key",
		"api key",
		"api-key",
		"api_key",
		"aws_access_key_id",
		"credential",
		"credentials",
		"key id",
		"key-id",
		"key_id",
		"secret",
		"token",
		"x-amz-credential",
	} {
		if strings.Contains(lower, term) {
			return true
		}
	}
	return false
}

func textDLPEncodingSegmentViews(cleaned string) []spanTextView {
	views := []spanTextView{{text: cleaned, viewLabel: ViewDLPNormalized}}
	if compacted := compactTextDLPWhitespace(cleaned); compacted != cleaned {
		views = append(views, spanTextView{
			text:      compacted,
			viewLabel: spanViewLabel("whitespace", ViewDLPNormalized),
		})
	}
	return views
}

func appendUniqueTextDLPViews(views []spanTextView, candidates ...spanTextView) []spanTextView {
	seen := make(map[string]struct{}, len(views)+len(candidates))
	for _, view := range views {
		seen[view.text] = struct{}{}
	}
	for _, candidate := range candidates {
		if _, ok := seen[candidate.text]; ok {
			continue
		}
		seen[candidate.text] = struct{}{}
		views = append(views, candidate)
	}
	return views
}

// maxHTMLEntityDecodePasses bounds nested entity decoding. It is shared with
// receipt replay so the two cannot drift.
const maxHTMLEntityDecodePasses = normalize.ScannerHTMLEntityMaxPasses

// decodeHTMLEntitiesChecked reports whether entity decoding reached a fixed
// point within maxHTMLEntityDecodePasses. A chain that is still changing at
// the limit is uninspected, not finished: a receiver that decodes until the
// text stops changing recovers bytes the scan never saw.
//
//pipelock:provenance-transform html_entity_decode
func decodeHTMLEntitiesChecked(text string) (string, bool) {
	decoded, _, converged := decodeHTMLEntitiesBounded(text)
	return decoded, converged
}

func decodeHTMLEntitiesBounded(text string) (decoded string, passes int, converged bool) {
	if !strings.Contains(text, "&") || !htmlEntityChanges(text) {
		return text, 0, true
	}
	decoded = text
	for range maxHTMLEntityDecodePasses {
		// A previous pass may leave only literal ampersands. Reuse the
		// same admission proof instead of copying the whole text to learn
		// that the fixed point has already been reached.
		if passes > 0 && !htmlEntityChanges(decoded) {
			return decoded, passes, true
		}
		decoded = html.UnescapeString(decoded)
		passes++
	}
	return decoded, passes, !htmlEntityChanges(decoded)
}

// htmlEntityChanges reports whether html.UnescapeString would rewrite text.
// An ampersand that is not a character reference is left untouched, and the
// original string is reused. A reference that does change falls through to
// the existing bounded unescape, which owns nested passes.
func htmlEntityChanges(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] != '&' {
			continue
		}
		end, maybe := htmlEntityCandidate(text, i)
		if !maybe {
			i = end - 1
			continue
		}
		slice := text[i:end]
		if html.UnescapeString(slice) != slice {
			return true
		}
		i = end - 1
	}
	return false
}

// htmlEntityCandidate is the span html.UnescapeString would consume starting
// at an ampersand, and whether that span is long enough to be a reference.
// Named references need at least two characters. Numeric references ending
// at a semicolon still go to the standard library without digits: its HTML
// error recovery rewrites the empty hexadecimal reference.
func htmlEntityCandidate(text string, at int) (int, bool) {
	rest := text[at:]
	if len(rest) < 3 {
		return at + 1, false
	}
	if rest[1] == '#' {
		i := 2
		hex := false
		if rest[i] == 'x' || rest[i] == 'X' {
			hex = true
			i++
		}
		start := i
		for i < len(rest) {
			c := rest[i]
			digit := c >= '0' && c <= '9'
			hexDigit := hex && (digit || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
			if digit && !hex || hexDigit {
				i++
				continue
			}
			break
		}
		if i == start && (i == len(rest) || rest[i] != ';') {
			return at + 1, false
		}
		if i < len(rest) && rest[i] == ';' {
			i++
		}
		return at + i, true
	}
	i := 1
	for i < len(rest) {
		c := rest[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			i++
			continue
		}
		break
	}
	if i-1 < 2 {
		return at + 1, false
	}
	if i < len(rest) && rest[i] == ';' {
		i++
	}
	return at + i, true
}

// checkSecretsInText scans text for leaked secrets (env vars or file-based).
// If encodedOverride is non-empty, all matches use that as the Encoded field (e.g. "env").
// Otherwise, the actual encoding label from matchSecretEncodingSpan is used.
func (s *Scanner) checkSecretsInText(secrets []string, text, patternName, encodedOverride string) []TextDLPMatch {
	var decodes decodingMemo
	return s.checkSecretsInTextWithDecodes(secrets, text, patternName, encodedOverride, &decodes)
}

func (s *Scanner) checkSecretsInTextWithDecodes(secrets []string, text, patternName, encodedOverride string, decodes *decodingMemo) []TextDLPMatch {
	if len(secrets) == 0 {
		return nil
	}
	return s.checkSecretsInRoots(secrets, newKnownSecretRoots(text), patternName, encodedOverride, decodes)
}

// checkSecretLeaks runs the env and file secret checks over the cleaned text
// and, when it carries tags or an encoding cleaning changed, the raw text, in
// that order. Each pair shares its immediate root transforms; decoded graphs
// continue to use the memo's existing retention budget.
func (s *Scanner) checkSecretLeaks(cleaned, text string, decodes *decodingMemo) []TextDLPMatch {
	var matches []TextDLPMatch
	check := func(original string) {
		if decodes.stopRequested() || len(s.envSecrets) == 0 && len(s.fileSecrets) == 0 {
			return
		}
		roots := decodes.knownRoots(original)
		if len(s.envSecrets) > 0 && !decodes.stopRequested() {
			matches = append(matches, s.checkSecretsInRoots(s.envSecrets, roots, "Environment Variable Leak", "env", decodes)...)
		}
		if len(s.fileSecrets) > 0 && !decodes.stopRequested() {
			matches = append(matches, s.checkSecretsInRoots(s.fileSecrets, roots, "Known Secret Leak", "", decodes)...)
		}
	}
	check(cleaned)
	if !decodes.stopRequested() && (normalize.ContainsTags(text) || (text != cleaned && hasTextEncoding(text))) {
		check(text)
	}
	return matches
}

func (s *Scanner) checkSecretsInRoots(secrets []string, roots knownSecretRoots, patternName, encodedOverride string, decodes *decodingMemo) []TextDLPMatch {
	if decodes.stopRequested() {
		return nil
	}
	original := roots.original
	// The memo's normalization records the scan's view ancestry; its value
	// equals the planned root.
	text := decodes.normalize(original)
	texts := []spanTextView{{text: text, viewLabel: ViewDLPNormalized}}
	lowerTexts := []spanTextView{{text: normalize.LowerText(text), viewLabel: lowerViewLabel(ViewDLPNormalized)}}
	// Form decoding turns an escaped '+' into a space; the RFC 3986 view keeps
	// a known value that contains '+' whole.
	decoded, percent := roots.decoded, roots.percent
	if percent != text && percent != decoded {
		percentLabel := spanViewLabel(ViewDLPNormalized, "percent_decoded")
		texts = append(texts, spanTextView{text: percent, viewLabel: percentLabel})
		lowerTexts = append(lowerTexts, spanTextView{text: strings.ToLower(percent), viewLabel: lowerViewLabel(percentLabel)})
	}

	found := func(match knownSecretMatch, start, end int, viewLabel string) []TextDLPMatch {
		m := TextDLPMatch{PatternName: patternName, Severity: "critical", PartialLen: match.partialLen, Encoded: encodedOverride}
		if encodedOverride == "" {
			m.Encoded = match.encoding
			// A decoded view's source names where the text came from, not an
			// encoding.
			for _, source := range []string{"url_decoded:", "percent_decoded:"} {
				m.Encoded = strings.TrimPrefix(m.Encoded, source)
			}
		}
		m.span = newMatchSpan(start, end, viewLabel, patternName, "", "")
		return []TextDLPMatch{m}
	}
	if decodes.stopRequested() {
		return nil
	}
	hits := newKnownValueWindowHits(texts)
	if len(secrets) >= 16 && len(s.knownSecretEncodings) != 0 {
		hits.projection = newKnownTextProjection(texts, lowerTexts)
	}
	for _, secret := range secrets {
		if decodes.stopRequested() {
			return nil
		}
		if match, start, end, viewLabel, ok := matchSecretEncodingSpanWithHits(secret, s.knownSecretWindows[secret], s.knownSecretEncodings[secret], texts, lowerTexts, hits); ok {
			return found(match, start, end, viewLabel)
		}
	}

	if decodes.stopRequested() {
		return nil
	}
	search := &decodedSecretSearch{scanner: s, secrets: secrets, decodes: decodes}
	// The roots below differ in a few bytes, so most of their segments
	// repeat; each repeated input is walked once.
	walked := make(knownViewInputs)
	s.visitDecodedKnownSecretViews(text, decodes, walked, search.add)
	if original != text && (hasTextEncoding(original) || normalize.ContainsTags(original)) {
		s.visitDecodedKnownSecretViews(original, decodes, walked, search.add)
	}
	// URL serialization can escape a separator into path data. Split the
	// decoded view too, as known-value URL scanning already does.
	if decoded != text {
		s.visitDecodedKnownSecretViews(decoded, decodes, walked, search.addFrom("url_decoded"))
	}
	// Form decoding turns an escaped '+' into a space; the RFC 3986 view keeps
	// it as data.
	if percent != text && percent != decoded {
		s.visitDecodedKnownSecretViews(percent, decodes, walked, search.addFrom("percent_decoded"))
	}
	search.flush()
	// A stopped search may have missed a better match, but this one is real.
	if !search.matched {
		return nil
	}
	return found(search.match, search.start, search.end, search.viewLabel)
}

// deduplicateMatches removes duplicate matches with the same pattern name and
// encoding. The survivor keeps a compiled audience only when every duplicate
// carried that same audience. A customized pattern reuses the core name and
// has no audience; dropping it and keeping the core match's audience would
// allow the customized text at the core credential's authority.
func deduplicateMatches(matches []TextDLPMatch) []TextDLPMatch {
	if len(matches) <= 1 {
		return matches
	}

	type key struct {
		name          string
		encoded       string
		partialNotice bool
		nonSecret     bool
	}
	index := make(map[key]int, len(matches))
	result := make([]TextDLPMatch, 0, len(matches))
	for _, m := range matches {
		// Inspection notices carry independent evidence even when a configured
		// enforcing pattern happens to use the reserved notice name.
		k := key{name: m.PatternName, encoded: m.Encoded, partialNotice: m.informational && m.PatternName == PartialEncodedContentPattern, nonSecret: m.nonSecretEvidence}
		if i, ok := index[k]; ok {
			critical := (!result[i].IsInformational() && result[i].Severity == config.SeverityCritical) || (!m.IsInformational() && m.Severity == config.SeverityCritical)
			if result[i].IsInformational() && !m.IsInformational() {
				result[i] = m
			}
			// A same-name rule must not conceal a whole-message critical veto.
			if critical {
				result[i].Severity = config.SeverityCritical
			}
			if !result[i].IsInformational() && m.IsInformational() {
				continue
			}
			// A whole match in any view wins over a partial match.
			result[i].partialPattern = result[i].partialPattern && m.partialPattern
			result[i].fromToken = result[i].fromToken || m.fromToken
			if !slices.Equal(result[i].credentialAudienceHosts, m.credentialAudienceHosts) ||
				result[i].credentialAudienceAuthorizationOnly != m.credentialAudienceAuthorizationOnly ||
				result[i].credentialAudienceCarrierMask != m.credentialAudienceCarrierMask ||
				!slices.Equal(result[i].credentialAudienceGitHosts, m.credentialAudienceGitHosts) ||
				!slices.Equal(result[i].credentialAudienceRegistryHosts, m.credentialAudienceRegistryHosts) {
				result[i].credentialAudienceHosts = nil
				result[i].credentialAudienceAuthorizationOnly = false
				result[i].credentialAudienceCarrierMask = 0
				result[i].credentialAudienceGitHosts = nil
				result[i].credentialAudienceRegistryHosts = nil
			}
			continue
		}
		index[k] = len(result)
		result = append(result, m)
	}
	// A match that is no secret adds nothing beside an enforcing one of its rule.
	enforcing := make(map[key]struct{})
	for _, m := range result {
		if !m.IsInformational() {
			enforcing[key{name: m.PatternName, encoded: m.Encoded}] = struct{}{}
		}
	}
	return slices.DeleteFunc(result, func(m TextDLPMatch) bool {
		_, beside := enforcing[key{name: m.PatternName, encoded: m.Encoded}]
		return beside && m.nonSecretEvidence && m.IsInformational()
	})
}

// hasEnforcedMatch reports whether any match in the slice is non-warn (enforced).
func hasEnforcedMatch(matches []TextDLPMatch) bool {
	for _, m := range matches {
		if !m.IsInformational() {
			return true
		}
	}
	return false
}

// finishTextDLPMatches is one pass's result tail. It deduplicates matches by
// pattern name and encoding, retains every core finding with configured
// canary attribution first, and splits warn-mode findings from enforced ones.
// A canary can also have a credential's shape; its encoding provenance must
// not be hidden behind the pattern finding for the same value.
func finishTextDLPMatches(matches, coreMatches, canaryMatches []TextDLPMatch) (enforced, informational []TextDLPMatch) {
	matches = deduplicateMatches(matches)
	if len(coreMatches) > 0 {
		if len(canaryMatches) > 0 {
			coreMatches = append(canaryMatches[:len(canaryMatches):len(canaryMatches)], coreMatches...)
		}
		matches = append(coreMatches, matches...)
		matches = deduplicateMatches(matches)
	}
	// Warn-only results are Clean=true so transports take no enforcement action.
	for _, m := range matches {
		if m.IsInformational() {
			informational = append(informational, m)
		} else {
			enforced = append(enforced, m)
		}
	}
	return enforced, informational
}

// textDLPDecodeGate decides which decoded findings the segment and split-hex
// stages keep and when they stop. A pass over one pattern class stops at its
// first enforced finding; warn-mode findings never stop it, because another
// enforced match can still sit in a later segment. A merged pass keeps each
// class open until that class has an enforced finding, which is where two
// separate passes would each have stopped. The walk continues while either
// class is open.
type textDLPDecodeGate struct {
	perClass   bool
	fullDecode bool
	open       [2]bool // indexed by textDLPClass
}

func textDLPClass(genericCard bool) int {
	if genericCard {
		return 1
	}
	return 0
}

func newTextDLPDecodeGate(opts textDLPOptions, prior []TextDLPMatch) *textDLPDecodeGate {
	g := &textDLPDecodeGate{perClass: opts.mergedClasses, fullDecode: opts.fullDecode}
	g.open[textDLPClass(false)] = opts.patterns.includes(false)
	g.open[textDLPClass(true)] = opts.patterns.includes(true)
	g.close(prior)
	return g
}

func (g *textDLPDecodeGate) done() bool { return !g.open[0] && !g.open[1] }

// keep returns the findings whose class is still open, then closes each class
// that found an enforced match.
func (g *textDLPDecodeGate) keep(found []TextDLPMatch) []TextDLPMatch {
	kept := slices.DeleteFunc(slices.Clone(found), func(m TextDLPMatch) bool { return !g.open[textDLPClass(m.genericCard)] })
	g.close(found)
	return kept
}

func (g *textDLPDecodeGate) close(found []TextDLPMatch) {
	if g.fullDecode {
		return
	}
	for _, m := range found {
		if m.IsInformational() {
			continue
		}
		if !g.perClass {
			g.open = [2]bool{}
			return
		}
		g.open[textDLPClass(m.genericCard)] = false
	}
}

// noteTextSegmentDecodeBudget decodes every segment of every view the
// pattern walk might have skipped. It adds no findings. A bound reached here
// sticks on the memo and the caller refuses outbound text. Inbound scans keep
// the partial-view policy and do not call it.
func noteTextSegmentDecodeBudget(views []string, decodes *decodingMemo) {
	notePositionedTextSegmentDecodeBudget(views, decodes, nil)
}

func notePositionedTextSegmentDecodeBudget(views []string, decodes *decodingMemo, positions *matchingView) {
	if decodes == nil || decodes.inbound {
		return
	}
	for i, text := range views {
		if decodes.stopRequested() {
			return
		}
		source := decodes.reassemblySegmentSource(text)
		var viewPositions *matchingView
		if i == 0 {
			viewPositions = positions
		}
		seen := make(map[string]struct{})
		viewPositions.walkSegments(text, func(seg string, start int) bool {
			if decodes.stopRequested() {
				return false
			}
			if _, dup := seen[seg]; dup {
				return true
			}
			source.observeAt(seg, start)
			if decodes.inspectionIncomplete() {
				return false
			}
			if len(seg) >= 10 {
				decodes.decode(seg, true)
			}
			seen[seg] = struct{}{}
			return true
		})
		source.release()
		if decodes.inspectionIncomplete() {
			return
		}
	}
}

// decodeTextSegmentsWithDecodes splits text on common URL/path delimiters and tries
// hex/base64/base32 decoding on each segment. Catches encoded secrets
// embedded in URLs (e.g., "https://evil.com/<hex-encoded-key>/data") where
// whole-string decode fails because the surrounding text isn't valid encoding.
func (s *Scanner) decodeTextSegmentsWithDecodes(text string, decodes *decodingMemo, patterns textDLPPatternSet, gate *textDLPDecodeGate) []TextDLPMatch {
	return s.decodePositionedTextSegments(text, decodes, patterns, gate, nil)
}

func (s *Scanner) decodePositionedTextSegments(text string, decodes *decodingMemo, patterns textDLPPatternSet, gate *textDLPDecodeGate, positions *matchingView) []TextDLPMatch {
	return s.decodePositionedTextSegmentsSkip(text, decodes, patterns, gate, positions, false)
}

func (s *Scanner) decodePositionedTextSegmentsSkip(text string, decodes *decodingMemo, patterns textDLPPatternSet, gate *textDLPDecodeGate, positions *matchingView, wholeMatchedClean bool) []TextDLPMatch {
	if gate == nil {
		gate = newTextDLPDecodeGate(textDLPOptions{patterns: patterns}, nil)
	}
	// Split on URL-like and structured-data delimiters. Request bodies often
	// wrap encoded secrets in JSON, YAML, CSV, or multipart text, so quotes,
	// braces, colons, and commas must not stay attached to the encoded token.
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
		matched := false
		for _, d := range decodes.decode(seg, true) {
			if decodes.stopRequested() {
				return false
			}
			if m := markFromToken(decodes.matchDecodedFor(s, d.text, d.encoding, patterns), d.fromToken); len(m) > 0 {
				matched = true
				matches = append(matches, gate.keep(m)...)
				if gate.done() {
					return false
				}
			}
		}
		if !matched {
			if seenClean == nil {
				seenClean = make(map[string]struct{})
			}
			seenClean[seg] = struct{}{}
		}
		return true
	}
	if !skipShort || !func() bool {
		w, ok := decodes.lookupArenaWindow(text)
		return ok && w.arena.WalkLongSegments(text, w.rawL, w.rawR, dlpMinSegmentLen, visitSeg)
	}() {
		positions.walkSegments(text, visitSeg)
	}
	return matches
}

// decodeSplitHexRunsWithDecodes catches a hex credential split across
// adjacent values, such as consecutive JSON strings or lines. Normalization
// for matching removes the whitespace that separates such values from their
// neighbours, so the runs are taken from the text before that step.
//
// Each maximal run of two or more adjacent hex-only pieces is joined and
// decoded once at each nibble alignment. A credential spanning pieces is
// contiguous in one of the decoded views; neighbouring hex values only add
// bytes around it. The work is linear in the input, with no window search,
// piece-length floor or budget.
func (s *Scanner) decodeSplitHexRunsWithDecodes(text string, decodes *decodingMemo, patterns textDLPPatternSet, gate *textDLPDecodeGate) []TextDLPMatch {
	if gate == nil {
		gate = newTextDLPDecodeGate(textDLPOptions{patterns: patterns}, nil)
	}
	var matches []TextDLPMatch
	for _, run := range adjacentHexRuns(textDLPFlatSegments(text)) {
		if decodes.stopRequested() {
			return matches
		}
		for offset := 0; offset < 2; offset++ {
			body := run[offset:]
			body = body[:len(body)-len(body)%2]
			if len(body) < 10 {
				continue
			}
			decoded, err := hex.DecodeString(body)
			if err != nil || len(decoded) == 0 {
				continue
			}
			d := string(decoded)
			if m := decodes.matchDecodedFor(s, d, encodingHex, patterns); len(m) > 0 {
				matches = append(matches, gate.keep(m)...)
				if gate.done() {
					return matches
				}
			}
		}
	}
	return matches
}

// adjacentHexRuns joins each maximal run of two or more consecutive hex-only
// segments.
func adjacentHexRuns(segments iter.Seq[string]) []string {
	var runs []string
	var b strings.Builder
	n := 0
	flush := func() {
		if n > 1 {
			runs = append(runs, b.String())
		}
		b.Reset()
		n = 0
	}
	for seg := range segments {
		if !isHexText(seg) {
			flush()
			continue
		}
		b.WriteString(seg)
		n++
	}
	flush()
	return runs
}

func isHexText(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// textDLPSegments splits text into the segments every encoded-value decoder
// tries. Each text_segment segment is kept whole, followed by the distinct
// pieces between any '#' it contains, which RFC 3986 section 3.5 uses to
// introduce a URL fragment. The pieces catch a value that starts after a
// fragment delimiter. The whole segment stays because the decoders drop bytes
// outside their alphabet, so a '#' inserted inside one encoded value is noise
// there. The piece step claims no replay operation: published text_segment
// replay keeps '#' inside a segment.
func textDLPSegments(text string) []string {
	segments := make([]string, 0)
	walkTextDLPSegments(text, func(segment string, _ int) bool { segments = append(segments, segment); return true })
	return segments
}

// walkTextDLPSegments retains offsets while following the same whole-segment,
// fragment-piece, and appended encoded-run order as textDLPSegments.
func walkTextDLPSegments(text string, visit func(string, int) bool) {
	emit := func(start, end int) bool {
		segment := text[start:end]
		if !visit(segment, start) {
			return false
		}
		if !strings.Contains(segment, "#") {
			return true
		}
		seen := make(map[string]bool)
		return walkDelimitedTextSpans(segment, isURLFragmentDelimiter, func(a, z int) bool {
			piece := segment[a:z]
			if seen[piece] {
				return true
			}
			seen[piece] = true
			return visit(piece, start+a)
		})
	}
	if !walkEncodingSpans(text, emit) {
		return
	}
	if strings.Contains(text, "/") {
		for _, run := range extractEncodedRunSpans(text, minSegmentDecodeLen) {
			if run.text != text && strings.Contains(run.text, "/") && !emit(run.start, run.end) {
				return
			}
		}
	}
}

// Match strings.FieldsFunc's rune boundaries, including invalid UTF-8, while
// keeping byte coordinates into the caller's original string.
func walkDelimitedTextSpans(text string, delimiter func(rune) bool, visit func(int, int) bool) bool {
	start := -1
	for at, r := range text {
		if delimiter(r) {
			if start >= 0 && !visit(start, at) {
				return false
			}
			start = -1
		} else if start < 0 {
			start = at
		}
	}
	return start < 0 || visit(start, len(text))
}

// textDLPFlatSegments splits text once on the text_segment delimiters and
// '#' together, keeping every piece in order. Hex-run joining needs pieces
// that sit next to each other, which the whole segments textDLPSegments adds
// would separate.
func textDLPFlatSegments(text string) iter.Seq[string] {
	return strings.FieldsFuncSeq(text, func(r rune) bool {
		return isTextDLPEncodingDelimiter(r) || isURLFragmentDelimiter(r)
	})
}

func isURLFragmentDelimiter(r rune) bool {
	return r == '#'
}

// The delimiter set is ASCII. Every byte of a multibyte rune and every
// malformed non-ASCII byte is part of the field, as in the rune walk.
var encodingDelimiters = func() (table [256]bool) {
	for i := range table {
		table[i] = isTextDLPEncodingDelimiter(rune(i))
	}
	return table
}()

func walkEncodingSpans(text string, visit func(int, int) bool) bool {
	start := -1
	for i := range len(text) {
		if encodingDelimiters[text[i]] {
			if start >= 0 && !visit(start, i) {
				return false
			}
			start = -1
		} else if start < 0 {
			start = i
		}
	}
	return start < 0 || visit(start, len(text))
}

//pipelock:provenance-transform text_segment
func isTextDLPEncodingDelimiter(r rune) bool {
	switch r {
	case '/', '?', '&', '=', ' ', '\n', '\r', '\t',
		'"', '\'', '`', '{', '}', '[', ']', '(', ')', '<', '>',
		':', ',', ';':
		return true
	default:
		return false
	}
}

var (
	officialAWSExampleKey    = rot13ASCII("NXVNVBFSBQAA7RKNZCYR")
	officialAWSExampleSecret = rot13ASCII("jWnyeKHgaSRZV/X7ZQRAT/oCkEsvPLRKNZCYRXRL")
)

func redactOfficialAWSExampleCredentialsForDocs(text string) string {
	key := officialAWSExampleKey
	secret := officialAWSExampleSecret
	if !strings.Contains(text, key) && !strings.Contains(text, secret) {
		return text
	}

	if !hasOfficialAWSExampleCredentialDocContext(text, key, secret) {
		return text
	}

	text = replaceWholeCredentialToken(text, key, "AWS_ACCESS_KEY_ID_EXAMPLE")
	text = replaceWholeCredentialToken(text, secret, "AWS_SECRET_ACCESS_KEY_EXAMPLE")
	return text
}

func hasOfficialAWSExampleCredentialDocContext(text, key, secret string) bool {
	// Use a length-preserving ASCII lowercase, NOT strings.ToLower: some Unicode
	// runes (e.g. U+212A KELVIN SIGN) change byte length when lowercased, which
	// would shift marker offsets out of alignment with the credential byte spans
	// computed from the original text below. A misaligned marker inside the key's
	// own EXAMPLE suffix could then look like an out-of-span marker and
	// self-exempt a bare key. All markers are ASCII, so ASCII-only folding is
	// sufficient for matching and keeps every byte offset identical.
	lower := asciiLowerPreserveLen(text)
	credentialSpans := literalByteSpans(text, key, secret)

	for _, marker := range officialAWSExampleCredentialDocMarkers {
		searchFrom := 0
		for {
			idx := strings.Index(lower[searchFrom:], marker)
			if idx < 0 {
				break
			}

			start := searchFrom + idx
			end := start + len(marker)
			if !overlapsAnyTextByteSpan(start, end, credentialSpans) {
				return true
			}
			searchFrom = start + 1
		}
	}

	return false
}

func literalByteSpans(text string, literals ...string) []textByteSpan {
	var spans []textByteSpan
	for _, literal := range literals {
		searchFrom := 0
		for {
			idx := strings.Index(text[searchFrom:], literal)
			if idx < 0 {
				break
			}

			start := searchFrom + idx
			end := start + len(literal)
			spans = append(spans, textByteSpan{start: start, end: end})
			searchFrom = end
		}
	}
	return spans
}

func overlapsAnyTextByteSpan(start, end int, spans []textByteSpan) bool {
	for _, span := range spans {
		if start < span.end && end > span.start {
			return true
		}
	}
	return false
}

func replaceWholeCredentialToken(text, literal, replacement string) string {
	searchFrom := 0
	copyFrom := 0
	changed := false
	var b strings.Builder

	for {
		idx := strings.Index(text[searchFrom:], literal)
		if idx < 0 {
			break
		}

		start := searchFrom + idx
		end := start + len(literal)
		if isWholeCredentialToken(text, start, end) {
			if !changed {
				b.Grow(len(text))
				changed = true
			}
			b.WriteString(text[copyFrom:start])
			b.WriteString(replacement)
			copyFrom = end
		}
		searchFrom = end
	}

	if !changed {
		return text
	}
	b.WriteString(text[copyFrom:])
	return b.String()
}

func isWholeCredentialToken(text string, start, end int) bool {
	return (start == 0 || !isCredentialTokenByte(text[start-1])) &&
		(end == len(text) || !isCredentialTokenByte(text[end]))
}

func isCredentialTokenByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '/' ||
		b == '+' ||
		b == '='
}

// asciiLowerPreserveLen lowercases ASCII A-Z only, leaving every other byte
// (including multi-byte UTF-8 sequences) unchanged. Unlike strings.ToLower it
// never changes the byte length, so offsets into the result line up exactly with
// offsets into the input.
func asciiLowerPreserveLen(s string) string {
	b := []byte(s)
	changed := false
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
			changed = true
		}
	}
	if !changed {
		return s
	}
	return string(b)
}

func rot13ASCII(s string) string {
	out := []byte(s)
	for i, b := range out {
		switch {
		case b >= 'a' && b <= 'z':
			out[i] = 'a' + (b-'a'+13)%26
		case b >= 'A' && b <= 'Z':
			out[i] = 'A' + (b-'A'+13)%26
		}
	}
	return string(out)
}

// invalidPercentEscapeViews returns the text with its invalid percent
// escapes removed in the two ways a lenient receiver might remove them: the
// lone '%' only, and the '%' with up to two following bytes. Each view is one
// linear pass.
func invalidPercentEscapeViews(text string) []string {
	return []string{dropInvalidPercent(text, invalidPercentExtras[0]), dropInvalidPercent(text, invalidPercentExtras[1])}
}

// invalidPercentExtras is how many bytes after the '%' each of those views drops.
var invalidPercentExtras = [...]int{0, 2}

// dropInvalidPercentEscapes removes each '%' that does not start a valid
// two-digit hex escape, together with the up to two bytes that follow it.
func dropInvalidPercentEscapes(text string) string { return dropInvalidPercent(text, 2) }

// dropInvalidPercent removes each '%' that does not start a valid two-digit
// hex escape, together with up to extra following bytes, stopping at the
// next '%'.
func dropInvalidPercent(text string, extra int) string {
	if !strings.Contains(text, "%") {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); i++ {
		if text[i] != '%' {
			b.WriteByte(text[i])
			continue
		}
		if i+2 < len(text) && isHexByte(text[i+1]) && isHexByte(text[i+2]) {
			b.WriteString(text[i : i+3])
			i += 2
			continue
		}
		skip := 0
		for skip < extra && i+1+skip < len(text) && text[i+1+skip] != '%' {
			skip++
		}
		i += skip
	}
	return b.String()
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// scanTypedField reuses only complete, finding-free scans with a fresh
// assembly allowance. The two views and suffix are length-framed separately:
// neither a different join nor a different protocol boundary inherits proof.
// Both the leak policy and the context direction affect the walk. Untyped
// fields use separate variants in ScanRequestFieldForDLP.
func (s *Scanner) scanTypedField(ctx context.Context, text, cards string, opts textDLPOptions) TextDLPResult {
	scope, ok := cleanScanContext(ctx)
	if !ok || scope.body != nil { // only a bound requester's results outlive a scan
		return s.scanTextDLPViews(ctx, text, cards, opts)
	}
	variant := byte(0x80)
	if opts.scanSecretLeak {
		variant |= 1
	}
	if inboundDirection(ctx) {
		variant |= 2
	}
	key := s.cleanFieldDLP.key(variant, scope.requester, text, cards, opts.protocolPair, opts.protocolSuffix)
	if flags, hit := s.cleanFieldDLP.lookup(key); hit && ctx.Err() == nil {
		r := TextDLPResult{Clean: true}
		if flags&cleanScanNilMatches == 0 {
			r.Matches = []TextDLPMatch{}
		}
		if flags&cleanScanNilSecondary == 0 {
			r.InformationalMatches = []TextDLPMatch{}
		}
		return r
	}
	scanCtx, touched := withCleanScanCompressionObserver(ctx)
	r := s.scanTextDLPViews(scanCtx, text, cards, opts)
	if touched.Load() {
		markCleanScanCompressionTouched(ctx)
		return r
	}
	if r.Clean && !r.Incomplete && len(r.Matches) == 0 && len(r.InformationalMatches) == 0 && ctx.Err() == nil {
		var flags uint8
		if r.Matches == nil {
			flags |= cleanScanNilMatches
		}
		if r.InformationalMatches == nil {
			flags |= cleanScanNilSecondary
		}
		s.cleanFieldDLP.remember(key, flags)
	}
	return r
}
