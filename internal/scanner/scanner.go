// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package scanner provides URL scanning for the Pipelock fetch proxy.
// It checks URLs against blocklists, DLP patterns, and entropy thresholds
// before allowing the fetch proxy to retrieve them.
package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/luckyPipewrench/pipelock/internal/addressprotect"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/destination"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/regexscreen"
	"github.com/luckyPipewrench/pipelock/internal/reqpolicy"
	"github.com/luckyPipewrench/pipelock/internal/seedprotect"
)

// Scanner label constants. These values flow into Prometheus metrics
// (pipelock_scanner_hits_total{scanner="..."}), suppression rules, and audit
// logs. Changing a value is a breaking change for dashboards and alerts.
const (
	ScannerParser           = "parser"
	ScannerScheme           = "scheme"
	ScannerLength           = "length"
	ScannerSSRF             = "ssrf"
	ScannerSSRFMetadata     = "ssrf_metadata"
	ScannerAllowlist        = "allowlist"
	ScannerBlocklist        = "blocklist"
	ScannerRateLimit        = "ratelimit"
	ScannerDLP              = "dlp"
	ScannerEntropy          = "entropy"
	ScannerSubdomainEntropy = "subdomain_entropy"
	ScannerDataBudget       = "databudget"
	ScannerPathTraversal    = "path_traversal"
	ScannerCRLF             = "crlf_injection"
	ScannerContext          = "context"
	ScannerMCPToolScanning  = "mcp_tool_scanning"
	ScannerAll              = "all"
)

// ResultClass distinguishes protective enforcement (rate limiting) from threat
// evidence (DLP matches, injection, SSRF, data budget exhaustion). The proxy's
// adaptive enforcement uses this to avoid penalising agents for protective blocks.
type ResultClass int

const (
	// ClassThreat is the zero value: the block indicates a genuine threat
	// signal (DLP match, injection, blocklist hit, etc.).
	ClassThreat ResultClass = iota
	// ClassProtective means the block is protective enforcement (rate
	// limiting, data budget) - not evidence of malicious intent.
	ClassProtective
	// ClassConfigMismatch means the block is due to a configuration gap
	// (e.g., domain in api_allowlist but not trusted_domains). Not a
	// real attack - should not feed adaptive escalation.
	ClassConfigMismatch
	// ClassInfrastructureError means the block is due to an infrastructure
	// failure (e.g., DNS resolver timeout, resolver unreachable) rather
	// than adversarial behavior. Fail-closed semantics are preserved
	// (the request is still blocked), but the block must not feed
	// adaptive enforcement: resolver instability is not threat evidence.
	// A burst of DNS failures would otherwise cascade into airlock lockdown
	// via SignalBlock accumulation.
	ClassInfrastructureError
	// ClassStructuralExemption means the request was allowed because a
	// would-be DLP match sits inside a structurally validated capability
	// token (e.g., the AKIA inside a SigV4 X-Amz-Credential value of a
	// presigned URL). The matched value is a scoped bearer for a specific
	// resource, not a leaked long-lived credential. Adaptive-neutral: a
	// burst of legitimate presigned-URL fetches must not poison the
	// session score, but should also not earn clean-decay trust.
	ClassStructuralExemption
	// ClassHeuristicEntropy marks path, query, or subdomain entropy evidence.
	// It remains a finding but does not contribute to adaptive enforcement.
	ClassHeuristicEntropy
)

// WarnMatch describes a DLP pattern match from a warn-mode pattern.
// These are informational only - they do not block or alter the request.
type WarnMatch struct {
	PatternName string `json:"pattern_name"`
	Severity    string `json:"severity"`
	span        MatchSpan
}

// Span returns retained coordinates for this warn-mode DLP match.
func (m WarnMatch) Span() MatchSpan {
	return m.span
}

// DNSErrorKind tags the specific DNS resolver failure mode that produced a
// ClassInfrastructureError result. The kind drives audit-time display labels
// and metric subdivision but never changes the verdict: every DNS failure
// still fails closed. Empty when the Result was not produced by the DNS
// resolution path.
type DNSErrorKind string

const (
	// DNSErrorTimeout reports an i/o timeout from the resolver. The resolver
	// produced no answer, so the proxy has no information about whether the
	// target would resolve to an internal address. Classifying as ssrf would
	// assert a finding the scanner cannot support.
	DNSErrorTimeout DNSErrorKind = "timeout"
	// DNSErrorNoSuchHost reports an authoritative NXDOMAIN or no-records
	// answer. The resolver answered; the absence is informative but is not a
	// signal of an SSRF probe.
	DNSErrorNoSuchHost DNSErrorKind = "no_such_host"
	// DNSErrorResolver covers other resolver-side failures (refused, format
	// error, server failure) that produce no usable IP. Kept distinct from
	// timeout because operator alerting may want different treatment.
	DNSErrorResolver DNSErrorKind = "resolver_error"
	// DNSErrorSinkhole reports an answer made only of unspecified addresses
	// (0.0.0.0 or ::), the convention DNS filters use for a blocked name. The
	// request is still refused; it is not counted as an SSRF probe.
	DNSErrorSinkhole DNSErrorKind = "sinkhole"
)

// Result describes the outcome of scanning a URL.
type Result struct {
	Decisions       URLDecisions `json:"-"`
	relief          bool
	Allowed         bool         `json:"allowed"`
	Reason          string       `json:"reason,omitempty"`
	Scanner         string       `json:"scanner,omitempty"` // which scanner triggered
	Hint            string       `json:"hint,omitempty"`    // actionable guidance when blocked
	Score           float64      `json:"score"`             // anomaly score 0.0-1.0
	Class           ResultClass  `json:"-"`                 // internal: threat vs protective classification
	DNSErrorKind    DNSErrorKind `json:"-"`                 // internal: DNS resolver failure subtype (set only when Class == ClassInfrastructureError on the DNS path)
	SSRFResolvedIPs []string     `json:"-"`                 // internal: DNS answers observed by the SSRF scan on an allowed URL, for dial-time rebind detection
	WarnMatches     []WarnMatch  `json:"warn_matches,omitempty"`
	// PathIDScope names the path-entropy exclusion applied to a single
	// ID segment. It never includes the request's ID.
	PathIDScope string `json:"-"`
	// CredentialAudienceAllows records compiled provider-key matches allowed at
	// their declared audience. It contains no credential material and is used by
	// proxy audit, metrics, and receipt consumers.
	CredentialAudienceAllows []CredentialAudienceAllow `json:"credential_audience_allows,omitempty"`
	// CredentialAudienceMismatches explains a provider-bound DLP host mismatch
	// using only public built-in audience hosts, not operator declarations.
	// Parse failures intentionally leave this explanatory metadata empty and block.
	CredentialAudienceMismatches []CredentialAudienceMismatch `json:"credential_audience_mismatches,omitempty"`
	// Exemptions reports configured URL DLP matches skipped by policy. It is
	// internal evidence metadata: it does not change the verdict or JSON shape.
	Exemptions          []DLPExemption `json:"-"`
	spans               []MatchSpan
	structuralExemption bool
}

// DLPExemption names a configured DLP pattern skipped by an explicit policy
// exemption. It never contains the matched value or exemption reason.
type DLPExemption struct {
	PatternName string
	Kind        string
	BuiltIn     bool
}

// Spans returns retained scanner match coordinates for this result.
// The returned slice is caller-owned and never includes matched bytes.
func (r Result) Spans() []MatchSpan {
	return copySpans(r.spans)
}

// MatchView returns the scanner-generated label of the first retained span.
// It carries neither the coordinates nor the matched bytes.
func (r Result) MatchView() string {
	if len(r.spans) == 0 {
		return ""
	}
	return r.spans[0].ViewLabel
}

// IsProtective reports whether this result represents protective enforcement
// (e.g., rate limiting) rather than a threat detection.
func (r Result) IsProtective() bool {
	return r.Class == ClassProtective
}

// IsConfigMismatch reports whether this result represents a configuration
// gap rather than a real threat (e.g., SSRF blocking an allowlisted domain).
func (r Result) IsConfigMismatch() bool {
	return r.Class == ClassConfigMismatch
}

// IsInfrastructureError reports whether this result represents an
// infrastructure failure (e.g., DNS resolver timeout, resolver unreachable)
// rather than a threat. Blocks with this class preserve fail-closed semantics
// but must not feed adaptive enforcement scoring.
func (r Result) IsInfrastructureError() bool {
	return r.Class == ClassInfrastructureError
}

// IsStructuralExemption reports whether this allow result represents a
// structurally validated capability-token carve-out (e.g., the AKIA inside
// a SigV4 X-Amz-Credential of a presigned URL). The match was real but
// scoped to a single resource by the issuer; treating it as a clean signal
// would let an attacker drive adaptive score down via legitimate fetches,
// so it is adaptive-neutral instead.
func (r Result) IsStructuralExemption() bool {
	return r.Class == ClassStructuralExemption
}

// HasStructuralExemption reports whether URL DLP applied a structural
// credential carve-out (such as SigV4 or an Actions results grant), even if a
// later non-DLP stage refused the URL and preserved its own block Class.
func (r Result) HasStructuralExemption() bool {
	return r.IsStructuralExemption() || r.structuralExemption
}

// IsAdaptiveNeutral reports whether this result should be score-neutral for
// adaptive enforcement: protective enforcement (rate limiting, data budget),
// infrastructure failures (DNS resolver errors), and structural exemptions
// (validated capability tokens) all skip both block-signal and clean-decay.
// Config mismatch is NOT covered here - it produces a bounded SignalNearMiss
// by design so repeated probing of misconfigured allowlists remains visible
// to scoring.
func (r Result) IsAdaptiveNeutral() bool {
	return r.IsProtective() || r.IsInfrastructureError() || r.IsStructuralExemption() || r.IsEntropyOnly()
}

// IsEntropyOnly identifies heuristic URL findings. Structural hostname
// exfiltration uses the subdomain scanner label but remains concrete evidence.
func (r Result) IsEntropyOnly() bool {
	return r.Class == ClassHeuristicEntropy
}

// IsHostnameExfilResult reports whether a URL scan result came from a
// structural hostname-exfiltration signal rather than generic subdomain
// entropy. Transports use this to preserve hard-block semantics in warn mode.
func IsHostnameExfilResult(r Result) bool {
	return r.Scanner == ScannerSubdomainEntropy &&
		(strings.HasPrefix(r.Reason, subdomainEncodedLabelReasonPrefix) ||
			strings.HasPrefix(r.Reason, subdomainEncodedChunksReasonPrefix))
}

func (s *Scanner) emitInboundURLCompressionWarning(ctx context.Context, decodes *decodingMemo) {
	if decodes.compressionIssue.kind != "" {
		s.EmitTextDLPWarnMatches(ctx, []TextDLPMatch{partialEncodedContentMatch(decodes.compressionIssue)})
	}
}

// ScanURLCoreFloor runs only the core credential floor on rawURL, after the
// same SigV4 presigned-URL carve-out the full pipeline applies. Scan stops at
// the first failing stage, so a URL refused by an earlier stage (blocklist,
// allowlist, traversal, CRLF, length, scheme) never reaches the core floor;
// a caller that releases such findings, such as audit mode, asks here whether
// the URL also carries a core credential. A URL that does not parse is checked
// as text. Its userinfo is split the same way text inspection splits a token
// Go refuses, because audit mode can release the parser finding on its own.
func (s *Scanner) ScanURLCoreFloor(rawURL string) Result {
	return s.ScanURLCoreFloorWithContext(context.Background(), rawURL)
}

// ScanURLCoreFloorWithContext preserves inbound work accounting when ctx is
// marked by WithInboundDirection. URL depth limits and credential findings
// still hold on both directions.
func (s *Scanner) ScanURLCoreFloorWithContext(ctx context.Context, rawURL string) Result {
	decodes := decodingMemo{urlAccounting: true, inbound: inboundDirection(ctx), scanCtx: ctx}
	if decodes.inbound {
		defer s.emitInboundURLCompressionWarning(ctx, &decodes)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		if matches := s.scanCoreDLPWithDecodes(rawURL, &decodes); len(matches) > 0 {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("core DLP match: %s (%s)", matches[0].PatternName, matches[0].Severity),
				Scanner: ScannerCoreDLP,
				Score:   1.0,
			}
		}
		// The text scan's decoding stopped at an inspection bound, so the URL was
		// not fully inspected even though it does not parse.
		if decodes.inspectionIncomplete() {
			return urlInspectionLimitResult(decodes.compressionIssue)
		}
		// Parsing a different URL component must not discard recoverable
		// query credentials or a credential split across userinfo. Inspection
		// cannot grant trust to this URL.
		userinfoFloor := Result{Allowed: true}
		if user, second, hasSecond, present := lenientURLUserinfo(rawURL); present {
			values := urlUserinfoValues(user, second, hasSecond, true)
			userinfoFloor = s.checkCoreDLPWithUserinfoValues(&url.URL{}, values, &decodes)
		}
		sent, _, _ := strings.Cut(rawURL, "#")
		if _, query, ok := strings.Cut(sent, "?"); ok {
			if queryFloor := s.checkCoreDLPWithDecodes(&url.URL{RawQuery: query}, &decodes); !queryFloor.Allowed {
				return queryFloor
			}
		}
		if !userinfoFloor.Allowed {
			return userinfoFloor
		}
		return Result{Allowed: true}
	}
	if sigV4 := detectValidSigV4(parsed); sigV4.Valid {
		parsed = scrubSigV4Credential(parsed, sigV4.KeyID)
	}
	return s.checkCoreDLPWithDecodes(parsed, &decodes)
}

// IsCoreCriticalResult reports whether a URL scan Result came from the immutable
// core DLP credential floor and therefore must hard-block regardless of the
// configured action. It is the URL analog of ContainsCoreCriticalMatch on the
// text-DLP path: the immutable-floor membership decision stays in one place
// (config.IsCoreDLPPatternName), so a URL leaf carrying a core credential blocks
// even when the surrounding transport is configured to warn. An allowed result
// (including a provider credential permitted at its declared audience) is never
// forced to block; the fail direction is that a result the predicate cannot
// classify as core keeps following the configured action.
func IsCoreCriticalResult(r Result) bool {
	if r.Allowed {
		return false
	}
	if r.Scanner == ScannerCoreDLP {
		return true
	}
	for _, s := range r.spans {
		if config.IsCoreDLPPatternName(s.RuleID) {
			return true
		}
	}
	return false
}

// dlpWarnCtxKey and DLPWarnContext are defined in warnctx.go.

// Scanner checks URLs for suspicious content before fetching.
type Scanner struct {
	keywordPatterns           bool
	textProofsOff             bool // for tests of the scan that runs when a text is not proved clean
	now                       func() time.Time
	inboundCleanViews         inboundCleanViews
	cleanFieldDLP             cleanScanMemo[uint8]
	cleanFieldInjection       cleanScanMemo[cleanInjectionField]
	cleanStretches            cleanScanMemo[*stretchFacts]
	historyStretches          cleanScanMemo[*stretchFacts] // apart, so neither takes the other's scopes
	sectionResults            sectionResultMemo
	dlpSpansText              bool // a configured rule can match across ordinary text of any length
	wordingSpansText          bool
	core                      *compiledCoreScanner         // immutable safety floor - always runs, no config knobs
	allowlist                 []string
	blocklist                 []string
	dlpPatterns               []*compiledPattern
	reassemblyPlan            *reassemblyPlan
	canaryTokens              []compiledCanaryToken
	dlpPreFilter              *dlpPreFilter
	dlpDelta                  *dlpDeltaPlan
	receiptProofOnce          sync.Once
	receiptProof              *receiptFragmentPlan
	inertSegmentsOnce         sync.Once
	inertSegments             *inertSegments
	dlpMatchingLiterals       *matchingLiterals
	dlpCardPatternIndices     []int
	entropyThreshold          float64
	subdomainEntropyThreshold float64
	entropyMinLen             int
	maxURLLength              int
	internalCIDRs             []*net.IPNet
	ipAllowlistCIDRs          []*net.IPNet // SSRF-exempt IP ranges (ssrf.ip_allowlist)
	// shellPrivateCIDRs is the shell-execution literal exemption. It is empty
	// unless Options.ShellPrivateLiterals is set. IsIPAllowlisted consults it
	// before the non-overridable refusal so the core floor can let those
	// literals through. See shellPrivateLiteralNets.
	shellPrivateCIDRs []*net.IPNet
	trustedDomains    []string // SSRF-exempt domains (wildcard via MatchDomain)
	destinationGrants destination.GrantSet
	rawAPIAllowlist   []string // full api_allowlist for SSRF hint generation (all modes)
	rateLimiter       *RateLimiter
	dataBudget        *DataBudget
	envSecrets        []string // filtered high-entropy env var values
	fileSecrets       []string // loaded from secrets_file config
	// knownSecretWindows holds the partial-match windows for every configured
	// env and file secret, keyed by the secret. It is built once here because
	// the lists are fixed for a scanner's lifetime (a reload builds a new
	// scanner), and rebuilding it per scan cost more than the scan itself once
	// a host had a realistic number of high-entropy environment values.
	knownSecretWindows knownValueWindowSet
	// knownSecretEncodings holds each secret's encoded forms, built once for
	// the same reason. A secret missing from it is encoded per scan.
	knownSecretEncodings       map[string]*knownSecretEncodings
	cardBareAction             string
	minEnvSecretLen            int // minimum env var length for leak detection
	responseMatchingLiterals   *matchingLiterals
	responsePatterns           []*compiledPattern
	responseOptSpacePatterns   []*compiledPattern // \s+ → \s* variants for ZW-stripped pass
	responseVowelFoldPatterns  []*compiledPattern // vowel-folded variants for confusable vowel attacks
	responsePreFilter          *responsePreFilter // keyword candidate gate for primary regex passes
	responseOptSpacePreFilter  *responsePreFilter // keyword candidate gate for opt-space pass
	responseVowelFoldPreFilter *responsePreFilter // keyword candidate gate for vowel-fold pass
	responseVerdicts           responseVerdictCache
	injectionMode              string
	builtInLanguageMode        string // policy for the wording rules compiled into Pipelock
	operatorLanguageMode       string // policy for wording rules the operator supplied
	injectionWarnHook          atomic.Pointer[InjectionWarnHook]
	responseAction             string
	responseEnabled            bool
	// coreObserveExceptions are the operator's declared, expiring per-host
	// observe entries for a single immutable core response pattern. They are
	// populated regardless of response_scanning.enabled, because the core
	// floor they modify also runs regardless of it.
	coreObserveExceptions       []config.CoreObserveException
	subdomainExclusions         []string // domains excluded from subdomain entropy checks
	queryExclusions             []string // domains excluded from query parameter entropy checks (S3 pre-signed URLs, etc.)
	queryParamExclusions        map[queryEntropyParamExclusionKey]string
	oauthAuthorizationEndpoints []config.OAuthAuthorizationEndpoint
	pathEntropyExclusions       []pathEntropyExclusion // scoped exemptions for the PATH entropy gate only
	scanNestedURLs              bool                   // fetch_proxy.monitoring.scan_nested_urls; nil/true = enabled
	nestedURLResolveBudget      time.Duration          // shared deadline for all nested lookups in one request
	// pathEntropyExempt suppresses the path-entropy gate on paths the operator
	// already governs with a request_policy route (explicit host + path
	// constraints). A nil or disabled matcher keeps path entropy fully active.
	// Path-only: subdomain and query entropy are never affected by this.
	pathEntropyExempt  *reqpolicy.Matcher
	addressChecker     *addressprotect.Checker
	seedEnabled        bool
	seedMinWords       int
	seedVerifyChecksum bool
	dlpWarnHookMu      sync.RWMutex
	dlpWarnHook        func(ctx context.Context, patternName, severity string)

	// Lifecycle: BeginUse / Close coordination. Once Close starts, BeginUse
	// returns ok=false and callers must re-Load the proxy's scannerPtr to
	// obtain the swapped-in scanner. Close blocks until inUse drains so an
	// in-flight Scan never sees a half-torn-down scanner. Today only ticker
	// goroutines are stopped, but future additions (sqlite handles, file
	// descriptors) make this drain a hard prerequisite for safe reload.
	//
	// drained transitions false→true exactly once at the end of Close,
	// after the rateLimiter and dataBudget have been torn down. closed is
	// set BEFORE drain begins, so Closed() and Drained() are distinct
	// signals: Closed reports "Close was initiated", Drained reports
	// "Close has completed teardown".
	closeMu sync.RWMutex
	closed  bool
	inUse   sync.WaitGroup
	drained atomic.Bool

	// heartbeat is invoked at the end of every Scan() to feed the
	// wedge-detection watchdog. atomic.Pointer keeps SetHeartbeat
	// race-safe even though production wires it before Start.
	heartbeat atomic.Pointer[heartbeatFn]

	// resolver answers SSRF DNS lookups and the proxy dial path. Default is
	// net.DefaultResolver; populated from cfg.DNS.HostOverrides in New().
	// Hostname-only overrides; IP literals bypass via the upstream resolver.
	resolver Resolver
}

// heartbeatFn wraps a func() so it can live behind atomic.Pointer (which
// requires a concrete pointer-to-struct, not a pointer-to-function).
type heartbeatFn struct{ fn func() }

// SetHeartbeat installs a callback invoked after every successful Scan.
// Pass nil to detach. Cheap; safe to call concurrently with Scan because
// the holder is read via atomic.Pointer.
func (s *Scanner) SetHeartbeat(fn func()) {
	if fn == nil {
		s.heartbeat.Store(nil)
		return
	}
	s.heartbeat.Store(&heartbeatFn{fn: fn})
}

// scannerCloseDrainTimeout caps how long Close() waits for in-flight scans
// to drain before forcing teardown of internal resources. Prevents a hung
// upstream from leaking the scanner indefinitely on a hot reload. Override
// only in tests via SetCloseDrainTimeoutForTest.
var scannerCloseDrainTimeout = 30 * time.Second

// SetCloseDrainTimeoutForTest overrides scannerCloseDrainTimeout for the
// duration of a test and returns a restore function. Tests use a short
// timeout to assert the drain-timeout fail-safe without slowing the suite.
// Not safe for parallel tests touching this knob.
func SetCloseDrainTimeoutForTest(d time.Duration) func() {
	prev := scannerCloseDrainTimeout
	scannerCloseDrainTimeout = d
	return func() { scannerCloseDrainTimeout = prev }
}

// SetDLPWarnHook sets the callback for warn-mode DLP matches.
// The hook receives the request context (which may carry DLPWarnContext
// metadata), pattern name, and severity. Called once per scanner instance
// from runtime startup and on config reload.
func (s *Scanner) SetDLPWarnHook(hook func(ctx context.Context, patternName, severity string)) {
	s.dlpWarnHookMu.Lock()
	defer s.dlpWarnHookMu.Unlock()
	s.dlpWarnHook = hook
}

func (s *Scanner) getDLPWarnHook() func(ctx context.Context, patternName, severity string) {
	s.dlpWarnHookMu.RLock()
	defer s.dlpWarnHookMu.RUnlock()
	return s.dlpWarnHook
}

type compiledPattern struct {
	screen, bodyScreen, foldedScreen *regexscreen.Screen
	// The folded alternative is valid only for the immutable source expression.
	asciiFoldedRE, asciiFoldedSource *regexp.Regexp
	keywords                         *config.DLPKeywordMatcher
	keywordContext                   *keywordCandidateContext
	name                             string
	re                               *regexp.Regexp
	withoutLeftBoundary              *regexp.Regexp
	regexpWindows, bodyRegexpWindows *regexpWindowPlan
	providerKeyPrefix                string
	providerPrefixRE                 *regexp.Regexp
	// relaxSingleGluedBoundary joins candidateHasLeftBoundary. A miss is still
	// a finding when exactly one preceding rune caused it and the family
	// strength check passes. Longer prose prefixes keep failing that check.
	relaxSingleGluedBoundary bool
	// gluedDigitExtendsNumber refuses a glued ASCII digit. In front of a card
	// or an SSN that digit lengthens the number instead of disguising it.
	gluedDigitExtendsNumber bool
	severity                string
	validate                func(string) bool // post-match checksum (nil = regex-only)
	genericCard             bool              // validator provenance, never a display-name exemption
	// cardPrefixRetry marks the canonical card rule with its luhn validator.
	// Candidate enumeration uses the shared bounded digit-group scanner.
	cardPrefixRetry bool
	cardURL         bool // URL components admit non-canonical digit groupings
	cardReceipt     bool // local receipt matchers admit published control-separated fixtures
	// builtInCreditCard carries loader-verified built-in provenance for the
	// shipped Credit Card Number rule so operator-configured rules with
	// identical fields never receive numeric card-join relief.
	builtInCreditCard bool
	compiled          bool
	// publicIdentifier marks a shipped rule whose match is a complete value its
	// issuer documents as not secret. It is logged and never refuses.
	publicIdentifier bool
	// urlMaskable requires the exact shipped definition. A recognized display
	// name alone cannot authorize rewriting an operator's own rule.
	urlMaskable bool
	// wifOverlapRetry is restricted to the canonical, fixed-width WIF grammar.
	wifOverlapRetry bool
	// xprvOverlapRetry is restricted to the canonical 111-char Base58Check xprv grammar.
	xprvOverlapRetry bool
	// validateAt judges a candidate in the view it was found in, with the view
	// around it. It is set only in scanners built for tool-command text.
	validateAt func(view string, start, end int) bool
	// awsKeyID marks the built-in AWS Access ID rule, whose candidates are
	// judged by awsKey when the caller can name the text the view came from.
	awsKeyID bool
	awsKey   *awsKeyContext
	// skipSpan, when set on a per-call shallow copy via
	// matchSpanWithDecodesFiltered, suppresses one relieved span and keeps
	// iterating so any later unrelieved span in the same view still blocks.
	skipSpan                            func(start, end int) bool
	exemptDomains                       []string // domains where this pattern is skipped (wildcard supported)
	core                                bool     // name belongs to the immutable floor: exemptDomains is never honored
	credentialAudienceHosts             []string // compiled built-ins only; empty means no audience exception
	credentialAudienceAuthorizationOnly bool     // compiled built-ins only; limits the allow to Authorization headers
	credentialAudienceCarrierMask       uint32   // compiled built-ins only; which headers may carry the credential
	credentialAudienceGitHosts          []string // compiled built-ins only; hosts of the git-over-HTTPS Basic rule
	credentialAudienceRegistryHosts     []string // compiled built-ins only; hosts of the package-registry rule
	bundle                              string   // empty for built-in/config patterns
	bundleVersion                       string
	warn                                bool // true when pattern action is "warn" - matches are informational only
	credentialURLWhitespaceGrammar      bool // built-in-only runtime provenance; never configured by operators
	requiredLiteralsAny                 []string
	requiresEquals                      bool            // every effective regex branch requires a literal '='
	minASCIIDigits                      uint8           // conservative digit floor shared by every effective regex branch
	shapeGate                           *regexShapeGate // necessary byte-shape condition; nil runs the regex unconditionally
	// responseMemoRegexp marks the original regexp.Compile response expression.
	// Arbitrary/replaced regex objects (including CompilePOSIX) are not reusable.
	responseMemoRegexp *regexp.Regexp
}

// matches returns true if text matches the regex AND passes the post-match
// validator (if any). For patterns without a validator, this uses the faster
// MatchString (no string extraction). For validated patterns (credit cards,
// IBANs), FindAllString extracts ALL matches and returns true if any pass
// checksum - prevents a checksum-failing decoy from suppressing a later
// valid match in the same text blob.
func (p *compiledPattern) matches(text string) bool {
	if p.validate == nil && p.validateAt == nil && p.keywords == nil {
		return p.re.MatchString(text)
	}
	_, _, ok := p.firstAcceptedSpan(text, nil)
	return ok
}

// accepts reports whether a regex candidate counts as a finding after every
// post-match check this pattern carries.
func (p *compiledPattern) accepts(view string, start, end int) bool {
	if p.validate != nil && !p.validate(view[start:end]) {
		return false
	}
	if p.validateAt != nil && !p.validateAt(view, start, end) {
		return false
	}
	if p.awsKey != nil && !p.awsKey.acceptsAWSKey(view, start, end) {
		return false
	}
	if p.keywords != nil {
		var ok bool
		if p.keywordContext != nil {
			ok = p.keywordContext.matches(p.keywords, view, start, end)
		} else {
			ok = p.keywords.Matches(view, start, end)
		}
		if !ok {
			return false
		}
	}
	if p.skipSpan != nil && p.skipSpan(start, end) {
		return false
	}
	return true
}

// acceptedSpan returns the finding span of one regex hit. AWS source-aware
// matching reports the accepted key inside a greedy candidate; other patterns
// retain the hit itself. Consumers must use the accepted span as evidence.
func (p *compiledPattern) acceptedSpan(view string, start, end int) (int, int, bool) {
	if p.awsKey != nil {
		for i := start; i+awsKeyIDLen <= end; i++ {
			if isAWSKeyIDPrefix(view[i:end]) && p.accepts(view, i, i+awsKeyIDLen) {
				return i, i + awsKeyIDLen, true
			}
		}
		return 0, 0, false
	}
	return start, end, p.accepts(view, start, end)
}

// New creates a Scanner from config. Config should be validated first via
// config.Validate(), but scanner construction is also a runtime activation
// boundary: invalid config-derived compile inputs and unavailable runtime
// files are returned as errors so callers can fail closed without panicking.
type Options struct {
	// Now supplies the URL grant clock. Nil uses time.Now. Set at construction.
	Now               func() time.Time
	DestinationGrants destination.GrantSet
	// ToolCommandEnvLookups builds a scanner for text that is a local tool
	// command, result or agent message, never bytes on the wire. In such a
	// scanner the built-in Credential in URL pattern does not count an
	// assignment whose whole statement is one environment-variable lookup.
	// Proxy, body, header, WebSocket and MCP upstream scanners never set it.
	ToolCommandEnvLookups bool
	// UpstreamResolver answers lookups not covered by dns.host_overrides.
	// Nil uses net.DefaultResolver.
	UpstreamResolver Resolver
	// ShellPrivateLiterals adds shellPrivateLiteralNets to this scanner's
	// SSRF allowlist. Set it only on the scanner that evaluates a shell
	// command. WebFetch, MCP, and file scanners leave it unset, so their
	// core floor is unchanged. The ranges include the unspecified address
	// and prefixes that contain a cloud-metadata address. Operator
	// ssrf.ip_allowlist entries cannot name those, and IsIPAllowlisted
	// refuses them. This scanner honors the ranges anyway so a literal
	// private destination is scanned for credentials instead of stopped
	// at the core SSRF floor. The shell decision refuses a metadata or
	// link-local literal before that scan.
	ShellPrivateLiterals bool
}

func New(cfg *config.Config) (*Scanner, error) {
	return NewWithOptions(cfg, Options{})
}

// NewWithOptions creates a scanner with runtime-only policy overlays. These
// overlays never mutate Config, so a Guard invocation cannot widen another
// runtime built from the same configuration.
func NewWithOptions(cfg *config.Config, opts Options) (*Scanner, error) {
	return newWithOptionsAndWindowBudget(cfg, opts, maxKnownValueWindowEntries)
}

func newWithOptionsAndWindowBudget(cfg *config.Config, opts Options, windowBudgetEntries int) (*Scanner, error) {
	oauthEndpoints, err := config.NormalizeOAuthAuthorizationEndpoints(cfg.FetchProxy.Monitoring.OAuthAuthorizationEndpoints)
	if err != nil {
		return nil, err
	}
	// Construction is an ingest boundary: this signature accepts any *Config
	// and nothing here can tell whether it passed through config.Validate.
	// Every production caller today does arrive validated, by loading a config
	// or by deriving one from a loaded config, so this is defense in depth
	// rather than a live bypass. It is what keeps the host-pattern rules
	// binding when a caller arrives that does not.
	//
	// Re-check every host-pattern list against the SAME rules validation
	// applies, and refuse rather than installing a pattern that would match
	// something the operator never wrote. Dropping the entry instead would
	// move the enforced posture while the operator still reads their
	// configuration as accepted.
	if err := cfg.ValidateHostPatterns(); err != nil {
		return nil, fmt.Errorf("invalid host pattern: %w", err)
	}
	if err := cfg.ValidateRequestLimit(); err != nil {
		return nil, err
	}
	grants, err := cfg.DestinationGrantSet()
	if err != nil {
		return nil, err
	}
	grants, err = grants.Union(opts.DestinationGrants)
	if err != nil {
		return nil, fmt.Errorf("compile destination grants: %w", err)
	}

	// Only enforce the allowlist in strict mode. In balanced/audit modes,
	// the allowlist is a config field but not enforced at the scanner level.
	var allowlist []string
	if cfg.Mode == config.ModeStrict {
		allowlist = cfg.APIAllowlist
	}

	now := opts.Now
	if now == nil {
		now = time.Now
	}
	s := &Scanner{
		cleanStretches:              cleanScanMemo[*stretchFacts]{limit: requesterStretchLimit},
		historyStretches:            cleanScanMemo[*stretchFacts]{limit: historyStretchLimit},
		now:                         now,
		core:                        initCoreScanner(cfg),
		allowlist:                   allowlist,
		blocklist:                   cfg.FetchProxy.Monitoring.Blocklist,
		entropyThreshold:            cfg.FetchProxy.Monitoring.EntropyThreshold,
		subdomainEntropyThreshold:   cfg.FetchProxy.Monitoring.SubdomainEntropyThreshold,
		entropyMinLen:               20,
		maxURLLength:                cfg.FetchProxy.Monitoring.MaxURLLength,
		subdomainExclusions:         cfg.FetchProxy.Monitoring.SubdomainEntropyExclusions,
		queryExclusions:             cfg.FetchProxy.Monitoring.QueryEntropyExclusions,
		queryParamExclusions:        buildQueryEntropyParamExclusions(cfg.FetchProxy.Monitoring.QueryEntropyParamExclusions),
		oauthAuthorizationEndpoints: oauthEndpoints,
		pathEntropyExclusions:       buildPathEntropyExclusions(config.EffectivePathEntropyExclusions(cfg.FetchProxy.Monitoring.PathEntropyExclusions)),
		scanNestedURLs:              cfg.FetchProxy.Monitoring.ScanNestedURLsEnabled(),
		nestedURLResolveBudget:      defaultNestedURLResolveBudget,
		pathEntropyExempt:           buildPathEntropyExempt(cfg),
		destinationGrants:           grants,
	}
	if opts.ShellPrivateLiterals {
		s.shellPrivateCIDRs = shellPrivateLiteralNets
	}

	// Initialize rate limiter if enabled
	if cfg.FetchProxy.Monitoring.MaxReqPerMinute.Limited() {
		s.rateLimiter = NewRateLimiter(int(cfg.FetchProxy.Monitoring.MaxReqPerMinute))
	}

	// Compile DLP patterns - must succeed since config.Validate checks these.
	// Force case-insensitive matching: agents can trivially .toUpperCase() a
	// secret before exfiltration, so DLP patterns must match regardless of case.
	for _, p := range cfg.DLP.Patterns {
		keywords, err := p.CompileKeywords()
		if err != nil {
			return nil, err
		}
		pattern := p.Regex
		if RetriesCardPrefixes(p) {
			pattern = jsonnumber.ShippedCardPattern
		}
		if !strings.HasPrefix(pattern, "(?i)") {
			pattern = "(?i)" + pattern
		}
		re, err := compileScannerRegexp(pattern)
		if err != nil {
			return nil, fmt.Errorf("compile DLP pattern %q: %w", p.Name, err)
		}
		cp := &compiledPattern{
			keywords:      keywords,
			name:          p.Name,
			re:            re,
			severity:      p.Severity,
			exemptDomains: p.ExemptDomains,
			core:          config.IsCoreDLPPatternName(p.Name),
			compiled:      p.Compiled,
			bundle:        p.Bundle,
			bundleVersion: p.BundleVersion,
			urlMaskable:   config.IsUnmodifiedShippedDLPPattern(p),
			// Gate on the pattern's OWN compiled audience, not its name. A
			// customized pattern that merely reuses a built-in name carries no
			// audience, and validation accepts a warn action for it, so gating by
			// name here would accept the config and then ignore it at runtime.
			warn:                           p.Action == config.ActionWarn && len(p.CredentialAudienceHosts) == 0,
			credentialURLWhitespaceGrammar: p.CredentialURLWhitespaceGrammar,
		}
		// Audience hosts are populated only from the compiled built-in registry:
		// the field is yaml:"-", and normalize re-derives it solely from an exact
		// built-in match, so a custom pattern reusing a built-in name carries
		// none. A core-floor pattern may carry a compiled audience; it narrows
		// where that immutable credential is enforced (its own issuing authority
		// over an encrypted scheme) without letting operator YAML reach it.
		cp.credentialAudienceHosts = append([]string(nil), config.AppendDeclaredCredentialAudienceHosts(p.Name, p.CredentialAudienceHosts, cfg.DLP.GitHubEnterpriseHosts, cfg.DLP.GitLabHosts)...)
		cp.credentialAudienceAuthorizationOnly = p.CredentialAudienceAuthorizationOnly
		cp.credentialAudienceCarrierMask = p.CredentialAudienceCarrierMask
		cp.credentialAudienceGitHosts = config.AppendDeclaredCredentialAudienceHosts(p.Name, p.CredentialAudienceGitHosts, cfg.DLP.GitHubEnterpriseHosts, cfg.DLP.GitLabHosts)
		cp.credentialAudienceRegistryHosts = append([]string(nil), p.CredentialAudienceRegistryHosts...)
		body, hasProviderBoundary := strings.CutPrefix(p.Regex, config.ProviderKeyLeftBoundaryRegex)
		if hasProviderBoundary {
			switch body {
			case config.AnthropicKeyBodyRegex:
				cp.providerKeyPrefix = "sk-ant-"
			case config.OpenAIKeyBodyRegex:
				cp.providerKeyPrefix = "sk-proj-"
			case config.OpenAIServiceKeyBodyRegex:
				cp.providerKeyPrefix = "sk-svcacct-"
			case config.OpenAIAdminKeyBodyRegex:
				cp.providerKeyPrefix = "sk-admin-"
			}
		}
		if cp.providerKeyPrefix != "" {
			cp.providerPrefixRE = mustCompileScannerRegexp("(?i)" + regexp.QuoteMeta(cp.providerKeyPrefix))
			if !strings.HasPrefix(body, "(?i)") {
				body = "(?i)" + body
			}
			cp.withoutLeftBoundary, err = compileScannerRegexp(body)
			if err != nil {
				return nil, fmt.Errorf("compile DLP pattern %q without left boundary: %w", p.Name, err)
			}
			cp.relaxSingleGluedBoundary = true
		} else if body, rejectDigit, ok := gluedWordBoundaryBody(p.Regex); ok {
			if !strings.HasPrefix(body, "(?i)") {
				body = "(?i)" + body
			}
			cp.withoutLeftBoundary, err = compileScannerRegexp(body)
			if err != nil {
				return nil, fmt.Errorf("compile DLP pattern %q without left boundary: %w", p.Name, err)
			}
			cp.relaxSingleGluedBoundary = true
			cp.gluedDigitExtendsNumber = rejectDigit
		}
		requirements := analyzePatternMatchRequirements(cp.re, cp.withoutLeftBoundary)
		if cp.withoutLeftBoundary != nil && cp.providerKeyPrefix == "" {
			// The removed \b is zero width, so every bounded hit is also a
			// body hit at the same offset, and every glued candidate is a
			// body hit. The body's shape is a necessary condition for both.
			// The bounded grammar's gate is not: its whole-word length check
			// rejects the glued rune.
			requirements.shape = analyzeRegexpMatchRequirements(cp.withoutLeftBoundary.String()).shape
		}
		cp.requiresEquals = requirements.requiresEquals
		cp.minASCIIDigits = requirements.minASCIIDigits
		cp.shapeGate = requirements.shape
		cp.regexpWindows = requirements.windows
		cp.bodyRegexpWindows = requirements.bodyWindows
		if p.Validator != "" {
			fn, ok := DLPValidators[p.Validator]
			if !ok {
				return nil, fmt.Errorf("unknown DLP validator %q for pattern %q", p.Validator, p.Name)
			}
			cp.validate = fn
			cp.genericCard = p.Validator == config.ValidatorLuhn
			cp.cardPrefixRetry = RetriesCardPrefixes(p)
			cp.builtInCreditCard = p.BuiltInCreditCard && cp.cardPrefixRetry
			cp.wifOverlapRetry = RetriesWIFOverlaps(p)
			cp.xprvOverlapRetry = RetriesXprvOverlaps(p)
		}
		if cp.validate == nil {
			cp.validate = builtinDLPValidatorForRegex(p.Regex)
		}
		cp.awsKeyID = IsAWSAccessIDPattern(p.Regex)
		if opts.ToolCommandEnvLookups && p.Regex == config.URLKeywordAssignmentRegex {
			cp.validateAt = toolCommandCredentialInURLCandidate
		}
		// OAuth 2.0 defines a client identifier as not a secret:
		// https://www.rfc-editor.org/rfc/rfc6749#section-2.2
		cp.publicIdentifier = p.Name == patternNameGoogleOAuthClientID && config.IsUnmodifiedShippedDLPPattern(p)
		// Sign-in links carry it, so opening one must not be refused either.
		cp.warn = cp.warn || cp.publicIdentifier
		cp.prepareASCIIFoldedRegexp()
		s.dlpPatterns = append(s.dlpPatterns, cp)
		s.keywordPatterns = s.keywordPatterns || keywords != nil
	}

	// The terminal shares the immutable core's compiled rules. Configured
	// copies of the same rule do not create a second terminal producer.
	terminalPatterns := append([]*compiledPattern(nil), s.dlpPatterns...)
	for _, core := range s.core.dlpPatterns {
		found := false
		for i, pattern := range terminalPatterns {
			if pattern.name == core.name && pattern.re.String() == core.re.String() {
				terminalPatterns[i] = core
				found = true
			}
		}
		if !found {
			terminalPatterns = append(terminalPatterns, core)
		}
	}
	s.reassemblyPlan, err = newReassemblyPlan(terminalPatterns)
	if err != nil {
		return nil, fmt.Errorf("compile encoded-content terminal: %w", err)
	}

	// Build prefix pre-filter for fast DLP short-circuiting on clean input.
	s.dlpPreFilter = newDLPPreFilter(s.dlpPatterns)
	s.dlpSpansText = patternsSpanText(s.dlpPatterns, s.core.dlpPatterns)
	s.sectionResults.limit = sectionResultLimit
	var windowLiterals []string
	for _, group := range [][]*compiledPattern{s.core.dlpPatterns, s.dlpPatterns} {
		for _, p := range group {
			if p.regexpWindows != nil && p.withoutLeftBoundary == nil && !p.wifOverlapRetry && !p.xprvOverlapRetry {
				windowLiterals = append(windowLiterals, p.regexpWindows.anchors...)
			}
		}
	}
	for _, pf := range []*dlpPreFilter{s.dlpPreFilter, s.core.dlpPreFilter} {
		for _, prefix := range pf.prefixes {
			windowLiterals = append(windowLiterals, prefix.text)
		}
	}
	s.dlpMatchingLiterals = newMatchingLiterals(windowLiterals)
	for id, pattern := range s.dlpPatterns {
		if pattern.genericCard {
			s.dlpCardPatternIndices = append(s.dlpCardPatternIndices, id)
		}
	}
	windowBudget := newKnownValueWindowBudget(windowBudgetEntries)
	canaryTokens, err := compileCanaryTokens(cfg.CanaryTokens, windowBudget)
	if err != nil {
		return nil, fmt.Errorf("compile canary tokens (reduce canary_tokens entries): %w", err)
	}
	s.canaryTokens = canaryTokens

	// Seed phrase detection config - stateless, reads from config.
	s.seedEnabled = cfg.SeedPhraseDetection.Enabled == nil || *cfg.SeedPhraseDetection.Enabled
	s.seedMinWords = cfg.SeedPhraseDetection.MinWords
	if s.seedMinWords == 0 {
		s.seedMinWords = 12
	}
	s.seedVerifyChecksum = cfg.SeedPhraseDetection.VerifyChecksum == nil || *cfg.SeedPhraseDetection.VerifyChecksum

	// Parse internal CIDRs - must succeed since config.Validate checks these
	for _, cidr := range cfg.Internal {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("parse internal CIDR %q: %w", cidr, err)
		}
		s.internalCIDRs = append(s.internalCIDRs, ipNet)
	}

	// Parse SSRF IP allowlist CIDRs - must succeed since config.Validate checks these
	for _, cidr := range cfg.SSRF.IPAllowlist {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("parse SSRF IP allowlist CIDR %q: %w", cidr, err)
		}
		s.ipAllowlistCIDRs = append(s.ipAllowlistCIDRs, ipNet)
	}

	s.trustedDomains = cfg.TrustedDomains
	s.rawAPIAllowlist = cfg.APIAllowlist

	// Install the DNS resolver. When dns.host_overrides is empty the wrapper
	// degrades to a plain delegation to net.DefaultResolver - this keeps a
	// single code path through the rest of the scanner and proxy regardless
	// of whether overrides are configured.
	s.resolver = NewStaticOverrideResolver(cfg.DNS.HostOverrides, opts.UpstreamResolver)

	// Initialize data budget if configured
	if cfg.FetchProxy.Monitoring.MaxDataPerMinute > 0 {
		s.dataBudget = NewDataBudget(cfg.FetchProxy.Monitoring.MaxDataPerMinute)
	}

	// Set minimum env secret length from config (default 16)
	s.cardBareAction = cfg.DLP.CardBareAction
	s.minEnvSecretLen = cfg.DLP.MinEnvSecretLength
	if s.minEnvSecretLen <= 0 {
		s.minEnvSecretLen = 16
	}

	// Extract high-entropy environment variables for leak detection
	if cfg.DLP.ScanEnv {
		s.envSecrets = extractEnvSecrets(s.minEnvSecretLen)
	}

	// Load explicit secrets from secrets file
	if cfg.DLP.SecretsFile != "" {
		fileSecrets, err := LoadSecretsFile(cfg.DLP.SecretsFile, s.minEnvSecretLen)
		if err != nil {
			return nil, fmt.Errorf("load DLP secrets file %q: %w", cfg.DLP.SecretsFile, err)
		}
		s.fileSecrets = dedupSecrets(fileSecrets, s.envSecrets)
		if len(s.fileSecrets) == 0 {
			fmt.Fprintf(os.Stderr, "pipelock: warning: secrets_file %q yielded zero usable secrets\n",
				cfg.DLP.SecretsFile)
		}
	}

	// Build partial-match windows across both known-value lists together, so a
	// stem shared by an env secret and a file secret is excluded from both.
	knownSecretWindows, err := buildKnownValueWindows(windowBudget, s.envSecrets, s.fileSecrets)
	if err != nil {
		return nil, fmt.Errorf("build known-secret window index (reduce canary_tokens or dlp.secrets_file entries, or disable dlp.scan_env and remove oversized environment values): %w", err)
	}
	s.knownSecretWindows = knownSecretWindows
	s.knownSecretEncodings = buildKnownSecretEncodings(knownSecretEncodingBudgetBytes, s.envSecrets, s.fileSecrets)
	s.dlpDelta = newDLPDeltaPlan(s.core, s.dlpPatterns, s.dlpPreFilter, s.envSecrets, s.fileSecrets, s.knownSecretEncodings)

	s.injectionMode = cfg.PromptInjectionMode()
	s.builtInLanguageMode = cfg.BuiltInLanguageMode()
	s.operatorLanguageMode = cfg.OperatorLanguageMode()

	// Declared core-floor observe exceptions are read OUTSIDE the
	// response_scanning.enabled branch on purpose: the core response floor runs
	// even when response scanning is disabled, so an exception that only loaded
	// with the optional layer would silently stop applying.
	if len(cfg.ResponseScanning.CoreObserveExceptions) > 0 {
		s.coreObserveExceptions = append([]config.CoreObserveException(nil), cfg.ResponseScanning.CoreObserveExceptions...)
	}

	// Compile response scanning patterns - must succeed since config.Validate checks these
	if cfg.ResponseScanning.Enabled {
		s.responseEnabled = true
		s.responseAction = cfg.ResponseScanning.Action
		for _, p := range cfg.ResponseScanning.Patterns {
			re, err := compileScannerRegexp(p.Regex)
			if err != nil {
				return nil, fmt.Errorf("compile response pattern %q: %w", p.Name, err)
			}
			requiredLiteralsAny := responsePatternRequiredLiterals(p.Regex)
			s.responsePatterns = append(s.responsePatterns, &compiledPattern{
				name:                p.Name,
				re:                  re,
				responseMemoRegexp:  re,
				bundle:              p.Bundle,
				bundleVersion:       p.BundleVersion,
				requiredLiteralsAny: requiredLiteralsAny,
			})

			// Compile optional-whitespace variant: \s+ → \s* so that
			// "ignoreallpreviousinstructions" (ZW-stripped with no spaces)
			// still matches injection patterns. Handles the combined attack
			// where ZW chars split keywords AND replace word separators.
			optRegex := strings.ReplaceAll(p.Regex, `\s+`, `\s*`)
			optRegex = strings.ReplaceAll(optRegex, `[-,;:.\s]+`, `[-,;:.\s]*`)
			if optRegex != p.Regex {
				optRe, optErr := compileScannerRegexp(optRegex)
				if optErr == nil {
					s.responseOptSpacePatterns = append(s.responseOptSpacePatterns, &compiledPattern{
						name:                p.Name,
						re:                  optRe,
						responseMemoRegexp:  optRe,
						bundle:              p.Bundle,
						bundleVersion:       p.BundleVersion,
						requiredLiteralsAny: requiredLiteralsAny,
					})
				}
			}

			// Compile vowel-folded variant: fold all vowels (e,i,o,u -> a) in the
			// regex so that confusable-vowel attacks are caught. An attacker using
			// o-stroke (maps to o) to replace both 'o' and 'u' produces "instroctions"
			// after confusable mapping. Standard patterns fail. Vowel-folding both
			// the pattern and the content makes them match.
			// Extract any leading (?flags) group before folding. FoldVowels would
			// corrupt flag chars (e.g. i->a turning (?im) into (?am), which is invalid).
			vfRegex := p.Regex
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
			if vfRegex != p.Regex {
				vfRe, vfErr := compileScannerRegexp(vfRegex)
				if vfErr == nil {
					s.responseVowelFoldPatterns = append(s.responseVowelFoldPatterns, &compiledPattern{
						name:                p.Name,
						re:                  vfRe,
						responseMemoRegexp:  vfRe,
						bundle:              p.Bundle,
						bundleVersion:       p.BundleVersion,
						requiredLiteralsAny: requiredLiteralsAny,
					})
				}
			}
		}
	}

	// Build response pre-filters for keyword-gated regex skipping.
	// Each pattern set gets its own pre-filter because opt-space and
	// vowel-fold transforms change which keywords appear in content.
	s.responsePreFilter, s.responseOptSpacePreFilter, s.responseVowelFoldPreFilter = buildResponseFilters(
		s.responsePatterns, s.responseOptSpacePatterns, s.responseVowelFoldPatterns,
		responseSyntaxPrimary, responseSyntaxOptionalSpace, responseSyntaxVowelFold,
	)

	s.wordingSpansText = patternsSpanText(s.responsePatterns, s.responseOptSpacePatterns, s.responseVowelFoldPatterns,
		s.core.responsePatterns, s.core.responseOptSpacePatterns, s.core.responseVowelFoldPatterns)
	s.responseMatchingLiterals = responseMatchingProgram(
		s.core.responsePreFilter, s.core.responseOptSpacePreFilter, s.core.responseVowelFoldPreFilter,
		s.responsePreFilter, s.responseOptSpacePreFilter, s.responseVowelFoldPreFilter,
	)

	// Build address protection checker if enabled.
	if cfg.AddressProtection.Enabled {
		agentAddrs := make(map[string][]string)
		for name, agent := range cfg.Agents {
			if name != "_default" && !cfg.LicenseAgentsFeature {
				continue
			}
			if len(agent.AllowedAddresses) > 0 {
				agentAddrs[name] = agent.AllowedAddresses
			}
		}
		s.addressChecker = addressprotect.NewChecker(&cfg.AddressProtection, agentAddrs)
	}

	s.prepareRegexpScreens()
	s.responseVerdicts.revision = s.responsePatternRevision()
	scannerRegexpCache.finishBuild(scannerRegexpIdleBuilds)
	return s, nil
}

// IsDestinationGranted reports whether config or a runtime grant authorized this exact
// network/host/port tuple. Malformed destinations fail closed as no match.
func (s *Scanner) IsDestinationGranted(network destination.Network, host string, port uint16) bool {
	dest, err := destination.New(network, host, port)
	return err == nil && s.destinationGrants.Contains(dest)
}

func urlDestination(parsed *url.URL, hostname string) (destination.Destination, bool) {
	if parsed == nil {
		return destination.Destination{}, false
	}
	port := parsed.Port()
	if port == "" {
		switch strings.ToLower(parsed.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return destination.Destination{}, false
		}
	}
	value, err := strconv.ParseUint(port, 10, 16)
	if err != nil || value == 0 {
		return destination.Destination{}, false
	}
	dest, err := destination.New(destination.NetworkTCP, hostname, uint16(value))
	return dest, err == nil
}

// MustNew creates a Scanner and panics if construction fails.
// It is intended for tests and benchmarks with in-process fixture configs.
func MustNew(cfg *config.Config) *Scanner {
	s, err := New(cfg)
	if err != nil {
		panic(err)
	}
	return s
}

// AddressChecker returns the address protection checker, or nil if disabled.
func (s *Scanner) AddressChecker() *addressprotect.Checker {
	return s.addressChecker
}

// IsInternalIP checks whether the given IP falls within immutable core CIDRs
// or any configured internal CIDR.
func (s *Scanner) IsInternalIP(ip net.IP) bool {
	// Check the normalized address (IPv4-mapped IPv6 becomes 4-byte IPv4)
	// and every IPv4 address embedded in it (NAT64, 6to4, Teredo,
	// IPv4-compatible), so a translated form cannot reach an internal host.
	for _, form := range destination.SSRFForms(ip) {
		if s.isRawInternalIP(form) {
			return true
		}
	}
	return false
}

func (s *Scanner) isRawInternalIP(ip net.IP) bool {
	if s.isRawCoreCIDRBlocked(ip) {
		return true
	}
	for _, cidr := range s.internalCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// IsTrustedDomain checks if a hostname matches any trusted domain pattern.
// Trusted domains allow connections to internal IPs with advisory logging
// instead of blocking. IP literals are always rejected - trusted domains
// only match hostnames to prevent SSRF bypass via raw IP addresses.
func (s *Scanner) IsTrustedDomain(hostname string) bool {
	hostname = strings.TrimSpace(hostname)
	// MatchDomain applies IDNA lookup mapping. Check the same spelling here
	// so a mapped numeric hostname cannot turn an IP entry into an exemption.
	if ascii, err := destination.LookupASCII(hostname); err == nil {
		hostname = ascii
	}
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	// Reject IP literals: trusted domains match hostnames only.
	// Without this, an attacker could add a raw IP to trusted_domains
	// and bypass SSRF protection entirely.
	// MatchDomain also trims a root dot; extra dots must not hide an IP
	// from this guard even when the request-side parser rejects that input.
	if net.ParseIP(strings.TrimRight(hostname, ".")) != nil {
		return false
	}
	for _, pattern := range s.trustedDomains {
		if MatchDomain(hostname, pattern) {
			return true
		}
	}
	return false
}

// HostResolver returns the resolver used for SSRF DNS lookups and the proxy
// dial path. It honors dns.host_overrides if configured and falls back to
// net.DefaultResolver otherwise. Always non-nil for a Scanner built via New().
func (s *Scanner) HostResolver() Resolver {
	return s.resolver
}

// IsIPAllowlisted checks if an IP is in the SSRF IP allowlist (ssrf.ip_allowlist).
// Used by checkSSRF and the dial-level SSRF check to exempt specific IP ranges.
//
// Cloud-metadata, link-local, multicast, and unspecified addresses are a
// non-overridable SSRF deny: no ssrf.ip_allowlist entry can exempt them, even
// if a range that covers one is somehow configured. This is the runtime floor
// behind the config-load rejection in validateSSRF; both exist so a metadata
// endpoint (credential-theft target) can never be allowlisted into reach. This
// is the single chokepoint consulted by every allowlist site (core literal
// floor, resolved SSRF, and the proxy dial guard), so hardening it here covers
// all of them at once.
//
// A shell-execution scanner is the exception to that refusal, and only for
// shellPrivateLiteralNets. Those ranges are not operator configuration.
// Link-local addresses and metadata addresses outside the ranges stay refused.
func (s *Scanner) IsIPAllowlisted(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if s.shellPrivateExempt(ip) {
		return true
	}
	if IsNonOverridableSSRFTarget(ip) {
		return false
	}
	// When an IPv4 address is embedded in ip, every internal form must be
	// allowlisted; allowlisting the outer address alone does not exempt an
	// internal host reached through translation.
	forms := destination.SSRFForms(ip)
	internalForms := 0
	for _, form := range forms {
		if !s.isRawInternalIP(form) {
			continue
		}
		internalForms++
		if !s.rawIPAllowlisted(form) {
			return false
		}
	}
	if internalForms > 0 {
		return true
	}
	return s.rawIPAllowlisted(forms[0])
}

func (s *Scanner) rawIPAllowlisted(ip net.IP) bool {
	for _, cidr := range s.ipAllowlistCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// shellPrivateLiteralNets are the literal ranges a shell command may name.
// Loopback, RFC 1918, carrier-grade NAT, unique-local, and the unspecified
// address are local services. 100.64.0.0/10 contains the Alibaba metadata
// address and fc00::/7 contains the AWS IPv6 metadata address; the shell
// decision refuses those literals before the scan. Link-local and multicast
// are absent, so the core floor still blocks them.
var shellPrivateLiteralNets = mustParseCIDRs([]string{
	"127.0.0.0/8",
	"::1/128",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"100.64.0.0/10",
	"fc00::/7",
	"0.0.0.0/32",
	"::/128",
})

func mustParseCIDRs(cidrs []string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			panic("BUG: shell private CIDR " + cidr + ": " + err.Error())
		}
		nets = append(nets, network)
	}
	return nets
}

// shellPrivateExempt reports whether every core-blocked form of ip sits in
// the shell literal ranges. One form outside those ranges keeps the refusal.
func (s *Scanner) shellPrivateExempt(ip net.IP) bool {
	if len(s.shellPrivateCIDRs) == 0 || ip == nil {
		return false
	}
	// The ranges contain cloud-metadata addresses (100.100.100.200 in
	// 100.64.0.0/10, fd00:ec2::254 in fc00::/7). Never exempt one, in any
	// embedded form, so this option cannot admit metadata even for a caller
	// that skips the shell decision's own metadata refusal.
	if IsCloudMetadataIP(ip) {
		return false
	}
	blocked := 0
	for _, form := range destination.SSRFForms(ip) {
		if form == nil || !s.isRawCoreCIDRBlocked(form) {
			continue
		}
		blocked++
		if !rawInCIDRs(s.shellPrivateCIDRs, form) {
			return false
		}
	}
	return blocked > 0
}

func rawInCIDRs(cidrs []*net.IPNet, ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, cidr := range cidrs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// IsNonOverridableSSRFTarget reports whether an IP belongs to a class that
// ssrf.ip_allowlist must never be able to exempt: cloud instance-metadata
// endpoints, link-local ranges (which contain the IPv4 metadata IP), multicast,
// and the unspecified address. Loopback and ordinary private (RFC1918 /
// unique-local) ranges are deliberately NOT in this set — exempting a specific
// loopback or internal service IP is the allowlist's intended use.
func IsNonOverridableSSRFTarget(ip net.IP) bool {
	return destination.IsNonOverridableSSRFTarget(ip)
}

// IsInAPIAllowlist checks if a hostname matches any entry in api_allowlist.
// Unlike the scanner's allowlist field (which is mode-gated to strict), this
// checks the raw config allowlist regardless of mode - used for SSRF hint
// generation and config-mismatch classification.
func (s *Scanner) IsInAPIAllowlist(hostname string) bool {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	for _, pattern := range s.rawAPIAllowlist {
		if MatchDomain(hostname, pattern) {
			return true
		}
	}
	return false
}

// Close marks the scanner unusable for new BeginUse callers and tears
// down internal resources once every active BeginUse has invoked release.
// Idempotent; further calls are no-ops.
//
// Drain semantics: the call site (typically Proxy.Reload's `go old.Close()`)
// gets scannerCloseDrainTimeout to wait for in-flight users. If drain
// completes inside that window, teardown runs synchronously and Close
// returns once Drained is true. If the timeout fires (a hung scan, an
// adversarial slow-loris client), Close hands teardown off to a detached
// goroutine that waits indefinitely for inUse to reach zero before
// releasing the rateLimiter lifecycle and stopping the dataBudget ticker. The forced-teardown
// path is gone: a hung user can no longer end up calling Scan on a
// scanner whose background resources have been torn down underneath it.
//
// Trade-off: a permanently-hung scan retains the prior scanner forever.
// That is preferable to fail-open enforcement; the proxy's reload-mu
// guard plus the maxBaselineTools cap bound exposure, and the new
// scanner already serves all post-swap traffic so the orphan affects
// only the single hung request.
func (s *Scanner) Close() {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return
	}
	s.closed = true
	s.closeMu.Unlock()
	// A retiring generation must not let an in-flight tunnel claim prepaid
	// admission. Ordinary scans still use the limiter's normal atomic path.
	if s.rateLimiter != nil {
		s.rateLimiter.Close()
	}

	drainDone := make(chan struct{})
	go func() {
		s.inUse.Wait()
		close(drainDone)
	}()
	select {
	case <-drainDone:
		s.tearDown()
	case <-time.After(scannerCloseDrainTimeout):
		// Drain timed out. Do NOT tear down background resources mid-scan;
		// hand off to a detached goroutine that waits indefinitely for
		// the hung user to release. Drained() flips only once that
		// goroutine actually completes teardown.
		go func() {
			s.inUse.Wait()
			s.tearDown()
		}()
	}
}

// tearDown releases scanner lifecycle state and flips drained=true. Safe to
// call exactly once per Close transition.
func (s *Scanner) tearDown() {
	if s.rateLimiter != nil {
		s.rateLimiter.Close()
	}
	if s.dataBudget != nil {
		s.dataBudget.Close()
	}
	s.drained.Store(true)
}

// BeginUse registers an in-flight scanner user. Callers MUST invoke the
// returned release func when finished (defer is the canonical idiom).
// Returns ok=false if Close has already been initiated; callers in that
// case must re-Load the proxy's scanner pointer to acquire the freshly
// swapped-in instance and retry. Cheap: two atomics + a WaitGroup Add on
// the happy path.
func (s *Scanner) BeginUse() (release func(), ok bool) {
	s.closeMu.RLock()
	if s.closed {
		s.closeMu.RUnlock()
		return nil, false
	}
	s.inUse.Add(1)
	s.closeMu.RUnlock()
	return s.inUse.Done, true
}

// Closed reports whether Close has been initiated. Used by tests to assert
// hot-reload drained the prior scanner. Production callers should rely on
// BeginUse's ok return instead.
func (s *Scanner) Closed() bool {
	s.closeMu.RLock()
	defer s.closeMu.RUnlock()
	return s.closed
}

// Drained reports whether Close has finished its teardown - drain wait
// returned (or timed out), and the rateLimiter / dataBudget cleanup
// goroutines have been signaled to stop. Distinct from Closed, which
// flips at the start of Close before drain runs. Tests use Drained to
// assert the close goroutine actually completed; production code has no
// reason to read this.
func (s *Scanner) Drained() bool {
	return s.drained.Load()
}

// RecordRequest records response data for per-domain data budget tracking.
// Call this AFTER Scan() returns Allowed=true and the response is fetched.
// Rate limiting is handled atomically inside Scan() via CheckAndRecord.
// dataBytes is the response size; pass 0 if unknown or not yet fetched.
// Uses baseDomain normalization to match checkDataBudget's tracking.
func (s *Scanner) RecordRequest(hostname string, dataBytes int) {
	if s.dataBudget != nil && dataBytes > 0 {
		s.dataBudget.Record(baseDomain(hostname), dataBytes)
	}
}

// CheckDataBudget reports whether hostname still has data budget left. Scan
// already checks the URL's own host; this is for a tunnel that is charged to a
// second destination as well. It spends nothing.
func (s *Scanner) CheckDataBudget(hostname string) Result {
	result := s.checkDataBudget(hostname)
	if !result.Allowed {
		result.Hint = HintForBlock(&result)
	}
	return result
}

// HintForScanner returns the terse, agent-facing block reason for a scanner
// label (the AgentReason from the central remediation table). It deliberately
// carries NO config knob or containment-mechanism name: this value reaches the
// blocked agent via the X-Pipelock-Hint response header and the block response
// body, so naming the remediation knob here would teach the agent to unblock
// itself (confused deputy). Operators get the exact allow-path from
// `pipelock explain` and the audit remediation_hint, not the agent response.
// Returns "" for an unknown label (fail-safe).
func HintForScanner(label string) string {
	g, _ := GuidanceFor(label)
	return g.AgentReason
}

// HintForBlock returns the terse, agent-facing block reason for a blocked scan
// result, using the scan Reason to disambiguate same-label variants. Returns ""
// for an allowed or nil result, or an unknown label (fail-safe).
func HintForBlock(r *Result) string {
	if r == nil || r.Allowed {
		return ""
	}
	g, _ := GuidanceForResult(r.Scanner, r.Reason)
	return g.AgentReason
}

// Scan checks a URL against all scanners and returns the result.
// Allowed requests atomically consume one per-domain rate-limit slot.
// Blocked results include a Hint field with actionable guidance.
// Fail-closed: nil or already-cancelled contexts are rejected before scanning.
//
// Heartbeat fires on EVERY return (including the early fail-closed path
// for nil/cancelled contexts) via defer. The watchdog interprets the
// heartbeat as "Scan is making progress, not wedged in a regex"; a fast
// reject is still progress and must register so a flood of cancelled-
// context probes does not falsely trip the wedge detector.
func (s *Scanner) Scan(ctx context.Context, rawURL string) Result {
	result, _ := s.scanWithRateRecording(ctx, rawURL, scanOptions{recordRate: true})
	return result
}

// ScanConnect scans the CONNECT authority and, only when the complete scan is
// allowed after recording an actual rate-limit debit, returns a one-use proof
// for that exact committed slot. The proxy may pass it to one inner request.
func (s *Scanner) ScanConnect(ctx context.Context, rawURL string) (Result, *RateReservation) {
	return s.scanWithRateRecording(ctx, rawURL, scanOptions{recordRate: true, mintReservation: true})
}

// ScanWithReservation runs the ordinary URL pipeline while allowing one
// eligible request to claim the supplied CONNECT debit at the rate gate.
// Invalid, expired, consumed, retired, or mismatched reservations fall back to
// ordinary atomic rate admission.
func (s *Scanner) ScanWithReservation(ctx context.Context, rawURL string, reservation *RateReservation) Result {
	result, _ := s.scanWithRateRecording(ctx, rawURL, scanOptions{recordRate: true, reservation: reservation})
	return result
}

// ScanWebSocket runs the URL pipeline on the client-supplied ws/wss target.
// The byte ceiling applies before the handshake scheme is mapped to HTTP(S),
// so normalization cannot consume part of the configured URL allowance.
func (s *Scanner) ScanWebSocket(ctx context.Context, rawURL string) Result {
	result, _ := s.scanWithRateRecording(ctx, rawURL, scanOptions{recordRate: true, websocket: true})
	return result
}

// ScanPreflight runs the same URL checks as Scan, including the current rate
// limit, without recording a request against that limit. It is for a redirect
// target that the forward proxy returns to its client without dispatching.
// The actual request must still call Scan to atomically check and consume its
// rate-limit slot; this result neither reserves a slot nor authorizes dispatch.
func (s *Scanner) ScanPreflight(ctx context.Context, rawURL string) Result {
	result, _ := s.scanWithRateRecording(ctx, rawURL, scanOptions{})
	return result
}

// ScanMCPUpstream runs URL parsing, canonicalization, core and configured DLP,
// and the cloud-metadata SSRF hard floor on an operator-configured MCP upstream
// URL. Local and private MCP servers (loopback, RFC1918, non-metadata
// link-local) are allowed, matching NewMetadataSafeDialContext, while cloud
// metadata endpoints remain blocked and DLP inspection always runs.
func (s *Scanner) ScanMCPUpstream(ctx context.Context, rawURL string) Result {
	result, _ := s.scanWithRateRecording(ctx, rawURL, scanOptions{mcpUpstream: true})
	return result
}

// ScanURLDLP runs URL parsing, canonicalization, and core plus configured DLP
// on rawURL without agent-destination policy stages (allowlist, blocklist,
// SSRF, entropy, rate limit, or data budget). It is used to obtain an honest
// egress DLP observation when a separate upstream gate stopped before DLP ran.
func (s *Scanner) ScanURLDLP(ctx context.Context, rawURL string) Result {
	result, _ := s.scanWithRateRecording(ctx, rawURL, scanOptions{dlpOnly: true})
	return result
}

type scanOptions struct {
	recordRate      bool
	websocket       bool
	mcpUpstream     bool
	dlpOnly         bool
	reservation     *RateReservation
	mintReservation bool
}

func (s *Scanner) scanWithRateRecording(ctx context.Context, rawURL string, options scanOptions) (result Result, reservation *RateReservation) {
	defer func() {
		if h := s.heartbeat.Load(); h != nil {
			h.fn()
		}
	}()
	if ctx == nil || ctx.Err() != nil {
		result.Decisions.valid = true
		result.Decisions.checks[urlContext] = DecisionFired | DecisionBlocked
		result.Scanner = ScannerContext
		result.Reason = "request context unavailable"
		result.Score = 1.0
		result.Hint = HintForScanner(ScannerContext)
		return result, nil
	}
	r := s.scan(ctx, rawURL, options, &reservation)
	if !r.Allowed && r.Hint == "" {
		if r.Scanner == ScannerLength {
			// The length gate formats only byte counts into its reason. It
			// cannot produce nested-destination or other reason-specific hints.
			r.Hint = HintForScanner(ScannerLength)
		} else {
			r.Hint = HintForBlock(&r)
		}
	}
	if !r.Allowed {
		reservation = nil
	}
	return r, reservation
}

// scan checks a URL against all scanners and returns the result.
// DLP runs on the hostname BEFORE DNS resolution to prevent secret exfiltration
// via DNS queries (e.g., "sk-ant-xxx.evil.com" leaks the key during resolution).
func (s *Scanner) scan(ctx context.Context, rawURL string, options scanOptions, minted **RateReservation) (result Result) {
	decisions := URLDecisions{valid: true}
	decisions.checks[urlContext] = DecisionAllowed
	var pathIDScope string
	defer func() {
		result.Decisions = decisions
		result.PathIDScope = pathIDScope
	}()
	now := s.currentTime()
	if !options.mcpUpstream && !options.dlpOnly {
		decisions.checks[urlLength] = DecisionAllowed
		if s.maxURLLength > 0 && len(rawURL) > s.maxURLLength {
			decisions.checks[urlLength] = DecisionFired | DecisionBlocked
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("URL length %d exceeds maximum %d", len(rawURL), s.maxURLLength),
				Scanner: ScannerLength,
				Score:   0.8,
			}
		}
	}

	decisions.checks[urlParser] = DecisionAllowed
	parsed, err := url.Parse(rawURL)
	if err != nil {
		decisions.checks[urlParser] = DecisionFired | DecisionBlocked
		return Result{Allowed: false, Reason: "invalid URL", Scanner: ScannerParser, Score: 1.0}
	}

	decisions.checks[urlScheme] = DecisionAllowed
	if options.websocket {
		// RFC 6455 section 3 defines ws/wss handshakes over HTTP/HTTPS.
		switch parsed.Scheme {
		case "ws":
			parsed.Scheme = "http"
		case "wss":
			parsed.Scheme = "https"
		default:
			decisions.checks[urlScheme] = DecisionFired | DecisionBlocked
			return Result{Allowed: false, Reason: "invalid URL: must be ws or wss", Scanner: ScannerScheme, Score: 1.0}
		}
		if parsed.Path == "" {
			parsed.Path = "/"
		}
	}

	// Normalize hostname for consistent matching
	hostname := strings.ToLower(parsed.Hostname())

	// Canonicalize non-standard IP notations (hex, octal, decimal integer)
	// so that allowlist/blocklist/DLP checks all see the same dotted-decimal
	// form. Without this, 0x7f000001 bypasses a blocklist entry for 127.0.0.1.
	// Also update parsed.Host so downstream consumers (checkDLP, checkEntropy,
	// exempt_domains matching) all see the canonical form.
	if altIP := destination.ParseIPLiteral(hostname); altIP != nil && altIP.To4() != nil && net.ParseIP(hostname) == nil {
		hostname = altIP.String()
		port := parsed.Port()
		if port != "" {
			parsed.Host = hostname + ":" + port
		} else {
			parsed.Host = hostname
		}
	}

	// Scheme check -
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		decisions.checks[urlScheme] = DecisionFired | DecisionBlocked
		return Result{
			Allowed: false,
			Reason:  schemeNotAllowedReason,
			Scanner: ScannerScheme,
			Score:   1.0,
		}
	}
	dest, destinationOK := urlDestination(parsed, hostname)
	if !destinationOK {
		decisions.checks[urlParser] = DecisionFired | DecisionBlocked
		return Result{Allowed: false, Reason: "invalid destination host or port", Scanner: ScannerParser, Score: 1.0}
	}

	if !options.mcpUpstream && !options.dlpOnly {
		// CRLF injection check - %0D%0A in URLs enables header injection.
		// Runs early because CRLF is never legitimate in a URL.
		result = checkCRLF(rawURL)
		decisions.record(urlCRLF, result)
		if !result.Allowed {
			return result
		}

		// Path traversal check - /../ sequences are defense-in-depth.
		result = checkPathTraversal(parsed)
		decisions.record(urlTraversal, result)
		if !result.Allowed {
			return result
		}

		// Allowlist check - if configured, only allowlisted domains are permitted.
		// Runs before DNS to reject disallowed domains without any network I/O.
		result = s.checkAllowlist(dest)
		decisions.record(urlAllowlist, result)
		if !result.Allowed {
			return result
		}

		// Blocklist check - before DNS to avoid resolving known-bad domains.
		result = s.checkBlocklist(hostname)
		decisions.record(urlBlocklist, result)
		if !result.Allowed {
			return result
		}

		// Core SSRF literal - immutable safety floor for IP literals. Runs ALWAYS,
		// even when cfg.Internal is nil (SSRF disabled). Blocks direct requests
		// to private IPs (127.0.0.1, 169.254.169.254, 10.x, etc.). Respects
		// ssrf.ip_allowlist for operator overrides.
		result = s.checkCoreSSRFLiteral(dest)
		decisions.record(urlCoreSSRF, result)
		if !result.Allowed {
			return result
		}
	}

	// SigV4 presigned URL carve-out. Detect once before content-scanning
	// stages so core DLP, main DLP, and query-entropy all see the same
	// scrubbed URL. The scrub replaces ONLY the AKIA component of a
	// structurally validated X-Amz-Credential value with a same-length
	// lowercase placeholder; the AKIA appearing in any other URL component
	// (path, hostname, other query params) is left untouched and still
	// triggers core/main DLP blocks. Query entropy on the credential value
	// drops below threshold once the AKIA is normalised, so legitimate
	// presigned URLs stop tripping on the issuer's deliberately diverse
	// scope string. See sigv4.go.
	sigV4 := detectValidSigV4(parsed)
	scanURL := parsed
	if sigV4.Valid {
		scanURL = scrubSigV4Credential(parsed, sigV4.KeyID)
	}

	// Core DLP - immutable safety floor. Runs BEFORE main DLP, BEFORE DNS.
	// Core findings are FINAL; the main scanner cannot override a core block.
	decodes := decodingMemo{urlAccounting: true, inbound: inboundDirection(ctx), scanCtx: ctx}
	if decodes.inbound {
		defer s.emitInboundURLCompressionWarning(ctx, &decodes)
	}
	result = s.checkCoreDLPWithDecodes(scanURL, &decodes)
	decisions.record(urlCoreDLP, result)
	if !result.Allowed {
		return result
	}

	if s.hasDLPKeywords() {
		decodes.keywordRawURL = rawURL
	}

	// DLP + entropy on hostname BEFORE DNS resolution.
	// Prevents secret exfiltration via DNS queries for domains like
	// "sk-ant-xxxx.evil.com" where the subdomain encodes a secret.
	decodes.issuedQueryJoin, decodes.issuedPathSeam = issuerJoinedViewsIssued(ctx, parsed)
	decodes.issuedNumericCardJoin, decodes.issuedNumericRawParts = issuerNumericCardJoinState(ctx, parsed)
	dlpResult, dlpWarns := s.checkDLPWithDecodesAt(scanURL, &decodes, now)
	dlpWarns = deduplicateWarnMatches(dlpWarns)
	dlpResult.WarnMatches = dlpWarns
	dlpResult.relief = len(dlpResult.CredentialAudienceAllows) > 0
	decisions.record(urlDLP, dlpResult)
	if !dlpResult.Allowed {
		if note := s.queryGrantValidityNoteWithMode(scanURL, now, decodes.inbound); note != "" {
			dlpResult.Reason += "; " + note
		}
		dlpResult.WarnMatches = dlpWarns
		s.emitDLPWarns(ctx, dlpWarns)
		return dlpResult
	}
	credentialAudienceAllows := dlpResult.CredentialAudienceAllows
	dlpExemptions := dlpResult.Exemptions
	actionsResultsGrant := false
	for _, allow := range credentialAudienceAllows {
		if allow.PatternName == "Azure SAS Token" && destination.MatchesDomainList(allow.Destination, githubActionsResultsHosts) {
			actionsResultsGrant = true
			break
		}
	}
	// Attach DLP warn matches to whatever result is returned from here on.
	// The defer fires on every return path, including blocks by later scanners.
	// Valid SigV4 and Actions results grants are adaptive-neutral. SigV4
	// also attaches a long-expiry warning for audit visibility.
	defer func() {
		result.CredentialAudienceAllows = append([]CredentialAudienceAllow(nil), credentialAudienceAllows...)
		result.Exemptions = deduplicateDLPExemptions(append(result.Exemptions, dlpExemptions...))
		if sigV4.Valid || actionsResultsGrant {
			result.structuralExemption = true
		}
		if (sigV4.Valid || actionsResultsGrant) && result.Allowed && result.Class == ClassThreat {
			result.Class = ClassStructuralExemption
		}
		if sigV4.Valid && result.Allowed && sigV4.Expires > sigV4LongExpiryThreshold {
			dlpWarns = append(dlpWarns, WarnMatch{
				PatternName: WarnPatternSigV4LongExpiry,
				Severity:    "info",
			})
		}
		result.WarnMatches = dlpWarns
		s.emitDLPWarns(ctx, dlpWarns)
	}()
	var ssrfResult Result
	switch {
	case options.dlpOnly:
	case options.mcpUpstream:
		ssrfResult = s.checkMCPUpstreamMetadataSSRF(ctx, dest)
		decisions.record(urlSSRF, ssrfResult)
		if !ssrfResult.Allowed {
			return ssrfResult
		}
	default:
		if allowance := s.nativeOAuthAuthorization(ctx, scanURL, now); allowance != nil {
			ctx = context.WithValue(ctx, oauthAuthorizationAllowanceKey{}, allowance)
		}
		result = s.checkEntropyWithContextAt(ctx, scanURL, now)
		pathIDScope = result.PathIDScope
		decisions.record(urlEntropy, result)
		if !result.Allowed {
			return result
		}

		// Subdomain entropy check - catches base64/hex encoded data in subdomains
		// (e.g., "aGVsbG8.evil.com" exfiltrating data via DNS queries).
		result = s.checkSubdomainEntropyWithContext(ctx, hostname)
		decisions.record(urlSubdomainEntropy, result)
		if !result.Allowed {
			return result
		}

		// Nested URL destinations in query parameters. Deliberately placed AFTER the
		// no-I/O content scanners (core DLP, DLP, entropy) and immediately before
		// DNS-based SSRF on the outer host. An earlier revision ran this before DLP,
		// which let a request carrying both a credential and several slow nested
		// hostnames return a nested-resolution timeout before DLP ever ran: the
		// secret was still refused, but the DLP finding never reached audit and the
		// timeout is adaptive-neutral, so nothing was recorded. Content findings that
		// need no network must be established before any check that can time out.
		result = s.checkNestedURLsWithDecodes(ctx, parsed, &decodes)
		decisions.record(urlNested, result)
		if !result.Allowed {
			return result
		}

		// SSRF protection - DNS resolution happens here, safe after DLP.
		// When active, core CIDRs are always included via mergedSSRFCIDRs()
		// so private ranges (10.x, 172.16.x, 192.168.x, loopback, link-local)
		// cannot be removed from the check set via config alone.
		ssrfResult = s.checkSSRF(ctx, dest)
		decisions.record(urlSSRF, ssrfResult)
		if !ssrfResult.Allowed {
			return ssrfResult
		}

		// Rate limit check (per-domain)
		result, reservation := s.checkRateLimitWithReservation(hostname, options.recordRate, options.reservation, options.mintReservation)
		if reservation != nil && minted != nil {
			*minted = reservation
		}
		decisions.record(urlRateLimit, result)
		if !result.Allowed {
			return result
		}

		// Data budget check (per-domain sliding window)
		result = s.checkDataBudget(hostname)
		decisions.record(urlDataBudget, result)
		if !result.Allowed {
			return result
		}
	}

	// Final context check: catch cancellations that arrived during in-memory
	// scanning (blocklist, DLP, entropy) before returning an allow verdict.
	if ctx.Err() != nil {
		decisions.checks[urlContext] = DecisionFired | DecisionBlocked
		return Result{
			Allowed: false,
			Reason:  "request context cancelled",
			Scanner: ScannerContext,
			Score:   1.0,
		}
	}

	return Result{Allowed: true, Scanner: ScannerAll, Score: 0.0, SSRFResolvedIPs: ssrfResult.SSRFResolvedIPs}
}

// ParseIPLiteral parses a standard or alternative IP literal into the scanner's
// canonical net.IP. It strips a single trailing DNS root dot and any trailing
// zone ID, decodes alternative IPv4 forms, and normalizes IPv4-mapped IPv6 to
// four-byte IPv4. It returns nil for an ordinary hostname.
// The implementation lives in internal/destination, which owns destination
// vocabulary. Delegating keeps a single parser rather than two copies that
// must be held in sync: a spelling recognized by one and not the other is a
// fail-open, because a host classified as a DNS name skips the literal floor.
func ParseIPLiteral(hostname string) net.IP {
	return destination.ParseIPLiteral(hostname)
}

// The cloud-metadata address tables moved to internal/destination alongside the
// predicate that reads them. Keeping a second copy here would be a set of
// addresses that must stay in sync with the enforcing one, and a provider
// address present in one copy but not the other is a metadata endpoint that
// reaches an agent.

// IsCloudMetadataIP returns true when the resolved IP belongs to a recognised
// cloud-provider metadata service. The caller uses this to upgrade a generic
// SSRF block into the more specific metadata classification, matching the
// dedicated blockreason.SSRFMetadata code.
func IsCloudMetadataIP(ip net.IP) bool {
	return destination.IsCloudMetadataIP(ip)
}

func isCloudMetadataIP(ip net.IP) bool {
	return IsCloudMetadataIP(ip)
}

// checkMCPUpstreamMetadataSSRF enforces only the cloud-metadata hard floor for
// operator-configured MCP upstreams. Local and private servers are allowed,
// matching NewMetadataSafeDialContext, while literal and resolved cloud
// metadata endpoints remain blocked even when ssrf.ip_allowlist covers them.
func (s *Scanner) checkMCPUpstreamMetadataSSRF(ctx context.Context, dest destination.Destination) Result {
	hostname := dest.Host
	if ctx.Err() != nil {
		return Result{
			Allowed: false,
			Reason:  "request context cancelled",
			Scanner: ScannerContext,
			Score:   1.0,
			Hint:    HintForScanner(ScannerContext),
		}
	}
	// Refuse the published name before lookup. A resolver miss on this path
	// is allowed for ordinary hosts, so the name cannot wait for DNS.
	if destination.IsCloudMetadataHost(hostname) {
		return Result{
			Allowed: false,
			Reason:  fmt.Sprintf("SSRF blocked: %s is a cloud metadata endpoint", hostname),
			Scanner: ScannerSSRFMetadata,
			Score:   1.0,
		}
	}
	if literalIP := ParseIPLiteral(hostname); literalIP != nil {
		if isCloudMetadataIP(literalIP) {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("SSRF blocked: %s is a cloud metadata endpoint", hostname),
				Scanner: ScannerSSRFMetadata,
				Score:   1.0,
			}
		}
		return Result{Allowed: true}
	}
	dnsCtx, dnsCancel := context.WithTimeout(ctx, ssrfLookupCeiling)
	defer dnsCancel()
	ips, err := s.resolver.LookupHost(dnsCtx, hostname)
	if err != nil {
		if ctx.Err() != nil {
			return Result{
				Allowed: false,
				Reason:  "request context cancelled",
				Scanner: ScannerContext,
				Score:   1.0,
				Hint:    HintForScanner(ScannerContext),
			}
		}
		// Dial-time NewMetadataSafeDialContext resolves and enforces the cloud
		// metadata floor fail-closed before opening any socket. Do not turn a
		// non-metadata resolver miss on a configured upstream into an
		// unverified egress DLP failure.
		return Result{Allowed: true}
	}
	for _, a := range destination.ParseResolved(ips) {
		if isCloudMetadataIP(a.IP) {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("SSRF blocked: %s resolves to cloud metadata endpoint %s", hostname, a.Display),
				Scanner: ScannerSSRFMetadata,
				Score:   1.0,
			}
		}
	}
	return Result{Allowed: true}
}

// checkSSRF blocks requests to internal/private IP ranges.
// When no internal CIDRs are configured (nil slice), SSRF protection is disabled.
// To block loopback, link-local, etc., include those CIDRs in config.Internal.
// When SSRF IS active, core CIDRs are always included in the check set.
func (s *Scanner) checkSSRF(ctx context.Context, dest destination.Destination) Result {
	hostname := dest.Host
	// Check context before the SSRF-disabled fast path so cancelled requests
	// don't slip through when internalCIDRs is empty.
	if ctx.Err() != nil {
		return Result{
			Allowed: false,
			Reason:  "request context cancelled",
			Scanner: ScannerContext,
			Score:   1.0,
		}
	}
	// A grant resolves its own destination so the dial snapshot exists, but it
	// must not switch SSRF on for destinations that carry no grant when the
	// operator disabled it with an empty internal list.
	if len(s.internalCIDRs) == 0 && !s.destinationGrants.Contains(dest) {
		return Result{Allowed: true}
	}

	// When SSRF is active, merge core CIDRs so private ranges can never
	// be removed from the check set via config alone.
	allCIDRs := s.mergedSSRFCIDRs()

	// scan canonicalizes alternative IPv4 forms before reaching this function,
	// so use the shared standard-or-alternative parser here. Literal targets are
	// enforced directly against the same non-overridable floor, CIDRs, and IP
	// allowlist as resolved addresses; DNS must not influence a literal verdict.
	if literalIP := ParseIPLiteral(hostname); literalIP != nil {
		if IsNonOverridableSSRFTarget(literalIP) {
			scannerLabel := ScannerSSRF
			blockReason := fmt.Sprintf("SSRF blocked: %s is a non-overridable internal IP", hostname)
			if isCloudMetadataIP(literalIP) {
				scannerLabel = ScannerSSRFMetadata
				blockReason = fmt.Sprintf("SSRF blocked: %s is a cloud metadata endpoint", hostname)
			}
			return Result{
				Allowed: false,
				Reason:  blockReason,
				Scanner: scannerLabel,
				Score:   1.0,
			}
		}
		for _, cidr := range allCIDRs {
			if destination.ContainsAnySSRFForm(cidr, literalIP) && !s.IsIPAllowlisted(literalIP) && !s.destinationGrants.Contains(dest) {
				result := Result{
					Allowed: false,
					Reason:  fmt.Sprintf("SSRF blocked: %s is an internal IP", hostname),
					Scanner: ScannerSSRF,
					Score:   1.0,
				}
				if s.IsInAPIAllowlist(hostname) {
					result.Hint = HintForScanner(ScannerSSRF)
					result.Class = ClassConfigMismatch
				}
				return result
			}
		}
		return Result{Allowed: true}
	}

	// Resolve hostname to IP for SSRF check.
	// Fail closed: if we can't resolve DNS, we can't verify the IP is safe.
	dnsCtx, dnsCancel := context.WithTimeout(ctx, ssrfLookupCeiling) // inherits caller cancellation
	defer dnsCancel()
	ips, err := s.resolver.LookupHost(dnsCtx, hostname)
	if err != nil {
		// Caller cancellation or deadline must route through the normal
		// fail-closed ScannerContext path. dnsCtx inherits ctx, so a
		// client abort or request deadline surfaces here as
		// context.Canceled / DeadlineExceeded. Classifying those as
		// infrastructure errors would make cancelled SSRF probes
		// adaptive-neutral, contradicting the CLAUDE.md rule that
		// context cancellation always defaults to block.
		if ctx.Err() != nil {
			return Result{
				Allowed: false,
				Reason:  "request context cancelled",
				Scanner: ScannerContext,
				Score:   1.0,
				Hint:    HintForScanner(ScannerContext),
			}
		}
		// Genuine resolver failure. Classify as infrastructure error,
		// not a threat. Fail-closed is preserved (Allowed=false, request
		// still blocked), but adaptive enforcement must not treat
		// resolver wobble as evidence of an adversary. Without this
		// classification, a burst of DNS timeouts accumulates
		// SignalBlock points until the session is pushed into airlock
		// lockdown.
		//
		// Split the resolver failure mode into a DNSErrorKind so the
		// audit emit path can drop the misleading mitre_technique=T1046
		// tag (and the "SSRF check failed" reason text) on
		// non-adversarial DNS errors. The label fix is presentational;
		// Scanner stays ScannerSSRF so existing suppression rules, layer
		// header values, and metrics keyed on the canonical label keep
		// working for operators that already consume them.
		kind, reason := classifyDNSError(hostname, err)
		return Result{
			Allowed:      false,
			Reason:       reason,
			Scanner:      ScannerSSRF,
			Score:        1.0,
			Class:        ClassInfrastructureError,
			DNSErrorKind: kind,
		}
	}

	// Parse the resolved set once and reuse it for every pass, so the floor pass
	// and the CIDR pass cannot disagree about what an address is. Zone-ID strip,
	// IPv4-mapped normalization and dropping undialable entries all live in
	// destination.ParseResolved.
	parsed := destination.ParseResolved(ips)

	// Non-overridable floor: cloud-metadata, link-local, multicast, and
	// unspecified targets can never be exempted, so this pass runs BEFORE the
	// trusted-domain allow below and wins over it.
	if hit, found := destination.FirstFloorHit(parsed); found {
		// A DNS filter answers a blocked name with the unspecified address.
		// When that is the whole answer, the resolver refused the name, so
		// the request is refused as an infrastructure result rather than
		// scored as a probe of an internal host. Any other floor address in
		// the answer, including cloud metadata, keeps the threat verdict.
		if destination.AllUnspecified(parsed) {
			return Result{
				Allowed:      false,
				Reason:       fmt.Sprintf("DNS for %s answered %s, the address DNS filters use for a blocked name", hostname, hit.Display),
				Scanner:      ScannerSSRF,
				Score:        1.0,
				Class:        ClassInfrastructureError,
				DNSErrorKind: DNSErrorSinkhole,
			}
		}
		scannerLabel := ScannerSSRF
		blockReason := fmt.Sprintf("SSRF blocked: %s resolves to non-overridable internal IP %s", hostname, hit.Display)
		if isCloudMetadataIP(hit.IP) {
			scannerLabel = ScannerSSRFMetadata
			blockReason = fmt.Sprintf("SSRF blocked: %s resolves to cloud metadata endpoint %s", hostname, hit.Display)
		}
		return Result{
			Allowed: false,
			Reason:  blockReason,
			Scanner: scannerLabel,
			Score:   1.0,
		}
	}

	// Trusted domains bypass the ordinary internal-IP CIDR check. All other
	// scanners (DLP, blocklist, entropy) still apply, and the non-overridable
	// floor above always wins.
	if s.IsTrustedDomain(hostname) {
		return Result{Allowed: true}
	}
	if s.destinationGrants.Contains(dest) {
		return Result{Allowed: true, SSRFResolvedIPs: append([]string(nil), ips...)}
	}

	// Internal CIDRs (core + config). Cloud-metadata addresses never reach here:
	// they are non-overridable and already returned above, so this pass only
	// ever emits the generic internal-IP classification.
	if hit, found := destination.FirstInternalHit(parsed, allCIDRs, s.IsIPAllowlisted); found {
		result := Result{
			Allowed: false,
			Reason:  fmt.Sprintf("SSRF blocked: %s resolves to internal IP %s", hostname, hit.Display),
			Scanner: ScannerSSRF,
			Score:   1.0,
		}
		// If the domain is in api_allowlist, this is a config mismatch (not a
		// real attack): classify it so adaptive enforcement doesn't escalate.
		// The agent-facing hint stays terse (no knob); the operator gets the
		// exact allow-path (ssrf.ip_allowlist for an IP literal,
		// trusted_domains for a hostname) from `pipelock explain` and the
		// audit hint.
		if s.IsInAPIAllowlist(hostname) {
			result.Hint = HintForScanner(ScannerSSRF)
			result.Class = ClassConfigMismatch
		}
		return result
	}

	return Result{Allowed: true, SSRFResolvedIPs: append([]string(nil), ips...)}
}

// checkAllowlist rejects requests to domains not in the allowlist.
// When the allowlist is empty, all domains are permitted (allowlist is opt-in).
// Uses MatchDomain for consistent wildcard matching with the blocklist.
func (s *Scanner) checkAllowlist(dest destination.Destination) Result {
	hostname := dest.Host
	if s.destinationGrants.Contains(dest) {
		return Result{Allowed: true}
	}
	if len(s.allowlist) == 0 {
		return Result{Allowed: true}
	}
	for _, pattern := range s.allowlist {
		if MatchDomain(hostname, pattern) {
			return Result{Allowed: true}
		}
	}
	return Result{
		Allowed: false,
		Reason:  fmt.Sprintf("domain not in allowlist: %s", hostname),
		Scanner: ScannerAllowlist,
		Score:   1.0,
	}
}

// checkBlocklist checks the hostname against the domain blocklist.
func (s *Scanner) checkBlocklist(hostname string) Result {
	for _, pattern := range s.blocklist {
		if MatchDomain(hostname, pattern) {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("domain blocked: %s matches %s", hostname, pattern),
				Scanner: ScannerBlocklist,
				Score:   1.0,
			}
		}
	}
	return Result{Allowed: true}
}

// ssrfLookupCeiling is the deadline one SSRF hostname resolution may take. The
// outer host and the nested-destination budget share it so the two cannot drift.
const ssrfLookupCeiling = 5 * time.Second

// nestedURLResolveBudget bounds the total resolver time one request may spend on
// nested destinations. It equals one lookup ceiling, so a request carrying nested
// hostnames cannot hold more resolver time than one ordinary outer lookup. What
// makes one ceiling sufficient in practice is that distinct destinations are
// resolved once per request (see the seen set in checkNestedURLs): the common
// shape, one callback URL repeated, costs a single lookup. A request naming many
// DISTINCT slow hostnames can still exhaust it, which is why exhaustion is
// classified as an infrastructure error rather than a threat.
//
// Exhausting the budget fails CLOSED: a nested destination that could not be
// resolved in time is refused, never forwarded. Parsing and literal-IP checks
// need no I/O and are bounded by the outer URL length, so there is deliberately
// no cap on how many query values are examined; a count cap was a fail-open
// (pad past it, then relay).
// The value lives on the Scanner rather than in a package variable. A mutable
// global would be shared by every concurrent scan, and a test that shortened it
// would race every other test in the package.
const defaultNestedURLResolveBudget = ssrfLookupCeiling

const (
	nestedURLReasonPrefix        = "nested URL in query parameter"
	databaseURIQueryReasonPrefix = "database URI query value points to "
)

// URLAuditQueryReason describes a query-destination refusal without the
// destination text. It reports whether the reason came from a query value.
func URLAuditQueryReason(reason string) (string, bool) {
	if inner, ok := stripNestedURLPositionPrefix(reason); ok {
		return strings.TrimSuffix(reason, inner) + "destination check refused the address", true
	}
	if strings.HasPrefix(reason, databaseURIQueryReasonPrefix) {
		return databaseURIQueryReasonPrefix + "a restricted destination", true
	}
	return "", false
}

// URLQueryDestinationOrigin reports whether reason describes a URL destination
// found in a query parameter. For nested URLs (current positional format and
// older quoted-key logs) it returns the safe parameter description without any
// caller-chosen key or destination text. For database URI query values it
// returns databaseURIQueryReasonPrefix with databaseURI=true.
func URLQueryDestinationOrigin(reason string) (string, bool, bool) {
	if inner, ok := stripNestedURLPositionPrefix(reason); ok {
		return strings.TrimSuffix(strings.TrimSuffix(reason, inner), ": "), false, true
	}
	if stripNestedURLReasonPrefix(reason) != reason {
		return nestedURLReasonPrefix, false, true
	}
	if strings.HasPrefix(reason, databaseURIQueryReasonPrefix) {
		return databaseURIQueryReasonPrefix, true, true
	}
	return "", false, false
}

// schemeNotAllowedReason is the block text for a URL whose scheme is neither
// http nor https. The scheme is not included: it is caller-controlled and this
// string is copied into receipts and block responses.
const schemeNotAllowedReason = "scheme not allowed: only http and https"

// nestedURLCandidate is one query component text that may be a nested URL.
// position is the 1-based index of its raw query pair. The parameter name is
// not kept: block reasons are copied into receipts and responses.
type nestedURLCandidate struct {
	position int
	text     string
}

// nestedURLCandidates enumerates every query component that could hide a nested
// destination. It reads RawQuery directly rather than url.URL.Query(): Query()
// percent-decodes and folds '+' to space, which destroys IPv6 zone ids (%25) and
// hides the encodings the DLP query loop already sees. Both keys and values are
// candidates, in raw form, iteratively percent-decoded, and through the same
// hex/base64/base32 layers DLP applies. A scheme-relative "//host/..." is
// completed with https so the host is evaluated like any other destination.
// complete is false when a recovered encoding exceeds the decoder bounds.
func nestedURLCandidates(rawQuery string, maxLen int) (out []nestedURLCandidate, complete bool) {
	var decodes decodingMemo
	out = nestedURLCandidatesWithDecodes(rawQuery, maxLen, &decodes)
	return out, !decodes.inspectionIncomplete()
}

func nestedURLCandidatesWithDecodes(rawQuery string, maxLen int, decodes *decodingMemo) []nestedURLCandidate {
	var out []nestedURLCandidate
	add := func(position int, text string) {
		text = strings.TrimSpace(text)
		if text == "" || (maxLen > 0 && len(text) > maxLen) {
			return
		}
		if strings.HasPrefix(text, "//") {
			// A network-path reference names an authority (RFC 3986 4.2), so
			// complete it and let the same parser the destination checks use
			// decide whether a host is present. An earlier revision gated this
			// on "contains an ASCII dot or parses as an IP literal", which read
			// as caution and was a detection hole: it skipped every single-label
			// internal name (localhost, consul, vault) and every host spelled
			// with a non-ASCII dot. Deciding what is NOT a destination is an
			// allow gate, and an invented shape rule for one is a bypass.
			text = "https:" + text
		}
		out = append(out, nestedURLCandidate{position: position, text: text})
	}
	for i, pair := range rawQuerySecurityPairs(rawQuery) {
		key, value := pair.key, pair.value
		position := i + 1
		for _, component := range []string{key, value} {
			if component == "" {
				continue
			}
			add(position, component)
			// RFC 3986 section 2.1 escapes can appear after another encoding
			// is recovered. Keep them in the same bounded decoding walk.
			for _, d := range decodes.decode(component, true) {
				add(position, d.text)
			}
		}
	}
	return out
}

// checkNestedURLs evaluates URL-shaped query components as destinations in
// their own right, running the same allowlist, blocklist, and SSRF checks the
// outer host receives. Decode is at most one level of nesting: a nested URL that
// itself carries a nested URL is not expanded. Non-URL text, relative paths, and
// non-http(s) schemes are ignored. All nested DNS lookups share one deadline.
func (s *Scanner) checkNestedURLs(ctx context.Context, parsed *url.URL) Result {
	return s.checkNestedURLsWithDecodes(ctx, parsed, nil)
}

func (s *Scanner) checkNestedURLsWithDecodes(ctx context.Context, parsed *url.URL, prior *decodingMemo) Result {
	if !s.scanNestedURLs || parsed == nil || parsed.RawQuery == "" {
		return Result{Allowed: true}
	}
	decodes := decodingMemo{urlAccounting: true, inbound: inboundDirection(ctx), scanCtx: ctx}
	// This is the last decode pass of the URL scan. Move the request-local
	// store with its retention accounting, leaving the nested pass its own
	// completion and compression state. Hits replay recordDecode just like
	// fresh walks. Keyword decodes also carry source ancestry, so keep those
	// separate.
	if prior != nil && !prior.keywordMode {
		decodes.views, decodes.normalized, decodes.retainedBytes = prior.views, prior.normalized, prior.retainedBytes
		prior.views, prior.normalized, prior.retainedBytes = nil, nil, 0
	}
	if decodes.inbound {
		defer s.emitInboundURLCompressionWarning(ctx, &decodes)
	}
	candidates := nestedURLCandidatesWithDecodes(nativeOAuthNestedTarget(ctx, parsed).RawQuery, s.maxURLLength, &decodes)
	if !decodes.inbound && decodes.inspectionIncomplete() {
		return urlInspectionLimitResult(decodes.compressionIssue)
	}
	if len(candidates) == 0 {
		return Result{Allowed: true}
	}
	runDNSSSRF := len(s.internalCIDRs) > 0 || s.destinationGrants.Len() > 0
	nestedCtx, cancel := context.WithTimeout(ctx, s.nestedURLResolveBudget)
	defer cancel()
	// One verdict per distinct destination. The same callback URL repeated
	// across parameters, or reached through several encodings, is one
	// destination and must cost one resolution, not one per occurrence.
	seen := make(map[string]struct{}, len(candidates))
	for _, c := range candidates {
		result := s.checkNestedURLValue(nestedCtx, c.position, c.text, runDNSSSRF, seen)
		if result.Allowed {
			continue
		}
		if nestedCtx.Err() != nil && ctx.Err() == nil {
			// The shared budget ran out before every nested destination was
			// resolved. Refuse the request, because an unverified nested
			// destination is exactly what this step exists to stop. Classify it
			// as an infrastructure error, not a threat: nothing was resolved, so
			// there is no evidence of an adversary, and adaptive enforcement must
			// not accumulate lockdown signal from resolver wobble. This matches
			// how checkSSRF already classifies an outer-host resolver failure.
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("nested URL destinations exceeded the shared resolution budget (%s)", s.nestedURLResolveBudget),
				Scanner: ScannerSSRF,
				Score:   1.0,
				Class:   ClassInfrastructureError,
			}
		}
		return result
	}
	return Result{Allowed: true}
}

func (s *Scanner) checkNestedURLValue(ctx context.Context, position int, text string, runDNSSSRF bool, seen map[string]struct{}) Result {
	nestedParsed, err := url.Parse(text)
	if err != nil {
		return Result{Allowed: true}
	}
	scheme := strings.ToLower(nestedParsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return Result{Allowed: true}
	}
	nestedHost := strings.ToLower(nestedParsed.Hostname())
	if nestedHost == "" {
		return Result{Allowed: true}
	}
	// The other checks trim the name themselves. The blocklist must see it the
	// same way, or a no-break space around a blocked name hides it.
	nestedHost = strings.TrimSpace(nestedHost)
	// Canonicalize alternative IPv4 forms the same way scan does for the outer host.
	if altIP := destination.ParseIPLiteral(nestedHost); altIP != nil && altIP.To4() != nil && net.ParseIP(nestedHost) == nil {
		nestedHost = altIP.String()
		port := nestedParsed.Port()
		if port != "" {
			nestedParsed.Host = nestedHost + ":" + port
		} else {
			nestedParsed.Host = nestedHost
		}
	}
	nestedDest, ok := urlDestination(nestedParsed, nestedHost)
	if !ok {
		// Bad port: treat as not a URL rather than blocking.
		return Result{Allowed: true}
	}
	// Key on host and port: the same name on a different port is a different
	// destination for allowlist and grant purposes.
	dedupKey := fmt.Sprintf("%s:%d", nestedDest.Host, nestedDest.Port)
	if seen != nil {
		if _, done := seen[dedupKey]; done {
			return Result{Allowed: true}
		}
		seen[dedupKey] = struct{}{}
	}
	if result := s.checkAllowlist(nestedDest); !result.Allowed {
		return prefixNestedURLResult(position, result)
	}
	if result := s.checkBlocklist(nestedHost); !result.Allowed {
		return prefixNestedURLResult(position, result)
	}
	if result := s.checkCoreSSRFLiteral(nestedDest); !result.Allowed {
		return prefixNestedURLResult(position, result)
	}
	if runDNSSSRF {
		if result := s.checkSSRF(ctx, nestedDest); !result.Allowed {
			return prefixNestedURLResult(position, result)
		}
	}
	return Result{Allowed: true}
}

func prefixNestedURLResult(position int, result Result) Result {
	result.Reason = fmt.Sprintf("%s at position %d: %s", nestedURLReasonPrefix, position, result.Reason)
	return result
}

// checkCRLF detects CRLF injection sequences in URLs. CR+LF bytes in a URL
// enable HTTP header injection at the target server. Go's http library rejects
// raw \r\n in requests, but we detect encoded variants (%0d%0a, double-encoded)
// for defense-in-depth visibility.
//
// Fragments are excluded: they are never sent to the upstream server, so CRLF
// in a fragment cannot inject headers.
func checkCRLF(rawURL string) Result {
	// Strip fragment - it never reaches the server.
	if idx := strings.IndexByte(rawURL, '#'); idx != -1 {
		rawURL = rawURL[:idx]
	}
	lower := strings.ToLower(rawURL)

	// Check for encoded CRLF pair: %0d%0a (the primary attack vector).
	if strings.Contains(lower, "%0d%0a") {
		return Result{
			Allowed: false,
			Reason:  "CRLF injection sequence in URL",
			Scanner: ScannerCRLF,
			Score:   0.9,
		}
	}

	// Check for double-encoded CRLF pair: %250d%250a.
	if strings.Contains(lower, "%250d%250a") {
		return Result{
			Allowed: false,
			Reason:  "double-encoded CRLF injection sequence in URL",
			Scanner: ScannerCRLF,
			Score:   0.9,
		}
	}

	// Check for bare encoded LF or CR. Some servers (e.g., Node.js HTTP
	// parsers) accept a bare LF as a header terminator, so %0a alone is
	// enough to inject headers without a preceding %0d.
	if strings.Contains(lower, "%0a") || strings.Contains(lower, "%0d") {
		return Result{
			Allowed: false,
			Reason:  "encoded CR or LF in URL",
			Scanner: ScannerCRLF,
			Score:   0.9,
		}
	}

	// Check for double-encoded bare LF or CR: %250a, %250d.
	if strings.Contains(lower, "%250a") || strings.Contains(lower, "%250d") {
		return Result{
			Allowed: false,
			Reason:  "double-encoded CR or LF in URL",
			Scanner: ScannerCRLF,
			Score:   0.9,
		}
	}

	// Check for raw CR or LF bytes (should not appear in URLs).
	if strings.ContainsAny(rawURL, "\r\n") {
		return Result{
			Allowed: false,
			Reason:  "raw CRLF bytes in URL",
			Scanner: ScannerCRLF,
			Score:   0.9,
		}
	}

	return Result{Allowed: true}
}

// checkPathTraversal detects directory traversal sequences in URL paths.
// Target servers are responsible for path safety, but detecting traversal
// provides defense-in-depth and visibility into potential attacks.
func checkPathTraversal(parsed *url.URL) Result {
	// Check the raw path to catch encoded variants. url.Parse decodes %2e
	// to '.' in Path but preserves encoding in RawPath (when it differs).
	rawPath := parsed.RawPath
	if rawPath == "" {
		rawPath = parsed.Path
	}
	lowerPath := strings.ToLower(rawPath)

	// Detect ".." as a path segment in raw and encoded forms.
	// Match segment-bounded traversal: /<dotdot><sep> or trailing /<dotdot>,
	// where sep is / \ %2f %5c and dots may be encoded as %2e.
	dotdots := []string{"..", "%2e.", ".%2e", "%2e%2e"}
	seps := []string{"/", "\\", "%2f", "%5c"}

	for _, dd := range dotdots {
		for _, left := range seps {
			for _, right := range seps {
				// <left><dd><right>  e.g. /../, %2f..%5c, \..%2f
				if strings.Contains(lowerPath, left+dd+right) {
					return Result{Allowed: false, Reason: "path traversal sequence in URL", Scanner: ScannerPathTraversal, Score: 0.7}
				}
			}
			// <left><dd> at end of path - no trailing separator
			if strings.HasSuffix(lowerPath, left+dd) {
				return Result{Allowed: false, Reason: "path traversal sequence in URL", Scanner: ScannerPathTraversal, Score: 0.7}
			}
		}
	}

	// Double-encoded variants: %252e%252e bounded by separators.
	if strings.Contains(lowerPath, "/%252e%252e/") ||
		strings.Contains(lowerPath, "/%252e%252e%252f") ||
		strings.HasSuffix(lowerPath, "/%252e%252e") {
		return Result{
			Allowed: false,
			Reason:  "double-encoded path traversal in URL",
			Scanner: ScannerPathTraversal,
			Score:   0.7,
		}
	}

	return Result{Allowed: true}
}

// checkRateLimit enforces per-domain rate limiting using a sliding window.
// Uses atomic CheckAndRecord to prevent TOCTOU races where concurrent
// requests could both pass the check before either records. Redirect preflight
// uses the same limit without recording; actual requests must check and record.
// Uses baseDomain normalization to prevent subdomain rotation bypass
// (e.g., a.evil.com, b.evil.com each getting separate rate limit windows).
func (s *Scanner) checkRateLimit(hostname string, recordRate bool) Result {
	result, _ := s.checkRateLimitWithReservation(hostname, recordRate, nil, false)
	return result
}

func (s *Scanner) checkRateLimitWithReservation(hostname string, recordRate bool, reservation *RateReservation, mint bool) (Result, *RateReservation) {
	if s.rateLimiter == nil {
		return Result{Allowed: true}, nil
	}

	domain := baseDomain(hostname)
	var allowed bool
	var minted *RateReservation
	if recordRate {
		allowed, minted = s.rateLimiter.checkAndRecord(domain, reservation, mint)
	} else {
		allowed = s.rateLimiter.IsAllowed(domain)
	}
	if !allowed {
		return Result{
			Allowed: false,
			Reason:  domainCeilingReason("rate limit", hostname),
			Scanner: ScannerRateLimit,
			Score:   0.7,
			Class:   ClassProtective,
		}, nil
	}

	return Result{Allowed: true}, minted
}

// maxDecodeRounds is a safety ceiling for iterative URL decoding.
// The loop exits early when decoding produces no change (decoded == s),
// so this limit only matters for pathological inputs. URL decoding is
// microsecond-cheap per round, so a generous ceiling has no real cost.
const maxDecodeRounds = normalize.ScannerQueryUnescapeMaxRounds

// IterativeDecode applies URL decoding until the string stops changing
// or the safety ceiling is reached. Catches multi-layer encoding (e.g., %252D → %2D → -).
// Exported for use by the fetch proxy to normalize display URLs.
//
//pipelock:provenance-transform query_unescape
func IterativeDecode(s string) string {
	for range maxDecodeRounds {
		decoded := normalize.QueryUnescapePartial(s)
		if decoded == s {
			break
		}
		s = decoded
	}
	return s
}

// iterativePercentDecode is IterativeDecode for URL components other than a
// form-encoded query. RFC 3986 percent-encoding keeps '+' as data; only
// application/x-www-form-urlencoded maps it to a space. Malformed escapes stay
// verbatim, as in partial query unescaping. No published replay operation
// has these semantics yet, so this view claims none.
func iterativePercentDecode(s string) string {
	for range maxDecodeRounds {
		decoded := normalize.PercentUnescapePartial(s)
		if decoded == s {
			break
		}
		s = decoded
	}
	return s
}

// urlComponentDecodes returns the form and RFC 3986 decodings of a path or
// fragment, each empty when it adds nothing. The form view preserves existing
// coverage for applications that read the component like a query; the
// percent view keeps '+' as data.
func urlComponentDecodes(s string) (form, percent string) {
	if form = IterativeDecode(s); form == s {
		form = ""
	}
	if percent = iterativePercentDecode(s); percent == s || percent == form {
		percent = ""
	}
	return form, percent
}

// stripURLNoise removes every byte that cannot legitimately appear as DATA in
// one of pipelock's DLP credential alphabets, so an attacker-chosen delimiter
// inserted between fragments of a split secret does not survive to break
// contiguous-string matching.
//
// This is a DENY-list, not an allow-list. The KEPT set is deliberately
// narrow: ASCII letters and digits, plus '-', '_', '=' -- the punctuation
// pipelock's hyphen/underscore token formats ("sk-ant-...", "ghp_...",
// "glpat-...") use as key data, plus base64 padding. Everything outside it
// -- not just the handful of characters previously enumerated by name
// (whitespace, '.', '+', ',', ';', '|') -- is noise and is stripped. An
// allow-list of "known" separator characters is inherently incomplete: an
// attacker who notices a delimiter is absent from the list (this codebase's
// own reproduction used '!', which was never in the list) simply splits on
// that instead. Keeping only the credential alphabet has no such gap,
// because there is no byte outside it that a real secret can ever need
// preserved.
//
// '+' and '/' are DELIBERATELY excluded even though they are legitimate
// base64-standard data (AWS Secret Key, Azure Storage Account Key both use
// them). A decoded path or query value routinely contains a literal '/' or
// '+' as ordinary URL STRUCTURE -- an encoded path separator (%2f), a
// space encoded as '+' -- not as credential data, and those two patterns are
// config/env-var values that get exfiltrated whole far more often than
// fragmented across query params. Preserving them regressed a real,
// previously-passing case (see TestScan_DLP_PathMixedSeparatorBypass): a
// dash/underscore-only secret like "sk-ant-..." split across a decoded path
// by an encoded '/' stopped reconstructing, because the '/' survived instead
// of bridging the gap. stripToAlphanumeric (below) is the layer that closes
// decoys built from base64 punctuation against a PURE-alphanumeric target;
// it does not have this same false-negative risk because it strips '+'/'/'
// unconditionally rather than trying to decide when they are data.
//
//pipelock:provenance-transform url_noise_strip
func stripURLNoise(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		case r == '-' || r == '_' || r == '=':
			return r
		}
		return -1
	}, s)
}

// stripToAlphanumeric is a STRICTER companion to stripURLNoise: it keeps only
// ASCII letters and digits, stripping '-', '_', '+', '/', '=' as well. Those
// five characters are legitimate DATA for some DLP patterns (the hyphen in
// "sk-ant-...", the underscore in "ghp_...", base64's '+/='), so
// stripURLNoise must preserve them -- but that is exactly what an attacker
// can exploit: a decoy query VALUE built entirely from one of those five
// characters (e.g. "----") survives stripURLNoise unchanged and sits inside
// the reconstructed concatenation, breaking the contiguous alphanumeric run
// that patterns like the AWS access key ID ("AKIA[A-Z0-9]{16,}") require.
// Patterns whose entire matched span is pure alphanumeric (AWS keys, hex
// tokens, Ethereum addresses, credit card numbers, ...) don't need those five
// characters preserved at all, so running a second, stricter pass alongside
// stripURLNoise closes that gap without weakening stripURLNoise's own
// coverage of hyphen/underscore-bearing formats: the two targets are
// additive, and a pattern only needs ONE of them to still see its secret
// reconstructed. What stripToAlphanumeric does NOT close: a decoy built from
// one of these five characters can still defeat reconstruction of a pattern
// that itself requires that same character as data (e.g. dash-only decoys
// against "sk-ant-..."), because stripping it there would also destroy the
// real secret. That narrower case -- the decoy alphabet must match the
// target credential's OWN separator -- is left to the bounded subsequence
// search (querySubsequenceDLP / querySubsequenceCoreDLP).
//
// Only wired into the full ordered query-value CONCATENATION, not into the
// URL path or an individual query key/value. A single value or a path
// segment is ordinary content far more often than it is a decoy: a region
// slug like "asia-pacific-southeast" or a product name like
// "aida-assistant" is exactly AWS-prefix-shaped once its dashes are gone
// (verified false positive, closed by scoping this to the concatenation
// where the multi-value decoy-stripping is actually needed -- see
// TestScan_DLPFalsePositiveRegression). The concatenation is where a
// decoy VALUE sitting between two real fragments is the thing being
// defended against; a lone value has no adjacent fragment to reconstruct.
//
// Replayed by the v2-only ascii_alphanumeric_strip operation. url_noise_strip
// cannot stand in for it: that one keeps '-', '_' and '=', so reusing it would
// claim this function removed less than it did. The operation is v2-only
// because v1's frozen vocabulary does not contain it, and a v1 receipt that
// named it would be replaying a rule its own profile never described.
//
//pipelock:provenance-transform ascii_alphanumeric_strip
func stripToAlphanumeric(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		}
		return -1
	}, s)
}

//pipelock:provenance-transform hostname_dot_remove
func removeHostnameDots(value string) string {
	return strings.ReplaceAll(value, ".", "")
}

// appendHostnameDLPTargets retains the full hostname views and decodes the
// dot-collapsed prefix before its registrable domain. RFC 1035 section 2.3.4
// limits DNS labels to 63 octets; label boundaries need not align with the
// RFC 4648 hex, base32 or base64url encoding groups. The suffix is routing
// structure, not encoded data. Use the same PSL boundary as subdomain entropy.
func appendHostnameDLPTargets(targets []dlpTarget, hostname string, decodes *decodingMemo) []dlpTarget {
	if !strings.Contains(hostname, ".") {
		return targets
	}
	collapsed := removeHostnameDots(hostname)
	decodes.registerKeywordTransform(hostname, collapsed, "projection")
	targets = append(targets, dlpTarget{collapsed, dlpViewLabel("subdomain"), hostname})
	for _, d := range decodes.decode(hostname, true) {
		targets = append(targets, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
	}
	return appendHostnamePrefixDecodes(targets, hostname, decodes)
}

// appendHostnamePrefixDecodes adds the decodings of the dot-collapsed prefix
// before the registrable domain. Regex DLP and seed phrase detection share it
// so a carrier split across DNS labels reaches both before resolution.
func appendHostnamePrefixDecodes(targets []dlpTarget, hostname string, decodes *decodingMemo) []dlpTarget {
	source, ok := hostnameEncodedPrefix(hostname)
	if !ok {
		return targets
	}
	prefix := removeHostnameDots(source)
	decodes.registerKeywordTransform(source, prefix, "projection")
	for _, d := range decodes.decode(prefix, true) {
		targets = append(targets, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
	}
	return targets
}

// hostnameEncodedPrefix returns the original labels before the
// registrable domain, or false for IP literals and hosts without one.
func hostnameEncodedPrefix(hostname string) (string, bool) {
	host := strings.TrimSuffix(hostname, ".")
	if !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return "", false
	}
	// PSL lookup is case-insensitive; retain the original prefix bytes because
	// base64url is case-sensitive. The shared decoder folds base32 itself.
	regDomain, err := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(host))
	if err != nil {
		return "", false
	}
	// Count suffix labels rather than bytes: Unicode case folding can change
	// the suffix byte length without changing its DNS label boundaries.
	prefix := host
	for range strings.Count(regDomain, ".") + 1 {
		end := strings.LastIndexByte(prefix, '.')
		if end < 0 {
			return "", false
		}
		prefix = prefix[:end]
	}
	return prefix, true
}

// orderedQueryConcat concatenates all query parameter values in their original URL
// order and returns the result. Catches secrets split across multiple query params
// (e.g., "?part1=sk-ant-api03-&part2=AAAA..." → "sk-ant-api03-AAAA...").
// Uses RawQuery instead of url.Values to preserve parameter order.
//
// dlpTarget is one view of a request that DLP patterns are matched against.
// proseSource retains the pre-transform separators for contextual false-positive
// classification; an empty value means text itself is the source. viewLabel
// tells an operator which exact view the retained byte span indexes.
// Package level rather than local to each scan function so the views can be
// built in one place: two identical local types were what forced the ordered
// query-concatenation block to be duplicated between the core floor and the
// configured scanner.
type dlpTarget struct {
	text        string
	viewLabel   string
	proseSource string
}

// appendQueryConcatTargets adds the ordered query-value concatenation views a
// credential split across parameters is reconstructed from: the concatenation
// itself, its recursive decodings, and two strip views.
//
// Shared because the core floor and the configured scanner both need exactly
// these views. They were duplicated byte for byte, so a view added to one and
// not the other would have left the two paths disagreeing about what they
// looked at, which is the failure this concatenation exists to prevent.
//
//pipelock:provenance-transform ordered_query_concat
func appendQueryConcatTargets(targets []dlpTarget, path, rawQuery string, decodes *decodingMemo) []dlpTarget {
	if decodes == nil || !decodes.issuedPathSeam {
		targets = appendPathQueryConcatTargets(targets, path, rawQuery, decodes)
	}
	if decodes != nil && decodes.issuedQueryJoin {
		return targets
	}
	if rawQuery == "" || !strings.Contains(rawQuery, "&") {
		return targets
	}
	concat, proseSource := orderedQueryConcatAndProse(rawQuery)
	if decodes.keywordsActive() {
		decodes.registerKeywordTransform(config.DLPKeywordContext(proseSource), concat, "projection")
		decodes.registerKeywordTransform(config.DLPKeywordContext(rawQuery), concat, keywordQueryValues)
	}
	targets = append(targets, dlpTarget{concat, dlpViewLabel("query_concat"), proseSource})
	for _, d := range decodeEncodingsRecursiveWithDecodes(concat, decodes) {
		targets = append(targets, dlpTarget{d.text, dlpViewLabel(d.encoding), proseSource})
	}
	if stripped := stripURLNoise(concat); stripped != concat {
		targets = append(targets, dlpTarget{stripped, dlpViewLabel("query_concat_noise_stripped"), proseSource})
	}
	if stripped := stripToAlphanumeric(concat); stripped != concat {
		targets = append(targets, dlpTarget{stripped, dlpViewLabel("query_concat_noise_stripped_alnum"), proseSource})
	}
	return targets
}

// appendPathQueryConcatTargets adds the view a credential split across the
// path-to-query seam is reconstructed from: the noise-stripped path joined
// directly to the ordered query values.
//
// Without it, every target is one side of the '?' or the other. A secret whose
// prefix sits in the path and whose remainder sits in a query value therefore
// matches nothing: the path holds too few characters after the prefix to satisfy
// the pattern's minimum length, the value carries no prefix, and the full-URL
// view fails because '?' and '=' are not in any credential pattern's character
// class, so the match terminates at the seam.
//
// Deliberately NOT gated on '&' or on a parameter count, unlike the
// query-values-only concatenation above. Those gates are correct there, because
// reconstructing a secret from several PARAMETERS requires several parameters to
// exist. They are wrong here: this seam needs only one parameter, so gating on a
// second one is what left a single-parameter URL unexamined.
//
// Composes two transforms that are already registered in the provenance profile
// (url_noise_strip and ordered_query_concat), so it introduces no new operation
// kind and needs no profile version bump.
func appendPathQueryConcatTargets(targets []dlpTarget, path, rawQuery string, decodes *decodingMemo) []dlpTarget {
	if path == "" || path == "/" || rawQuery == "" {
		return targets
	}

	// The path is decoded ONCE by url.Parse, while orderedQueryConcat already
	// runs IterativeDecode over every query value. That asymmetry was itself a
	// bypass: a doubly-escaped prefix such as %2573 survives Go's single decode
	// as %73, so the seam view never saw the credential while the receiving
	// server, decoding as many times as it likes, reassembled it. Decoding the
	// path to a fixpoint the same way the query side already does removes the
	// asymmetry rather than special-casing one more encoding depth.
	decodedPath := IterativeDecode(path)

	queryConcat, queryProse := orderedQueryConcatAndProse(rawQuery)

	// Both path views are kept. The raw one preserves the previous behavior for
	// a path whose escapes are meaningful, and the decoded one covers the
	// multi-escaped case; they are identical for an ordinary URL and the second
	// is then skipped.
	firstConcat := stripURLNoise(path) + queryConcat
	if firstConcat != "" {
		targets = appendPathQueryConcatViews(targets, firstConcat, path+"\x00"+queryProse, decodes)
	}
	if decodedPath != path {
		secondConcat := stripURLNoise(decodedPath) + queryConcat
		if secondConcat != "" && secondConcat != firstConcat {
			targets = appendPathQueryConcatViews(targets, secondConcat, decodedPath+"\x00"+queryProse, decodes)
		}
	}
	return targets
}

// appendPathQueryConcatViews adds one seam concatenation and its derived views.
//
// Outbound concatenations use the same recursive budget as other decode
// roots. Inbound callers retain their previous size shortcut.
func appendPathQueryConcatViews(targets []dlpTarget, concat, proseSource string, decodes *decodingMemo) []dlpTarget {
	if decodes.keywordsActive() {
		decodes.registerKeywordTransform(config.DLPKeywordContext(proseSource), concat, "projection")
	}
	targets = append(targets, dlpTarget{concat, dlpViewLabel("path_query_concat"), proseSource})
	if len(concat) > maxDecodeTotalBytes && decodes != nil && decodes.inbound {
		return targets
	}
	for _, d := range decodeEncodingsRecursiveWithDecodes(concat, decodes) {
		targets = append(targets, dlpTarget{d.text, dlpViewLabel("path_query_concat_" + d.encoding), proseSource})
	}
	if stripped := stripToAlphanumeric(concat); stripped != concat {
		targets = append(targets, dlpTarget{stripped, dlpViewLabel("path_query_concat_noise_stripped_alnum"), proseSource})
	}
	return targets
}

func orderedQueryConcat(rawQuery string) string {
	return orderedQueryJoin(rawQuery, "")
}

func orderedQueryProseSource(rawQuery string) string {
	return orderedQueryJoin(rawQuery, "\x00")
}

func orderedQueryConcatAndProse(rawQuery string) (concat, prose string) {
	if !strings.Contains(rawQuery, "&") {
		_, value, _ := strings.Cut(rawQuery, "=")
		if value == "" {
			return "", ""
		}
		v := IterativeDecode(value)
		return v, v
	}
	var cb, pb strings.Builder
	cb.Grow(len(rawQuery))
	pb.Grow(len(rawQuery))
	rest := rawQuery
	for {
		pair, next, hasMore := strings.Cut(rest, "&")
		_, value, _ := strings.Cut(pair, "=")
		if value != "" {
			decoded := IterativeDecode(value)
			if pb.Len() > 0 {
				pb.WriteByte('\x00')
			}
			cb.WriteString(decoded)
			pb.WriteString(decoded)
		}
		if !hasMore {
			break
		}
		rest = next
	}
	return cb.String(), pb.String()
}

func orderedQueryJoin(rawQuery, separator string) string {
	var b strings.Builder
	rest := rawQuery
	for {
		pair, next, hasMore := strings.Cut(rest, "&")
		_, value, _ := strings.Cut(pair, "=")
		if value != "" {
			if separator != "" && b.Len() > 0 {
				b.WriteString(separator)
			}
			b.WriteString(IterativeDecode(value))
		}
		if !hasMore {
			break
		}
		rest = next
	}
	return b.String()
}

// decodedResult pairs decoded text with the encoding that produced it.
type decodedResult struct {
	text     string
	encoding string
	source   *keywordDecodeSource
}

// Encoding labels for decoded results.
const (
	encodingUnicodeTags     = "unicode_tags"
	encodingHex             = "hex"
	encodingBase64          = "base64"
	encodingBase32          = "base32"
	encodingURL             = "url"
	encodingHTML            = "html_entity"
	encodingDecimal         = "decimal_character_codes"
	encodingJSONUnicode     = "json_unicode"
	encodingOctal           = "octal_character_codes"
	encodingBinary          = "binary_character_codes"
	encodingQuotedPrintable = "quoted_printable"
)

const (
	maxDecodeCandidates = 4096
	// maxDecodeTotalBytes bounds recursive expansion beyond the first decode
	// layer in each walk. Terminal views are inspected without charging their
	// size again. Request/transport limits bound the original input; this bound
	// limits additional nested work without refusing a large single-layer upload.
	maxDecodeTotalBytes = 8 * 1024 * 1024
)

// maxReassembledTokenLen bounds the separator-stripped reassembly views. The
// widened separator set is what catches a credential split on punctuation, and
// it is also what lets ordinary prose collapse into one enormous "token": 74 KB
// of English separated by "!" reassembled into a 72 KB base64 candidate that
// decoded to 54 KB and was rescanned by every DLP pattern. Real credentials are
// bounded -- the longest are JWTs at a few KB -- so a reassembly larger than
// this is prose, not a split secret.
//
// Tradeoff, stated rather than hidden: a secret deliberately split across an
// alphabet run longer than this evades THIS view, and the raw and
// contiguous-decode passes do not reconstruct a separator-interleaved token.
// Bounding the candidate window instead of the whole run is open design work.
const maxReassembledTokenLen = 4096

// Package-level to avoid repeated construction on every normalizeHex call.

// normalizeHex strips common hex-notation delimiters so that delimiter-separated
// hex strings can be decoded by hex.DecodeString. Handles:
//   - \x / \X prefix notation: \x73\x6b → 736b
//   - 0x / 0X prefix notation: 0x73 0x6b → 736b
//   - Colon-separated:         73:6b     → 736b
//   - Space-separated:         73 6b     → 736b
//   - Hyphen-separated:        73-6b     → 736b
//   - Comma-separated:         73,6b     → 736b
//
// Returns "" if the result is not valid hex (odd length or non-hex chars).
//
//pipelock:provenance-transform encoded_token_normalize
func normalizeHex(s string) string {
	if len(s) < 4 {
		return ""
	}
	// Prefix removal only consumes x/X. Every other non-hex ASCII letter
	// survives it and makes the normalized value unusable, so reject those
	// inputs before allocating the two normalization buffers.
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'g' && c <= 'z' && c != 'x') || (c >= 'G' && c <= 'Z' && c != 'X') {
			return ""
		}
	}

	// Consume a radix or escape prefix only when two hex digits follow it.
	// An unconditional replace ate the zero in a value such as "000x", which
	// both hid needle bytes from the matcher and reconstructed a different
	// view than the receipt replay builds from the same recipe.
	out := stripHexPrefixes(s)

	// Strip separator bytes, but reject on an out-of-alphabet LETTER. A
	// separator an attacker can insert is punctuation or whitespace; it is
	// never a letter. That distinction is what keeps ordinary prose out:
	// stripping every non-hex byte turns "abcdefghijklmnopqrstuvwxyz0123456789!"
	// into a long run of a-f digits that is valid, even-length hex, so 74 KB of
	// English collapsed into a 32 KB token that decoded and rescanned for
	// seconds. Rejecting at the first g-z keeps the widened separator coverage
	// while prose fails immediately.
	var b strings.Builder
	b.Grow(len(out))
	for i := 0; i < len(out); i++ {
		switch c := out[i]; {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			b.WriteByte(c)
		case c == 'x', c == 'X':
			// the radix/escape marker itself. A stray one is noise
			// rather than data, and rejecting it would reopen the swallow case
			// this profile exists to fix ("0a0xb" must still yield "0a0b").
		case c >= 'g' && c <= 'z', c >= 'G' && c <= 'Z':
			return ""
		}
	}
	out = b.String()

	// Validate: must be even-length, non-empty, and credential-sized.
	if len(out) == 0 || len(out)%2 != 0 || len(out) > maxReassembledTokenLen {
		return ""
	}
	return out
}

// stripHexPrefixes removes a hex radix or escape prefix only when the two
// bytes that follow it are hex digits. internal/normalize must keep the same
// rule byte for byte: TestHexReplayMatchesScannerNormalizer proves it does.
func stripHexPrefixes(s string) string {
	first := -1
	for i := 0; i+3 < len(s); i++ {
		if (s[i] == '0' || s[i] == '\\') &&
			(s[i+1] == 'x' || s[i+1] == 'X') &&
			isHexDigitByte(s[i+2]) && isHexDigitByte(s[i+3]) {
			first = i
			break
		}
	}
	if first < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(s[:first])
	for i := first; i < len(s); {
		if i+3 < len(s) &&
			(s[i] == '0' || s[i] == '\\') &&
			(s[i+1] == 'x' || s[i+1] == 'X') &&
			isHexDigitByte(s[i+2]) && isHexDigitByte(s[i+3]) {
			i += 2
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func isHexDigitByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

type encodedTokenKind int

const (
	encodedTokenBase64Std encodedTokenKind = iota
	encodedTokenBase64URL
	encodedTokenBase32
	// encodedTokenBase32Hex is the RFC 4648 section 7 extended-hex alphabet,
	// 0-9 and A-V, applied to already uppercased input.
	encodedTokenBase32Hex
	encodedTokenKinds
)

// encodedTokenBytes tabulates isEncodedTokenByte for every kind and byte, and
// foldedEncodedTokenBytes the same answer after ASCII uppercase folding. The
// tables are built from the function, so they cannot disagree with it.
var encodedTokenBytes, foldedEncodedTokenBytes = func() (table, folded [encodedTokenKinds][256]bool) {
	for kind := range encodedTokenKinds {
		for c := range 256 {
			table[kind][c] = isEncodedTokenByte(byte(c), kind)
			folded[kind][c] = isEncodedTokenByte(asciiUpperByte(byte(c)), kind)
		}
	}
	return table, folded
}()

func isEncodedTokenByte(c byte, kind encodedTokenKind) bool {
	switch {
	case c >= 'A' && c <= 'Z':
		return kind != encodedTokenBase32Hex || c <= 'V'
	case c >= 'a' && c <= 'z':
		return kind != encodedTokenBase32 && kind != encodedTokenBase32Hex
	case c >= '0' && c <= '9':
		return kind != encodedTokenBase32 || c == '2' || c == '3' || c == '4' || c == '5' || c == '6' || c == '7'
	case c == '=':
		return true
	case c == '+' || c == '/':
		return kind == encodedTokenBase64Std
	case c == '-' || c == '_':
		return kind == encodedTokenBase64URL
	default:
		return false
	}
}

// isEncodedTokenSeparator reports whether c is a delimiter an attacker may
// interleave between encoded-token characters to evade contiguous-string
// matching.
//
// This is a DENY-list, not an allow-list: any byte that is not part of the
// target encoding's own alphabet (isEncodedTokenByte) is treated as
// attacker-insertable noise and stripped. A legitimate, contiguous encoded
// token can only ever contain alphabet bytes by construction, so nothing
// outside that alphabet can ever be real token data -- it is always safe to
// strip it. This used to be an enumerated allow-list (ASCII whitespace, '.',
// and the cross-encoding characters), and the list was incomplete by
// construction: an attacker who noticed a byte was missing (comma, colon,
// semicolon, pipe, or any other unlisted delimiter such as '!' or '~') simply
// split on that instead, aborting normalization entirely (normalizeEncodedToken
// returned "" the moment it hit an unrecognized byte) and hiding the whole
// token from decoding. A deny-list keyed to the alphabet has no such gap:
// there is no byte outside the alphabet that stripping could ever be wrong
// about, so there is nothing left for an attacker to pick.
func isEncodedTokenSeparator(c byte, kind encodedTokenKind) bool {
	return !isEncodedTokenByte(c, kind)
}

// normalizeEncodedToken strips every byte that is not part of the target
// encoding's own alphabet (isEncodedTokenByte). It preserves URL-safe base64
// '-' and '_' for URL-safe decode and preserves standard base64 '/' for
// standard decode, so data bytes are never treated as delimiters -- only
// bytes that could not possibly be data for this encoding are. Because
// isEncodedTokenSeparator is defined as the complement of isEncodedTokenByte,
// every byte is either alphabet or separator; normalization never aborts
// partway through, it only strips.
//
//pipelock:provenance-transform encoded_token_normalize
func normalizeEncodedToken(s string, kind encodedTokenKind) string {
	if len(s) < 4 {
		return ""
	}
	table := &encodedTokenBytes[kind]
	first := 0
	for first < len(s) && table[s[first]] {
		first++
	}
	if first == len(s) {
		return ""
	}
	// Count the kept bytes first: most inputs keep too few or too many to
	// return, and those need no copy.
	kept := first
	for i := first + 1; i < len(s); i++ {
		if table[s[i]] {
			kept++
		}
	}
	if kept < 4 || kept > maxReassembledTokenLen {
		return ""
	}
	var b strings.Builder
	b.Grow(kept)
	b.WriteString(s[:first])
	for i := first + 1; i < len(s); i++ {
		c := s[i]
		if table[c] {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// hexByteSep formats a contiguous hex string with a separator between each byte
// pair. Used by matchSecretEncodingSpan to generate delimiter-separated
// variants of known secrets for substring matching.
// Example: hexByteSep("736b2d", ":") returns "73:6b:2d".
func hexByteSep(hexStr, sep string) string {
	if len(hexStr) < 4 || len(hexStr)%2 != 0 {
		return hexStr
	}
	var b strings.Builder
	b.Grow(len(hexStr) + (len(hexStr)/2-1)*len(sep))
	for i := 0; i < len(hexStr); i += 2 {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(hexStr[i : i+2])
	}
	return b.String()
}

// hexBytePrefix formats a contiguous hex string with a prefix before each byte pair.
// Example: hexBytePrefix("736b2d", `\x`) returns `\x73\x6b\x2d`.
func hexBytePrefix(hexStr, prefix string) string {
	if len(hexStr) < 2 || len(hexStr)%2 != 0 {
		return hexStr
	}
	var b strings.Builder
	b.Grow(len(hexStr) + (len(hexStr)/2)*len(prefix))
	for i := 0; i < len(hexStr); i += 2 {
		b.WriteString(prefix)
		b.WriteString(hexStr[i : i+2])
	}
	return b.String()
}

// decodeEncodings tries hex, base64, and base32 decoding on a string and returns
// any successfully decoded variants with encoding labels. Used by checkDLP to
// catch encoded secrets in query parameters (e.g. ?key=736b2d616e742d... is
// hex-encoded sk-ant-...). Mirrors the encoding checks in ScanTextForDLP.
//
//pipelock:provenance-transform hex_decode_liberal
//pipelock:provenance-transform base32_decode_liberal
//pipelock:provenance-transform base64_decode_liberal
func decodeEncodings(s string) []decodedResult {
	return decodeEncodingsMode(s, 0)
}

// A positive minPrefix retains decoded bytes preceding a trailing decode
// error. Known-value matching can verify those bytes without trusting the rest
// of the carrier; ordinary pattern decoding keeps its existing semantics.
func decodeEncodingsMode(s string, minPrefix int) []decodedResult {
	return decodeEncodingsByClass(nil, s, minPrefix, decoderClasses(s))
}

func decodeEncodingsByClass(out []decodedResult, s string, minPrefix int, classes decoderClass) []decodedResult {
	return decodeEncodingsByClassProbed(out, s, minPrefix, classes, nil)
}

func decodeEncodingsByClassProbed(out []decodedResult, s string, minPrefix int, classes decoderClass, probe *knownPrefixProbe) []decodedResult {
	return decodeEncodingsByClassProbedWithArena(out, s, minPrefix, classes, probe, nil)
}

// hasInteriorEqForBase64 checks for padding followed by a symbol retained
// by both Base64 alphabets. Base32 needs the full decoder because it can
// finish a padded group without consuming the remaining input.
func hasInteriorEqForBase64(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq < 0 {
		return false
	}
	for i := eq + 1; i < len(s); i++ {
		c := s[i]
		if (c >= '2' && c <= '7') || (c >= 'A' && c <= 'V') || (c >= 'a' && c <= 'v') {
			return true
		}
	}
	return false
}

func decodeEncodingsByClassProbedWithArena(out []decodedResult, s string, minPrefix int, classes decoderClass, probe *knownPrefixProbe, arenaWin *arenaWindowBinding) []decodedResult {
	useArena := arenaWin != nil && arenaWin.live() && !arenaWin.arena.failed && arenaWin.text == s
	skipStrippedBase64 := !useArena && minPrefix == 0 && probe == nil && len(s) >= 64 && hasInteriorEqForBase64(s)
	var preparedBuf preparedTokens
	var prepared *preparedTokens
	if !useArena && !skipStrippedBase64 {
		prepared = prepareTokensInto(&preparedBuf, s, classes, minPrefix != 0)
	}
	if !useArena || arenaWin.arena.HasTagLead(arenaWin.rawL, arenaWin.rawR) {
		if decoded := normalize.DecodeTags(s); decoded != s && decoded != "" {
			out = append(out, decodedResult{text: decoded, encoding: encodingUnicodeTags})
			if probe != nil {
				// The known-value pass compares tag views before and after DLP
				// normalization, and tag segments have their own extra roots.
				probe.unsupported = true
			}
		}
	}
	if !useArena || arenaWin.arena.HasDigit(arenaWin.rawL, arenaWin.rawR) || arenaWin.arena.eqCount(arenaWin.rawL, arenaWin.rawR) > 0 {
		out = appendTextEncodingViews(out, s)
	}
	if (!useArena || arenaWin.arena.HasTagLead(arenaWin.rawL, arenaWin.rawR)) && normalize.ContainsTags(s) {
		// Retain soft line breaks when tags separate a textual carrier.
		out = appendTextEncodingViews(out, normalize.StripZeroWidth(s))
	}
	if classes&decoderHex != 0 {
		if useArena && minPrefix == 0 && len(s) >= 2*binaryDeltaMinBytes && hexDecodes(s) {
			if decoded, ok := arenaWin.arena.ArenaHexDecode(s, arenaWin.rawL, arenaWin.rawR, arenaWin.shared); ok {
				out = append(out, decodedResult{text: decoded, encoding: encodingHex})
			} else {
				out = appendHexDecodes(out, s, minPrefix, probe)
			}
		} else {
			before := len(out)
			out = appendHexDecodes(out, s, minPrefix, probe)
			if useArena && minPrefix == 0 {
				for i := before; i < len(out); i++ {
					if len(out[i].text) >= binaryDeltaMinBytes {
						arenaWin.arena.RegisterRawLaneView(0, arenaWin.rawL, arenaWin.rawR, out[i].text, arenaWin.shared)
					}
				}
			}
		}
		probe.finishCodec(decoderHex)
	}
	if classes&decoderBase64 != 0 {
		if useArena {
			out = appendBase64WithArena(out, s, minPrefix, probe, arenaWin)
		} else if skipStrippedBase64 {
			out = appendBase64RawOnly(out, s)
		} else {
			out = prepared.appendBase64(out, s, minPrefix, probe)
		}
		probe.finishCodec(decoderBase64)
	}
	// Preserve the base32 modes and variant order. The class screen only
	// proves when neither alphabet has enough input for one decoded byte.
	if classes&decoderBase32 != 0 {
		if minPrefix != 0 {
			if useArena {
				out = appendKnownBase32WithArena(out, s, minPrefix, arenaWin)
			} else {
				out = prepared.appendKnownBase32(out, s, minPrefix)
			}
		} else {
			if useArena {
				out = appendBase32WithArena(out, s, probe, arenaWin)
			} else {
				out = prepared.appendBase32(out, s, probe)
			}
			probe.finishCodec(decoderBase32)
			if probe != nil {
				if useArena {
					m4 := arenaWin.arena.CodecSymCount(4, arenaWin.rawL, arenaWin.rawR)
					kept4 := m4 + arenaWin.arena.eqCount(arenaWin.rawL, arenaWin.rawR)
					probe.extraHex = kept4 != len(s) && kept4 >= 4 && kept4 <= maxReassembledTokenLen && m4 >= rawBase32Hex.EncodedLen(probe.minimum)
				} else {
					probe.extraHex = strippedBase32HexMayFit(s, probe.minimum)
				}
			}
		}
	}
	if !useArena || arenaWin.arena.HasBackslash(arenaWin.rawL, arenaWin.rawR) {
		if decoded := normalize.DecodeJSONUnicodeEscapes(s); decoded != s && decoded != "" {
			out = append(out, decodedResult{text: decoded, encoding: encodingJSONUnicode})
		}
	}
	return out
}

func appendBase64RawOnly(out []decodedResult, s string) []decodedResult {
	first := 0
	for first < len(s) && (s[first] == '\r' || s[first] == '\n') {
		first++
	}
	if first == len(s) || (!encodedTokenBytes[encodedTokenBase64Std][s[first]] && !encodedTokenBytes[encodedTokenBase64URL][s[first]]) {
		return out
	}
	var smallBuf [256]byte
	rawEnd := len(s)
	for i := first; i < len(s); i++ {
		c := s[i]
		if isBase64DataByte(c) || c == '=' || c == '\r' || c == '\n' {
			continue
		}
		rawEnd = i + 4
		break
	}
	decodedSize := base64.RawStdEncoding.DecodedLen(min(len(s), rawEnd))
	buf := smallBuf[:]
	if decodedSize > len(buf) {
		buf = make([]byte, decodedSize)
	} else {
		buf = buf[:decodedSize]
	}
	standard := decodeBase64PaddingVariantsProbed(s, base64.StdEncoding, base64.RawStdEncoding, buf, 0, nil)
	urlSafe := standard
	if strings.ContainsAny(s, "+/-_") {
		urlSafe = decodeBase64PaddingVariantsProbed(s, base64.URLEncoding, base64.RawURLEncoding, buf, 0, nil)
	}
	for i := range standard {
		out = appendBase64View(out, standard[i])
		out = appendBase64View(out, urlSafe[i])
	}
	return out
}

func appendBase64WithArena(out []decodedResult, s string, minPrefix int, probe *knownPrefixProbe, arenaWin *arenaWindowBinding) []decodedResult {
	paddedStd, rawStd, _, probeStd, ok := arenaWin.arena.ArenaStrippedCarrierDecodesFull(1, arenaWin.rawL, arenaWin.rawR, minPrefix, arenaWin.shared)
	if !ok {
		return (*preparedTokens)(nil).appendBase64(out, s, minPrefix, probe)
	}
	// Size scratch only for raw leading-carrier decodes; stripped decodes come
	// directly from the arena without needing a 3 KiB heap allocation.
	var smallBase64Buffer [256]byte
	rawPrefixLen := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isBase64DataByte(c) || c == '=' || c == '\r' || c == '\n' {
			continue
		}
		rawPrefixLen = i + 4
		break
	}
	if rawPrefixLen == 0 {
		rawPrefixLen = len(s)
	}
	decodedSize := base64.RawStdEncoding.DecodedLen(min(len(s), rawPrefixLen))
	base64Buffer := smallBase64Buffer[:]
	if decodedSize > len(base64Buffer) {
		base64Buffer = make([]byte, decodedSize)
	} else {
		base64Buffer = base64Buffer[:decodedSize]
	}
	standard := decodeBase64PaddingVariantsProbed(s, base64.StdEncoding, base64.RawStdEncoding, base64Buffer, minPrefix, probe)
	urlSafe := standard
	hasPlusSlash := strings.ContainsAny(s, "+/")
	hasDashUnder := strings.ContainsAny(s, "-_")
	sharedBase64Alphabet := !hasPlusSlash && !hasDashUnder
	if !sharedBase64Alphabet {
		urlSafe = decodeBase64PaddingVariantsProbed(s, base64.URLEncoding, base64.RawURLEncoding, base64Buffer, minPrefix, probe)
	}
	for i := range standard {
		if len(standard[i]) >= binaryDeltaMinBytes {
			arenaWin.arena.RegisterRawLaneView(1, arenaWin.rawL, arenaWin.rawR, standard[i], arenaWin.shared)
		}
		if !sharedBase64Alphabet && len(urlSafe[i]) >= binaryDeltaMinBytes && urlSafe[i] != standard[i] {
			arenaWin.arena.RegisterRawLaneView(2, arenaWin.rawL, arenaWin.rawR, urlSafe[i], arenaWin.shared)
		}
		out = appendBase64View(out, standard[i])
		out = appendBase64View(out, urlSafe[i])
	}
	out = appendBase64View(out, paddedStd)
	out = appendBase64View(out, rawStd)
	if minPrefix == 0 && probe != nil && !probe.possible && probeStd > 0 && probeStd*6/8 >= probe.minimum {
		probe.possible = true
	}
	if sharedBase64Alphabet {
		out = appendBase64View(out, paddedStd)
		out = appendBase64View(out, rawStd)
	} else {
		paddedURL, rawURL, _, probeURL, okURL := arenaWin.arena.ArenaStrippedCarrierDecodesFull(2, arenaWin.rawL, arenaWin.rawR, minPrefix, arenaWin.shared)
		if !okURL {
			if normalizedURL := normalizeEncodedToken(s, encodedTokenBase64URL); normalizedURL != "" {
				need := base64.RawStdEncoding.DecodedLen(len(normalizedURL))
				if need > cap(base64Buffer) {
					base64Buffer = make([]byte, need)
				} else {
					base64Buffer = base64Buffer[:need]
				}
				for _, decoded := range decodeBase64PaddingVariantsProbed(normalizedURL, base64.URLEncoding, base64.RawURLEncoding, base64Buffer, minPrefix, probe) {
					out = appendBase64View(out, decoded)
				}
			}
		} else {
			out = appendBase64View(out, paddedURL)
			out = appendBase64View(out, rawURL)
			if minPrefix == 0 && probe != nil && !probe.possible && probeURL > 0 && probeURL*6/8 >= probe.minimum {
				probe.possible = true
			}
		}
	}
	if hasPlusSlash && hasDashUnder {
		mixedSize := base64DecodeScratchLen(s)
		if mixedSize > cap(base64Buffer) {
			base64Buffer = make([]byte, mixedSize)
		} else {
			base64Buffer = base64Buffer[:mixedSize]
		}
		out = (*preparedTokens)(nil).appendMixedBase64(out, s, base64Buffer, minPrefix, probe)
	}
	return out
}

func appendBase32HexOnStdToken(out []decodedResult, s string, minPrefix int, probe *knownPrefixProbe) []decodedResult {
	var buf [maxReassembledTokenLen]byte
	n := 0
	for i := range len(s) {
		c := s[i]
		if !foldedEncodedTokenBytes[encodedTokenBase32][c] {
			continue
		}
		u := asciiUpperByte(c)
		if u >= 'W' && u <= 'Z' {
			// First byte outside Base32Hex inside the Base32Std-stripped token.
			if minPrefix == 0 {
				if probe != nil && !probe.possible && n*5/8 >= probe.minimum {
					probe.possible = true
				}
				return out
			}
			if n < rawBase32Hex.EncodedLen(minPrefix) {
				return out
			}
			buf[n] = u
			return appendBase32AlphabetDecodes(out, string(buf[:n+1]), minPrefix, base32HexAlphabet, nil)
		}
		buf[n] = u
		n++
	}
	return appendBase32AlphabetDecodes(out, string(buf[:n]), minPrefix, base32HexAlphabet, probe)
}

func appendBase32WithArena(out []decodedResult, s string, probe *knownPrefixProbe, arenaWin *arenaWindowBinding) []decodedResult {
	padded32, raw32, m32, probe32, ok := arenaWin.arena.ArenaStrippedCarrierDecodesFull(3, arenaWin.rawL, arenaWin.rawR, 0, arenaWin.shared)
	if !ok {
		return (*preparedTokens)(nil).appendBase32(out, s, probe)
	}
	if base32FoldedDecodePossible(s) {
		before := len(out)
		out = appendBase32AlphabetDecodes(out, normalize.ASCIIUpper(s), 0, base32Alphabets, probe)
		for i := before; i < len(out); i++ {
			if len(out[i].text) >= binaryDeltaMinBytes {
				if !arenaWin.arena.RegisterRawLaneView(3, arenaWin.rawL, arenaWin.rawR, out[i].text, arenaWin.shared) {
					arenaWin.arena.RegisterRawLaneView(4, arenaWin.rawL, arenaWin.rawR, out[i].text, arenaWin.shared)
				}
			}
		}
	} else if probe != nil && !probe.possible && len(s)*5/8 >= probe.minimum {
		for _, alphabet := range base32Alphabets {
			probe.noteRecovery(foldedBase32DecodeInput(s, alphabet.hex), alphabet.kind(), 5)
		}
	}
	eqCnt := arenaWin.arena.eqCount(arenaWin.rawL, arenaWin.rawR)
	kept32 := m32 + eqCnt
	if kept32 == len(s) || kept32 < 4 || kept32 > maxReassembledTokenLen {
		return out
	}
	if padded32 != "" {
		out = append(out, decodedResult{text: padded32, encoding: encodingBase32})
	}
	if raw32 != "" {
		out = append(out, decodedResult{text: raw32, encoding: encodingBase32})
	}
	if probe != nil && !probe.possible && probe32 > 0 && probe32*5/8 >= probe.minimum {
		probe.possible = true
	}
	if probe == nil {
		if paddedHex, rawHex, ok := arenaWin.arena.ArenaStdBase32AsHexDecodes(arenaWin.rawL, arenaWin.rawR, arenaWin.shared); ok {
			if paddedHex != "" {
				out = append(out, decodedResult{text: paddedHex, encoding: encodingBase32})
			}
			if rawHex != "" {
				out = append(out, decodedResult{text: rawHex, encoding: encodingBase32})
			}
			return out
		}
	}
	return appendBase32HexOnStdToken(out, s, 0, probe)
}

func appendKnownBase32WithArena(out []decodedResult, s string, minPrefix int, arenaWin *arenaWindowBinding) []decodedResult {
	padded32, raw32, m32, _, ok3 := arenaWin.arena.ArenaStrippedCarrierDecodesFull(3, arenaWin.rawL, arenaWin.rawR, minPrefix, arenaWin.shared)
	paddedHex, rawHex, _, _, ok4 := arenaWin.arena.ArenaStrippedCarrierDecodesFull(4, arenaWin.rawL, arenaWin.rawR, minPrefix, arenaWin.shared)
	if !ok3 || !ok4 {
		return (*preparedTokens)(nil).appendKnownBase32(out, s, minPrefix)
	}
	for i, alphabet := range base32Alphabets {
		out = appendBase32AlphabetDecodes(out, foldedBase32DecodeInput(s, alphabet.hex), minPrefix, base32Alphabets[i:i+1], nil)
	}
	eqCnt := arenaWin.arena.eqCount(arenaWin.rawL, arenaWin.rawR)
	kept32 := m32 + eqCnt
	if kept32 != len(s) && kept32 >= 4 && kept32 <= maxReassembledTokenLen {
		if padded32 != "" {
			out = append(out, decodedResult{text: padded32, encoding: encodingBase32})
		}
		if raw32 != "" {
			out = append(out, decodedResult{text: raw32, encoding: encodingBase32})
		}
		if eqCnt == 0 {
			out = appendBase32HexOnStdToken(out, s, minPrefix, nil)
		}
	}
	if paddedHex != "" {
		out = append(out, decodedResult{text: paddedHex, encoding: encodingBase32})
	}
	if rawHex != "" {
		out = append(out, decodedResult{text: rawHex, encoding: encodingBase32})
	}
	return out
}

func appendHexDecodes(out []decodedResult, s string, minPrefix int, probe *knownPrefixProbe) []decodedResult {
	var decodedHex []byte
	var hexErr error
	if minPrefix == 0 && !hexDecodes(s) {
		// Without prefix recovery only a complete decode is used, and this
		// input cannot be one. Skip the decoder's allocation.
		hexErr = hex.ErrLength
		if probe != nil && !probe.possible && len(s) >= 2*probe.minimum {
			// Count complete leading pairs, excluding the invalid byte.
			probe.possible = hexDecodes(s[:2*probe.minimum])
		}
	} else {
		// A decode stops at the first non-hex byte, so bytes after it never
		// reach the output. Hand the decoder only what it can consume.
		decodedHex, hexErr = hex.DecodeString(s[:hexDecodeEnd(s)])
	}
	if (hexErr == nil || minPrefix > 0) && len(decodedHex) >= max(minPrefix, 1) {
		out = append(out, decodedResult{text: string(decodedHex), encoding: encodingHex})
	}
	if hexErr != nil || len(decodedHex) == 0 {
		// Retain the normalized view even when a raw prefix was recovered.
		if normalized := normalizeHex(s); normalized != "" {
			decoded, err := hex.DecodeString(normalized)
			if err != nil && probe != nil && len(decoded) >= probe.minimum {
				probe.possible = true
			}
			if (err == nil || minPrefix > 0) && len(decoded) >= max(minPrefix, 1) {
				out = append(out, decodedResult{text: string(decoded), encoding: encodingHex})
			}
		}
	}
	return out
}

func appendBase64Decodes(out []decodedResult, s string, minPrefix int, probe *knownPrefixProbe) []decodedResult {
	return (*preparedTokens)(nil).appendBase64(out, s, minPrefix, probe)
}

func (p *preparedTokens) appendBase64(out []decodedResult, s string, minPrefix int, probe *knownPrefixProbe) []decodedResult {
	// Raw variants stop at the first byte outside both RFC 4648 alphabets;
	// separator-stripped variants already have a bounded carrier length.
	// Keep the short-input frame small (256 B) and use a 3 KiB stack helper for
	// medium carriers up to 4096 bytes so short strings avoid zeroing 3 KiB.
	decodedSize := base64DecodeScratchLen(s)
	if decodedSize <= 256 {
		var tinyBuf [256]byte
		return p.appendBase64WithBuf(out, s, minPrefix, probe, tinyBuf[:decodedSize])
	}
	if decodedSize <= 3072 {
		return p.appendBase64Medium(out, s, minPrefix, probe, decodedSize)
	}
	return p.appendBase64WithBuf(out, s, minPrefix, probe, make([]byte, decodedSize))
}

//go:noinline
func (p *preparedTokens) appendBase64Medium(out []decodedResult, s string, minPrefix int, probe *knownPrefixProbe, decodedSize int) []decodedResult {
	var smallBase64Buffer [3072]byte
	return p.appendBase64WithBuf(out, s, minPrefix, probe, smallBase64Buffer[:decodedSize])
}

func (p *preparedTokens) appendBase64WithBuf(out []decodedResult, s string, minPrefix int, probe *knownPrefixProbe, base64Buffer []byte) []decodedResult {
	standard := decodeBase64PaddingVariantsProbed(s, base64.StdEncoding, base64.RawStdEncoding, base64Buffer, minPrefix, probe)
	urlSafe := standard
	sharedBase64Alphabet := !strings.ContainsAny(s, "+/-_")
	if !sharedBase64Alphabet {
		urlSafe = decodeBase64PaddingVariantsProbed(s, base64.URLEncoding, base64.RawURLEncoding, base64Buffer, minPrefix, probe)
	}
	// Preserve every view and its position, including duplicate decodings.
	for i := range standard {
		out = appendBase64View(out, standard[i])
		out = appendBase64View(out, urlSafe[i])
	}
	normalizedStandard := p.token(s, encodedTokenBase64Std)
	normalizedURL := normalizedStandard
	if !sharedBase64Alphabet {
		normalizedURL = p.token(s, encodedTokenBase64URL)
	}
	var normalizedViews [2]string
	if normalizedStandard != "" {
		normalizedViews = decodeBase64PaddingVariantsProbed(normalizedStandard, base64.StdEncoding, base64.RawStdEncoding, base64Buffer, minPrefix, probe)
		for _, decoded := range normalizedViews {
			out = appendBase64View(out, decoded)
		}
	}
	if normalizedURL != "" {
		if normalizedURL != normalizedStandard {
			normalizedViews = decodeBase64PaddingVariantsProbed(normalizedURL, base64.URLEncoding, base64.RawURLEncoding, base64Buffer, minPrefix, probe)
		}
		for _, decoded := range normalizedViews {
			out = appendBase64View(out, decoded)
		}
	}
	// Keep the existing standard/URL-safe views and append the mixed view;
	// a new carrier must not replace an older liberal normalization result.
	out = p.appendMixedBase64(out, s, base64Buffer, minPrefix, probe)
	return out
}

func appendBase32Views(out []decodedResult, s string, probe *knownPrefixProbe) []decodedResult {
	return (*preparedTokens)(nil).appendBase32(out, s, probe)
}

func (p *preparedTokens) appendBase32(out []decodedResult, s string, probe *knownPrefixProbe) []decodedResult {
	if base32FoldedDecodePossible(s) {
		out = appendBase32AlphabetDecodes(out, normalize.ASCIIUpper(s), 0, base32Alphabets, probe)
	} else if probe != nil && !probe.possible && len(s)*5/8 >= probe.minimum {
		// The base walk skipped these failed raw variants. The known walk
		// can still recover their leading groups from the folded prefix.
		for _, alphabet := range base32Alphabets {
			probe.noteRecovery(foldedBase32DecodeInput(s, alphabet.hex), alphabet.kind(), 5)
		}
	}
	normalized := p.token(s, encodedTokenBase32)
	if normalized != "" {
		out = appendBase32AlphabetDecodes(out, normalized, 0, base32Alphabets, probe)
	}
	return out
}

func strippedBase32HexMayFit(s string, minimum int) bool {
	if len(s) < rawBase32Hex.EncodedLen(minimum) {
		return false
	}
	table := &foldedEncodedTokenBytes[encodedTokenBase32Hex]
	kept, data := 0, 0
	for i := range len(s) {
		if table[s[i]] {
			kept++
			if s[i] != '=' {
				data++
			}
		}
	}
	return kept != len(s) && kept >= 4 && kept <= maxReassembledTokenLen && data >= rawBase32Hex.EncodedLen(minimum)
}

// appendKnownBase32Views is the known-prefix base32 pass of
// decodeEncodingsModeInto: the ASCII-uppercase fold of s under each alphabet,
// then the separator-stripped views. Each alphabet reads only the folded bytes
// its decoder can consume, so a long carrier of other text is not folded in
// full. The stripped views read s directly for the same reason.
func appendKnownBase32Views(out []decodedResult, s string, minPrefix int) []decodedResult {
	return (*preparedTokens)(nil).appendKnownBase32(out, s, minPrefix)
}

func (p *preparedTokens) appendKnownBase32(out []decodedResult, s string, minPrefix int) []decodedResult {
	for i, alphabet := range base32Alphabets {
		out = appendBase32AlphabetDecodes(out, foldedBase32DecodeInput(s, alphabet.hex), minPrefix, base32Alphabets[i:i+1], nil)
	}
	if normalized := p.token(s, encodedTokenBase32); normalized != "" {
		out = appendBase32DecodesMode(out, normalized, minPrefix)
	}
	// The standard-alphabet view above deletes extended-hex digits, so glue
	// around a base32hex value needs its own stripped view. Known values match
	// exact bytes, so this extra view cannot widen patterns. The standard
	// alphabet already has its own stripped view.
	if normalized := p.token(s, encodedTokenBase32Hex); normalized != "" {
		out = appendBase32AlphabetDecodes(out, normalized, minPrefix, base32HexAlphabet, nil)
	}
	return out
}

// decodeBase64PaddingVariants retains padded and unpadded decoding separately.
// A successful padded decode with no padding bytes is also a complete raw
// decode. Reuse that immutable string; ambiguous inputs still use both decoders.
// buffer must hold the raw decoded length of value; callers size it from the
// original input, which is at least as long as every normalized variant.
func decodeBase64PaddingVariants(value string, padded, raw *base64.Encoding, buffer []byte, minPrefix int) [2]string {
	return decodeBase64PaddingVariantsProbed(value, padded, raw, buffer, minPrefix, nil)
}

func base64DecodeEnd(value string, kind encodedTokenKind) (int, bool) {
	for i := range len(value) {
		c := value[i]
		if c == '\r' || c == '\n' {
			continue
		}
		if c == '=' {
			j := i + 1
			for j < len(value) && (value[j] == '=' || value[j] == '\r' || value[j] == '\n') {
				j++
			}
			if j < len(value) {
				// Interior '=' followed by a non-padding byte: both padded and
				// raw decoders stop with CorruptInputError at or before j.
				return min(len(value), j+4), true
			}
			return len(value), false
		}
		if !encodedTokenBytes[kind][c] {
			return i + 1, false
		}
	}
	return len(value), false
}

func decodeBase64PaddingVariantsProbed(value string, padded, raw *base64.Encoding, buffer []byte, minPrefix int, probe *knownPrefixProbe) [2]string {
	var out [2]string
	kind := encodedTokenBase64Std
	if raw == base64.RawURLEncoding {
		kind = encodedTokenBase64URL
	}
	first := 0
	for first < len(value) && (value[first] == '\r' || value[first] == '\n') {
		first++
	}
	if first == len(value) || !encodedTokenBytes[kind][value[first]] {
		return out
	}
	end, interiorPad := base64DecodeEnd(value, kind)
	value = value[:end]
	if minPrefix == 0 && interiorPad {
		probe.noteRecovery(value, kind, 6)
		return out
	}
	if minPrefix > 0 && (strings.IndexByte(value, '\r') >= 0 || strings.IndexByte(value, '\n') >= 0) {
		// Decode skips these bytes but reports error offsets that count
		// them. Prefix recovery needs one coordinate space, as for base32.
		value = strings.ReplaceAll(strings.ReplaceAll(value, "\r", ""), "\n", "")
	}
	var smallSrc [4096]byte
	var src []byte
	if len(value) <= len(smallSrc) {
		src = smallSrc[:len(value)]
		copy(src, value)
	} else {
		src = []byte(value)
	}
	// Copy each result before reusing scratch storage.
	n, err := padded.Decode(buffer, src)
	switch {
	case err == nil:
		if n >= max(minPrefix, 1) {
			out[0] = string(buffer[:n])
			if !strings.Contains(value, "=") {
				out[1] = out[0]
				return out
			}
		}
	case minPrefix > 0:
		out[0] = recoverKnownValuePrefixInto(value, buffer[:n], minPrefix, 4, 3, err, padded, nil, nil)
	default:
		probe.noteRecovery(value, kind, 6)
	}
	n, err = raw.Decode(buffer, src)
	switch {
	case err == nil:
		if n >= max(minPrefix, 1) {
			out[1] = string(buffer[:n])
		}
	case minPrefix > 0:
		out[1] = recoverKnownValuePrefixInto(value, buffer[:n], minPrefix, 4, 3, err, raw, nil, nil)
	default:
		probe.noteRecovery(value, kind, 6)
	}
	return out
}

func recoverKnownValuePrefix(value string, complete []byte, minimum, quantum, groupBytes int, decodeErr error, decode func(string) ([]byte, error)) string {
	return recoverKnownValuePrefixInto(value, complete, minimum, quantum, groupBytes, decodeErr, nil, nil, decode)
}

// recoverKnownValuePrefixInto returns the longest decoded prefix of at least
// minimum bytes, or "" when none qualifies. complete holds what the decoder
// wrote before it stopped; value contains no bytes the decoder skips.
// RFC 4648 sections 4 and 6 define groups of four base64 or eight base32
// symbols, each yielding three or five bytes. A decoder may discard the group
// it stopped in, so try ends at most one group on either side of the reported
// offset, including the group silently dropped at EOF.
//
// Each full group in complete was decoded from a full group of value with no
// padding, and decoding restarts at every group boundary. Decoding value[:end]
// therefore equals that clean prefix of complete followed by decoding the
// rest from the boundary. Each try reads at most three groups instead of
// re-decoding the whole carrier, so the work per graph edge stays constant.
func recoverKnownValuePrefixInto(value string, complete []byte, minimum, quantum, groupBytes int, decodeErr error, b64 *base64.Encoding, b32 *base32.Encoding, custom func(string) ([]byte, error)) string {
	best := 0
	if len(complete) >= minimum {
		best = len(complete)
	}
	var offset int
	switch decodeErr {
	case nil:
		// Raw base32 can return success after silently dropping an
		// incomplete final group. Its recovery boundary is EOF.
		offset = len(value)
	default:
		if corrupt64, ok := errors.AsType[base64.CorruptInputError](decodeErr); ok {
			offset = int(corrupt64)
		} else if corrupt32, ok := errors.AsType[base32.CorruptInputError](decodeErr); ok {
			offset = int(corrupt32)
		} else {
			return string(complete[:best])
		}
	}
	low := max(minimum, offset-quantum+1)
	groups := min(low/quantum, len(complete)/groupBytes)
	start, base := groups*quantum, groups*groupBytes
	var tailBuf [32]byte
	var srcBuf [32]byte
	var dstBuf [32]byte
	tailLen := 0
	recovered := false
	for end := min(len(value)-1, offset+quantum-1); end >= low; end-- {
		segLen := end - start
		if segLen <= 0 || segLen > len(srcBuf) {
			continue
		}
		// Upper bound on bytes produced by segLen symbols.
		if base+(segLen*groupBytes)/quantum <= best {
			break
		}
		var n int
		var err error
		switch {
		case b64 != nil:
			copy(srcBuf[:segLen], value[start:end])
			n, err = b64.Decode(dstBuf[:], srcBuf[:segLen])
		case b32 != nil:
			copy(srcBuf[:segLen], value[start:end])
			n, err = b32.Decode(dstBuf[:], srcBuf[:segLen])
		default:
			var suffix []byte
			suffix, err = custom(value[start:end])
			if err == nil {
				n = copy(dstBuf[:], suffix)
			}
		}
		if err == nil && base+n >= minimum && base+n > best {
			best = base + n
			copy(tailBuf[:n], dstBuf[:n])
			tailLen = n
			recovered = true
		}
	}
	if !recovered {
		return string(complete[:best])
	}
	var b strings.Builder
	b.Grow(best)
	b.Write(complete[:base])
	b.Write(tailBuf[:tailLen])
	return b.String()
}

func appendBase64View(out []decodedResult, text string) []decodedResult {
	if text != "" {
		out = append(out, decodedResult{text: text, encoding: encodingBase64})
	}
	return out
}

// decodeBase32Strings returns the distinct RFC 4648 base32 and base32hex
// decodings of s after ASCII uppercase folding.
func decodeBase32Strings(s string) []string {
	folded := normalize.ASCIIUpper(strings.TrimSpace(s))
	var out []string
	seen := make(map[string]struct{})
	for _, decoded := range appendBase32Decodes(nil, folded) {
		if _, ok := seen[decoded.text]; ok {
			continue
		}
		seen[decoded.text] = struct{}{}
		out = append(out, decoded.text)
	}
	return out
}

// appendBase32Decodes appends every RFC 4648 base32 and base32hex decoding of
// value. value is already ASCII-uppercased. Padding and no-padding are both
// retained, including equal results from the two padding modes.
func appendBase32Decodes(out []decodedResult, value string) []decodedResult {
	return appendBase32DecodesMode(out, value, 0)
}

type base32Alphabet struct {
	padded *base32.Encoding
	raw    *base32.Encoding
	hex    bool
}

var (
	base32Alphabets = []base32Alphabet{
		{base32.StdEncoding, rawBase32Standard, false},
		{base32.HexEncoding, rawBase32Hex, true},
	}
	base32HexAlphabet = base32Alphabets[1:]
)

func appendBase32DecodesMode(out []decodedResult, value string, minPrefix int) []decodedResult {
	return appendBase32AlphabetDecodes(out, value, minPrefix, base32Alphabets, nil)
}

func (a base32Alphabet) kind() encodedTokenKind {
	if a.hex {
		return encodedTokenBase32Hex
	}
	return encodedTokenBase32
}

func appendBase32AlphabetDecodes(out []decodedResult, value string, minPrefix int, alphabets []base32Alphabet, probe *knownPrefixProbe) []decodedResult {
	if minPrefix > 0 && (strings.IndexByte(value, '\r') >= 0 || strings.IndexByte(value, '\n') >= 0) {
		// DecodeString ignores these bytes before reporting an error offset.
		// Keep prefix recovery in that same input coordinate space.
		value = strings.ReplaceAll(strings.ReplaceAll(value, "\r", ""), "\n", "")
	}
	if len(value) <= 256 {
		var tinyDst [168]byte
		var tinySrc [256]byte
		return appendBase32AlphabetDecodesWithBuf(out, value, minPrefix, alphabets, probe, tinyDst[:], tinySrc[:])
	}
	return appendBase32AlphabetDecodesLarge(out, value, minPrefix, alphabets, probe)
}

//go:noinline
func appendBase32AlphabetDecodesLarge(out []decodedResult, value string, minPrefix int, alphabets []base32Alphabet, probe *knownPrefixProbe) []decodedResult {
	var smallDst [2600]byte
	var smallSrc [4096]byte
	return appendBase32AlphabetDecodesWithBuf(out, value, minPrefix, alphabets, probe, smallDst[:], smallSrc[:])
}

func appendBase32AlphabetDecodesWithBuf(out []decodedResult, value string, minPrefix int, alphabets []base32Alphabet, probe *knownPrefixProbe, smallDst, smallSrc []byte) []decodedResult {
	var dstBuf []byte
	var srcBuf []byte
	for _, alphabet := range alphabets {
		prefix := value
		if minPrefix > 0 {
			// RFC 4648 needs this many symbols to produce the minimum
			// matchable byte count. Reject impossible prefixes before allocation.
			prefix = value[:min(len(value), alphabet.raw.EncodedLen(minPrefix))]
		}
		if !base32PrefixPossible(prefix, alphabet.hex) {
			probe.noteRecovery(value, alphabet.kind(), 5)
			continue
		}
		// Both decoders stop at the first plain invalid byte, with the same
		// count and error offset, before reading anything after it.
		sub := value[:base32DecodeEnd(value, alphabet.hex, false)]
		hasPad := strings.IndexByte(sub, '=') >= 0
		hasFF := strings.IndexByte(sub, 0xff) >= 0
		needDst := alphabet.raw.DecodedLen(len(sub))
		if needDst <= len(smallDst) {
			dstBuf = smallDst[:needDst]
		} else if cap(dstBuf) < needDst {
			dstBuf = make([]byte, needDst)
		} else {
			dstBuf = dstBuf[:needDst]
		}
		if len(sub) <= len(smallSrc) {
			srcBuf = smallSrc[:len(sub)]
		} else if cap(srcBuf) < len(sub) {
			srcBuf = make([]byte, len(sub))
		} else {
			srcBuf = srcBuf[:len(sub)]
		}
		copy(srcBuf, sub)
		paddedText := ""
		paddedComplete := false
		if minPrefix > 0 || hasPad || len(sub)%8 == 0 || strings.IndexByte(sub, '\r') >= 0 || strings.IndexByte(sub, '\n') >= 0 {
			n, err := alphabet.padded.Decode(dstBuf, srcBuf)
			paddedComplete = err == nil
			switch {
			case err == nil:
				if n >= max(minPrefix, 1) {
					paddedText = string(dstBuf[:n])
				}
			case minPrefix > 0:
				paddedText = recoverKnownValuePrefixInto(sub, dstBuf[:n], minPrefix, 8, 5, err, nil, alphabet.padded, nil)
			default:
				probe.noteRecovery(sub, alphabet.kind(), 5)
			}
		} else {
			probe.noteRecovery(sub, alphabet.kind(), 5)
		}
		if paddedText != "" {
			out = append(out, decodedResult{text: paddedText, encoding: encodingBase32})
		}
		if paddedComplete && paddedText != "" && !hasPad && !hasFF {
			out = append(out, decodedResult{text: paddedText, encoding: encodingBase32})
			continue
		}
		if minPrefix == 0 && hasPad && !hasFF {
			probe.noteRecovery(sub, alphabet.kind(), 5)
			continue
		}
		rawText := ""
		n, err := alphabet.raw.Decode(dstBuf, srcBuf)
		if probe != nil && (err != nil || n < alphabet.raw.DecodedLen(len(sub))) {
			probe.noteRecovery(sub, alphabet.kind(), 5)
		}
		switch {
		case minPrefix > 0 && (err != nil || n < alphabet.raw.DecodedLen(len(sub))):
			rawText = recoverKnownValuePrefixInto(sub, dstBuf[:n], minPrefix, 8, 5, err, nil, alphabet.raw, nil)
		case err == nil && n >= max(minPrefix, 1):
			rawText = string(dstBuf[:n])
		}
		if rawText != "" {
			out = append(out, decodedResult{text: rawText, encoding: encodingBase32})
		}
	}
	return out
}

var (
	rawBase32Standard = base32.StdEncoding.WithPadding(base32.NoPadding)
	rawBase32Hex      = base32.HexEncoding.WithPadding(base32.NoPadding)
)

// base32PrefixPossible only rules out bytes the decoder must reject before
// padding. After either the ordinary padding byte or the library's raw-mode
// sentinel, the original decoder owns validation, including accepted suffixes.
func base32PrefixPossible(value string, hexAlphabet bool) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '=' || c == 0xff {
			return true
		}
		if c == '\r' || c == '\n' {
			continue
		}
		if base32AlphabetByte(c, hexAlphabet) {
			continue
		}
		return false
	}
	return true
}

// base32AlphabetByte reports whether c is a data symbol of RFC 4648 section 6
// (A-Z, 2-7) or section 7 (0-9, A-V). Both tables are uppercase.
func base32AlphabetByte(c byte, hexAlphabet bool) bool {
	if hexAlphabet {
		return c >= '0' && c <= '9' || c >= 'A' && c <= 'V'
	}
	return c >= 'A' && c <= 'Z' || c >= '2' && c <= '7'
}

// base32DecodeEnd returns how much of value a base32 decoder can consume. The
// decoder ignores CR and LF, accepts data symbols, and stops with an error at
// the first other byte, having written exactly the groups before it. That byte
// is included so the error and its offset are unchanged. A padding byte ('='
// or Go's raw-mode 0xff sentinel) before it makes the decoder look at the
// bytes that follow and count how many remain, so the whole value is used.
// With fold, bytes are read as normalize.ASCIIUpper writes them: every byte
// of 0x80 or more becomes bytes of 0x80 or more and never 0xff or '=', so it
// is a plain invalid byte at the same offset.
func base32DecodeEnd(value string, hexAlphabet, fold bool) int {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if fold {
			if c >= utf8.RuneSelf {
				return i + 1
			}
			c = asciiUpperByte(c)
		}
		if c == '\r' || c == '\n' || base32AlphabetByte(c, hexAlphabet) {
			continue
		}
		if c == '=' || c == 0xff {
			return len(value)
		}
		return i + 1
	}
	return len(value)
}

// foldedBase32DecodeInput is normalize.ASCIIUpper(s) cut where base32DecodeEnd
// says the decoder stops, so only those bytes are copied. The data prefix is
// ASCII, with identical folding and offsets. A final non-ASCII byte may be
// repaired when cut from its rune; both spellings fail at that same byte.
func foldedBase32DecodeInput(s string, hexAlphabet bool) string {
	return normalize.ASCIIUpper(s[:base32DecodeEnd(s, hexAlphabet, true)])
}

// hexDecodeEnd returns how much of s hex.Decode can consume: it writes the
// pairs before the first non-hex byte and reports that byte, or reports an odd
// length only when no byte is invalid. The invalid byte is included.
func hexDecodeEnd(s string) int {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return i + 1
		}
	}
	return len(s)
}

// decodeEncodingsRecursiveWithDecodes decodes reconstructed URL targets through
// the scan memo. Joining components, or decoding another encoding, can expose
// percent escapes absent from every original component.
func decodeEncodingsRecursiveWithDecodes(s string, decodes *decodingMemo) []decodedResult {
	return decodes.decode(s, true)
}

func decodeEncodingsFixpoint(s string, includeURL bool) []decodedResult {
	out, _ := decodeEncodingsFixpointMode(s, includeURL, 0)
	return out
}

// decodeEncodingsFixpointMode walks the decode graph breadth first. complete
// is false when a depth or work bound leaves a new view uninspected.
// Callers refuse incomplete outbound content.
//
// The walk runs in two parts so the HTML entity layer only adds views. The
// first part is the hex, base64, base32, JSON-escape and URL graph, with its
// own byte and candidate budget. The second part starts from the entity
// decoding of the input and of every view the first part produced, and walks
// the graph with the entity layer included under a separate budget. An entity
// view that copies most of a large input therefore cannot spend the budget
// the other views had.
//
// The first decode layer is covered by the input's transport size limit.
// Recursive expansions that reveal new views share the byte budget; terminal
// probes and duplicate views don't spend it. The candidate cap bounds all
// distinct retained views, including the HTML roots.
func decodeEncodingsFixpointMode(s string, includeURL bool, minPrefix int) (out []decodedResult, complete bool) {
	return decodeEncodingsBudgetMode(s, includeURL, minPrefix, false)
}

// Inbound scans retain their existing work accounting and partial-view policy.
func decodeEncodingsBudgetMode(s string, includeURL bool, minPrefix int, inbound bool) ([]decodedResult, bool) {
	return decodeEncodingsForScan(s, includeURL, minPrefix, decodeBudgetMode{inbound: inbound, reportWorkLimits: inbound}, nil)
}

// decodeBudgetMode keeps view accounting separate from warning policy. An
// outbound card-only pass uses inbound accounting without gaining new refusals.
type decodeBudgetMode struct {
	compressionSource     *compressionSourceRef
	compressionSourceUsed *bool
	compressionTouched    *bool
	ctx                   context.Context
	issue                 *compressionIssue
	compression           *compressionWalk
	knownCredit           int
	knownResumed          *bool
	knownProbe            *knownPrefixProbe
	arenaWin              *arenaWindowBinding
	arenaShared           *sharedDecodes
	inbound               bool
	reportWorkLimits      bool
	skipCompression       bool
}

func decodeEncodingsForScan(s string, includeURL bool, minPrefix int, mode decodeBudgetMode, sources *keywordDecodeSources) ([]decodedResult, bool) {
	if requestDecodeStopped(mode.ctx) {
		return nil, false
	}
	if s == "" {
		return nil, true
	}
	if mode.inbound && len(s) > decodeLimitsFor(mode.ctx).bytes {
		// Keep the size shortcut and the outbound card-only pass policy.
		return nil, !mode.reportWorkLimits
	}
	if mode.ctx == nil {
		mode.ctx = context.Background()
	}
	if !mode.skipCompression {
		compression := compressionWalk{ctx: mode.ctx, source: mode.compressionSource}
		mode.compression = &compression
		if mode.issue != nil {
			defer func() { *mode.issue = compression.issue }()
		}
		if mode.compressionSourceUsed != nil {
			defer func() { *mode.compressionSourceUsed = compression.sourceSensitive }()
		}
		if mode.compressionTouched != nil {
			defer func() { *mode.compressionTouched = compression.touched }()
		}
	}
	if !mode.inbound && minPrefix > 0 && mode.knownCredit > 0 && sources == nil {
		return decodeKnownEncodingsForScan(s, includeURL, minPrefix, mode)
	}
	var seen decodeSeen
	seen.add(s)
	var queue [8]string
	// Views collect on the stack and are copied once at their final size.
	var views [32]decodedResult
	collected, complete := runDecodeWalk(mode, append(queue[:0], s), nil, &seen, includeURL, minPrefix, false, views[:0], sources)
	collected, phasesComplete := finishDecodePhases(s, collected, &seen, decodePhaseOptions{includeURL: includeURL, minPrefix: minPrefix, mode: mode, sources: sources})
	if len(collected) == 0 {
		return nil, complete && phasesComplete
	}
	// This is the ownership copy from scratch storage, made only on a
	// fresh walk. The memo publishes the result as an immutable slice.
	return slices.Clone(collected), complete && phasesComplete
}

// finishDecodePhases is shared by ordinary and resumable outbound walks. Keeping
// saved continuation state outside this function lets ordinary scratch stay local.
type decodePhaseOptions struct {
	mode       decodeBudgetMode
	includeURL bool
	minPrefix  int
	sources    *keywordDecodeSources
}

func finishDecodePhases(s string, collected []decodedResult, seen *decodeSeen, opts decodePhaseOptions) ([]decodedResult, bool) {
	phasesComplete := true

	// Entity roots: the input and every first-part view whose entity decoding
	// differs. The first part already expanded those texts' other layers.
	var roots []decodedResult
	for i := -1; i < len(collected); i++ {
		if requestDecodeStopped(opts.mode.ctx) {
			return collected, false
		}
		text := s
		if i >= 0 {
			text = collected[i].text
		}
		if strings.IndexByte(text, '&') < 0 {
			continue
		}
		decoded, converged := decodeHTMLEntitiesChecked(text)
		phasesComplete = phasesComplete && converged
		if decoded != text && decoded != "" {
			root := decodedResult{text: decoded, encoding: encodingHTML}
			if opts.sources != nil {
				root.source = opts.sources.add(text, decoded, encodingHTML)
			}
			roots = append(roots, root)
		}
	}
	if len(roots) > 0 {
		if opts.mode.knownProbe != nil {
			// Entity decoding has separate roots and can expand short views.
			opts.mode.knownProbe.unsupported = true
		}
		htmlViews, htmlComplete := runDecodeWalk(opts.mode, nil, roots, seen, opts.includeURL, opts.minPrefix, true, nil, opts.sources)
		collected = append(collected, htmlViews...)
		phasesComplete = phasesComplete && htmlComplete
	}
	// Existing decode results retain their admission order and budget. Tag
	// segments expand afterward under the same ceilings, so extra views cannot
	// displace a finding from the original graph.
	tagViews, tagComplete := decodeTagSegmentViews(s, collected, seen, opts)
	collected = append(collected, tagViews...)
	phasesComplete = phasesComplete && tagComplete
	return collected, phasesComplete
}

// runDecodeWalk calls the walk for the scan direction directly, so a caller's
// stack-held set and queue need not move to the heap.
func runDecodeWalk(mode decodeBudgetMode, queue []string, start []decodedResult, seen *decodeSeen, includeURL bool, minPrefix int, withHTML bool, out []decodedResult, sources *keywordDecodeSources) ([]decodedResult, bool) {
	var rootArena *arenaWindowBinding
	var arenaShared *sharedDecodes
	if !withHTML {
		rootArena = mode.arenaWin
		arenaShared = mode.arenaShared
	}
	if mode.inbound {
		return decodeEncodingsInboundWalkTracked(out, queue, start, seen, inboundDecodeWalkOptions{ctx: mode.ctx, includeURL: includeURL, minPrefix: minPrefix, withHTML: withHTML, sources: sources, reportWorkLimits: mode.reportWorkLimits, compression: mode.compression, probe: mode.knownProbe, arenaWin: rootArena, arenaShared: arenaShared})
	}
	return decodeOutboundWalk(out, queue, start, seen, outboundDecodeOptions{ctx: mode.ctx, includeURL: includeURL, minPrefix: minPrefix, withHTML: withHTML, sources: sources, compression: mode.compression, probe: mode.knownProbe, arenaWin: rootArena, arenaShared: arenaShared})
}

// decodeEncodingsOnceInto appends one decode step's views of s to out. A walk
// copies each view it admits, so it reuses one scratch slice for every step.
type decodeStepOptions struct {
	ctx         context.Context
	includeURL  bool
	minPrefix   int
	withHTML    bool
	compression *compressionWalk
	probe       *knownPrefixProbe
	arenaWin    *arenaWindowBinding
	spent       int
	usedSlots   int
}

func decodeEncodingsOnceInto(out []decodedResult, s string, opts decodeStepOptions) ([]decodedResult, bool) {
	if requestDecodeStopped(opts.ctx) {
		return out, false
	}
	minPrefix, withHTML, includeURL := opts.minPrefix, opts.withHTML, opts.includeURL
	useArena := opts.arenaWin != nil && opts.arenaWin.live() && !opts.arenaWin.arena.failed && opts.arenaWin.text == s
	out = decodeEncodingsByClassProbedWithArena(out, s, minPrefix, decoderClasses(s), opts.probe, opts.arenaWin)
	complete := true
	if withHTML && (!useArena || opts.arenaWin.arena.HasAmp(opts.arenaWin.rawL, opts.arenaWin.rawR)) && strings.IndexByte(s, '&') >= 0 {
		decoded, converged := decodeHTMLEntitiesChecked(s)
		complete = converged
		if decoded != s && decoded != "" {
			out = append(out, decodedResult{text: decoded, encoding: encodingHTML})
		}
	}
	if !includeURL {
		return expandCompressionProbed(out, s, opts), complete
	}
	if !useArena || opts.arenaWin.arena.HasPctPlus(opts.arenaWin.rawL, opts.arenaWin.rawR) {
		if decoded := IterativeDecode(s); decoded != s && decoded != "" {
			if normalize.QueryUnescapePartial(decoded) != decoded {
				return expandCompressionProbed(out, s, opts), false
			}
			out = append(out, decodedResult{text: decoded, encoding: encodingURL})
		}
	}
	return expandCompressionProbed(out, s, opts), complete
}

// expandCompressionProbed appends compressed-content views. The known-prefix
// delta does not model those views, so any added view refuses delta reuse and
// the decode keeps the canonical walk.
func expandCompressionProbed(out []decodedResult, s string, opts decodeStepOptions) []decodedResult {
	before := len(out)
	out = opts.compression.expandDLP(out, s, opts.spent, opts.usedSlots)
	if opts.probe != nil && len(out) != before {
		opts.probe.unsupported = true
	}
	return out
}

// checkDLP runs DLP regex patterns against the full URL string including hostname.
// Scanning the full URL catches secrets encoded in subdomains (e.g., sk-proj-xxx.evil.com)
// and secrets split across query parameters. Iterative URL decoding
// prevents multi-layer encoding bypass.
// urlPathDecodeSegments returns the path segments tried by the encoded-value
// decoders. A request target has no fragment component (RFC 9112 section
// 3.2), so a raw '#' (RFC 3986 section 3.5) stays in the parsed path and is
// forwarded. The pieces around it are added beside the whole segment: no
// decoder alphabet contains '#', and keeping the whole segment preserves
// every view the slash split already produced.
func urlPathDecodeSegments(path, escapedPath string) []string {
	segments := strings.Split(path, "/")
	// Keep mixed prose's encoding segments without duplicating the ordinary
	// slash-only path views. The delimiter contract is shared with text DLP.
	if strings.ContainsFunc(path, func(r rune) bool { return r != '/' && isTextDLPEncodingDelimiter(r) }) {
		segments = append(segments, textDLPSegments(path)...)
	}
	// RFC 3986 section 2.2: an escaped slash can be segment data. Retain
	// escaped segments before decoding, so an encoding's '/' is not treated
	// only as a path separator after URL parsing.
	if escapedPath != path {
		segments = append(segments, strings.Split(escapedPath, "/")...)
	}
	form, percent := urlComponentDecodes(path)
	for _, decoded := range []string{form, percent} {
		if decoded != "" {
			segments = append(segments, strings.Split(decoded, "/")...)
		}
	}
	for _, segment := range segments {
		if strings.Contains(segment, "#") {
			segments = append(segments, strings.FieldsFunc(segment, func(r rune) bool { return r == '#' })...)
		}
	}
	return segments
}

// urlFragmentDLPTargets keeps client-side URL content in the same DLP path
// as other components before a destination can enter an audit record.
// Labels describe the returned bytes. Pattern callers add their normalization
// stage; seed detection indexes these raw or decoded views directly.
func urlFragmentDLPTargets(parsed *url.URL, decodes *decodingMemo) []dlpTarget {
	if parsed.Fragment == "" {
		return nil
	}
	texts := []dlpTarget{{parsed.Fragment, "url_fragment", ""}}
	form, percent := urlComponentDecodes(parsed.Fragment)
	if form != "" {
		texts = append(texts, dlpTarget{form, spanViewLabel("url_decoded", "url_fragment"), ""})
	}
	if percent != "" {
		texts = append(texts, dlpTarget{percent, spanViewLabel("percent_decoded", "url_fragment"), ""})
	}
	if decodes.keywordsActive() {
		var segments []string
		for _, source := range texts {
			segments = append(segments, source.text)
			segments = append(segments, textDLPSegments(source.text)...)
		}
		decodes.registerKeywordURLSegments(parsed.EscapedFragment(), segments)
	}
	var targets []dlpTarget
	for _, source := range texts {
		targets = append(targets, source)
		// Preserve the whole fragment alongside its independently encoded pieces.
		segments := []string{source.text}
		for _, segment := range textDLPSegments(source.text) {
			if segment != source.text {
				segments = append(segments, segment)
			}
		}
		for _, segment := range segments {
			for _, decoded := range decodes.decode(segment, true) {
				targets = append(targets, dlpTarget{decoded.text, spanViewLabel(decoded.encoding+"_decoded", source.viewLabel), ""})
			}
		}
	}
	return targets
}

func (s *Scanner) checkDLP(parsed *url.URL) (result Result, warnMatches []WarnMatch) {
	var decodes decodingMemo
	return s.checkDLPWithDecodes(parsed, &decodes)
}

func (s *Scanner) checkDLPWithDecodes(parsed *url.URL, decodes *decodingMemo) (Result, []WarnMatch) {
	return s.checkDLPWithDecodesAt(parsed, decodes, s.currentTime())
}

func (s *Scanner) checkDLPWithDecodesAt(parsed *url.URL, decodes *decodingMemo, now time.Time) (result Result, warnMatches []WarnMatch) {
	if decodes == nil && s.hasDLPKeywords() {
		decodes = &decodingMemo{}
	}
	if decodes != nil {
		priorKeywordUnit, priorKeywordInput, priorKeywordURL := decodes.keywordUnit, decodes.keywordInput, decodes.keywordURL
		defer func() {
			decodes.keywordUnit, decodes.keywordInput, decodes.keywordURL = priorKeywordUnit, priorKeywordInput, priorKeywordURL
		}()
	}
	if s.hasDLPKeywords() {
		decodes.keywordMode = true
		decodes.keywordUnit = config.DLPKeywordContext(parsed.String())
		decodes.keywordInput = ""
	}
	queryLessMemo := queryLessDLPMemo{now: now, nowSet: true, inbound: decodes != nil && decodes.inbound}
	// Canary check is deferred to after DLP pattern evaluation (below).
	// DLP patterns provide more specific attribution ("aws_access_key" vs
	// "Canary Token"). Canary is the safety net for synthetic tokens that
	// DLP patterns don't cover. Both are evaluated - DLP wins if it matches.

	var credentialAudienceAllows []CredentialAudienceAllow
	var dlpExemptions []DLPExemption
	defer func() {
		// A known-value helper can return a later deny before ordinary URL
		// finalization. Preserve warnings from the prefix views it inspected.
		prefix, warnings := s.knownPrefixPatternResult(parsed, decodes)
		credentialAudienceAllows = append(credentialAudienceAllows, prefix.CredentialAudienceAllows...)
		dlpExemptions = append(dlpExemptions, prefix.Exemptions...)
		if len(warnings) > 0 {
			warnMatches = deduplicateWarnMatches(append(warnMatches, warnings...))
		}
		result.CredentialAudienceAllows = deduplicateCredentialAudienceAllows(credentialAudienceAllows)
		result.Exemptions = deduplicateDLPExemptions(dlpExemptions)
	}()

	targets := urlDLPTargets(parsed, decodes)

	if decodes.keywordsActive() {
		// Keep exact windowing where source mapping succeeds. Only an
		// unavailable mapping consults this URL-wide set of existing views.
		contexts := targets
		if decodes.keywordRawURL != "" {
			contexts = append(contexts, dlpTarget{text: decodes.keywordRawURL})
		}
		decodes.keywordURL = &urlKeywordContext{targets: contexts}
	}

	// A configured content finding must not hide an exhausted outbound walk
	// from callers that release ordinary findings under warn or audit policy.
	if decodes != nil && !decodes.inbound && decodes.inspectionIncomplete() {
		return urlInspectionLimitResult(decodes.compressionIssue), warnMatches
	}
	for _, target := range targets {
		if target.text == "" {
			continue
		}
		// Full normalization before DLP pattern matching: strip control chars,
		// NFKC, cross-script confusable mapping, and combining mark removal.
		// Must match response scanning depth - otherwise attackers use homoglyphs
		// in key prefixes (e.g., sk-օnt-... with Armenian օ U+0585 for 'a').
		cleaned := decodes.normalize(target.text)
		proseSource := target.proseSource
		if proseSource == "" {
			proseSource = target.text
		}
		for _, idx := range s.dlpPreFilter.patternsToCheck(cleaned) {
			p := s.dlpPatterns[idx]
			var skipSpan func(start, end int) bool
			if decodes != nil && decodes.issuedNumericCardJoin != nil {
				switch target.viewLabel {
				case dlpViewLabel("query_concat"):
					skipSpan = numericCardJoinSkipSpan(p, decodes.issuedNumericRawParts, cleaned, parsed.Hostname(), decodes)
				case dlpViewLabel("path_query_concat"):
					skipSpan = numericCardJoinPathQuerySkipSpan(p, decodes.issuedNumericRawParts, parsed.RawQuery, target.text, cleaned, parsed.Hostname(), decodes)
				}
			}
			var example textByteSpan
			pattern := p.withPublicExamples(cleaned, &example)
			if p.genericCard {
				copyPattern := *pattern
				copyPattern.cardURL = true
				pattern = &copyPattern
			}
			start, end, ok := pattern.withAWSKeyTarget(target.text, target.proseSource).matchSpanWithDecodesFiltered(cleaned, proseSource, decodes, skipSpan)
			if example.end > 0 {
				warnMatches = append(warnMatches, WarnMatch{PatternName: p.name, Severity: p.severity, span: newMatchSpan(example.start, example.end, target.viewLabel, p.name, p.bundle, p.bundleVersion)})
			}
			if ok {
				if allow, allowed := s.credentialAudienceAllowsAt(p, parsed.String(), s.urlDLPAudienceSurface(p, parsed, &queryLessMemo), now); allowed {
					credentialAudienceAllows = append(credentialAudienceAllows, allow)
					continue
				}
				mismatch, audienceMismatch := s.credentialAudienceMismatch(p, parsed.String(), "url")
				// Skip pattern if the destination domain is explicitly exempted.
				// A pattern carrying a core floor name never honors an exemption,
				// matching the body and response filters, so a custom pattern
				// cannot exempt a core credential class by reusing its name.
				if p.exemptsHost(parsed.Hostname()) {
					dlpExemptions = append(dlpExemptions, DLPExemption{PatternName: p.name, Kind: "exempt_domains", BuiltIn: p.compiled})
					continue
				}
				span := newMatchSpan(start, end, target.viewLabel, p.name, p.bundle, p.bundleVersion)
				if p.warn {
					warnMatches = append(warnMatches, WarnMatch{
						PatternName: p.name,
						Severity:    p.severity,
						span:        span,
					})
					continue
				}
				blocked := Result{
					Allowed: false,
					Reason:  fmt.Sprintf("DLP match: %s (%s)", p.name, p.severity),
					Scanner: ScannerDLP,
					Score:   1.0,
					spans:   []MatchSpan{span},
				}
				if audienceMismatch {
					blocked.CredentialAudienceMismatches = []CredentialAudienceMismatch{mismatch}
				}
				return blocked, warnMatches
			}
		}
	}

	// Subsequence scan: try ordered combinations of query values (size 2-4)
	// to catch secrets split across params with junk values interleaved.
	// E.g., "?a=sk-&x=junk&b=ant-&y=junk&c=api03-&z=junk&d=AAAA..." -
	// combination (0,2,4,6) reconstructs "sk-ant-api03-AAAA...".
	if decodes == nil || !decodes.issuedQueryJoin {
		subResult, subWarns := s.querySubsequenceDLP(parsed.RawQuery, parsed.Hostname(), parsed.String(), &queryLessMemo, decodes)
		warnMatches = append(warnMatches, subWarns...)
		credentialAudienceAllows = append(credentialAudienceAllows, subResult.CredentialAudienceAllows...)
		dlpExemptions = append(dlpExemptions, subResult.Exemptions...)
		if !subResult.Allowed {
			return subResult, warnMatches
		}
	}

	// Seed phrase detection on seed-safe candidates only.
	// NOT on dot-collapsed or noise-stripped text (creates synthetic word runs).
	// Covers: query values, path, hostname labels (pre-DNS exfil), path segments.
	if s.seedEnabled {
		seedTargets := []dlpTarget{
			{parsed.Path, "url_path", ""},
		}
		seedTargets = append(seedTargets, urlFragmentDLPTargets(parsed, decodes)...)
		for _, target := range urlUserinfoDLPTargets(parsed, decodes) {
			if target.proseSource == "" {
				seedTargets = append(seedTargets, target)
			}
		}
		// Individual query values: raw decoded + encoding variants (base64/hex/base32).
		for _, pair := range rawQuerySecurityPairs(parsed.RawQuery) {
			decoded := IterativeDecode(pair.value)
			seedTargets = append(seedTargets, dlpTarget{decoded, spanViewLabel("url_decoded", "url_query_value"), ""})
			for _, view := range queryValueDecodedTargetsWithDecodes(decoded, decodes) {
				seedTargets = append(seedTargets, dlpTarget{view.text, spanViewLabel(strings.TrimPrefix(view.viewLabel, ViewDLPNormalized+":")+"_decoded", "url_query_value"), ""})
			}
		}
		// The whole decoded query follows the per-value targets. "=" and "&"
		// are seed separators, so a phrase inside one value also matches here;
		// trying values first reports the narrower value-level span.
		seedTargets = append(seedTargets, dlpTarget{IterativeDecode(parsed.RawQuery), spanViewLabel("url_decoded", "url_query"), ""})
		// Ordered query-value concatenation with spaces: catches seed phrases
		// split across params (e.g., ?w1=abandon&w2=abandon&...&w12=about).
		// orderedQueryConcat joins without separators (for regex DLP), so we
		// build a space-separated version for seed word tokenization.
		if parsed.RawQuery != "" && strings.ContainsAny(parsed.RawQuery, "&;") {
			var seedConcat strings.Builder
			for i, pair := range rawQuerySecurityPairs(parsed.RawQuery) {
				value := pair.value
				if value != "" {
					if i > 0 {
						seedConcat.WriteByte(' ')
					}
					seedConcat.WriteString(IterativeDecode(value))
				}
			}
			seedTargets = append(seedTargets, dlpTarget{seedConcat.String(), "query_concat:url_decoded", ""})
		}
		// Decoded path segments: base64/hex/base32 encoded seed phrases in path.
		for _, seg := range urlPathDecodeSegments(parsed.Path, parsed.EscapedPath()) {
			if len(seg) < 20 {
				continue
			}
			for _, d := range decodes.decode(IterativeDecode(seg), true) {
				seedTargets = append(seedTargets, dlpTarget{d.text, spanViewLabel(d.encoding+"_decoded", "url_path_segment"), ""})
			}
		}
		// Hostname labels: catch seed words as subdomain labels
		// (e.g., "abandon.abandon.abandon...evil.com" exfils via DNS).
		// Join labels with spaces so the tokenizer sees them as words.
		hostname := parsed.Hostname()
		if strings.Contains(hostname, ".") {
			seedTargets = append(seedTargets, dlpTarget{strings.ReplaceAll(hostname, ".", " "), "hostname_labels_joined", ""})
		}
		// Decoded hostname prefix: an encoded phrase split across short DNS
		// labels. Decoding restores its own separators, so the collapsed
		// prefix does not create the synthetic word runs noted above.
		seedTargets = appendHostnamePrefixDecodes(seedTargets, hostname, decodes)
		// Path segments: catch seed words as path components
		// (e.g., "/abandon/abandon/abandon/.../about").
		if strings.Contains(parsed.Path, "/") {
			seedTargets = append(seedTargets, dlpTarget{strings.ReplaceAll(parsed.Path, "/", " "), spanViewLabel("slash_joined", "url_path"), ""})
		}
		for _, target := range seedTargets {
			if target.text == "" {
				continue
			}
			if matches := seedprotect.DetectSpans(target.text, s.seedMinWords, s.seedVerifyChecksum); len(matches) > 0 {
				match := matches[0]
				patternName := "BIP-39 Seed Phrase"
				return Result{
					Allowed: false,
					Reason:  "DLP match: " + patternName + " (critical)",
					Scanner: ScannerDLP,
					Score:   1.0,
					spans: []MatchSpan{
						newMatchSpan(match.Start, match.End, target.viewLabel, patternName, "", ""),
					},
				}, warnMatches
			}
		}
	}

	// Share outbound incompleteness with the URL floor. Inbound URL secret
	// checks historically had independent memos and unreported partial views.
	secretDecodes := decodes
	if decodes != nil && decodes.inbound {
		secretDecodes = &decodingMemo{urlAccounting: true, inbound: true}
	}
	// Check for environment variable leaks
	if result := s.checkSecretsInURLWithDecodes(s.envSecrets, parsed, "environment variable leak detected", secretDecodes); !result.Allowed {
		return result, warnMatches
	}

	// Check for known file secret leaks
	if result := s.checkSecretsInURLWithDecodes(s.fileSecrets, parsed, "known secret leak detected", secretDecodes); !result.Allowed {
		return result, warnMatches
	}
	// Both helpers return early for an empty secret list. Configured canaries
	// must still run in a hermetic process with no ambient/file secrets. Keep
	// the existing helper calls above so their attribution priority is unchanged.
	if len(s.envSecrets) == 0 && len(s.fileSecrets) == 0 {
		if result := s.checkCanaryInURLWithDecodes(parsed, secretDecodes); !result.Allowed {
			return result, warnMatches
		}
	}

	// The core floor refuses an incompletely decoded URL before this stage
	// runs. Views first decoded here (configured-pattern targets, query
	// subsequences) can still reach a bound, and are refused the same way.
	if decodes.inspectionIncomplete() {
		return urlInspectionLimitResult(decodes.compressionIssue), warnMatches
	}

	return Result{Allowed: true}, deduplicateWarnMatches(warnMatches)
}

// querySubsequenceDLP checks ordered subsequences (combinations) of query
// parameter values for DLP pattern matches. Catches secrets split across
// multiple parameters with arbitrary junk values interleaved between fragments.
// Tries subsequences of size 2-4 for URLs with 3-20 query params.
// Cost: O(n^4) worst case, bounded at ~6k combinations for n=20.
//
// The size-4 / value-20 caps are a KNOWN, deliberately bounded (evadable)
// defense, not the primary one: they are also part of the cross-language
// receipt-replay protocol (see the QuerySubsequence index bounds validated
// in sdk/verifiers/{rust,ts}/src/provenance*.{rs,ts}), so widening them here
// alone would break replay parity, on top of the raw combinatorial cost
// (~3.5x combinations at size 5 vs size 4 for n=20; see
// TestScan_DLP_QuerySubsequence_ManyPunctuatedParams_CleanNoFalsePositive
// for the false-positive budget this has to stay under). The PRIMARY,
// UNBOUNDED-in-query-value-count defense against decoy-interleaved secret
// fragmentation is stripURLNoise / stripToAlphanumeric applied to the full
// ordered query concatenation below (orderedQueryConcat) -- a single O(n)
// pass that reconstructs the secret regardless of how many decoy values
// separate the real fragments, as long as the decoy bytes fall outside the
// pattern's own character class. This bounded subsequence search only
// matters for the narrower residual where a decoy is built from exactly the
// same punctuation ('-','_','=') the target pattern's own class uses (see
// TestScan_DLP_QuerySubsequence_PunctuatedTargetForeignCharDecoy_KnownLimitation
// for the specific case this still cannot close).
//
//pipelock:provenance-transform query_subsequence
func (s *Scanner) querySubsequenceDLP(rawQuery, hostname, target string, memo *queryLessDLPMemo, decodes *decodingMemo) (result Result, warnMatches []WarnMatch) {
	if rawQuery == "" || !strings.Contains(rawQuery, "&") {
		return Result{Allowed: true}, nil
	}

	values := querySubsequenceValues(rawQuery)
	n := len(values)
	if n < 3 {
		return Result{Allowed: true}, nil
	}
	passes, ok := querySubsequencePasses(n)
	if !ok {
		// The core floor refuses this query first; keep the configured stage
		// fail closed on its own as well.
		return querySubsequenceLimitResult(), nil
	}
	if s.queryProof(rawQuery, values, decodes, false) {
		return Result{Allowed: true}, nil
	}
	var credentialAudienceAllows []CredentialAudienceAllow
	var dlpExemptions []DLPExemption
	defer func() {
		result.CredentialAudienceAllows = deduplicateCredentialAudienceAllows(credentialAudienceAllows)
		result.Exemptions = deduplicateDLPExemptions(dlpExemptions)
	}()
	for _, pass := range passes {
		for size := 2; size <= pass.maxSize && size <= pass.values; size++ {
			result, warns := s.checkDLPCombinations(values[:pass.values], pass.values, size, hostname, target, memo, decodes)
			warnMatches = append(warnMatches, warns...)
			credentialAudienceAllows = append(credentialAudienceAllows, result.CredentialAudienceAllows...)
			dlpExemptions = append(dlpExemptions, result.Exemptions...)
			if !result.Allowed {
				return result, warnMatches
			}
		}
	}

	return Result{Allowed: true}, warnMatches
}

// SubsequenceMaxParts and SubsequenceMaxSize bound the ordered subsequence
// search on the request path. The first SubsequenceMaxParts non-empty values
// are always searched in ordered combinations of 2..SubsequenceMaxSize. A
// wider query is also searched over every value at the largest size in
// {3, 2} whose combination count stays within that 20-value search, and
// refused when even every pair does not fit. Later values are no longer
// dropped: a cap that ignored them let a credential split around filler
// values pass. The receipt content boundary applies the same widest-complete
// rule to wide receipts (internal/receiptcontent, scanFragments), which
// docs/guides/receipt-verification.md describes.
const (
	SubsequenceMaxParts = 20
	SubsequenceMaxSize  = 4
)

// querySubsequenceMaxCombinations is the combination count of the full
// 20-value search, the work budget a wider query is held to.
var querySubsequenceMaxCombinations = subsequenceCombinations(SubsequenceMaxParts, SubsequenceMaxSize)

// querySubsequencePass searches ordered combinations of sizes 2..maxSize
// drawn from the first values query values.
type querySubsequencePass struct {
	values  int
	maxSize int
}

// querySubsequencePasses plans the split-credential search for n values. The
// first pass is the 20-value search, run over the first SubsequenceMaxParts
// values whatever the width, so adding values never removes a combination
// that search covers. A wider query adds a second pass over every value at
// the largest complete size within the same combination budget. It returns
// false when even every pair does not fit.
func querySubsequencePasses(n int) ([]querySubsequencePass, bool) {
	if n <= SubsequenceMaxParts {
		return []querySubsequencePass{{values: n, maxSize: SubsequenceMaxSize}}, true
	}
	size, ok := querySubsequenceSearchSize(n)
	if !ok {
		return nil, false
	}
	return []querySubsequencePass{
		{values: SubsequenceMaxParts, maxSize: SubsequenceMaxSize},
		{values: n, maxSize: size},
	}, true
}

// querySubsequenceSearchSize returns the largest combination size searched
// completely over all n values, or false when even every pair exceeds the
// budget.
func querySubsequenceSearchSize(n int) (int, bool) {
	if n <= SubsequenceMaxParts {
		return SubsequenceMaxSize, true
	}
	for size := 3; size >= 2; size-- {
		if subsequenceCombinations(n, size) <= querySubsequenceMaxCombinations {
			return size, true
		}
	}
	return 0, false
}

// subsequenceCombinations counts ordered combinations of sizes 2..maxSize
// drawn from n values, saturating instead of overflowing.
func subsequenceCombinations(n, maxSize int) int {
	total := 0
	for k := 2; k <= maxSize && k <= n; k++ {
		ways := 1
		for i := 0; i < k; i++ {
			ways = ways * (n - i) / (i + 1)
			if ways > 1<<40 {
				return 1 << 40
			}
		}
		total += ways
	}
	return total
}

// querySubsequenceLimitReason names a query whose value count exceeds the
// complete pair search. It is a core-floor refusal, like the other
// inspection limits.
const querySubsequenceLimitReason = "core DLP inspection limit: too many query values to search for a split credential"

func querySubsequenceLimitResult() Result {
	return Result{
		Allowed: false,
		Reason:  querySubsequenceLimitReason,
		Scanner: ScannerCoreDLP,
		Score:   1.0,
	}
}

// NextSubsequence advances indices to the next ordered combination of n
// parts, in the same lexicographic order the query-subsequence detector uses.
// It returns false when the combinations of len(indices) are exhausted.
func NextSubsequence(indices []int, n int) bool {
	return nextCombination(indices, n)
}

// querySubsequenceValues extracts the production query-value view shared by
// core DLP, configured DLP, and the provenance parity test. Empty values are
// skipped; every non-empty value is kept.
func querySubsequenceValues(rawQuery string) []string {
	var values []string
	for _, pair := range strings.Split(rawQuery, "&") {
		_, value, _ := strings.Cut(pair, "=")
		if value == "" {
			continue
		}
		values = append(values, IterativeDecode(value))
	}
	return values
}

// joinQuerySubsequence builds the matching view or the source spelling with
// field boundaries preserved for joined-prose and keyword context checks.
func joinQuerySubsequence(values []string, indices []int, separate bool) string {
	var length int
	for _, idx := range indices {
		length += len(values[idx])
	}
	if separate && len(indices) > 1 {
		length += len(indices) - 1
	}
	var joined strings.Builder
	joined.Grow(length)
	for i, idx := range indices {
		if separate && i > 0 {
			joined.WriteByte(0)
		}
		joined.WriteString(values[idx])
	}
	return joined.String()
}

// checkDLPCombinations generates all ordered combinations of the given size
// from the values slice and checks each concatenation against DLP patterns.
func (s *Scanner) checkDLPCombinations(values []string, n, size int, hostname, target string, memo *queryLessDLPMemo, decodes *decodingMemo) (result Result, warnMatches []WarnMatch) {
	var credentialAudienceAllows []CredentialAudienceAllow
	var dlpExemptions []DLPExemption
	defer func() {
		result.CredentialAudienceAllows = deduplicateCredentialAudienceAllows(credentialAudienceAllows)
		result.Exemptions = deduplicateDLPExemptions(dlpExemptions)
	}()
	indices := make([]int, size)
	for i := range indices {
		indices[i] = i
	}

	for {
		concat := joinQuerySubsequence(values, indices, false)
		candidates := []dlpTarget{{concat, dlpViewLabel("query_subsequence"), ""}}
		for _, d := range decodeEncodingsRecursiveWithDecodes(concat, decodes) {
			candidates = append(candidates, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
		}

		var source string
		if decodes != nil && decodes.keywordURL != nil {
			source = joinQuerySubsequence(values, indices, true)
			for i := range candidates {
				candidates[i].proseSource = source
			}
			decodes.keywordURL.targets = append(decodes.keywordURL.targets, candidates...)
		}

		for candIdx, candidate := range candidates {
			cleaned := normalize.ForDLP(candidate.text)

			for _, idx := range s.dlpPreFilter.patternsToCheck(cleaned) {
				if source == "" {
					source = joinQuerySubsequence(values, indices, true)
				}
				p := s.dlpPatterns[idx]
				var skipSpan func(start, end int) bool
				if candIdx == 0 && candidate.viewLabel == dlpViewLabel("query_subsequence") &&
					decodes != nil && decodes.issuedNumericCardJoin != nil && len(decodes.issuedNumericRawParts) >= n &&
					p.builtInCreditCard && p.keywords == nil && !p.exemptsHost(hostname) {
					subRawParts := make([]string, len(indices))
					for i, partIdx := range indices {
						subRawParts[i] = decodes.issuedNumericRawParts[partIdx]
					}
					skipSpan = numericCardJoinSkipSpan(p, subRawParts, cleaned, hostname, decodes)
				}
				var example textByteSpan
				pattern := p.withPublicExamples(cleaned, &example)
				if p.genericCard {
					copyPattern := *pattern
					copyPattern.cardURL = true
					pattern = &copyPattern
				}
				start, end, ok := pattern.withAWSKeyTarget(candidate.text, source).matchSpanWithDecodesFiltered(cleaned, source, decodes, skipSpan)
				if example.end > 0 {
					warnMatches = append(warnMatches, WarnMatch{PatternName: p.name, Severity: p.severity, span: newMatchSpan(example.start, example.end, candidate.viewLabel, p.name, p.bundle, p.bundleVersion)})
				}
				if ok {
					// The reassembled candidate is a token the URL-wide check never
					// saw, so it must itself be a grant for this host.
					surface := s.urlDLPAudienceSurfaceForTarget(p, target, memo)
					if surface == credentialAudienceURLQuerySurface && !candidateTokensAreGrants(p, cleaned, target, s.queryScanTime(memo)) {
						surface = "url"
					}
					if allow, allowed := s.credentialAudienceAllowsAt(p, target, surface, s.queryScanTime(memo)); allowed {
						credentialAudienceAllows = append(credentialAudienceAllows, allow)
						continue
					}
					mismatch, audienceMismatch := s.credentialAudienceMismatch(p, target, "url")
					if p.exemptsHost(hostname) {
						dlpExemptions = append(dlpExemptions, DLPExemption{PatternName: p.name, Kind: "exempt_domains", BuiltIn: p.compiled})
						continue
					}
					span := newMatchSpan(start, end, candidate.viewLabel, p.name, p.bundle, p.bundleVersion)
					if p.warn {
						warnMatches = append(warnMatches, WarnMatch{
							PatternName: p.name,
							Severity:    p.severity,
							span:        span,
						})
						continue
					}
					blocked := Result{
						Allowed: false,
						Reason:  fmt.Sprintf("DLP match: %s (%s)", p.name, p.severity),
						Scanner: ScannerDLP,
						Score:   1.0,
						spans:   []MatchSpan{span},
					}
					if audienceMismatch {
						blocked.CredentialAudienceMismatches = []CredentialAudienceMismatch{mismatch}
					}
					return blocked, warnMatches
				}
			}
		}

		if !nextCombination(indices, n) {
			break
		}
	}

	return Result{Allowed: true}, warnMatches
}

// nextCombination advances indices to the next lexicographic combination.
// Returns false when all combinations have been exhausted.
func nextCombination(indices []int, n int) bool {
	k := len(indices)
	for i := k - 1; i >= 0; i-- {
		if indices[i] < n-k+i {
			indices[i]++
			for j := i + 1; j < k; j++ {
				indices[j] = indices[j-1] + 1
			}
			return true
		}
	}
	return false
}

// emitDLPWarns calls the instance warn hook for each warn match if set.
// A request that did not bind a wording policy takes this scanner's, so the
// warning names the policy of the scanner that made the match. A policy the
// request already bound from its snapshot is kept.
func (s *Scanner) emitDLPWarns(ctx context.Context, matches []WarnMatch) {
	hook := s.getDLPWarnHook()
	if len(matches) == 0 || hook == nil {
		return
	}
	if wc := DLPWarnContextFromCtx(ctx); wc.PromptInjectionMode == "" {
		wc.PromptInjectionMode = s.OperatorLanguageMode()
		ctx = WithDLPWarnContext(ctx, wc)
	}
	for _, m := range matches {
		if bufferDLPWarning(ctx, hook, m) {
			continue
		}
		hook(ctx, m.PatternName, m.Severity)
	}
}

// deduplicateWarnMatches removes duplicate warn matches by pattern name.
func deduplicateWarnMatches(matches []WarnMatch) []WarnMatch {
	if len(matches) <= 1 {
		return matches
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]WarnMatch, 0, len(matches))
	for _, m := range matches {
		if _, ok := seen[m.PatternName]; !ok {
			seen[m.PatternName] = struct{}{}
			out = append(out, m)
		}
	}
	return out
}

// URLDLPEvidence reports the DLP matches in rawURL that policy lets through:
// exemptions, credential audience allows and warnings. It uses the same content
// views as Scan. It is for evidence only: it makes no DNS lookup, uses no rate
// limit or data budget, and emits no warnings. ok is false if the URL is too long, the inspection didn't finish or
// the content would be blocked, because the list can then be missing entries.
func (s *Scanner) URLDLPEvidence(ctx context.Context, rawURL string) (result Result, ok bool) {
	if s.maxURLLength > 0 && len(rawURL) > s.maxURLLength {
		return Result{}, false
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return Result{}, false
	}
	if sigV4 := detectValidSigV4(parsed); sigV4.Valid {
		parsed = scrubSigV4Credential(parsed, sigV4.KeyID)
	}
	decodes := decodingMemo{urlAccounting: true, scanCtx: ctx}
	if !s.checkCoreDLPWithDecodes(parsed, &decodes).Allowed {
		return Result{}, false
	}
	if s.hasDLPKeywords() {
		decodes.keywordRawURL = rawURL
	}
	result, warns := s.checkDLPWithDecodes(parsed, &decodes)
	if !result.Allowed || decodes.inspectionIncomplete() || ctx.Err() != nil {
		return Result{}, false
	}
	result.WarnMatches = deduplicateWarnMatches(warns)
	return result, true
}

// TextRuleMatchesPast reports whether a DLP rule matches seen+added at a span
// that ends inside added. It reads the normalized text as one view, so it finds
// a repeat that a scan naming one value per rule can't show. It doesn't look
// inside encoded text, and it is for evidence only.
func (s *Scanner) TextRuleMatchesPast(match TextDLPMatch, seen, added string) bool {
	var decodes decodingMemo
	before, view := decodes.normalize(seen), decodes.normalize(seen+added)
	if !strings.HasPrefix(view, before) {
		return false
	}
	if s.hasDLPKeywords() {
		decodes.keywordMode = true
		decodes.keywordUnit = config.DLPKeywordContext(seen + added)
	}
	earlier := func(_, end int) bool { return end <= len(before) }
	for _, p := range s.dlpPatterns {
		if p.name != match.PatternName || p.bundle != match.Bundle || p.bundleVersion != match.BundleVersion {
			continue
		}
		if _, _, ok := p.matchSpanWithDecodesFiltered(view, view, &decodes, earlier); ok {
			return true
		}
	}
	return false
}

func deduplicateDLPExemptions(exemptions []DLPExemption) []DLPExemption {
	if len(exemptions) <= 1 {
		return exemptions
	}
	seen := make(map[DLPExemption]struct{}, len(exemptions))
	out := make([]DLPExemption, 0, len(exemptions))
	for _, exemption := range exemptions {
		if _, ok := seen[exemption]; ok {
			continue
		}
		seen[exemption] = struct{}{}
		out = append(out, exemption)
	}
	return out
}

// checkSecretsInURL scans a URL for leaked secrets (env vars or file-based).
// It URL-decodes, strips control chars, and checks all encoded forms of each secret.
func (s *Scanner) checkSecretsInURL(secrets []string, parsed *url.URL, reasonPrefix string) Result {
	var decodes decodingMemo
	return s.checkSecretsInURLWithDecodes(secrets, parsed, reasonPrefix, &decodes)
}

func (s *Scanner) checkSecretsInURLWithDecodes(secrets []string, parsed *url.URL, reasonPrefix string, decodes *decodingMemo) Result {
	if len(secrets) == 0 {
		return Result{Allowed: true}
	}

	fullURL := normalize.StripControlChars(parsed.String())
	decodedURL := normalize.StripControlChars(IterativeDecode(fullURL))
	texts := []spanTextView{
		{text: fullURL, viewLabel: "control_stripped_url"},
		{text: decodedURL, viewLabel: "control_stripped_url:url_decoded"},
	}
	lowerTexts := []spanTextView{
		{text: strings.ToLower(fullURL), viewLabel: lowerViewLabel("control_stripped_url")},
		{text: strings.ToLower(decodedURL), viewLabel: lowerViewLabel("control_stripped_url:url_decoded")},
	}
	// Form decoding turns an escaped '+' into a space; the RFC 3986 view keeps
	// a known value that contains '+' whole.
	percentURL := normalize.StripControlChars(iterativePercentDecode(fullURL))
	if percentURL != fullURL && percentURL != decodedURL {
		texts = append(texts, spanTextView{text: percentURL, viewLabel: "control_stripped_url:percent_decoded"})
		lowerTexts = append(lowerTexts, spanTextView{text: strings.ToLower(percentURL), viewLabel: lowerViewLabel("control_stripped_url:percent_decoded")})
	}

	var decodedViews []spanTextView
	decodedBuilt := false
	buildDecodedViews := func() []spanTextView {
		if decodedBuilt {
			return decodedViews
		}
		decodedBuilt = true
		decodedViews = s.decodedKnownSecretViews(decodedURL, decodes)
		for _, target := range urlUserinfoDLPTargets(parsed, decodes) {
			decodedViews = append(decodedViews, spanTextView{text: target.text, viewLabel: target.viewLabel})
		}
		// Form decoding turns a '+' into a space, so a nested carrier
		// whose encoding holds '+' as data decodes only from the raw or
		// the RFC 3986 percent-decoded URL.
		decodedViews = append(decodedViews, relabelKnownSecretViews(s.decodedKnownSecretViews(fullURL, decodes), "control_stripped_url")...)
		if percentURL != fullURL && percentURL != decodedURL {
			decodedViews = append(decodedViews, relabelKnownSecretViews(s.decodedKnownSecretViews(percentURL, decodes), "percent_decoded")...)
		}
		return decodedViews
	}
	// An early match must not hide a work bound that a skipped walk would
	// reach: before an outbound match returns, finish the decoded known-value
	// views and the canary walk for the budget signal only.
	skippedWalkIncomplete := func() bool {
		if decodes == nil || decodes.inbound {
			return false
		}
		buildDecodedViews()
		_ = s.scanCanaryTextWithDecodes(parsed.String(), decodes)
		return decodes.inspectionIncomplete()
	}

	for phase := range 2 {
		if phase == 1 {
			texts = buildDecodedViews()
		}

		if decodes != nil && !decodes.inbound && decodes.inspectionIncomplete() {
			return urlInspectionLimitResult(decodes.compressionIssue)
		}
		hits := newKnownValueWindowHits(texts)
		for _, secret := range secrets {
			var match knownSecretMatch
			var start, end int
			var viewLabel string
			var matched bool
			if phase == 0 {
				match, start, end, viewLabel, matched = matchSecretEncodingSpanWithHits(secret, s.knownSecretWindows[secret], s.knownSecretEncodings[secret], texts, lowerTexts, hits)
			} else {
				match, start, end, viewLabel, matched = matchDecodedKnownSecret(secret, s.knownSecretWindows[secret], texts, hits)
			}
			if matched {
				if skippedWalkIncomplete() {
					return urlInspectionLimitResult()
				}
				reason := reasonPrefix
				if match.partialLen > 0 {
					reason += fmt.Sprintf(" (partial %d)", match.partialLen)
				} else if match.encoding != "" {
					reason += " (" + match.encoding + "-encoded)"
				}
				return Result{
					Allowed: false,
					Reason:  reason,
					Scanner: ScannerDLP,
					Score:   1.0,
					spans: []MatchSpan{
						newMatchSpan(start, end, viewLabel, reasonPrefix, "", ""),
					},
				}
			}
		}
	}
	if result, _ := s.knownPrefixPatternResult(parsed, decodes); !result.Allowed {
		return result
	}
	return s.checkCanaryInURLWithDecodes(parsed, decodes)
}

// knownPrefixPatternResult applies URL policy to findings on recovered views.
// The matchers retain each pattern's warning and audience metadata; domain
// exemptions still come from that pattern's compiled configuration.
func (s *Scanner) knownPrefixPatternResult(parsed *url.URL, decodes *decodingMemo) (Result, []WarnMatch) {
	result := Result{Allowed: true}
	if decodes == nil {
		return result, nil
	}
	var warnings []WarnMatch
	for _, match := range decodes.knownPrefixFindings {
		exempt := false
		builtIn := false
		for _, pattern := range s.dlpPatterns {
			if pattern.name == match.PatternName && pattern.bundle == match.Bundle && pattern.bundleVersion == match.BundleVersion && pattern.exemptsHost(parsed.Hostname()) {
				exempt = true
				builtIn = pattern.compiled
				break
			}
		}
		if exempt {
			result.Exemptions = append(result.Exemptions, DLPExemption{PatternName: match.PatternName, Kind: "exempt_domains", BuiltIn: builtIn})
			continue
		}
		kept, allows := s.FilterTextDLPMatchesForDestination([]TextDLPMatch{match}, parsed.String(), "url")
		result.CredentialAudienceAllows = append(result.CredentialAudienceAllows, allows...)
		if len(kept) == 0 {
			continue
		}
		if match.Warn {
			warnings = append(warnings, WarnMatch{PatternName: match.PatternName, Severity: match.Severity, span: match.Span()})
			continue
		}
		result.Allowed = false
		result.Reason = fmt.Sprintf("DLP match: %s (%s)", match.PatternName, match.Severity)
		if match.Encoded != "" {
			result.Reason += " [" + match.Encoded + "]"
		}
		result.Scanner = ScannerDLP
		result.Score = 1.0
		result.spans = []MatchSpan{match.Span()}
		result.CredentialAudienceMismatches = TextDLPCredentialAudienceMismatches(kept, parsed.String(), "url")
		return result, warnings
	}
	return result, warnings
}

// checkCanaryInURL uses the shared canary views and preserves their span labels.
// Callers keep the existing DLP and known-secret attribution order.
func (s *Scanner) checkCanaryInURLWithDecodes(parsed *url.URL, decodes *decodingMemo) Result {
	matches := s.scanCanaryTextWithDecodes(parsed.String(), decodes)
	if decodes != nil && !decodes.inbound && decodes.inspectionIncomplete() {
		return urlInspectionLimitResult(decodes.compressionIssue)
	}
	if len(matches) > 0 {
		m := matches[0]
		reason := fmt.Sprintf("DLP match: %s (%s)", m.PatternName, m.Severity)
		if m.Encoded != "" {
			reason += " [" + m.Encoded + "]"
		}
		return Result{
			Allowed: false,
			Reason:  reason,
			Scanner: ScannerDLP,
			Score:   1.0,
			spans:   []MatchSpan{m.Span()},
		}
	}

	return Result{Allowed: true}
}

type spanTextView struct {
	text      string
	viewLabel string
}

func longestSpanTextView(viewSets ...[]spanTextView) int {
	longest := 0
	for _, views := range viewSets {
		for _, view := range views {
			longest = max(longest, len(view.text))
		}
	}
	return longest
}

func indexAnyView(needle string, views []spanTextView) (int, int, string, bool) {
	for _, view := range views {
		if start := strings.Index(view.text, needle); start >= 0 {
			return start, start + len(needle), view.viewLabel, true
		}
	}
	return 0, 0, "", false
}

// minKnownSecretSubstringLen is long enough that, at the 3-bit/character
// entropy floor, a contiguous match carries at least 48 bits of evidence.
// That keeps accidental matches unlikely while detecting meaningful disclosure.
const minKnownSecretSubstringLen = 16

type knownSecretMatch struct {
	encoding   string
	partialLen int
}

// knownValueWindows returns the fixed-size windows of one known value that are
// eligible for partial matching, or nil when the value gets whole-value
// matching only. A value is skipped when it is too short or when its own
// entropy is below the leak floor. URL-shaped values skip public scheme, host,
// and path stems; only credential-bearing parts (password, query, fragment,
// and a high-entropy final path segment) are windowed.
func knownValueWindowsBounded(value string, maxEntries int) (map[string][]int, error) {
	if len(value) < minKnownSecretSubstringLen || ShannonEntropy(value) <= envLeakMinEntropy {
		return nil, nil
	}
	if strings.Contains(value, "://") {
		return urlCredentialWindowsBounded(value, maxEntries)
	}
	return collectValueWindowsBounded(value, maxEntries)
}

func urlCredentialWindowsBounded(value string, maxEntries int) (map[string][]int, error) {
	u, err := url.Parse(value)
	if err != nil {
		// Unparseable URL-shaped secrets still have to partial-match as a
		// blob. Skipping them would hide a leaked token that happens to
		// sit next to "://".
		return collectValueWindowsBounded(value, maxEntries)
	}
	var parts []string
	if u.User != nil {
		if password, ok := u.User.Password(); ok && password != "" {
			parts = append(parts, password)
		}
	}
	for _, pair := range rawQuerySecurityPairs(u.RawQuery) {
		decoded := normalize.QueryUnescapePartial(pair.value)
		// Existing window construction adds the encoded counterpart when it
		// can locate the decoded part. Otherwise retain the original pair.
		if offset, _ := locateURLPart(value, decoded); offset < 0 {
			decoded = pair.value
		}
		parts = append(parts, decoded)
	}
	if u.Fragment != "" {
		parts = append(parts, u.Fragment)
	}
	if path := strings.Trim(u.Path, "/"); path != "" {
		for _, seg := range strings.Split(path, "/") {
			if seg != "" {
				parts = append(parts, seg)
			}
		}
	}
	// Every credential-bearing part, decoded and raw, shares one anchor budget:
	// the per-value bound applies to the whole URL, not to each part, so a
	// long URL with many high-entropy segments samples like any long value.
	type urlPart struct {
		part, raw string
		idx       int
	}
	var eligible []urlPart
	totalSpan := 0
	for _, part := range parts {
		if len(part) < minKnownSecretSubstringLen || ShannonEntropy(part) <= envLeakMinEntropy {
			continue
		}
		idx, raw := locateURLPart(value, part)
		if idx < 0 {
			continue
		}
		eligible = append(eligible, urlPart{part: part, raw: raw, idx: idx})
		totalSpan += len(part) - minKnownSecretSubstringLen + 1
		if raw != part && len(raw) >= minKnownSecretSubstringLen {
			totalSpan += len(raw) - minKnownSecretSubstringLen + 1
		}
	}
	// Sampling follows the order the parts appear in the value, which keeps
	// the retained anchors the same on every build of the scanner. Two parts
	// can be located at one offset when one is a prefix of the other, so the
	// part text breaks the tie.
	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].idx != eligible[j].idx {
			return eligible[i].idx < eligible[j].idx
		}
		if eligible[i].part != eligible[j].part {
			return eligible[i].part < eligible[j].part
		}
		return eligible[i].raw < eligible[j].raw
	})
	// Each part, and its raw encoded form when that differs, is one sequence
	// of window starts.
	type urlSeq struct {
		text string
		base int
	}
	var seqs []urlSeq
	for _, p := range eligible {
		seqs = append(seqs, urlSeq{text: p.part, base: p.idx})
		if p.raw != p.part && len(p.raw) >= minKnownSecretSubstringLen {
			seqs = append(seqs, urlSeq{text: p.raw, base: p.idx})
		}
	}
	out := make(map[string][]int)
	entryCount := 0
	add := func(text string, base, stride, phase int) (int, error) {
		windows, next, err := collectValueWindowsPhased(text, base, maxEntries-entryCount, stride, phase)
		if err != nil {
			return 0, err
		}
		for window, offsets := range windows {
			out[window] = append(out[window], offsets...)
			entryCount += len(offsets)
		}
		return next, nil
	}
	// phase carries the sampling position from one sequence into the next, so
	// the sequences are sampled as one continuous span and yield at most
	// maxKnownValuePartialAnchors anchors in total. Restarting at offset zero
	// in every sequence would give each its own anchor, and thousands of short
	// segments would exceed the bound.
	phase := 0
	if totalSpan <= maxKnownValuePartialAnchors || len(seqs) > maxKnownValuePartialAnchors {
		// Either every window fits (stride 1), or there are more parts than
		// anchors and some part cannot be given one.
		stride := knownValueStride(totalSpan)
		for _, q := range seqs {
			next, err := add(q.text, q.base, stride, phase)
			if err != nil {
				return nil, err
			}
			phase = next
		}
		return out, nil
	}
	// A sampled URL keeps each part's first window, so a whole credential part
	// copied on its own is always found even when the stride is wider than the
	// part. The remaining anchors sample the rest of every part as one span.
	reserve := len(seqs)
	rest := totalSpan - reserve
	stride := 0
	if left := maxKnownValuePartialAnchors - reserve; left > 0 && rest > 0 {
		stride = 1 + (rest-1)/left
	}
	for _, q := range seqs {
		if _, err := add(q.text[:minKnownSecretSubstringLen], q.base, 1, 0); err != nil {
			return nil, err
		}
		if stride == 0 || len(q.text) == minKnownSecretSubstringLen {
			continue
		}
		next, err := add(q.text[1:], q.base+1, stride, phase)
		if err != nil {
			return nil, err
		}
		phase = next
	}
	return out, nil
}

func locateURLPart(value, part string) (int, string) {
	if i := strings.Index(value, part); i >= 0 {
		return i, part
	}
	for _, enc := range []string{url.QueryEscape(part), url.PathEscape(part)} {
		if enc == part {
			continue
		}
		if i := strings.Index(value, enc); i >= 0 {
			return i, enc
		}
	}
	return -1, ""
}

// knownValueStride spaces window starts so that span candidate starts yield at
// most maxKnownValuePartialAnchors anchors. A value longer than
// maxKnownValuePartialInputBytes is sampled rather than refused: its anchors are
// spaced evenly across the whole value, so the temporary maps built from it stay
// within the same bound as a value at the ceiling, and a copied fragment of at
// least stride+minKnownSecretSubstringLen-1 bytes always contains an anchor.
// Refusing instead stopped the scanner from being built, so one long
// environment variable (an inline certificate or JSON key) kept Pipelock from
// starting under the default scan_env. Values at or under the ceiling keep
// every window (stride 1).
func knownValueStride(span int) int {
	if span <= maxKnownValuePartialAnchors {
		return 1
	}
	return 1 + (span-1)/maxKnownValuePartialAnchors
}

func collectValueWindowsBounded(value string, maxEntries int) (map[string][]int, error) {
	windows, _, err := collectValueWindowsPhased(value, 0, maxEntries, 1, 0)
	return windows, err
}

// collectValueWindowsPhased indexes value's windows at least minStride apart,
// widening the stride when value alone exceeds the anchor bound. The first
// window starts at phase, and the returned phase is where the next window
// would fall past the end of value, so a caller sampling several parts as one
// span passes it to the next part.
func collectValueWindowsPhased(value string, base, maxEntries, minStride, phase int) (map[string][]int, int, error) {
	stride := max(minStride, knownValueStride(len(value)-minKnownSecretSubstringLen+1), 1)
	starts := max(len(value)-minKnownSecretSubstringLen+1, 0)
	phase = max(phase, 0)
	// Grow from accepted windows instead of sizing an allocation from input
	// length, phase, and stride. Duplicate and low-entropy windows are omitted.
	windows := make(map[string][]int)
	repeated := make(map[string]struct{})
	start := phase
	nextPhase := max(phase-starts, 0)
	for start < starts {
		window := value[start : start+minKnownSecretSubstringLen]
		offset := start
		// Express the next position relative to the end before adding stride;
		// even a maximum-int stride must not wrap the loop index.
		if stride >= starts-start {
			nextPhase = stride - (starts - start)
			start = starts
		} else {
			start += stride
		}
		// The whole-value entropy floor does not protect a low-entropy prefix
		// or a repeated 16-byte block inside an otherwise high-entropy secret.
		if ShannonEntropy(window) <= envLeakMinEntropy {
			continue
		}
		if _, duplicate := repeated[window]; duplicate {
			continue
		}
		if _, seen := windows[window]; seen {
			delete(windows, window)
			repeated[window] = struct{}{}
			continue
		}
		windows[window] = []int{base + offset}
	}
	if len(windows) > maxEntries {
		return nil, 0, fmt.Errorf("%w: need %d entries (%d bytes), %d entries (%d bytes) remain",
			errKnownValueWindowBudget,
			len(windows), len(windows)*knownValueWindowEntryBytes,
			maxEntries, maxEntries*knownValueWindowEntryBytes)
	}
	return windows, nextPhase, nil
}

// knownValueWindow is one exact partial-match candidate. Keeping its bytes and
// source offset inline avoids retaining a string header and a separate slice
// allocation for every sixteen-byte window.
//
// A secrets file accepts at most 1,000 values of at most 4,096 bytes, so the
// file-backed worst case is 4,081,000 entries. This fixed-width layout is
// therefore bounded by the accepted input contract rather than an operator
// budget. Environment values use the same exact representation.
type knownValueWindow struct {
	value  [minKnownSecretSubstringLen]byte
	offset int
}

// knownValueWindowIndex is sorted by window bytes. A scanner owns it for its
// lifetime, so lookups are read-only and need no synchronization.
type knownValueWindowIndex struct {
	byteRanges *[257]int // exact ranges into the shared sorted window slice
	windows    []knownValueWindowCandidate
	prefixes   *knownValueWindowPrefixes
	valueIndex int
	count      int
}

// knownValueWindowPrefixes is a one-hash membership filter over the first
// knownValueWindowPrefixLen bytes of every retained window. A text position
// whose prefix bit is clear cannot start any window, so the binary search over
// every window is skipped there. The filter has no false negatives: every
// stored window sets its bit, and a collision only causes a search. A nil
// filter reports every prefix as present, so a missing filter only costs time.
type knownValueWindowPrefixes [1 << 16 / 64]uint64

const knownValueWindowPrefixLen = 4

func knownValueWindowPrefixKey(window string) uint16 {
	prefix := uint32(window[0]) | uint32(window[1])<<8 | uint32(window[2])<<16 | uint32(window[3])<<24
	// Fibonacci hashing spreads the four bytes across the high bits.
	return uint16((prefix * 2654435769) >> 16)
}

func (p *knownValueWindowPrefixes) add(window string) {
	key := knownValueWindowPrefixKey(window)
	p[key/64] |= uint64(1) << (key % 64)
}

func (p *knownValueWindowPrefixes) mayContain(window string) bool {
	if p == nil {
		return true
	}
	key := knownValueWindowPrefixKey(window)
	return p[key/64]&(uint64(1)<<(key%64)) != 0
}

func (i knownValueWindowIndex) len() int {
	return i.count
}

func (i knownValueWindowIndex) offsets(window string) []knownValueWindowCandidate {
	candidates := i.lookup(window)
	if len(candidates) == 0 || candidates[0].valueIndex != i.valueIndex {
		return nil
	}
	return candidates
}

// lookup returns every stored window equal to window, whichever value owns
// it. The shared slice keeps only windows unique to one value, so every
// returned candidate has the same valueIndex.
func (i knownValueWindowIndex) lookup(window string) []knownValueWindowCandidate {
	if len(window) != minKnownSecretSubstringLen || len(i.windows) == 0 {
		return nil
	}
	if !i.prefixes.mayContain(window) {
		return nil
	}
	var key [minKnownSecretSubstringLen]byte
	copy(key[:], window)
	lo, hi := 0, len(i.windows)
	if i.byteRanges != nil {
		lo, hi = i.byteRanges[int(key[0])], i.byteRanges[int(key[0])+1]
	}
	first := lo + sort.Search(hi-lo, func(n int) bool {
		return bytes.Compare(i.windows[lo+n].window.value[:], key[:]) >= 0
	})
	if first == len(i.windows) || i.windows[first].window.value != key {
		return nil
	}
	last := first + 1
	for last < len(i.windows) && i.windows[last].window.value == key {
		last++
	}
	return i.windows[first:last]
}

// knownValueWindowSet holds, per known value, the windows unique to that
// value. The outer map is cardinality-bounded by configured values; the large
// candidate collection is stored in compact exact records above.
type knownValueWindowSet map[string]knownValueWindowIndex

type knownValueWindowCandidate struct {
	valueIndex int
	window     knownValueWindow
}

const (
	// URL-shaped values can retain both decoded credential-component windows
	// and their exact escaped spellings. Two windows per accepted source byte
	// is a conservative upper bound for that representation at the loader cap.
	// Canaries and environment values share this ceiling: combined state beyond
	// the file-only maximum is rejected rather than silently dropped or allowed
	// to recreate the unbounded retained index this budget replaces.
	maxKnownValueWindowEntries = maxSecretsFileEntries * maxSecretsFileLineLen * 2
	knownValueWindowEntryBytes = 32
	maxKnownValueWindowBytes   = maxKnownValueWindowEntries * knownValueWindowEntryBytes
	// The secrets-file loader already enforces this per-value ceiling. Every
	// other partial-match source samples a longer value down to the anchor
	// count of a value at the ceiling, which bounds the temporary exact-dedup
	// maps used during construction.
	maxKnownValuePartialInputBytes = maxSecretsFileLineLen
	maxKnownValuePartialAnchors    = maxKnownValuePartialInputBytes - minKnownSecretSubstringLen + 1
)

var errKnownValueWindowBudget = errors.New("known-value window index memory budget exceeded")

type knownValueWindowBudget struct {
	maxEntries int
	used       int
}

func newKnownValueWindowBudget(maxEntries int) *knownValueWindowBudget {
	return &knownValueWindowBudget{maxEntries: maxEntries}
}

func (b *knownValueWindowBudget) reserve(entries int) error {
	// Per-value counting is the primary allocation guard. This check commits
	// the bounded total and defends against count/build accounting drift.
	if entries < 0 || entries > b.maxEntries-b.used {
		return fmt.Errorf("%w: need %d entries (%d bytes), %d entries (%d bytes) remain",
			errKnownValueWindowBudget,
			entries, entries*knownValueWindowEntryBytes,
			b.maxEntries-b.used, (b.maxEntries-b.used)*knownValueWindowEntryBytes)
	}
	b.used += entries
	return nil
}

// buildKnownValueWindows computes partial-match windows for every value across
// the given lists and drops any window that appears in more than one distinct
// value. Two secrets that share a sixteen-byte run share a structural stem (a
// vendor prefix, an account path, a common template), and a stem is not a
// disclosure of either secret; matching it would attribute one secret's text
// to the other and would block text that only contains the shared part.
func buildKnownValueWindows(budget *knownValueWindowBudget, lists ...[]string) (knownValueWindowSet, error) {
	values := make([]string, 0)
	valueIndexes := make(map[string]int)
	for _, list := range lists {
		for _, value := range list {
			if _, seen := valueIndexes[value]; seen {
				continue
			}
			valueIndexes[value] = len(values)
			values = append(values, value)
		}
	}

	// Enumerate each value once into a per-value bounded map, then append its
	// compact records only after that value fits the remaining global budget.
	// The temporary map is bounded by maxKnownValuePartialInputBytes, while the
	// retained candidate slice never grows beyond the repository-owned budget.
	candidateCount := 0
	candidates := make([]knownValueWindowCandidate, 0)
	for valueIndex, value := range values {
		remaining := budget.maxEntries - budget.used - candidateCount
		windows, err := knownValueWindowsBounded(value, remaining)
		if err != nil {
			return nil, fmt.Errorf("count known-value window candidates: %w", err)
		}
		valueCount := 0
		for _, offsets := range windows {
			valueCount += len(offsets)
		}
		if valueCount > remaining {
			return nil, fmt.Errorf("count known-value window candidates: %w", errKnownValueWindowBudget)
		}
		candidateCount += valueCount
		for window, offsets := range windows {
			var key [minKnownSecretSubstringLen]byte
			copy(key[:], window)
			for _, offset := range offsets {
				candidates = append(candidates, knownValueWindowCandidate{
					valueIndex: valueIndex,
					window:     knownValueWindow{value: key, offset: offset},
				})
			}
		}
		if len(candidates) != candidateCount {
			return nil, fmt.Errorf("build known-value window index: counted %d candidates, built %d", candidateCount, len(candidates))
		}
	}
	if err := budget.reserve(candidateCount); err != nil {
		return nil, err
	}

	// Sort once. The sort makes shared-window exclusion exact without retaining
	// per-window maps for the scanner lifetime.
	sort.Slice(candidates, func(i, j int) bool {
		if cmp := bytes.Compare(candidates[i].window.value[:], candidates[j].window.value[:]); cmp != 0 {
			return cmp < 0
		}
		if candidates[i].valueIndex != candidates[j].valueIndex {
			return candidates[i].valueIndex < candidates[j].valueIndex
		}
		return candidates[i].window.offset < candidates[j].window.offset
	})

	counts := make([]int, len(values))
	write := 0
	for start := 0; start < len(candidates); {
		end := start + 1
		for end < len(candidates) && candidates[end].window.value == candidates[start].window.value {
			end++
		}
		if candidates[start].valueIndex == candidates[end-1].valueIndex {
			copy(candidates[write:], candidates[start:end])
			counts[candidates[start].valueIndex] += end - start
			write += end - start
		}
		start = end
	}
	candidates = candidates[:write]

	var prefixes *knownValueWindowPrefixes
	if len(candidates) > 0 {
		prefixes = new(knownValueWindowPrefixes)
		for _, candidate := range candidates {
			prefixes.add(string(candidate.window.value[:knownValueWindowPrefixLen]))
		}
	}
	ranges := new([257]int)
	pos := 0
	for firstByte := 0; firstByte <= 256; firstByte++ {
		for pos < len(candidates) && int(candidates[pos].window.value[0]) < firstByte {
			pos++
		}
		ranges[firstByte] = pos
	}
	set := make(knownValueWindowSet, len(values))
	for valueIndex, value := range values {
		set[value] = knownValueWindowIndex{windows: candidates, prefixes: prefixes, byteRanges: ranges, valueIndex: valueIndex, count: counts[valueIndex]}
	}
	return set, nil
}

// indexKnownValueSubstring scans each candidate view once with fixed-size
// windows, then extends only matching windows. It avoids constructing every
// possible substring needle while retaining the longest contiguous disclosure.
func indexKnownValueSubstring(value string, windows knownValueWindowIndex, views []spanTextView) (int, int, int, string, bool) {
	return indexKnownValueSubstringWithHits(value, windows, views, nil)
}

// knownValueWindowHits memoizes, for one list of views, every text position
// whose window is in a shared knownValueWindowIndex. All values built by one
// buildKnownValueWindows call share the sorted window slice and its prefix
// filter, so these positions are the same for every value; only the owner of
// each hit differs. Scanning the views once serves every value's partial
// match instead of repeating the walk and its lookups per value.
type knownValueWindowHits struct {
	projection *knownTextProjection
	views      []spanTextView
	windows    []knownValueWindowCandidate
	prefixes   *knownValueWindowPrefixes
	built      bool
	overflow   bool
	hits       []knownValueWindowHit
}

// maxKnownValueWindowHits bounds the memo. Past it the memo is dropped and
// every value scans directly, which is the pre-memo behavior and costs only
// time, so repeated secret-shaped windows cannot grow memory per input byte.
const maxKnownValueWindowHits = 4096

type knownValueWindowHit struct {
	view       int
	textStart  int
	candidates []knownValueWindowCandidate
}

func newKnownValueWindowHits(views []spanTextView) *knownValueWindowHits {
	// Keep a private copy so a caller editing its slice after the first
	// lookup cannot make sameSpanTextViews match a stale memo.
	return &knownValueWindowHits{views: append([]spanTextView(nil), views...)}
}

// forIndex returns the memoized hits when views and the shared index are the
// ones this memo serves, building them on first use. ok is false otherwise,
// and the caller scans directly.
func (h *knownValueWindowHits) forIndex(index knownValueWindowIndex, views []spanTextView) ([]knownValueWindowHit, bool) {
	if h == nil || len(index.windows) == 0 || !sameSpanTextViews(h.views, views) {
		return nil, false
	}
	if h.built {
		if h.overflow {
			return nil, false
		}
		if len(h.windows) != len(index.windows) || &h.windows[0] != &index.windows[0] || h.prefixes != index.prefixes {
			return nil, false
		}
		return h.hits, true
	}
	h.built = true
	h.windows = index.windows
	h.prefixes = index.prefixes
	for v, view := range views {
		for textStart := 0; textStart <= len(view.text)-minKnownSecretSubstringLen; textStart++ {
			if candidates := index.lookup(view.text[textStart : textStart+minKnownSecretSubstringLen]); len(candidates) > 0 {
				if len(h.hits) == maxKnownValueWindowHits {
					h.overflow = true
					h.hits = nil
					return nil, false
				}
				h.hits = append(h.hits, knownValueWindowHit{view: v, textStart: textStart, candidates: candidates})
			}
		}
	}
	return h.hits, true
}

// A whole match contains every indexed window of that secret. Once the
// partial matcher has proved the shared index has no hit in these views,
// another whole-value search for a secret with a window cannot succeed.
func (h *knownValueWindowHits) indexWhole(secret string, index knownValueWindowIndex, views []spanTextView) (int, int, string, bool) {
	if h != nil && h.built && len(h.hits) == 0 && index.len() > 0 {
		if _, ok := h.forIndex(index, views); ok {
			return 0, 0, "", false
		}
	}
	return indexAnyView(secret, views)
}

func sameSpanTextViews(a, b []spanTextView) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// indexKnownValueSubstringWithHits is indexKnownValueSubstring reading window
// positions from memo when it applies. Hits arrive in the same view and
// position order as the direct scan, and a position the memo omits is one
// where offsets returns no candidate, so the longest match is identical.
func indexKnownValueSubstringWithHits(value string, windows knownValueWindowIndex, views []spanTextView, memo *knownValueWindowHits) (int, int, int, string, bool) {
	if windows.len() == 0 {
		return 0, 0, 0, "", false
	}
	var best knownValueSubstringBest
	if hits, ok := memo.forIndex(windows, views); ok {
		for _, hit := range hits {
			if hit.candidates[0].valueIndex != windows.valueIndex {
				continue
			}
			best.extend(value, views[hit.view], hit.textStart, hit.candidates)
		}
	} else {
		for _, view := range views {
			for textStart := 0; textStart <= len(view.text)-minKnownSecretSubstringLen; textStart++ {
				best.extend(value, view, textStart, windows.offsets(view.text[textStart:textStart+minKnownSecretSubstringLen]))
			}
		}
	}
	if best.length < minKnownSecretSubstringLen {
		return 0, 0, 0, "", false
	}
	return best.start, best.end, best.length, best.view, true
}

type knownValueSubstringBest struct {
	length, start, end int
	view               string
}

// extend grows each candidate window at textStart to the longest common run
// of view.text and value, keeping the first longest run seen.
func (b *knownValueSubstringBest) extend(value string, view spanTextView, textStart int, candidates []knownValueWindowCandidate) {
	for _, candidate := range candidates {
		valueStart := candidate.window.offset
		leftText, leftValue := textStart, valueStart
		for leftText > 0 && leftValue > 0 && view.text[leftText-1] == value[leftValue-1] {
			leftText--
			leftValue--
		}
		rightText := textStart + minKnownSecretSubstringLen
		rightValue := valueStart + minKnownSecretSubstringLen
		for rightText < len(view.text) && rightValue < len(value) && view.text[rightText] == value[rightValue] {
			rightText++
			rightValue++
		}
		if length := rightText - leftText; length > b.length {
			b.length, b.start, b.end, b.view = length, leftText, rightText, view.viewLabel
		}
	}
}

func decimalCharacterCodes(value, separator string) string {
	var b strings.Builder
	for i, r := range value {
		if i > 0 {
			b.WriteString(separator)
		}
		b.WriteString(strconv.Itoa(int(r)))
	}
	return b.String()
}

func indexEncodedTokenView(needle string, views []spanTextView, kind encodedTokenKind) (int, int, string, bool) {
	if len(needle) == 0 {
		return 0, 0, "", false
	}
	for _, view := range views {
		text := view.text
		for start := 0; start < len(text); start++ {
			if text[start] != needle[0] {
				off := strings.IndexByte(text[start+1:], needle[0])
				if off < 0 {
					break
				}
				start += off + 1
			}
			textIdx := start
			needleIdx := 0
			for textIdx < len(text) && needleIdx < len(needle) {
				c := text[textIdx]
				if c == needle[needleIdx] {
					textIdx++
					needleIdx++
					continue
				}
				if isEncodedTokenSeparator(c, kind) {
					textIdx++
					continue
				}
				break
			}
			if needleIdx == len(needle) {
				return start, textIdx, view.viewLabel, true
			}
		}
	}
	return 0, 0, "", false
}

// indexHexTokenView finds a known hex encoding through every separator that
// normalizeHex removes. Prefix pairs are skipped together before treating all
// remaining non-hex bytes as noise, so env/file-secret matching cannot retain
// a smaller, separately maintained delimiter allow-list.
// isHexPrefixFor reports whether text[i:] opens with a "0x" or "\\x" prefix that
// introduces the hex pair needle[j:] expects. Requiring the pair to follow is
// what keeps the prefix rule from eating a needle byte: without it, any 'x'
// after a '0' in the scanned text consumed that '0'.
func isHexPrefixFor(text string, i int, needle string, j int) bool {
	if i+3 >= len(text) || j+1 >= len(needle) {
		return false
	}
	c := text[i]
	if (c != '\\' && c != '0') || text[i+1] != 'x' {
		return false
	}
	return text[i+2] == needle[j] && text[i+3] == needle[j+1]
}

func indexHexTokenView(needle string, views []spanTextView) (int, int, string, bool) {
	if len(needle) == 0 {
		return 0, 0, "", false
	}
	for _, view := range views {
		text := view.text
		for start := 0; start < len(text); start++ {
			if text[start] != needle[0] {
				off := strings.IndexByte(text[start+1:], needle[0])
				if off < 0 {
					break
				}
				start += off + 1
			}
			textIdx := start
			needleIdx := 0
			for textIdx < len(text) && needleIdx < len(needle) {
				c := text[textIdx]
				// Consume a radix or escape prefix ONLY when it introduces the
				// hex pair the needle expects next. The unconditional form
				// swallowed a '0' the needle needed whenever an 'x' followed
				// it, so inserting one 'x' after a zero hid the rest of an
				// encoded secret: matching "0a0b" against "0a0xb" missed.
				if isHexPrefixFor(text, textIdx, needle, needleIdx) {
					textIdx += 2
					continue
				}
				if c == needle[needleIdx] {
					textIdx++
					needleIdx++
					continue
				}
				if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
					textIdx++
					continue
				}
				break
			}
			if needleIdx == len(needle) {
				return start, textIdx, view.viewLabel, true
			}
		}
	}
	return 0, 0, "", false
}

// matchSecretEncodingSpan finds a known secret in the candidate views as a
// whole value, as a contiguous partial disclosure using the caller-provided
// windows (an empty index disables partial matching), or under a supported encoding.
// encodings carries the secret's precomputed forms; nil builds them here.
func matchSecretEncodingSpan(secret string, windows knownValueWindowIndex, encodings *knownSecretEncodings, texts, lowerTexts []spanTextView) (knownSecretMatch, int, int, string, bool) {
	return matchSecretEncodingSpanWithHits(secret, windows, encodings, texts, lowerTexts, nil)
}

// matchSecretEncodingSpanWithHits is matchSecretEncodingSpan with a window-hit
// memo shared by every secret checked against the same views. A nil memo
// scans directly.
func matchSecretEncodingSpanWithHits(secret string, windows knownValueWindowIndex, encodings *knownSecretEncodings, texts, lowerTexts []spanTextView, hits *knownValueWindowHits) (knownSecretMatch, int, int, string, bool) {
	// Raw match.
	if start, end, viewLabel, ok := hits.indexWhole(secret, windows, texts); ok {
		return knownSecretMatch{}, start, end, viewLabel, true
	}
	if start, end, length, viewLabel, ok := indexKnownValueSubstringWithHits(secret, windows, texts, hits); ok {
		return knownSecretMatch{partialLen: length}, start, end, viewLabel, true
	}

	// Every encoding below is at least as long as the secret (base64 4/3,
	// base32 8/5, hex and its delimited forms 2x or more, decimal codes at
	// least one digit per byte), and the token matchers only skip text bytes,
	// so none can occur in a text shorter than the secret. Skipping them keeps
	// a long known value, such as an inline certificate in the environment,
	// from being re-encoded on every scan of a short request.
	if len(secret) > longestSpanTextView(texts, lowerTexts) {
		return knownSecretMatch{}, 0, 0, "", false
	}
	if encodings == nil {
		encodings = newKnownSecretEncodings(secret)
	}

	if hits != nil && hits.projection != nil && !hits.projection.possible(encodings) {
		return knownSecretMatch{}, 0, 0, "", false
	}

	// Base64 standard (padded + unpadded).
	b64Std := encodings.base64Std
	b64StdNoPad := encodings.base64StdNoPad
	if start, end, viewLabel, ok := indexAnyView(b64Std, texts); ok {
		return knownSecretMatch{encoding: encodingBase64}, start, end, viewLabel, true
	}
	if b64StdNoPad != b64Std {
		if start, end, viewLabel, ok := indexAnyView(b64StdNoPad, texts); ok {
			return knownSecretMatch{encoding: encodingBase64}, start, end, viewLabel, true
		}
	}
	if start, end, viewLabel, ok := indexEncodedTokenView(b64Std, texts, encodedTokenBase64Std); ok {
		return knownSecretMatch{encoding: encodingBase64}, start, end, viewLabel, true
	}
	if b64StdNoPad != b64Std {
		if start, end, viewLabel, ok := indexEncodedTokenView(b64StdNoPad, texts, encodedTokenBase64Std); ok {
			return knownSecretMatch{encoding: encodingBase64}, start, end, viewLabel, true
		}
	}

	// Base64 URL-safe (padded + unpadded).
	b64URL := encodings.base64URL
	b64URLNoPad := encodings.base64URLNoPad
	if b64URL != b64Std {
		if start, end, viewLabel, ok := indexAnyView(b64URL, texts); ok {
			return knownSecretMatch{encoding: "base64url"}, start, end, viewLabel, true
		}
	}
	if b64URLNoPad != b64StdNoPad {
		if start, end, viewLabel, ok := indexAnyView(b64URLNoPad, texts); ok {
			return knownSecretMatch{encoding: "base64url"}, start, end, viewLabel, true
		}
	}
	if b64URL != b64Std {
		if start, end, viewLabel, ok := indexEncodedTokenView(b64URL, texts, encodedTokenBase64URL); ok {
			return knownSecretMatch{encoding: "base64url"}, start, end, viewLabel, true
		}
	}
	if b64URLNoPad != b64StdNoPad {
		if start, end, viewLabel, ok := indexEncodedTokenView(b64URLNoPad, texts, encodedTokenBase64URL); ok {
			return knownSecretMatch{encoding: "base64url"}, start, end, viewLabel, true
		}
	}

	// Hex (case-insensitive via pre-lowered texts).
	hexEnc := encodings.hex
	if start, end, viewLabel, ok := indexAnyView(hexEnc, lowerTexts); ok {
		return knownSecretMatch{encoding: encodingHex}, start, end, viewLabel, true
	}

	// Delimiter-separated hex variants for env/file secret detection.
	// Matches all formats that normalizeHex can strip.
	for _, candidate := range encodings.hexDelimited {
		if start, end, viewLabel, ok := indexAnyView(candidate, lowerTexts); ok {
			return knownSecretMatch{encoding: encodingHex}, start, end, viewLabel, true
		}
	}
	if start, end, viewLabel, ok := indexHexTokenView(hexEnc, lowerTexts); ok {
		return knownSecretMatch{encoding: encodingHex}, start, end, viewLabel, true
	}

	for _, candidate := range encodings.decimal {
		if start, end, viewLabel, ok := indexAnyView(candidate, texts); ok {
			return knownSecretMatch{encoding: encodingDecimal}, start, end, viewLabel, true
		}
	}

	// Base32 standard (padded + unpadded).
	b32Std := encodings.base32Std
	b32NoPad := encodings.base32NoPad
	if start, end, viewLabel, ok := indexAnyView(b32Std, texts); ok {
		return knownSecretMatch{encoding: encodingBase32}, start, end, viewLabel, true
	}
	if b32NoPad != b32Std {
		if start, end, viewLabel, ok := indexAnyView(b32NoPad, texts); ok {
			return knownSecretMatch{encoding: encodingBase32}, start, end, viewLabel, true
		}
	}
	if start, end, viewLabel, ok := indexEncodedTokenView(b32Std, texts, encodedTokenBase32); ok {
		return knownSecretMatch{encoding: encodingBase32}, start, end, viewLabel, true
	}
	if b32NoPad != b32Std {
		if start, end, viewLabel, ok := indexEncodedTokenView(b32NoPad, texts, encodedTokenBase32); ok {
			return knownSecretMatch{encoding: encodingBase32}, start, end, viewLabel, true
		}
	}

	return knownSecretMatch{}, 0, 0, "", false
}

// nonSecretEnvNames lists environment variable names that are never secrets.
// These are well-known system/shell/runtime variables whose values (paths,
// locale strings, color codes) routinely exceed the length and entropy
// thresholds but carry zero secret content. Skipping them prevents false
// positives when agents legitimately send values like $PWD in tool arguments.
var nonSecretEnvNames = map[string]struct{}{
	// Working directory and paths
	"PWD": {}, "OLDPWD": {}, "HOME": {}, "PATH": {},
	"TMPDIR": {}, "TEMP": {}, "TMP": {},
	// POSIX "last command" variable - bash sets $_ to the absolute path
	// of the previously executed command. High-entropy binary path leaks
	// into scans whenever the parent shell ran something like
	// /usr/local/bin/go test. Not a secret, never has been.
	"_": {},
	// User identity (public, not secret)
	"USER": {}, "LOGNAME": {}, "USERNAME": {}, "HOSTNAME": {}, "HOST": {},
	// Shell and terminal
	"SHELL": {}, "SHLVL": {}, "TERM": {}, "TERM_PROGRAM": {},
	"COLORTERM": {}, "COLORFGBG": {},
	// Locale and time zone. A TZ name such as an IANA zone ID clears the
	// length and entropy floors but is public configuration.
	"LANG": {}, "LANGUAGE": {}, "TZ": {},
	// Proxy bypass lists hold host names and CIDRs, never credentials. The
	// proxy URL variables themselves can carry userinfo and stay scanned.
	"NO_PROXY": {}, "NPM_CONFIG_NOPROXY": {},
	// Display
	"DISPLAY": {}, "WAYLAND_DISPLAY": {},
	// Editor
	"EDITOR": {}, "VISUAL": {}, "PAGER": {}, "LESS": {},
	// Color codes (LS_COLORS is often very long and high-entropy)
	"LS_COLORS": {}, "LSCOLORS": {},
	// D-Bus / SSH agent (socket paths, not credentials)
	"DBUS_SESSION_BUS_ADDRESS": {}, "SSH_AUTH_SOCK": {},
	// Public GitHub Actions metadata URLs. These values are fixed service
	// endpoints, not credentials, and frequently appear in legitimate traffic.
	"GITHUB_API_URL": {}, "GITHUB_GRAPHQL_URL": {}, "GITHUB_SERVER_URL": {},
	// Language runtimes (paths, not secrets)
	"GOPATH": {}, "GOROOT": {}, "GOBIN": {},
	"PYTHONPATH": {}, "PYTHONHOME": {}, "NODE_PATH": {},
	"MANPATH": {}, "INFOPATH": {},
	// Prompt strings
	"PS1": {}, "PS2": {}, "PS3": {}, "PS4": {},
	// Windows equivalents (matched case-insensitively via ToUpper)
	"USERPROFILE": {}, "APPDATA": {}, "LOCALAPPDATA": {},
	"PROGRAMFILES": {}, "PROGRAMDATA": {},
	"SYSTEMROOT": {}, "WINDIR": {}, "COMSPEC": {},
	"COMPUTERNAME": {}, "PATHEXT": {}, "SESSIONNAME": {},
}

// nonSecretEnvPrefixes lists prefixes for env var names that are never secrets.
// Matched against the uppercased variable name (case-insensitive).
var nonSecretEnvPrefixes = []string{
	"LC_",  // LC_ALL, LC_CTYPE, LC_MESSAGES, etc.
	"XDG_", // XDG_DATA_HOME, XDG_RUNTIME_DIR, etc.
}

// isNonSecretEnvName returns true if the environment variable name is a
// well-known non-secret variable that should be excluded from leak detection.
// Comparison is case-insensitive: on Windows, env var names like "Path" and
// "UserProfile" are common mixed-case variants of the uppercase originals.
func isNonSecretEnvName(name string) bool {
	upper := strings.ToUpper(name)
	if _, ok := nonSecretEnvNames[upper]; ok {
		return true
	}
	for _, prefix := range nonSecretEnvPrefixes {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

// envLeakMinEntropy is the Shannon-entropy floor (bits/char) above which an
// env-variable value is treated as secret-shaped. Single source of truth shared
// by extractEnvSecrets (whole-value filter) and looksLikeOpaqueToken (per-segment
// guard) so the two stay consistent.
const envLeakMinEntropy = 3.0

// minOpaqueTokenLen is the component length at or above which a single-component,
// slash-prefixed colon-list segment is treated as a possible opaque secret token
// rather than a short directory name. Short PATH dirs (/bin, /sbin, /opt) fall
// below it and stay recognised as path components.
const minOpaqueTokenLen = 16

// looksLikeOpaqueToken reports whether a colon-list segment (already known to
// begin with "/") is shaped like an opaque secret token rather than a directory
// component. A genuine directory entry is either multi-component (/usr/local/bin,
// has an inner separator) or a short name (/bin, /sbin); a smuggled token is a
// single long, high-entropy blob (/K7MDENGbPxRfiCYzQ). Used to stop a PATH-like
// wrapper from skipping a value that the single-value branch would keep scannable.
func looksLikeOpaqueToken(seg string) bool {
	body := strings.TrimPrefix(seg, "/")
	if strings.Contains(body, "/") {
		return false // multi-component path, not a single opaque token
	}
	return len(body) >= minOpaqueTokenLen && ShannonEntropy(body) > envLeakMinEntropy
}

// isPathShapedValue reports whether an environment-variable value looks like a
// multi-component filesystem path (or a colon-separated list of paths) rather
// than a secret. extractEnvSecrets uses it to keep path-valued variables out of
// the env-leak matcher set: a path the agent references during normal operation
// is not an exfiltrated secret, and a deep directory path carries enough Shannon
// entropy to slip past the entropy filter and become a spurious matcher.
// Matching is on value SHAPE, not variable name, because the name skip-list is
// incomplete — it misses HERMES_HOME, NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, and
// any other path-valued variable a deployment introduces.
//
// Recognised shapes: a multi-component value beginning with "/" or "~/", a
// "/"-prefixed colon list (PATH, LD_LIBRARY_PATH), or a conservative Windows
// drive or UNC path (see isWindowsPathShapedValue). Slash-prefixed opaque tokens
// are left in the matcher set, as are values containing '+' or '=' because those
// are common in encoded secrets. Skipping a value is fail-open for a secret
// shaped exactly like a qualifying path; the shapes stay narrow for that reason.
func isPathShapedValue(value string) bool {
	// Reject control bytes in the raw value before trimming, for every branch:
	// trimming a leading tab or trailing newline must not turn a value that is
	// not a clean path into an exempt one.
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	v := strings.TrimSpace(value)
	if v == "" {
		return false
	}
	if strings.ContainsAny(v, "+=") {
		return false
	}

	// Checked before the colon-list branch, which rejects the drive colon.
	if isWindowsPathShapedValue(value) {
		return true
	}

	// Colon-separated list where every element is an absolute path
	// (PATH-style). Checked first so multi-path lists aren't missed.
	if strings.Contains(v, ":") {
		for _, seg := range strings.Split(v, ":") {
			if seg == "" || !strings.HasPrefix(seg, "/") {
				return false
			}
			// A slash-prefixed opaque token riding in a PATH-like wrapper
			// (e.g. "/usr/bin:/K7MDENGbPxRfiCYzQ") must not be skipped: the
			// single-value branch keeps such tokens scannable, so the list
			// branch has to as well, or the wrapper becomes an exfil bypass.
			if looksLikeOpaqueToken(seg) {
				return false
			}
		}
		return true
	}

	// Single absolute or home-relative path. Require at least one directory
	// separator after the prefix so "/opaque-token-value" stays scannable.
	if strings.HasPrefix(v, "~/") {
		rest := strings.TrimPrefix(v, "~/")
		return strings.Contains(rest, "/") || strings.HasPrefix(rest, ".")
	}
	if strings.HasPrefix(v, "/") {
		return strings.Contains(strings.TrimPrefix(v, "/"), "/")
	}
	return false
}

// windowsPathRejectChars are rejected anywhere in a Windows path component:
// the characters Microsoft's file-naming rules reserve (< > : " / | ? *; the
// backslash is the separator) plus characters common in query strings and
// encoded values but rare in an ordinary path (% & # ; + =).
const windowsPathRejectChars = `<>:"/|?*%&#;+=`

// Minimum component counts after the prefix. A shallow path ("C:\token" or
// "\\host\share") stays scannable, matching the Unix branch's rule that a
// single component after the root is treated as a possible token.
const (
	minWindowsDriveComponents = 2 // C:\dir\file
	minWindowsUNCComponents   = 4 // \\server\share\dir\file
)

// isWindowsPathShapedValue reports whether v is an absolute Windows drive path
// (C:\dir\file) or UNC path (\\server\share\dir\file) in a conservative
// subset of what Windows accepts: backslash separators only, every component
// non-empty, no "." or ".." component, no control characters, and none of
// windowsPathRejectChars. That subset excludes drive-relative ("C:dir") and
// root-relative ("\dir") forms, device and extended prefixes ("\\?\",
// "\\.\"), mixed separators, extra colons, and lists. Spaces and non-ASCII
// letters are allowed. Nothing is decoded or checked against the filesystem.
func isWindowsPathShapedValue(v string) bool {
	if !utf8.ValidString(v) {
		return false
	}
	// Check the original value before trimming: whitespace controls must not
	// turn a non-path secret into an exempt path.
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	v = strings.TrimSpace(v)
	var rest string
	minComponents := minWindowsDriveComponents
	switch {
	case len(v) >= 3 && v[1] == ':' && v[2] == '\\' &&
		((v[0] >= 'A' && v[0] <= 'Z') || (v[0] >= 'a' && v[0] <= 'z')):
		rest = v[3:]
	case strings.HasPrefix(v, `\\`):
		rest = v[2:]
		minComponents = minWindowsUNCComponents
	default:
		return false
	}
	components := strings.Split(rest, `\`)
	if len(components) < minComponents {
		return false
	}
	for _, c := range components {
		if c == "" || c == "." || c == ".." || strings.ContainsAny(c, windowsPathRejectChars) {
			return false
		}
	}
	return true
}

// extractEnvSecrets filters environment variables for likely secrets.
// Returns values >= minLen chars with Shannon entropy >3.0.
// Skips well-known non-secret variable names (PWD, PATH, HOME, etc.) and
// path-shaped values (see isPathShapedValue) to avoid false positives on paths
// and locale strings.
func extractEnvSecrets(minLen int) []string {
	if minLen <= 0 {
		minLen = 16
	}

	var secrets []string
	for _, env := range os.Environ() {
		parts := strings.SplitN(env, "=", 2)
		if len(parts) != 2 {
			continue
		}

		name := parts[0]
		value := parts[1]

		// Skip well-known non-secret variables (paths, locale, shell config).
		if isNonSecretEnvName(name) {
			continue
		}

		// Skip path-shaped values regardless of variable name. Deep paths
		// carry high entropy and would otherwise become spurious matchers
		// that flag the agent's own normal path references as leaks.
		if isPathShapedValue(value) {
			continue
		}

		if len(value) < minLen {
			continue
		}

		if ShannonEntropy(value) > envLeakMinEntropy {
			secrets = append(secrets, value)
		}
	}

	return secrets
}

// dedupSecrets removes duplicates from fileSecrets: both against envSecrets
// (preventing double-scanning) and within fileSecrets itself.
func dedupSecrets(fileSecrets, envSecrets []string) []string {
	existing := make(map[string]struct{}, len(envSecrets)+len(fileSecrets))
	for _, s := range envSecrets {
		existing[s] = struct{}{}
	}
	var result []string
	for _, s := range fileSecrets {
		if _, ok := existing[s]; !ok {
			existing[s] = struct{}{}
			result = append(result, s)
		}
	}
	return result
}

const (
	maxSecretsFileLineLen = 4096
	maxSecretsFileEntries = 1000
)

// LoadSecretsFile reads explicit secret values from a file, one per line.
// Lines starting with # (after optional whitespace) are comments.
// Blank lines, null-byte lines, and lines below minLen are skipped.
// The accepted-input bounds are maxSecretsFileLineLen bytes per line and
// maxSecretsFileEntries entries.
func LoadSecretsFile(path string, minLen int) ([]string, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("opening secrets file: %w", err)
	}
	defer func() { _ = f.Close() }()

	var (
		secrets []string
		lineNum int
		first   = true
	)

	sc := bufio.NewScanner(f)
	// Buffer must exceed maxSecretsFileLineLen so bufio.ErrTooLong cannot fire
	// for any line the explicit length guard would skip.
	const scanBufMax = maxSecretsFileLineLen*2 + 4096
	sc.Buffer(make([]byte, 0, scanBufMax), scanBufMax)

	for sc.Scan() {
		lineNum++
		line := sc.Text()

		// Strip UTF-8 BOM from first line.
		if first {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
			first = false
		}

		// Strip leading and trailing whitespace/tabs/CR.
		line = strings.TrimSpace(line)

		// Skip blank lines.
		if line == "" {
			continue
		}

		// Skip comment lines (# as first non-whitespace).
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			continue
		}

		// Reject lines with null bytes.
		if strings.ContainsRune(line, '\x00') {
			fmt.Fprintf(os.Stderr, "pipelock: warning: secrets_file line %d contains null byte, skipping\n", lineNum)
			continue
		}

		// Reject lines exceeding max length.
		if len(line) > maxSecretsFileLineLen {
			fmt.Fprintf(os.Stderr, "pipelock: warning: secrets_file line %d exceeds %d bytes, skipping\n", lineNum, maxSecretsFileLineLen)
			continue
		}

		// Skip values below minimum length.
		if len(line) < minLen {
			fmt.Fprintf(os.Stderr, "pipelock: warning: secrets_file line %d too short (%d < %d), skipping\n", lineNum, len(line), minLen)
			continue
		}

		// Enforce max entries.
		if len(secrets) >= maxSecretsFileEntries {
			fmt.Fprintf(os.Stderr, "pipelock: warning: secrets_file exceeds %d entries, ignoring remainder\n", maxSecretsFileEntries)
			break
		}

		secrets = append(secrets, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading secrets file: %w", err)
	}

	return secrets, nil
}

// buildPathEntropyExempt compiles a request_policy view used only to suppress
// path entropy on operator-governed paths. Compilation errors are config errors
// that config validation already rejects before New runs; if one slips through,
// return nil so path entropy stays fully active (fail secure, never fail open).
func buildPathEntropyExempt(cfg *config.Config) *reqpolicy.Matcher {
	m, err := reqpolicy.NewMatcher(&cfg.RequestPolicy)
	if err != nil {
		return nil
	}
	return m
}

const (
	queryEntropyKeyReasonPrefix   = "high entropy query key "
	queryEntropyParamReasonPrefix = "high entropy query param "
)

// queryParamPosition is the 1-based index of the first non-empty raw pair whose
// decoded key equals key. Zero means the key was not found. The key stays out
// of the reason: that string is copied into receipts and block responses.
func queryParamPosition(rawQuery, key string) int {
	for i, pair := range splitQueryEntropyPairs(rawQuery) {
		if pair.key == key {
			return i + 1
		}
	}
	return 0
}

// queryEntropyPositionReason names a query entropy block by parameter position.
// part is a scanner-generated view name, such as "DNS message", never request text.
func queryEntropyPositionReason(prefix string, position int, part string, entropy, threshold float64) string {
	if part == "" {
		return fmt.Sprintf("%sat position %d (%.2f > %.2f threshold)", prefix, position, entropy, threshold)
	}
	return fmt.Sprintf("%sat position %d %s (%.2f > %.2f threshold)", prefix, position, part, entropy, threshold)
}

func queryEntropyKeyBlock(position int, entropy, threshold float64) Result {
	return Result{
		Allowed: false,
		Reason:  queryEntropyPositionReason(queryEntropyKeyReasonPrefix, position, "", entropy, threshold),
		Scanner: ScannerEntropy,
		Class:   ClassHeuristicEntropy,
		Score:   math.Min(entropy/8.0, 1.0),
	}
}

// checkEntropy calculates Shannon entropy on URL path segments and query values.
// Domains listed in subdomain_entropy_exclusions skip path entropy checks only
// (APIs that use high-entropy subdomains often embed tokens in URL paths too).
// Domains listed in query_entropy_exclusions skip query parameter entropy
// checks only (well-known APIs whose contract embeds high-entropy material
// in query strings by design, e.g. S3 pre-signed URLs with X-Amz-Signature
// and response-content-disposition). The two lists are independent: a host
// listed only in subdomain_entropy_exclusions still has its query parameters
// scanned, and vice versa.
func (s *Scanner) checkEntropy(parsed *url.URL) Result {
	return s.checkEntropyWithContext(context.Background(), parsed)
}

type issuerHostAllowanceContextKey struct{}

// WithIssuerHostAllowance scopes issuer evidence for one exact host to this
// scan only. Only the heuristic subdomain-label entropy finding consults it:
// the structural encoded-label findings are concrete evidence and stay
// enforced, as does every other check on the URL. The caller must verify that
// the evidence names this exact request, not merely this host.
func WithIssuerHostAllowance(ctx context.Context, allows func(hostname string) bool) context.Context {
	return context.WithValue(ctx, issuerHostAllowanceContextKey{}, allows)
}

func (s *Scanner) checkSubdomainEntropyWithContext(ctx context.Context, hostname string) Result {
	result := s.checkSubdomainEntropy(hostname)
	if result.Allowed || !result.IsEntropyOnly() {
		return result
	}
	if allows, ok := ctx.Value(issuerHostAllowanceContextKey{}).(func(string) bool); ok && allows(hostname) {
		return Result{Allowed: true, relief: true}
	}
	return result
}

type issuerQueryAllowanceContextKey struct{}

// issuerQueryAllowed reports whether the request context carries an issuer
// allowance for this exact decoded key and value. Only query-value entropy
// consults it; every other scanner still runs on the value.
func issuerQueryAllowed(ctx context.Context, key, value string) bool {
	allows, ok := ctx.Value(issuerQueryAllowanceContextKey{}).(func(string, string) bool)
	return ok && allows(key, value)
}

// WithIssuerQueryAllowance scopes an observed issuer value to this scan only.
// The caller must verify the issuing origin and identity before supplying it.
func WithIssuerQueryAllowance(ctx context.Context, allows func(key, value string) bool) context.Context {
	return context.WithValue(ctx, issuerQueryAllowanceContextKey{}, allows)
}

type issuerQueryReplayAllowanceContextKey struct{}

// WithIssuerQueryReplayAllowance supplies exact replay evidence for this scan.
// Only ordinary query-value entropy consults it. The caller binds the evidence
// to the session and origin that previously received the whole value.
func WithIssuerQueryReplayAllowance(ctx context.Context, allows func(value string) bool) context.Context {
	return context.WithValue(ctx, issuerQueryReplayAllowanceContextKey{}, allows)
}

// issuerQueryReplayRelieves applies replay relief to a whole-value score
// only. A value carrying a nested URL keeps its per-component checks, so a
// replayed URL cannot carry an opaque path, host, or key to another service.
func issuerQueryReplayRelieves(ctx context.Context, value string) bool {
	if _, nested := parseEntropyNestedURL(value); nested {
		return false
	}
	return issuerQueryReplayAllowed(ctx, value)
}

func issuerQueryReplayAllowed(ctx context.Context, value string) bool {
	allows, ok := ctx.Value(issuerQueryReplayAllowanceContextKey{}).(func(string) bool)
	return ok && allows(value)
}

type issuerJoinedViewAllowanceContextKey struct{}

// IssuerJoinedViewAllowance reports, for one request, whether every query
// value and the whole escaped path were issued to this session by the
// destination origin itself. query receives the scanner's own decoded parse,
// so the caller judges exactly the values the joined views would combine.
type IssuerJoinedViewAllowance func(escapedPath string, query url.Values) (queryIssued, pathIssued bool)

// WithIssuerJoinedViewAllowance scopes issuer evidence to the URL DLP views
// that JOIN separate components: the ordered query-value concatenation, its
// decoded and noise-stripped variants, the bounded query subsequence search,
// and (only when the path is issued as well) the path-to-query seam.
//
// A value an origin served, returned to that same origin, tells it nothing it
// did not already know. When every value being joined is such a value, a
// pattern that matches only their concatenation (two adjacent numeric record
// IDs passing a Luhn check, say) is an artifact of the join, not a secret
// leaving. Each value is still scanned on its own by every pattern, and the
// core floor, canaries, env and file leak detection, path and hostname views
// are untouched. One value without evidence keeps every joined view, so a
// secret split across an issued value and an agent-chosen one still matches.
func WithIssuerJoinedViewAllowance(ctx context.Context, allows IssuerJoinedViewAllowance) context.Context {
	return context.WithValue(ctx, issuerJoinedViewAllowanceContextKey{}, allows)
}

// issuerJoinedViewsIssued evaluates the request's joined-view allowance. The
// query must parse cleanly and carry at least two values: anything the
// standard parser drops or rejects (a ';' separator, a malformed escape) gets
// no relief, because the joined views would then combine values the evidence
// never saw. The seam needs both the path and every query value issued.
func issuerJoinedViewsIssued(ctx context.Context, parsed *url.URL) (queryIssued, seamIssued bool) {
	allows, ok := ctx.Value(issuerJoinedViewAllowanceContextKey{}).(IssuerJoinedViewAllowance)
	if !ok || allows == nil || parsed == nil || parsed.RawQuery == "" {
		return false, false
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil || len(query) == 0 {
		return false, false
	}
	queryIssued, pathIssued := allows(parsed.EscapedPath(), query)
	return queryIssued, queryIssued && pathIssued
}

type issuerPathAllowanceContextKey struct{}

// issuerPathAllowed reports whether the request context carries an issuer
// allowance for this exact escaped request path. Only path-segment entropy
// consults it.
func issuerPathAllowed(ctx context.Context, escapedPath string) bool {
	allows, ok := ctx.Value(issuerPathAllowanceContextKey{}).(func(string) bool)
	return ok && allows(escapedPath)
}

// WithIssuerPathAllowance scopes an observed issuer path to this scan only: a
// path the origin itself linked to. The caller must verify that the origin
// that served the link is the origin being scanned, and that the allowance
// names the whole path, so a linked prefix does not admit a longer path.
func WithIssuerPathAllowance(ctx context.Context, allows func(escapedPath string) bool) context.Context {
	return context.WithValue(ctx, issuerPathAllowanceContextKey{}, allows)
}

type issuerSegmentAllowanceContextKey struct{}

// issuerSegmentAllowed reports whether the request context carries an issuer
// allowance for this one decoded path segment.
func issuerSegmentAllowed(ctx context.Context, segment string) bool {
	allows, ok := ctx.Value(issuerSegmentAllowanceContextKey{}).(func(string) bool)
	return ok && allows(segment)
}

// WithIssuerSegmentAllowance scopes server-issued object IDs to this scan
// only. Each allowed segment is skipped by path-segment entropy and nothing
// else; every other segment of the same path is still scored. The caller must
// verify the ID was issued by the origin being scanned.
func WithIssuerSegmentAllowance(ctx context.Context, allows func(segment string) bool) context.Context {
	return context.WithValue(ctx, issuerSegmentAllowanceContextKey{}, allows)
}

// entropyQueryValues parses a raw query for the entropy heuristic. url.ParseQuery
// silently drops any pair whose key or value carries a malformed percent
// escape, which would let a secret skip inspection by appending "%ZZ". Pairs
// that fail to decode are therefore kept with their raw, undecoded key and
// value so they reach the same entropy checks and exclusions as decoded pairs.
// Pairs containing ';' are left to scanAmbiguousRawQueryWithContext, matching
// url.ParseQuery.
func entropyQueryValues(rawQuery string) url.Values {
	if values, err := url.ParseQuery(rawQuery); err == nil {
		return values
	}
	values := make(url.Values)
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" || strings.Contains(pair, ";") {
			continue
		}
		rawKey, rawValue, _ := strings.Cut(pair, "=")
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			key = rawKey
		}
		value, err := url.QueryUnescape(rawValue)
		if err != nil {
			value = rawValue
		}
		values[key] = append(values[key], value)
	}
	return values
}

func (s *Scanner) checkEntropyWithContext(ctx context.Context, parsed *url.URL) Result {
	return s.checkEntropyWithContextAt(ctx, parsed, s.currentTime())
}

func (s *Scanner) checkEntropyWithContextAt(ctx context.Context, parsed *url.URL, now time.Time) (result Result) {
	relieved := false
	var pathIDScope string
	defer func() {
		result.relief = relieved
		result.PathIDScope = pathIDScope
	}()
	if s.entropyThreshold <= 0 {
		return Result{Allowed: true}
	}

	if result := s.checkUserinfoEntropy(parsed); !result.Allowed {
		return result
	}

	hostname := parsed.Hostname()
	excludedPath := s.isExcludedFromSubdomainEntropy(hostname)
	excludedQuery := s.isExcludedFromQueryEntropy(hostname)

	// Path entropy is also skipped when the operator already governs this
	// exact host+path with a request_policy route (explicit host + path
	// constraints). The blunt entropy heuristic is redundant on paths the
	// operator inspects by rule, and it false-positives on legitimate
	// high-entropy REST resource ids. This is path-only: it never affects
	// query entropy (below), subdomain entropy, DLP, or SSRF.
	routeExemptPath := s.pathEntropyExempt.PathEntropyExempt(hostname, parsed.Path)

	var path string
	skipPath := excludedPath || routeExemptPath
	if !skipPath {
		path, pathIDScope, skipPath = s.pathEntropyPolicyAt(parsed, now)
	}

	// Check path segments (skipped for excluded domains).
	if !skipPath {
		// Only entropy is relieved for a path the same origin issued: the rest
		// of the pipeline already ran or still runs on this URL.
		entropy, blocked := s.requestPathEntropy(path, nil)
		if blocked && issuerPathAllowed(ctx, parsed.EscapedPath()) {
			blocked = false
			relieved = true
		}
		if blocked {
			// Rescore without the segments the origin issued as object IDs;
			// any other high-entropy segment still blocks.
			entropy, blocked = s.requestPathEntropy(path, func(segment string) bool {
				allowed := issuerSegmentAllowed(ctx, segment)
				relieved = relieved || allowed
				return allowed
			})
		}
		if blocked {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("high entropy path segment (%.2f > %.2f threshold)", entropy, s.entropyThreshold),
				Scanner: ScannerEntropy,
				Class:   ClassHeuristicEntropy,
				Score:   math.Min(entropy/8.0, 1.0), // normalize to 0-1
			}
		}
	}

	// Check query parameter keys and values. Query entropy exclusions skip
	// only the entropy heuristic; DB-URI SSRF guards still run because they
	// protect a separate network-control invariant.
	// Keys are checked too - secrets can be stuffed into parameter names.
	if strings.Contains(parsed.RawQuery, ";") {
		ambiguous, blocked := s.scanAmbiguousRawQueryWithContext(ctx, parsed.RawQuery, !excludedQuery)
		relieved = relieved || ambiguous.relief
		if blocked {
			return ambiguous
		}
	}
	query := entropyQueryValues(parsed.RawQuery)
	s256 := pkceExemptionApplies(query[pkceMethodParam], query[pkceChallengeParam])
	dohMsg, dohQuery := parseDNSQuery(parsed.RawQuery)
	for key, values := range query {
		if !excludedQuery && len(key) >= s.entropyMinLen {
			entropy := ShannonEntropy(key)
			if entropy > s.entropyThreshold {
				return queryEntropyKeyBlock(queryParamPosition(parsed.RawQuery, key), entropy, s.entropyThreshold)
			}
		}
		for _, v := range values {
			if result, blocked := unsafeDatabaseURIQueryValueResult(v); blocked {
				return result
			}
			if excludedQuery || isPKCES256Challenge(key, v, s256) {
				continue
			}
			if dohQuery && key == dnsQueryParam {
				if finding, blocked := s.dnsMessageEntropy(dohMsg); blocked {
					if s.isQueryEntropyParamExcludedAt(parsed, key, now) {
						relieved = true
						continue
					}
					return s.queryEntropyParamResult(queryParamPosition(parsed.RawQuery, key), finding)
				}
				continue
			}
			if finding, blocked := s.queryValueEntropy(v, 0); blocked {
				if s.isQueryEntropyParamExcludedAt(parsed, key, now) || issuerQueryAllowed(ctx, key, v) ||
					s.queryValueIsAudienceCredentialAt(parsed.String(), v, now) || s.releaseGrantSASQueryValueAllowedAt(parsed, key, now) ||
					nativeOAuthQueryAllowed(ctx, key, v) || issuerQueryReplayRelieves(ctx, v) {
					relieved = true
					continue
				}
				return s.queryEntropyParamResult(queryParamPosition(parsed.RawQuery, key), finding)
			}
		}
	}

	return Result{Allowed: true}
}

func (s *Scanner) scanAmbiguousRawQueryWithContext(ctx context.Context, rawQuery string, scanEntropy bool) (result Result, blocked bool) {
	relieved := false
	defer func() { result.relief = relieved }()
	pairs := splitQueryEntropyPairs(rawQuery)
	s256 := pkceExemptionApplies(queryEntropyPairValues(pairs, pkceMethodParam), queryEntropyPairValues(pairs, pkceChallengeParam))
	for i, p := range pairs {
		key, value := p.key, p.value
		if scanEntropy && len(key) >= s.entropyMinLen {
			entropy := ShannonEntropy(key)
			if entropy > s.entropyThreshold {
				return queryEntropyKeyBlock(i+1, entropy, s.entropyThreshold), true
			}
		}
		if result, blocked := unsafeDatabaseURIQueryValueResult(value); blocked {
			return result, true
		}
		if !scanEntropy || isPKCES256Challenge(key, value, s256) {
			continue
		}
		if finding, blocked := s.queryValueEntropy(value, 0); blocked {
			if issuerQueryAllowed(ctx, key, value) {
				relieved = true
				continue
			}
			return s.queryEntropyParamResult(i+1, finding), true
		}
	}
	return Result{}, false
}

func strictQueryEntropyComponent(raw string) (string, bool) {
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		return "", false
	}
	return decoded, true
}

type queryEntropyParamExclusionKey struct {
	scheme string
	host   string
	path   string
	param  string
}

// pathEntropyExclusion is a compiled path-entropy exemption. A short list
// permits prefix and ID-slot matches in a single pass.
type pathEntropyExclusion struct {
	scheme        string
	host          string
	pathPrefix    string
	expires       string
	idScope       string
	pairedIDScope string
	idBounds      func(path, prefix string) []idSpan
}

func buildPathEntropyExclusions(entries []config.PathEntropyExclusion) []pathEntropyExclusion {
	if len(entries) == 0 {
		return nil
	}
	out := make([]pathEntropyExclusion, 0, len(entries))
	for _, entry := range entries {
		// An entry with no host or no prefix would match every path on every
		// host, which is a host-wide exemption wearing a scoped name. Drop it
		// here as well as rejecting it in validation, so a config that somehow
		// reaches the scanner cannot silently disable the gate.
		// Normalize the host BEFORE testing it, not after. Checking the raw
		// value first let "." survive as non-empty and then normalize to "",
		// which the predicate now also rejects; doing both means neither the
		// order here nor the predicate alone is load-bearing.
		// The RAW host is gated before folding, matching validation. Without
		// it an unvalidated Config could install an exemption for a folded
		// ASCII host the operator never wrote, since some non-ASCII runes fold
		// into ASCII.
		if config.RawHostASCIIError(entry.Host) != nil {
			continue
		}
		host := config.NormalizeHostPattern(entry.Host)
		prefix := strings.TrimSpace(entry.PathPrefix)
		if host == "" || prefix == "" {
			continue
		}
		// A bare / prefix exempts every path on the host, which is the same
		// over-broad exemption in a different spelling, so it is dropped for the
		// same reason. Validation rejects it, but this defense exists precisely
		// for a Config that reached the scanner without it, and it was
		// previously incomplete: it caught the empty spellings and not this one.
		if prefix == "/" {
			continue
		}
		// The host pattern gets the SAME breadth test validation applies, from
		// the same predicate rather than a copy of it. Without this the builder
		// installed "*.com", which MatchDomain matches against every .com host,
		// so a route prefix could exempt requests far outside the intended
		// domain. Porting three of validation's four over-broad spellings and
		// missing this one is what made a second round of this finding
		// necessary; calling the predicate removes the chance of a third.
		if config.HostPatternBreadthError(host) != nil {
			continue
		}
		scheme := strings.ToLower(strings.TrimSpace(entry.Scheme))
		if scheme == "" {
			scheme = config.QueryEntropyParamDefaultScheme
		}
		// Empty scheme is https. An explicit http entry matches cleartext only.
		// Any other scheme is dropped so an unvalidated Config cannot install
		// it. https and http do not cross-exempt: isPathEntropyExcluded
		// compares the scheme.
		if scheme != config.QueryEntropyParamDefaultScheme && scheme != "http" {
			continue
		}
		ex := pathEntropyExclusion{
			scheme:     scheme,
			host:       host,
			pathPrefix: prefix,
			expires:    strings.TrimSpace(entry.Expires),
		}
		if entry.GoogleEditorID || entry.GraphDriveID || entry.GraphItemID {
			switch {
			case entry.GoogleEditorID && !entry.GraphDriveID && !entry.GraphItemID && config.IsGoogleEditorIDRoute(scheme, host, prefix):
				ex.idBounds = googleEditorIDBounds
			case !entry.GoogleEditorID && entry.GraphItemID && config.IsGraphItemIDRoute(scheme, host, prefix, entry.GraphDriveID):
				if entry.GraphDriveID {
					ex.idBounds = graphDriveItemIDBounds
				} else {
					ex.idBounds = graphItemIDBounds
				}
			default:
				continue
			}
			entry.Scheme, entry.Host, entry.PathPrefix = scheme, host, prefix
			if entry.GraphDriveID && entry.GraphItemID {
				ex.pairedIDScope = entry.RouteScope()
				entry.GraphItemID = false
			}
			ex.idScope = entry.RouteScope()
		}
		out = append(out, ex)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// PathEntropyRefuses reports whether path entropy alone would refuse a request
// for target when no issuer evidence covers it. It decides nothing about a
// request: callers use it to keep evidence only for paths that need it.
func (s *Scanner) PathEntropyRefuses(target *url.URL) bool {
	if s == nil || target == nil || s.entropyThreshold <= 0 ||
		s.isExcludedFromSubdomainEntropy(target.Hostname()) ||
		s.pathEntropyExempt.PathEntropyExempt(target.Hostname(), target.Path) {
		return false
	}
	path, _, skip := s.pathEntropyPolicyAt(target, s.currentTime())
	if skip {
		return false
	}
	_, refused := s.requestPathEntropy(path, nil)
	return refused
}

func (s *Scanner) isPathEntropyExcluded(parsed *url.URL) bool {
	_, scope, skipAll := s.pathEntropyPolicyAt(parsed, s.currentTime())
	return skipAll || scope != ""
}

// pathEntropyPolicyAt returns the decoded path to score and the ID exclusion
// used, or skips the whole path for a matching literal prefix rule.
// Match against EscapedPath so an encoded separator cannot turn adjacent route
// tokens into the literal route that an operator or a shipped rule selected.
func (s *Scanner) pathEntropyPolicyAt(parsed *url.URL, now time.Time) (scoredPath, scope string, skipAll bool) {
	if parsed == nil {
		return "", "", false
	}
	scoredPath = parsed.Path
	if len(s.pathEntropyExclusions) == 0 {
		return scoredPath, "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := parsed.Hostname()
	path := parsed.EscapedPath()
	for _, ex := range s.pathEntropyExclusions {
		if ex.scheme != scheme || !config.ScannerExceptionActive(ex.expires, now) {
			continue
		}
		if !MatchDomain(host, ex.host) {
			continue
		}
		if ex.idScope == "" {
			if strings.HasPrefix(path, ex.pathPrefix) {
				return scoredPath, "", true
			}
			continue
		}
		if scope == "" && isDefaultEndpointPort(parsed, scheme) {
			if spans := ex.idBounds(path, ex.pathPrefix); len(spans) > 0 {
				// Keep every slash and leave the actual URL untouched. A second
				// occurrence of the same ID still reaches the scorer.
				// Remove right to left so decoded offsets remain valid.
				for i := len(spans) - 1; i >= 0; i-- {
					span := spans[i]
					scoredPath = scoredPath[:span.start] + scoredPath[span.end:]
				}
				scope = ex.idScope
				if len(spans) == 2 {
					scope = ex.pairedIDScope
				}
			}
		}
	}
	return scoredPath, scope, false
}

// Match only the b! plus 64 base64url characters shown in Get drive,
// example 2. This is a narrow example-based rule, not a general ID format.
// https://learn.microsoft.com/graph/api/drive-get?view=graph-rest-beta
var graphDriveIDPattern = regexp.MustCompile(`^b![A-Za-z0-9_-]{64}$`)

// idSpan is a half-open byte range in the decoded path, in path order.
type idSpan struct{ start, end int }

// https://learn.microsoft.com/graph/api/driveitem-get documents the addressing
// routes. The observed 01 + 32 base32 characters are a conservative subset.
var graphItemIDPattern = regexp.MustCompile(`^01[A-Z2-7]{32}$`)

func graphDriveIDBounds(path, prefix string) []idSpan {
	tail, matched := strings.CutPrefix(path, prefix)
	if !matched {
		return nil
	}
	segment, _, _ := strings.Cut(tail, "/")
	id, err := url.PathUnescape(segment)
	if err != nil || !graphDriveIDPattern.MatchString(id) {
		return nil
	}
	return []idSpan{{len(prefix), len(prefix) + len(id)}}
}

func graphDriveItemIDBounds(path, prefix string) []idSpan {
	drive := graphDriveIDBounds(path, prefix)
	if len(drive) == 0 {
		return nil
	}
	_, rest, _ := strings.Cut(path[len(prefix):], "/")
	tail, ok := strings.CutPrefix(rest, "items/")
	if !ok {
		return drive
	}
	return appendGraphItemID(drive, tail, drive[0].end+len("/items/"))
}

func graphItemIDBounds(path, prefix string) []idSpan {
	tail, ok := strings.CutPrefix(path, prefix)
	if !ok {
		return nil
	}
	return appendGraphItemID(nil, tail, len(prefix))
}

func appendGraphItemID(spans []idSpan, tail string, start int) []idSpan {
	segment, _, separated := strings.Cut(tail, "/")
	// The colon introducing a relative path (ID:/name: or ID%3A/name) stays scored.
	if separated {
		switch {
		case strings.HasSuffix(segment, ":"):
			segment = segment[:len(segment)-1]
		case len(segment) >= 3 && strings.EqualFold(segment[len(segment)-3:], "%3a"):
			segment = segment[:len(segment)-3]
		}
	}
	id, err := url.PathUnescape(segment)
	if err != nil || !graphItemIDPattern.MatchString(id) {
		return spans
	}
	return append(spans, idSpan{start, start + len(id)})
}

// googleEditorIDBounds matches the route in the escaped path and returns
// byte offsets into the decoded path. All bytes before the ID are literal ASCII.
func googleEditorIDBounds(path, prefix string) []idSpan {
	product, route, _ := strings.Cut(prefix[1:], "/")
	tail, ok := strings.CutPrefix(path, prefix[:len(product)+2])
	if !ok {
		return nil
	}
	if account, found := strings.CutPrefix(tail, "u/"); found {
		index, rest, separated := strings.Cut(account, "/")
		if !separated || index == "" {
			return nil
		}
		for i := range len(index) {
			if !isASCIIDigit(index[i]) {
				return nil
			}
		}
		tail = rest
	}
	tail, ok = strings.CutPrefix(tail, route)
	if !ok {
		return nil
	}
	// Docs, Sheets and Slides also put a published ID after /d/e/. Forms
	// already requires /d/e/ in its configured prefix. Drive has no /e/ form.
	if route == "d/" && product != "file" {
		tail = strings.TrimPrefix(tail, "e/")
	}
	escapedID, _, _ := strings.Cut(tail, "/")
	id, err := url.PathUnescape(escapedID)
	if err != nil || id == "" || strings.ContainsAny(iterativePercentDecode(id), "/\\") {
		return nil
	}
	start := len(path) - len(tail)
	return []idSpan{{start, start + len(id)}}
}

func buildQueryEntropyParamExclusions(entries []config.QueryEntropyParamExclusion) map[queryEntropyParamExclusionKey]string {
	if len(entries) == 0 {
		return nil
	}
	out := make(map[queryEntropyParamExclusionKey]string, len(entries))
	for _, entry := range entries {
		scheme := entry.Scheme
		if scheme == "" {
			scheme = config.QueryEntropyParamDefaultScheme
		}
		out[queryEntropyParamExclusionKey{
			scheme: strings.ToLower(scheme),
			host:   strings.TrimSuffix(strings.ToLower(entry.Host), "."),
			path:   entry.Path,
			param:  entry.Param,
		}] = strings.TrimSpace(entry.Expires)
	}
	return out
}

func (s *Scanner) isQueryEntropyParamExcluded(parsed *url.URL, param string) bool {
	return s.isQueryEntropyParamExcludedAt(parsed, param, s.currentTime())
}

func (s *Scanner) isQueryEntropyParamExcludedAt(parsed *url.URL, param string, now time.Time) bool {
	if len(s.queryParamExclusions) == 0 || parsed.User != nil {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if !isDefaultEndpointPort(parsed, scheme) {
		return false
	}
	host, ok := canonicalQueryEntropyRuntimeHost(parsed.Hostname())
	if !ok {
		return false
	}
	key := queryEntropyParamExclusionKey{
		scheme: scheme,
		host:   host,
		path:   parsed.EscapedPath(),
		param:  param,
	}
	if expires, ok := s.queryParamExclusions[key]; !ok || !config.ScannerExceptionActive(expires, now) {
		return false
	}
	return rawQueryHasSingleExactDecodedKey(parsed.RawQuery, param)
}

func canonicalQueryEntropyRuntimeHost(raw string) (string, bool) {
	host := strings.TrimSuffix(raw, ".")
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", false
	}
	normalized := strings.TrimSuffix(strings.ToLower(ascii), ".")
	if !wellFormedQueryEntropyDNSHost(normalized) {
		return "", false
	}
	return normalized, true
}

func wellFormedQueryEntropyDNSHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	return true
}

func isDefaultEndpointPort(parsed *url.URL, scheme string) bool {
	port := parsed.Port()
	if port == "" {
		return true
	}
	switch scheme {
	case "https":
		return port == "443"
	case "http":
		return port == "80"
	default:
		return false
	}
}

// rawQueryHasSingleExactDecodedKey reports whether exactly one query key
// decodes to param. The key may arrive percent-encoded: services such as
// OData APIs emit continuation links with "%24skiptoken" for "$skiptoken",
// and the configured name can never contain '%', so requiring the literal
// spelling made those exclusions unmatchable. Any other key decoding to the
// same name, in any spelling, is a duplicate and refuses the exclusion, so a
// second copy of the value cannot ride along unscanned.
func rawQueryHasSingleExactDecodedKey(rawQuery, param string) bool {
	if strings.Contains(rawQuery, ";") {
		return false
	}
	count := 0
	for rawQuery != "" {
		pair := rawQuery
		if i := strings.IndexByte(rawQuery, '&'); i >= 0 {
			pair = rawQuery[:i]
			rawQuery = rawQuery[i+1:]
		} else {
			rawQuery = ""
		}
		rawKey, _, _ := strings.Cut(pair, "=")
		decodedKey, err := url.QueryUnescape(rawKey)
		if err != nil {
			return false
		}
		if decodedKey != param {
			continue
		}
		count++
	}
	return count == 1
}

func isDatabaseURIScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "postgres", "postgresql", "mysql", "mongodb", "mongodb+srv", "redis", "rediss":
		return true
	default:
		return false
	}
}

func unsafeDatabaseURIQueryValueResult(value string) (Result, bool) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return Result{}, false
	}
	if !isDatabaseURIScheme(u.Scheme) {
		return Result{}, false
	}

	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	ip := net.ParseIP(host)
	if ip == nil {
		ip = destination.ParseIPLiteral(host)
	}
	if ip != nil {
		scannerLabel := ScannerSSRF
		reason := databaseURIQueryReasonPrefix + "IP literal host " + host
		if isCloudMetadataIP(ip) {
			scannerLabel = ScannerSSRFMetadata
			reason = databaseURIQueryReasonPrefix + "cloud metadata endpoint " + host
		}
		return Result{Allowed: false, Reason: reason, Scanner: scannerLabel, Score: 1.0}, true
	}
	if destination.IsCloudMetadataHost(host) {
		return Result{
			Allowed: false,
			Reason:  databaseURIQueryReasonPrefix + "cloud metadata hostname " + host,
			Scanner: ScannerSSRFMetadata,
			Score:   1.0,
		}, true
	}
	return Result{}, false
}

// payloadEntropyMinDecoded is the shortest decoded text treated as the
// payload of a base64 value. Shorter decodes are too small to judge.
const payloadEntropyMinDecoded = 8

// payloadEntropy measures what a URL segment or query value carries rather
// than how it is written. Applications routinely base64-encode ordinary
// identifiers (a UUID, a typed record id) into paths, and the encoding alone
// lifts Shannon entropy over the threshold even though the same text written
// plainly would pass. When value is base64 or base64url that decodes to
// printable ASCII, the decoded text is measured instead. Random bytes decode
// to non-printable data and keep the raw measurement, and decoded text is no
// more capable than the same text sent unencoded, so this adds no channel.
func payloadEntropy(value string) float64 {
	raw := ShannonEntropy(value)
	if decoded, ok := decodePrintableBase64(value); ok {
		if d := ShannonEntropy(decoded); d < raw {
			return d
		}
	}
	return raw
}

// isBase64AlphabetByte reports whether c belongs to the standard or URL-safe
// base64 alphabet, including padding.
func isBase64AlphabetByte(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	}
	return c == '+' || c == '/' || c == '-' || c == '_' || c == '='
}

// decodePrintableBase64 decodes value as standard or URL-safe base64, with or
// without padding, and reports the result only when it is printable ASCII of
// at least payloadEntropyMinDecoded bytes.
func decodePrintableBase64(value string) (string, bool) {
	for i := 0; i < len(value); i++ {
		if !isBase64AlphabetByte(value[i]) {
			return "", false
		}
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		b, err := enc.DecodeString(value)
		if err != nil || len(b) < payloadEntropyMinDecoded {
			continue
		}
		printable := true
		for _, c := range b {
			if c < 0x20 || c > 0x7e {
				printable = false
				break
			}
		}
		if printable {
			return string(b), true
		}
	}
	return "", false
}

func shouldSkipQueryValueEntropy(value string, entropy, threshold float64) bool {
	if entropy <= threshold || entropy > threshold+0.35 {
		return false
	}
	if isCredentiallessDatabaseURI(value, threshold) {
		return true
	}
	return isHumanReadableHyphenatedQueryValue(value)
}

func isCredentiallessDatabaseURI(value string, threshold float64) bool {
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if !isDatabaseURIScheme(u.Scheme) {
		return false
	}
	return isLowRiskDatabaseURIHost(u.Hostname(), threshold) && isLowRiskDatabaseURIPath(u.EscapedPath(), threshold)
}

func isLowRiskDatabaseURIHost(host string, threshold float64) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	if destination.ParseIPLiteral(host) != nil {
		return false
	}
	if destination.IsCloudMetadataHost(host) {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if len(label) >= 12 && ShannonEntropy(label) > threshold {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func isLowRiskDatabaseURIPath(path string, threshold float64) bool {
	if path == "" || path == "/" {
		return true
	}
	for _, segment := range strings.Split(strings.Trim(path, "/"), "/") {
		if segment == "" || len(segment) > 32 {
			return false
		}
		if len(segment) >= 12 && ShannonEntropy(segment) > threshold {
			return false
		}
		for _, r := range segment {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
				continue
			}
			return false
		}
	}
	return true
}

func isHumanReadableHyphenatedQueryValue(value string) bool {
	if len(value) > 40 || !strings.Contains(value, "-") || strings.ContainsAny(value, "_+/=") {
		return false
	}
	parts := strings.Split(value, "-")
	if len(parts) < 3 || len(parts) > 5 {
		return false
	}
	wordParts := 0
	yearParts := 0
	for _, part := range parts {
		if part == "" {
			return false
		}
		if isYearLike(part) {
			yearParts++
			if yearParts > 1 {
				return false
			}
			continue
		}
		if !isReadableLowerWord(part) {
			return false
		}
		wordParts++
	}
	return wordParts >= 3 && wordParts <= 4
}

func isYearLike(part string) bool {
	if len(part) != 4 {
		return false
	}
	for _, r := range part {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isReadableLowerWord(part string) bool {
	if len(part) < 3 || len(part) > 12 {
		return false
	}
	hasVowel := false
	consonantRun := 0
	for _, r := range part {
		if r < 'a' || r > 'z' {
			return false
		}
		if strings.ContainsRune("aeiouy", r) {
			hasVowel = true
			consonantRun = 0
			continue
		}
		consonantRun++
		if consonantRun > 4 {
			return false
		}
	}
	return hasVowel
}

// gluedWordBoundaryBody is the shipped word-boundary grammar with its leading
// \b removed. The match still uses candidateHasLeftBoundary. Card numbers and
// SSNs reject a glued digit because that digit lengthens the number. Twilio
// and Mailgun keep a glued digit: the body is a fixed prefix plus an exact
// length, and the trailing \b still rejects a longer blob.
func gluedWordBoundaryBody(regex string) (body string, rejectDigit bool, ok bool) {
	switch regex {
	case `\bSK[a-f0-9]{32}\b`, `\bkey-[a-zA-Z0-9]{32}\b`:
		return strings.TrimPrefix(regex, `\b`), false, true
	case `\b\d{3}-\d{2}-\d{4}\b`, jsonnumber.ShippedCardPattern, jsonnumber.LegacyCardPattern:
		return strings.TrimPrefix(regex, `\b`), true, true
	default:
		return "", false, false
	}
}

// providerSuffixHasKeyStrength is the boundary-failure check for the three
// shipped provider prefixes. The suffix must contain a digit and must not be
// hyphenated readable words (the PR #1391 prose shape). Entropy uses
// envLeakMinEntropy with >= because eight repeating symbols land on that
// floor: log2(8) == 3. looksLikeOpaqueToken uses a strict > for a different
// decision and is not this gate.
func providerSuffixHasKeyStrength(prefix, candidate string) bool {
	if len(candidate) < len(prefix) || !strings.EqualFold(candidate[:len(prefix)], prefix) {
		return false
	}
	suffix := candidate[len(prefix):]
	if !containsASCIIDigit(suffix) || providerSuffixIsHyphenatedProse(suffix) {
		return false
	}
	return ShannonEntropy(suffix) >= envLeakMinEntropy
}

func containsASCIIDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

func providerSuffixIsHyphenatedProse(suffix string) bool {
	parts := strings.Split(strings.ToLower(suffix), "-")
	if len(parts) < 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || (!isYearLike(part) && !isReadableLowerWord(part)) {
			return false
		}
	}
	return true
}

// ShannonEntropy calculates the Shannon entropy of a string in bits per character.
// English text: ~3.5-4.0, measured base64url resource identifiers: ~4.93-5.43,
// hex: ~4.0, encrypted: ~7.5-8.0.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}

	freq := make(map[rune]int)
	total := 0
	for _, ch := range s {
		freq[ch]++
		total++
	}

	entropy := 0.0
	length := float64(total)
	for _, count := range freq {
		p := float64(count) / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}

	return entropy
}

// domainCeilingReason names the key a per-domain ceiling actually counted.
// Both ceilings count by baseDomain so subdomain rotation cannot mint fresh
// budgets; naming only the requested host would suggest a per-host budget
// and hide that every sibling subdomain drew from the same one.
func domainCeilingReason(ceiling, hostname string) string {
	base := baseDomain(hostname)
	if base == hostname {
		return fmt.Sprintf("%s exceeded for %s", ceiling, hostname)
	}
	if net.ParseIP(base) != nil { // the same address written another way
		return fmt.Sprintf("%s exceeded for %s (request to %s)", ceiling, base, hostname)
	}
	return fmt.Sprintf("%s exceeded for %s (shared by %s and all its subdomains; request to %s)", ceiling, base, base, hostname)
}

// checkDataBudget enforces per-domain data transfer limits.
// Uses baseDomain normalization to prevent subdomain rotation bypass.
func (s *Scanner) checkDataBudget(hostname string) Result {
	if s.dataBudget == nil {
		return Result{Allowed: true}
	}
	domain := baseDomain(hostname)
	if !s.dataBudget.IsAllowed(domain) {
		return Result{
			Allowed: false,
			Reason:  domainCeilingReason("data budget", hostname),
			Scanner: ScannerDataBudget,
			Score:   0.8,
		}
	}
	return Result{Allowed: true}
}

// subdomainMinLabelLen is the minimum subdomain label length to check.
// Short labels (www, api, cdn) are normal and should not be flagged.
const subdomainMinLabelLen = 8

// Hostname-exfiltration heuristics. These catch DNS tunneling / exfiltration
// that the Shannon-entropy gate misses: hex labels top out at 4.0 bits/char
// (16 symbols), so a secret hex-encoded into a subdomain measures ~3.1 and
// never exceeds a 4.0 threshold. Two structural signals close that gap.
const (
	subdomainEncodedLabelReasonPrefix  = "encoded data in subdomain label"
	subdomainEncodedChunksReasonPrefix = "subdomain payload chunked across"

	// subdomainEncodedMinLen is the minimum length for a single subdomain
	// label to be flagged as encoded data when it is entirely hex or base32.
	// Set above typical short commit-SHA prefixes (7-12 chars) to limit false
	// positives on preview-deploy hostnames; operators with longer encoded
	// subdomains use subdomain_entropy_exclusions.
	subdomainEncodedMinLen = 14

	// Signal B flags DNS tunneling that chunks encoded data across several
	// labels (each individually low-entropy). It fires on either many encoded
	// chunks alone, or fewer chunks stacked in a deep hostname. Two short hash
	// labels in a shallow host (deadbeef.cafebabe.preview.example.com) stay
	// below both thresholds, and dictionary/hyphenated labels are never counted
	// as chunks. A chunk is a hex/base32 label >= subdomainChunkMinLen chars.
	subdomainExfilMinLabels  = 3 // outer gate: at least this many subdomain labels
	subdomainExfilManyChunks = 3 // clause 1: this many encoded chunks, any depth
	subdomainExfilDeepLabels = 4 // clause 2: this many subdomain labels …
	subdomainExfilDeepChunks = 2 // … carrying at least this many encoded chunks
	subdomainChunkMinLen     = 8
)

// isHexLabel reports whether s consists entirely of hexadecimal characters.
func isHexLabel(s string) bool {
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		case r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}

// base32MinDigits is the minimum number of base32 digit characters (2-7) a
// label must contain to be treated as encoded data. Real base32 data is ~19%
// digits, so a 16+ char token almost always carries several; requiring two
// avoids flagging ordinary words that happen to contain a single digit.
const base32MinDigits = 2

// isBase32Label reports whether s is an RFC 4648 base32 token. Matching is
// case-insensitive because hostnames are lowercased in transit (DNS is
// case-insensitive). At least base32MinDigits digit chars (2-7) must be present
// so ordinary words are not treated as encoded data.
func isBase32Label(s string) bool {
	digits := 0
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
		case r >= '2' && r <= '7':
			digits++
		default:
			return false
		}
	}
	return digits >= base32MinDigits
}

// isEncodedExfilLabel reports whether a subdomain label looks like a chunk of
// hex- or base32-encoded data long enough to carry an exfiltrated secret.
func isEncodedExfilLabel(label string) bool {
	if len(label) < subdomainEncodedMinLen {
		return false
	}
	return isHexLabel(label) || isBase32Label(label)
}

// looksEncodedChunk reports whether a subdomain label looks like one chunk of
// encoded data split across several labels (the DNS-tunneling shape). Shorter
// than isEncodedExfilLabel's single-label threshold because tunneling spreads
// the payload over many small labels.
func looksEncodedChunk(label string) bool {
	if len(label) < subdomainChunkMinLen {
		return false
	}
	return isHexLabel(label) || isBase32Label(label)
}

// checkSubdomainEntropy flags hostnames where subdomain labels contain
// high-entropy data, indicating base64/hex exfiltration via DNS queries.
// Only checks hostnames with 3+ labels (at least one subdomain beyond base domain).
// Excludes domains listed in subdomainExclusions (e.g., RunPod, cloud services
// that use high-entropy subdomains for legitimate purposes).
// Uses a separate threshold from query parameter entropy because subdomains
// have different baseline entropy - hex labels at 3.5-4.0 are suspicious
// in subdomains but common in query parameters.
func (s *Scanner) checkSubdomainEntropy(hostname string) Result {
	if s.subdomainEntropyThreshold <= 0 {
		return Result{Allowed: true}
	}
	hostname = strings.TrimSuffix(hostname, ".")

	// Skip IP addresses
	if net.ParseIP(hostname) != nil {
		return Result{Allowed: true}
	}

	// Skip domains on the exclusion list (exact match or wildcard suffix)
	if s.isExcludedFromSubdomainEntropy(hostname) {
		return Result{Allowed: true}
	}

	regDomain, err := publicsuffix.EffectiveTLDPlusOne(hostname)
	if unexpectedPublicSuffixLookup(hostname, err) {
		// Empty-label and invalid-suffix errors used to take the same allow
		// as "host is itself a public suffix". Only that benign miss has no
		// subdomain labels to score. Every other lookup error refuses.
		return publicSuffixLookupBlock()
	}
	if err != nil || regDomain == hostname {
		return Result{Allowed: true}
	}
	subdomainPart := strings.TrimSuffix(hostname, "."+regDomain)
	subdomainPart = strings.TrimSuffix(subdomainPart, ".")
	if subdomainPart == "" {
		return Result{Allowed: true}
	}
	// Subdomain labels carry the exfiltration payload; the registrable domain does not.
	subLabels := strings.Split(subdomainPart, ".")

	// Check all subdomain labels for high Shannon entropy.
	for _, label := range subLabels {
		if len(label) < subdomainMinLabelLen {
			continue
		}
		entropy := ShannonEntropy(label)
		if entropy > s.subdomainEntropyThreshold {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("high entropy subdomain label %q (%.2f > %.2f threshold)", label, entropy, s.subdomainEntropyThreshold),
				Scanner: ScannerSubdomainEntropy,
				Class:   ClassHeuristicEntropy,
				Score:   math.Min(entropy/8.0, 1.0),
			}
		}
	}

	// Signal A: a single long hex/base32 label. Encoded secrets in subdomains
	// sit at or below the entropy threshold (hex maxes at 4.0 bits/char), so
	// the entropy loop above misses them.
	for _, label := range subLabels {
		if isEncodedExfilLabel(label) {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("%s %q (possible DNS exfiltration)", subdomainEncodedLabelReasonPrefix, label),
				Scanner: ScannerSubdomainEntropy,
				Score:   0.85,
			}
		}
	}

	// Signal B: data chunked across several subdomain labels. Each chunk may be
	// individually low-entropy, so the entropy loop above misses them; the
	// signal is the structure — multiple encoded-looking labels stacked in one
	// hostname. Requiring several encoded chunks (not just length) avoids
	// flagging benign deep hostnames with dictionary or hyphenated labels.
	if len(subLabels) >= subdomainExfilMinLabels {
		encoded := 0
		for _, label := range subLabels {
			if looksEncodedChunk(label) {
				encoded++
			}
		}
		// Either many encoded chunks at any depth, or fewer chunks stacked in a
		// deep hostname. A shallow host with two short hash labels stays clean.
		manyChunks := encoded >= subdomainExfilManyChunks
		deepChunks := encoded >= subdomainExfilDeepChunks && len(subLabels) >= subdomainExfilDeepLabels
		if manyChunks || deepChunks {
			return Result{
				Allowed: false,
				Reason:  fmt.Sprintf("%s %d encoded labels of %d (possible DNS exfiltration)", subdomainEncodedChunksReasonPrefix, encoded, len(subLabels)),
				Scanner: ScannerSubdomainEntropy,
				Score:   0.8,
			}
		}
	}

	return Result{Allowed: true}
}

// matchesDomainList checks if the hostname matches any entry in a domain list.
// Supports exact hostnames and wildcard prefixes (*.example.com matches
// any subdomain of example.com, including example.com itself).
// All comparisons are case-insensitive with trailing-dot normalization.
func matchesDomainList(hostname string, domains []string) bool {
	host := strings.ToLower(strings.TrimSuffix(hostname, "."))
	for _, pattern := range domains {
		// Defensive: patterns should already be normalized by config.Validate(),
		// but we re-normalize here as defense-in-depth for security-sensitive matching.
		p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
		if p == "" {
			continue
		}
		// Wildcard prefix: *.example.com matches sub.example.com and example.com
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			base := p[2:]   // "example.com"
			if host == base || strings.HasSuffix(host, suffix) {
				return true
			}
			continue
		}
		// Exact match
		if host == p {
			return true
		}
	}
	return false
}

// isExcludedFromSubdomainEntropy checks if the hostname matches any subdomain
// entropy exclusion rule.
func (s *Scanner) isExcludedFromSubdomainEntropy(hostname string) bool {
	return matchesDomainList(hostname, s.subdomainExclusions)
}

// isExcludedFromQueryEntropy checks if the hostname matches any query entropy
// exclusion rule. Independent from subdomain entropy exclusion; both lists can
// be set or unset per host without affecting the other gate.
func (s *Scanner) isExcludedFromQueryEntropy(hostname string) bool {
	return matchesDomainList(hostname, s.queryExclusions)
}

// publicSuffixLookupFailedReason is the block text for an EffectiveTLDPlusOne
// error that is not the benign "host is itself a public suffix" miss. The
// hostname is not included: it is caller-controlled and this string is copied
// into receipts and block responses.
const publicSuffixLookupFailedReason = "public suffix lookup failed"

// unexpectedPublicSuffixLookup reports whether err is an EffectiveTLDPlusOne
// failure other than the documented benign case. That case is
// "publicsuffix: cannot derive eTLD+1": the host is a public suffix (com,
// co.uk, github.io) or an unmanaged single label (localhost, intranet), so
// there is no registrable parent and no subdomain to score. The library
// returns that when len(hostname) <= len(PublicSuffix(hostname)), after
// rejecting empty labels. The invalid-suffix error is a separate return
// and is not produced for any host the empty-label check accepts; it
// still fail-closes.
func unexpectedPublicSuffixLookup(hostname string, err error) bool {
	if err == nil {
		return false
	}
	if strings.HasPrefix(hostname, ".") || strings.HasSuffix(hostname, ".") || strings.Contains(hostname, "..") {
		return true
	}
	suffix, _ := publicsuffix.PublicSuffix(hostname)
	return len(hostname) > len(suffix)
}

func publicSuffixLookupBlock() Result {
	return Result{
		Allowed: false,
		Reason:  publicSuffixLookupFailedReason,
		Scanner: ScannerSubdomainEntropy,
		Score:   1.0,
	}
}

// baseDomain returns the registrable domain (eTLD+1) for budget tracking,
// stripping subdomains to prevent bypass via subdomain rotation.
// Uses the Mozilla Public Suffix List via golang.org/x/net/publicsuffix,
// which correctly handles ccTLDs (co.uk, com.au, gov.uk, etc.).
// IP addresses are returned in canonical form, and single-label hosts as-is.
// A trailing root dot, case difference, or IDN spelling names the same site,
// so the host is normalized before taking the registrable domain.
func baseDomain(hostname string) string {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if ip := destination.ParseIPLiteral(hostname); ip != nil {
		return ip.String()
	}
	if ascii, err := destination.LookupASCII(hostname); err == nil && ascii != "" {
		hostname = strings.ToLower(strings.TrimSuffix(ascii, "."))
		if ip := destination.ParseIPLiteral(hostname); ip != nil {
			return ip.String()
		}
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(hostname)
	if err != nil {
		// Fallback for single-label hosts (localhost, etc.)
		return hostname
	}
	return etld1
}

// MatchDomain checks if a hostname matches a pattern.
// Supports wildcard patterns like "*.example.com" which matches
// "sub.example.com", "a.b.example.com", and "example.com" itself.
// IP addresses only support exact match - wildcards are not applied to IPs
// to prevent false matches like "*.168.1.1" matching "192.168.1.1".
// The implementation now lives in internal/destination, which owns destination
// vocabulary. This remains the name every existing call site uses, so moving it
// does not touch the scanner, proxy, CLI, session or content-entropy consumers.
func MatchDomain(hostname, pattern string) bool {
	return destination.MatchDomain(hostname, pattern)
}

// queryValueDecodedTargets returns the decoded DLP views of one query value:
// every recursive base64, hex, and base32 decoding, and the HTML-entity
// decoding in both orders. Entities are decoded on the raw value and on each
// decoded result, so a value that is entity-escaped and then encoded is seen
// as well as one encoded and then entity-escaped. Configured DLP and the core
// floor both use it so they cannot drift apart.
func queryValueDecodedTargets(decoded string) []dlpTarget {
	return queryValueDecodedTargetsWithDecodes(decoded, nil)
}

func queryValueDecodedTargetsWithDecodes(decoded string, decodes *decodingMemo) []dlpTarget {
	if decodes != nil && decodes.minimumDecodedBytes > 0 && !cardDecodeMayFit(decoded, decodes.minimumDecodedBytes) {
		// decodeHTML below would still record text-view ancestry for decoded on
		// kind-sensitive plans even when no decode or HTML unescape can fire.
		decodes.reassemblyDerive(decoded, decoded)
		return nil
	}
	var targets []dlpTarget
	addDecoded := func(text string) {
		for _, d := range decodes.decode(text, true) {
			targets = append(targets, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
			if d.encoding == encodingUnicodeTags {
				for _, segment := range textDLPSegments(decodes.normalize(d.text)) {
					for _, nested := range decodes.decode(segment, true) {
						targets = append(targets, dlpTarget{nested.text, dlpViewLabel(nested.encoding), ""})
					}
				}
			}
			if h := decodes.decodeHTML(d.text); h != d.text {
				targets = append(targets, dlpTarget{h, dlpViewLabel(encodingHTML), d.text})
			}
		}
	}
	addDecoded(decoded)
	walkTextDLPSegments(decoded, func(segment string, _ int) bool {
		if segment != decoded {
			addDecoded(segment)
		}
		return true
	})
	// A malformed escape delimits independently encoded query runs. Keep
	// the intact view too; this does not filter arbitrary encoding junk.
	start := 0
	for i := 0; i < len(decoded); i++ {
		if decoded[i] != '%' {
			continue
		}
		if i+2 < len(decoded) && isHexDigitByte(decoded[i+1]) && isHexDigitByte(decoded[i+2]) {
			continue
		}
		if i > start {
			addDecoded(decoded[start:i])
		}
		start = min(i+3, len(decoded))
		i = start - 1
	}
	if start > 0 && start < len(decoded) {
		addDecoded(decoded[start:])
	}

	if htmlDecoded := decodes.decodeHTML(decoded); htmlDecoded != decoded {
		targets = append(targets, dlpTarget{htmlDecoded, dlpViewLabel(encodingHTML), decoded})
		addDecoded(htmlDecoded)
	}
	return targets
}

// decodeEncodingsInboundWalkTracked preserves response inspection accounting.
// Admitted views are appended to out; tag-segment walks retain prior admissions.
type inboundDecodeWalkOptions struct {
	ctx              context.Context
	compression      *compressionWalk
	includeURL       bool
	minPrefix        int
	withHTML         bool
	sources          *keywordDecodeSources
	reportWorkLimits bool
	probe            *knownPrefixProbe
	arenaWin         *arenaWindowBinding
	arenaShared      *sharedDecodes
}

func decodeEncodingsInboundWalkTracked(out []decodedResult, queue []string, start []decodedResult, seen *decodeSeen, opts inboundDecodeWalkOptions) ([]decodedResult, bool) {
	includeURL, minPrefix, withHTML, sources := opts.includeURL, opts.minPrefix, opts.withHTML, opts.sources
	consumed := 0
	complete := true
	// admit records one view and reports whether the walk may continue.
	admit := func(d decodedResult) (added, more bool) {
		if requestDecodeStopped(opts.ctx) {
			complete = false
			return false, false
		}
		if len(d.text) < max(minPrefix, 1) {
			return false, true
		}
		if seen.has(d.text) {
			return false, true
		}
		if minPrefix > 0 && len(d.text) > decodeLimitsFor(opts.ctx).bytes-consumed {
			return false, false
		}
		seen.add(d.text)
		out = append(out, d)
		consumed += len(d.text)
		return true, len(out) < decodeLimitsFor(opts.ctx).candidates && consumed < decodeLimitsFor(opts.ctx).bytes
	}
	for _, d := range start {
		added, more := admit(d)
		if added {
			queue = append(queue, d.text)
		}
		if !more {
			if opts.probe != nil {
				opts.probe.unsupported = true
			}
			return out, complete && !opts.reportWorkLimits
		}
	}
	var scratch [16]decodedResult
	views := scratch[:0]
	head := 0
	for ; head < len(queue) && len(out) < decodeLimitsFor(opts.ctx).candidates && consumed < decodeLimitsFor(opts.ctx).bytes; head++ {
		if requestDecodeStopped(opts.ctx) {
			return out, false
		}
		var stepComplete bool
		var stepArena *arenaWindowBinding
		if head == 0 {
			stepArena = opts.arenaWin
		} else if opts.arenaShared != nil && len(queue[head]) >= 256 {
			if w, ok := opts.arenaShared.lookupArenaWindowFor(queue[head], nil); ok {
				stepArena = &w
			}
		}
		views, stepComplete = decodeEncodingsOnceInto(views[:0], queue[head], decodeStepOptions{
			ctx:         opts.ctx,
			includeURL:  includeURL,
			minPrefix:   minPrefix,
			withHTML:    withHTML,
			compression: opts.compression,
			probe:       opts.probe,
			arenaWin:    stepArena,
			spent:       consumed,
			usedSlots:   len(out),
		})
		complete = complete && stepComplete
		shortParent := opts.probe != nil && len(queue[head]) < opts.probe.minimum
		for _, d := range views {
			if shortParent && len(d.text) >= opts.probe.minimum {
				opts.probe.unsupported = true
			}
			if sources != nil {
				d.source = sources.add(queue[head], d.text, d.encoding)
			}
			added, more := admit(d)
			if !more {
				if opts.probe != nil {
					opts.probe.unsupported = true
				}
				return out, complete && !opts.reportWorkLimits
			}
			if added {
				queue = append(queue, d.text)
			}
		}
		if end := len(out); opts.probe != nil && !withHTML && end <= decodeLimitsFor(opts.ctx).candidates && end <= math.MaxUint16 {
			opts.probe.steps = append(opts.probe.steps, knownPrefixStep{uint16(end), opts.probe.recovery, opts.probe.extraHex})
			opts.probe.branched = opts.probe.branched || opts.probe.recovery != 0 || opts.probe.extraHex
			opts.probe.recovery, opts.probe.extraHex = 0, false
		}
	}
	if opts.probe != nil && head < len(queue) {
		opts.probe.unsupported = true
	}
	return out, complete && (!opts.reportWorkLimits || head == len(queue))
}

// hexDecodes reports whether hex.DecodeString(s) would succeed: an even
// length and only hex digits of either case.
func hexDecodes(s string) bool {
	if len(s)%2 != 0 {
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

// decodeSeen is the set of texts a decode walk has admitted. Most walks admit
// a few dozen views, so the first decodeSeenInline texts are kept inline and
// scanned linearly, and a larger set moves to a map. Both forms give the same
// answers.
type decodeSeen struct {
	inline [decodeSeenInline]string
	n      int
	large  map[string]struct{}
}

const decodeSeenInline = 24

func newDecodeSeen(texts ...string) *decodeSeen {
	seen := &decodeSeen{}
	for _, text := range texts {
		seen.add(text)
	}
	return seen
}

func (d *decodeSeen) has(text string) bool {
	if d.large != nil {
		_, ok := d.large[text]
		return ok
	}
	for _, prior := range d.inline[:d.n] {
		if prior == text {
			return true
		}
	}
	return false
}

func (d *decodeSeen) add(text string) {
	if d.has(text) {
		return
	}
	if d.large == nil && d.n < len(d.inline) {
		d.inline[d.n] = text
		d.n++
		return
	}
	if d.large == nil {
		d.large = make(map[string]struct{}, 2*len(d.inline))
		for _, prior := range d.inline[:d.n] {
			d.large[prior] = struct{}{}
		}
	}
	d.large[text] = struct{}{}
}

// remove drops a text this walk admitted and then did not finish. add refuses
// a text the set already holds, so this cannot drop an older entry.
func (d *decodeSeen) remove(text string) {
	if d.large != nil {
		delete(d.large, text)
		return
	}
	for i, prior := range d.inline[:d.n] {
		if prior != text {
			continue
		}
		d.n--
		d.inline[i] = d.inline[d.n]
		d.inline[d.n] = ""
		return
	}
}

// base32FoldedDecodePossible reports whether base32PrefixPossible accepts
// normalize.ASCIIUpper(s) for either base32 alphabet. Every byte the fold
// writes for a non-ASCII input byte is at least 0x80 and never 0xff, so the
// first such byte rejects unless padding came first.
func base32FoldedDecodePossible(s string) bool {
	std, hex := true, true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return false
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c == '=' {
			return std || hex
		}
		if c == '\r' || c == '\n' {
			continue
		}
		std = std && (c >= 'A' && c <= 'Z' || c >= '2' && c <= '7')
		hex = hex && (c >= '0' && c <= '9' || c >= 'A' && c <= 'V')
		if !std && !hex {
			return false
		}
	}
	return true
}

// normalizeFoldedBase32Token is normalizeFoldedToken for the base32 alphabet.
func normalizeFoldedBase32Token(s string) string {
	return normalizeFoldedToken(s, encodedTokenBase32)
}

// normalizeFoldedToken is normalizeEncodedToken(normalize.ASCIIUpper(s), kind)
// without the folded copy, for the base32 kinds. The fold changes only ASCII
// letters and writes bytes of at least 0x80 for every other byte, none of
// which those alphabets keep, so the kept bytes are s's ASCII bytes folded. A
// token that keeps every byte, too few or too many returns "". Keeping every
// byte means the result would equal the fold itself, which callers already
// hold as their first view.
func normalizeFoldedToken(s string, kind encodedTokenKind) string {
	table := &foldedEncodedTokenBytes[kind]
	kept, complete := 0, true
	for i := 0; i < len(s); i++ {
		if table[s[i]] {
			kept++
		} else {
			complete = false
		}
	}
	if complete || kept < 4 || kept > maxReassembledTokenLen {
		return ""
	}
	b := make([]byte, 0, kept)
	for i := 0; i < len(s); i++ {
		if table[s[i]] {
			b = append(b, asciiUpperByte(s[i]))
		}
	}
	return string(b)
}

func asciiUpperByte(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - ('a' - 'A')
	}
	return c
}

// urlDLPTargets is shared by destination scans and URLs embedded in text.
func urlDLPTargets(parsed *url.URL, decodes *decodingMemo) []dlpTarget {
	// parsed.Path is already URL-decoded by Go's url.Parse.
	// For query strings, iteratively decode to catch multi-layer encoding.
	decodedQuery := IterativeDecode(parsed.RawQuery)

	targets := []dlpTarget{
		{parsed.Path, dlpViewLabel("url_path"), ""},
		{decodedQuery, dlpViewLabel("url_query"), ""},
	}
	for _, target := range urlUserinfoDLPTargets(parsed, decodes) {
		target.viewLabel = dlpViewLabel(target.viewLabel)
		targets = append(targets, target)
	}
	fragmentTargets := urlFragmentDLPTargets(parsed, decodes)
	for _, target := range fragmentTargets {
		target.viewLabel = dlpViewLabel(target.viewLabel)
		targets = append(targets, target)
		if stripped := stripURLNoise(target.text); stripped != target.text {
			targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), target.text})
		}
	}

	// Also check decoded query keys and values individually.
	// Noise-strip each value to catch dot-separated keys (e.g. "s.k.-.a.n.t.-..." → "sk-ant-...").
	// Try hex/base64/base32 decoding to catch encoded secrets
	// (e.g. ?key=736b2d616e742d... is hex-encoded sk-ant-...).
	var dnsQueryValues []string
	for _, pair := range rawQuerySecurityPairs(parsed.RawQuery) {
		key := pair.key
		decodedKey := IterativeDecode(key)
		if pair.hasValue && decodedKey == dnsQueryParam {
			dnsQueryValues = append(dnsQueryValues, pair.value)
		}
		onceKey := normalize.QueryUnescapePartial(key)
		targets = append(targets, dlpTarget{onceKey, dlpViewLabel("url_query_key"), ""})
		targets = append(targets, queryValueDecodedTargetsWithDecodes(onceKey, decodes)...)
		if decodedKey != key && key != onceKey {
			targets = append(targets, queryValueDecodedTargetsWithDecodes(key, decodes)...)
		}
		if decodedKey != onceKey {
			targets = append(targets, dlpTarget{decodedKey, dlpViewLabel("url_query_key"), ""})
			targets = append(targets, queryValueDecodedTargetsWithDecodes(decodedKey, decodes)...)
		}
		if stripped := stripURLNoise(decodedKey); stripped != decodedKey {
			targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), decodedKey})
		}
		{
			v := pair.value
			once := normalize.QueryUnescapePartial(v)
			targets = append(targets, dlpTarget{once, dlpViewLabel("url_query_value"), ""})
			targets = append(targets, queryValueDecodedTargetsWithDecodes(once, decodes)...)
			decoded := IterativeDecode(v)
			if decoded != v && v != once {
				targets = append(targets, queryValueDecodedTargetsWithDecodes(v, decodes)...)
			}
			if decoded != once {
				targets = append(targets, dlpTarget{decoded, dlpViewLabel("url_query_value"), ""})
				targets = append(targets, queryValueDecodedTargetsWithDecodes(decoded, decodes)...)
			}
			if stripped := stripURLNoise(decoded); stripped != decoded {
				targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), decoded})
			}
		}
	}

	// Also apply iterative decode to the escaped path for double-encoded path segments.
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

	// Try hex/base64/base32 decoding on path segments to catch encoded secrets
	// in URL paths (e.g. /73732d616e742d... is hex-encoded sk-ant-...).
	// Recover the escaped spelling of each decoded segment before its walk.
	pathSegments := urlPathDecodeSegments(parsed.Path, parsed.EscapedPath())
	if decodes.keywordsActive() {
		decodes.registerKeywordURLSegments(rawPath, append(pathSegments, parsed.Path))
	}
	for _, segment := range pathSegments {
		if len(segment) >= 10 { // minimum viable encoded secret length
			for _, d := range decodes.decode(segment, true) {
				targets = append(targets, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
			}
		}
	}

	targets = appendHostnameDLPTargets(targets, parsed.Hostname(), decodes)

	// Strip URL noise from path to catch secrets split by dots, slashes, and
	// other separators (e.g., "/sk-ant-api03-AAAA.AAAA/AAAA" → "sk-ant-api03-AAAAAAAAAAAA").
	// Covers both dot-split and encoded-slash attacks (%2f splitting path segments).
	if stripped := stripURLNoise(parsed.Path); stripped != parsed.Path {
		targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), parsed.Path})
	}

	// Concatenate all query values in URL order to catch secrets split across
	// query parameters (e.g. "?part1=sk-ant-api03-&part2=AAAA..." → "sk-ant-api03-AAAA...").
	// Uses RawQuery to preserve parameter order (url.Values is a map with random iteration).
	// Also noise-strip the concatenation to defeat inserted garbage params
	// (e.g., "?part1=sk-ant-&mid=%20&part2=AAAA" → "sk-ant-AAAA...").
	targets = appendQueryConcatTargets(targets, parsed.Path, parsed.RawQuery, decodes)
	for _, dnsVal := range dnsQueryValues {
		if msg, ok := parseDNSQueryValue(dnsVal); ok {
			for _, view := range msg.dlpTexts() {
				targets = append(targets, dlpTarget{view.text, dlpViewLabel("doh"), view.pieces})
				for _, d := range decodes.decode(view.text, true) {
					targets = append(targets, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
				}
			}
		}
	}

	// Coarse full-URL fallback runs after component targets so path/query spans
	// keep their more precise view labels when both views match.
	targets = append(targets, dlpTarget{parsed.String(), dlpViewLabel("url"), ""})

	return appendHostnameCardTargets(targets, parsed.Hostname())
}

// Each syntax group has its own cache lock. Build independent filters only
// after compiling all expressions, and join before assembling shared plans.
func buildResponseFilters(primary, optional, folded []*compiledPattern, primaryGroup, optionalGroup, foldedGroup responseSyntaxGroup) (base, spaces, vowels *responsePreFilter) {
	var wg sync.WaitGroup
	if len(optional) > 0 {
		wg.Go(func() { spaces = reusableResponsePreFilter(optional, optionalGroup) })
	}
	if len(folded) > 0 {
		wg.Go(func() { vowels = reusableResponsePreFilter(folded, foldedGroup) })
	}
	if len(primary) > 0 {
		base = reusableResponsePreFilter(primary, primaryGroup)
	}
	wg.Wait()
	return base, spaces, vowels
}
