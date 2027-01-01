// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/addressprotect"
	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contententropy"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/media"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

const (
	// contentTypeJSON is the canonical JSON media type. Used in multiple
	// redaction and body-text extraction gates; extracted to satisfy goconst.
	contentTypeJSON     = "application/json"
	dnsMessageMediaType = "application/dns-message"

	// maxMultipartParts caps the number of multipart form parts parsed.
	// 100 is well above typical form submissions (usually <20 fields) while
	// bounding memory to at most 100 * maxBodyBytes of buffered part data.
	maxMultipartParts = 100

	// maxFilenameBytes caps multipart part filenames to prevent secret
	// exfiltration via long filenames. 256 bytes covers any legitimate
	// filename while blocking multi-KB exfil payloads.
	maxFilenameBytes = 256

	// scannerLabelBodyDLP is the scanner label for DLP pattern findings in
	// request bodies (secret exfiltration detection).
	scannerLabelBodyDLP = "body_dlp"

	// scannerLabelBodyPromptInjection is the scanner label for prompt
	// injection findings in outbound request bodies.
	scannerLabelBodyPromptInjection = "body_prompt_injection"

	// scannerLabelBodyEntropy is the scanner label for opaque high-entropy
	// content in request bodies and client-to-server WebSocket frames.
	scannerLabelBodyEntropy = "body_entropy"

	// scannerLabelAddressProtection is the scanner label for address poisoning
	// findings in logs and metrics, distinguishing from body_dlp (secret exfil).
	scannerLabelAddressProtection = "address_protection"

	// scannerLabelRedaction is the scanner label for fail-closed request-side
	// redaction gates and redaction-derived block receipts.
	scannerLabelRedaction = "redaction"

	// scannerLabelUnavailable is the scanner label for fail-closed denies
	// produced when scanner acquisition fails under reload thrash. The
	// helpers (pinResolvedScanner, snapshotAndAcquire) return ok=false
	// after three failed BeginUse attempts so callers can attest the
	// deny rather than silently scanning on a closed instance.
	scannerLabelUnavailable = "scanner_unavailable"

	// scannerPatternUnavailable is the human-readable Pattern emitted on
	// scanner_unavailable receipts and in the 503 response body so
	// operators reconstructing the enforcement timeline see the same
	// reason in the audit log, the receipt, and the wire response.
	scannerPatternUnavailable = "scanner unavailable during reload"

	invalidFormURLEncodedBody = "invalid application/x-www-form-urlencoded body"

	// headerNameAuthorization is the only header whose value may carry a
	// structurally validated SigV4 envelope. Proxy-Authorization and custom
	// headers stay under core DLP even when they look similar.
	headerNameAuthorization = "Authorization"

	// bodyDLPJoinSeparator preserves cross-field token/key DLP because the
	// scanner's dot-collapse pass removes dots, but it prevents phrase-based
	// detectors like BIP-39 from synthesizing mnemonics across unrelated JSON
	// fields. Field-local seed phrases are still scanned before the join.
	bodyDLPJoinSeparator = extract.BodyDLPJoinSeparator
)

// redactionRewriteCount returns the number of unique values the pre-DLP
// redaction step rewrote in the body, or zero when redaction did not apply
// (passthrough on allowlist_unparseable, disabled, or no class match). Used to
// populate audit-capture summaries so operators can distinguish "body forwarded
// unchanged" from "body forwarded after N rewrites" without having to diff
// scanner_sample against wire_payload_sample or correlate metrics out-of-band.
// Pre-fix, the audit row reported outcome=clean even when redaction rewrote
// values, which is what kept the allowlist_unparseable contract bug invisible
// in production logs until a direct curl probe caught it.
func redactionRewriteCount(report *redact.Report) int {
	if report == nil || !report.Applied {
		return 0
	}
	return report.TotalRedactions
}

// isDomainExempt checks if a hostname matches any pattern in a domain
// exemption list. Uses scanner.MatchDomain for consistent wildcard
// semantics: *.discord.com matches both sub.discord.com AND discord.com
// itself, matching the behavior of api_allowlist and CEE exempt_domains
// throughout the product.
func isDomainExempt(hostname string, exemptDomains []string) bool {
	for _, pattern := range exemptDomains {
		if scanner.MatchDomain(hostname, pattern) {
			return true
		}
	}
	return false
}

// isAdaptiveExempt checks if a hostname matches the adaptive enforcement
// exempt_domains list.
func isAdaptiveExempt(hostname string, exemptDomains []string) bool {
	return isDomainExempt(hostname, exemptDomains)
}

// isResponseScanExempt checks if a hostname matches the response scanning
// exempt_domains list. Depending on the transport, a match
// streams the response unscanned or keeps wording matches at warn. DLP on the
// outbound request still applies.
func isResponseScanExempt(hostname string, exemptDomains []string) bool {
	return isDomainExempt(hostname, exemptDomains)
}

// isRequestBodyTrustedHost checks if a destination matches the
// request_body_scanning.trusted_hosts list. Trusted destinations keep every
// request-side scan; only the hard-block escalation for fully redacted
// critical DLP falls back to the configured action there.
func isRequestBodyTrustedHost(hostname string, trustedHosts []string) bool {
	return isDomainExempt(hostname, trustedHosts)
}

// isResponseSizeExempt checks if a hostname matches the response-size
// allowance list. Matching hosts may stream responses that exceed the buffered
// scan ceiling; request-side scanning and cumulative data budgets still apply.
func isResponseSizeExempt(hostname string, exemptDomains []string) bool {
	return isDomainExempt(hostname, exemptDomains)
}

type sizeExemptResponseReadErrorKind string

const (
	sizeExemptReadFailureReadError sizeExemptResponseReadErrorKind = "read_error"
	sizeExemptReadFailureOversize  sizeExemptResponseReadErrorKind = "oversize"
	sizeExemptReadFailureInflight  sizeExemptResponseReadErrorKind = "inflight_budget"
)

type sizeExemptResponseReadError struct {
	Kind   sizeExemptResponseReadErrorKind
	Reason string
	Err    error
}

func (f *sizeExemptResponseReadError) Error() string {
	if f == nil {
		return ""
	}
	return f.Reason
}

// sizeExemptScanBudget retains the per-handler immediate exemption quota.
// Buffered reads across all handlers draw from the same process allowance.
type sizeExemptScanBudget struct {
	inflightBytes atomic.Int64
	responses     *responseQueue
}

type readCloserWithClose struct {
	io.Reader
	io.Closer
}

type sizeExemptScanRelease func()

func noopSizeExemptScanRelease() {}

// sizeExemptScanCeiling is the per-response reservation a bounded read charges.
func sizeExemptScanCeiling(scanMaxBytes int) int64 {
	if scanMaxBytes <= 0 {
		return int64(config.DefaultSizeExemptScanMaxBytes)
	}
	return int64(scanMaxBytes)
}

// sizeExemptScanInflightLimit is the shared budget every reservation draws from.
func sizeExemptScanInflightLimit(inflightMaxBytes int) int64 {
	if inflightMaxBytes <= 0 {
		return int64(config.DefaultSizeExemptScanMaxInflightBytes)
	}
	return int64(inflightMaxBytes)
}

func (b *sizeExemptScanBudget) readBoundedSizeExemptResponse(host string, prefix []byte, body io.Reader, scanMaxBytes, inflightMaxBytes int, rem sizeRemedies) ([]byte, sizeExemptScanRelease, *sizeExemptResponseReadError) {
	ceiling := sizeExemptScanCeiling(scanMaxBytes)
	if ceiling == math.MaxInt64 {
		return nil, noopSizeExemptScanRelease, &sizeExemptResponseReadError{
			Kind:   sizeExemptReadFailureReadError,
			Reason: "size-exempt response scan ceiling must leave room for one probe byte",
		}
	}
	inflightLimit := sizeExemptScanInflightLimit(inflightMaxBytes)
	if !b.reserveSizeExemptScanBytes(ceiling, inflightLimit) {
		return nil, noopSizeExemptScanRelease, &sizeExemptResponseReadError{
			Kind:   sizeExemptReadFailureInflight,
			Reason: fmt.Sprintf("size-exempt response scan for %s would reserve %d bytes and exceed this proxy instance's response_scanning.size_exempt_scan_max_inflight_bytes %d bytes", responseSizeHost(host), ceiling, inflightLimit),
		}
	}
	release := func() {
		b.releaseSizeExemptScanBytes(ceiling)
	}

	fullBody, err := io.ReadAll(io.LimitReader(io.MultiReader(bytes.NewReader(prefix), body), ceiling+1))
	if err != nil {
		release()
		return nil, noopSizeExemptScanRelease, &sizeExemptResponseReadError{
			Kind:   sizeExemptReadFailureReadError,
			Reason: "response read error",
			Err:    err,
		}
	}
	if int64(len(fullBody)) > ceiling {
		release()
		return nil, noopSizeExemptScanRelease, &sizeExemptResponseReadError{
			Kind:   sizeExemptReadFailureOversize,
			Reason: responseSizeExemptObservedScanBlockReason(host, int64(len(fullBody)), ceiling, false, rem),
		}
	}
	return fullBody, release, nil
}

func (b *sizeExemptScanBudget) reserveSizeExemptScanBytes(bytesToReserve, limit int64) bool {
	if bytesToReserve <= 0 {
		return true
	}
	for {
		current := b.inflightBytes.Load()
		if current > limit-bytesToReserve {
			return false
		}
		if b.inflightBytes.CompareAndSwap(current, current+bytesToReserve) {
			return true
		}
	}
}

// hasQuota reports whether size more bytes fit right now, without holding them.
func (b *sizeExemptScanBudget) hasQuota(size int64, inflightMaxBytes int) bool {
	return b.inflightBytes.Load() <= sizeExemptScanInflightLimit(inflightMaxBytes)-size
}

func (b *sizeExemptScanBudget) releaseSizeExemptScanBytes(bytesToRelease int64) {
	if bytesToRelease <= 0 {
		return
	}
	b.inflightBytes.Add(-bytesToRelease)
}

func (b *sizeExemptScanBudget) resetForTest() {
	b.inflightBytes.Store(0)
}

func responseSizeHost(host string) string {
	if host == "" {
		return "unknown-host"
	}
	return host
}

type unscannablePassthroughMatch struct {
	Entry       config.UnscannablePassthroughEntry
	ContentType string
}

type unscannablePassthroughRequest struct {
	Host              string
	Path              string
	ContentType       string
	Header            http.Header
	ContentLength     int64
	SizeExemptDomains []string
	Now               time.Time
}

func matchUnscannablePassthrough(req unscannablePassthroughRequest, entries []config.UnscannablePassthroughEntry) (unscannablePassthroughMatch, bool) {
	if len(entries) == 0 {
		return unscannablePassthroughMatch{}, false
	}
	if !isResponseSizeExempt(req.Host, req.SizeExemptDomains) || req.ContentLength <= 0 || !contentDispositionAttachment(req.Header.Get("Content-Disposition")) {
		return unscannablePassthroughMatch{}, false
	}
	mediaType := responseMediaType(req.ContentType)
	if len(req.Header.Values("Content-Type")) > 0 && !responseMIMEEssencesAgree(req.Header) {
		return unscannablePassthroughMatch{}, false
	}
	if mediaType == "" || configTextualPassthroughType(mediaType) {
		return unscannablePassthroughMatch{}, false
	}
	pathValue := req.Path
	if pathValue == "" {
		pathValue = "/"
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	for _, entry := range entries {
		if !scanner.MatchDomain(req.Host, entry.Host) {
			continue
		}
		if unscannablePassthroughExpired(entry.Expires, now) {
			continue
		}
		if !pathMatchesAnyExact(pathValue, entry.Paths) {
			continue
		}
		if !contentTypeMatchesAny(mediaType, entry.ContentTypes) {
			continue
		}
		return unscannablePassthroughMatch{Entry: entry, ContentType: mediaType}, true
	}
	return unscannablePassthroughMatch{}, false
}

func isDNSMessageMediaType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(strings.ToLower(strings.TrimSpace(contentType)))
	return err == nil && mediaType == dnsMessageMediaType
}

func responseMediaType(contentType string) string {
	mediaType, _, err := mime.ParseMediaType(strings.ToLower(strings.TrimSpace(contentType)))
	if err == nil {
		return mediaType
	}
	return ""
}

func unscannablePassthroughReason(host, pathValue, contentType, reason string) string {
	return fmt.Sprintf("unscannable passthrough: host=%q path=%q content_type=%q reason=%q", host, pathValue, contentType, reason)
}

func contentDispositionAttachment(contentDisposition string) bool {
	disposition, _, err := mime.ParseMediaType(strings.TrimSpace(contentDisposition))
	return err == nil && strings.EqualFold(disposition, "attachment")
}

// configTextualPassthroughType MUST agree with internal/config's
// isTextualUnscannablePassthroughType, which is the config-load-time copy of
// this same rule. Both refuse every RFC 9239 section 6 JavaScript alias
// through the shared internal/media.JavaScriptMediaTypes table; see the
// parity test in internal/config for the mechanical check that would fail if
// one of the two copies changed without the other.
func configTextualPassthroughType(mediaType string) bool {
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	if media.IsJavaScriptMediaType(mediaType) {
		return true
	}
	switch mediaType {
	case contentTypeJSON,
		"application/ld+json",
		"application/x-ndjson",
		"application/xml",
		"application/xhtml+xml",
		"application/x-www-form-urlencoded",
		"application/x-yaml",
		"application/yaml",
		"image/svg+xml":
		return true
	default:
		return strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml")
	}
}

func unscannablePassthroughExpired(expires string, now time.Time) bool {
	expires = strings.TrimSpace(expires)
	if expires == "" {
		return true
	}
	expireDate, err := time.Parse("2006-01-02", expires)
	if err != nil {
		return true
	}
	y, m, d := now.UTC().Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	return expireDate.Before(today)
}

func pathMatchesAnyExact(pathValue string, paths []string) bool {
	canonicalPath, ok := config.CanonicalUnscannablePassthroughPath(pathValue)
	if !ok {
		return false
	}
	for _, candidate := range paths {
		canonicalCandidate, candidateOK := config.CanonicalUnscannablePassthroughPath(candidate)
		if candidateOK && canonicalPath == canonicalCandidate {
			return true
		}
	}
	return false
}

func contentTypeMatchesAny(mediaType string, allowed []string) bool {
	for _, ct := range allowed {
		if strings.EqualFold(mediaType, ct) {
			return true
		}
	}
	return false
}

// shouldHardBlockBodyPromptInjection reports whether an outbound
// prompt-injection wording finding blocks the request. Wording follows
// request_body_scanning.action in the caller's config snapshot on every
// destination (request_body_scanning.trusted_hosts and response_scanning
// exemptions do not relax it). A phrase match proves which words an agent
// sent, not that it is under attack, so unlike verified critical DLP it never
// outranks an operator's warn. It applies only in enforcement mode: with
// enforce: false the finding follows the caller's ordinary request policy. A
// nil config fails closed.
func shouldHardBlockBodyPromptInjection(result BodyScanResult, _ string, cfg *config.Config) bool {
	if len(result.InjectionMatches) == 0 {
		return false
	}
	if cfg == nil {
		return true
	}
	if !cfg.EnforceEnabled() {
		return false
	}
	// result.Action carries only DLP, entropy, address and unread-file
	// findings; wording never feeds it, so read the configured action here.
	return cfg.RequestBodyScanning.Action == config.ActionBlock
}

// shouldHardBlockCriticalDLP returns true for enforced critical credential
// detections while the proxy is in enforcement mode. These are high-confidence
// core exfiltration findings and must fail closed even when request-body
// scanning is otherwise in warn mode. Audit mode observes every other finding
// but still refuses incomplete inspection and blocks the core credential floor.
// A body it sends without a finished scan no longer carries the limit as a
// finding; see deliverIncompleteBody.
func shouldHardBlockCriticalDLP(matches []scanner.TextDLPMatch, enforceEnabled bool) bool {
	if scanner.HasInspectionLimit(matches) {
		return true
	}
	if !enforceEnabled {
		return containsCoreFloorMatch(matches)
	}
	for _, match := range matches {
		if match.Warn {
			continue
		}
		if strings.EqualFold(match.Severity, config.SeverityCritical) {
			return true
		}
	}
	return false
}

func shouldHardBlockRequestDLP(matches []scanner.TextDLPMatch, cfg *config.Config) bool {
	if scanner.HasInspectionLimit(matches) {
		return true
	}
	if cfg == nil {
		return false
	}
	if !cfg.EnforceEnabled() {
		return enforcedBlock(cfg, config.ActionWarn, containsCoreFloorMatch(matches))
	}
	for _, match := range matches {
		if match.Warn {
			continue
		}
		if !strings.EqualFold(match.Severity, config.SeverityCritical) {
			continue
		}
		if cfg.RequestBodyScanning.PatternActions[match.PatternName] == config.ActionWarn &&
			!config.IsCoreDLPPatternName(match.PatternName) {
			continue
		}
		return true
	}
	return false
}

// headerDLPDecision resolves request-header enforcement after scanning. Every
// header finding, including an unencoded JWT in Cookie, follows the configured
// header action. The one automatic exception for browser session cookies is the
// issuer-bound omission applied during scanning: a cookie an intercepted HTTPS
// origin issued to this identity and that returns to that origin never reaches
// this function as a finding. There is deliberately no fallback that downgrades
// a JWT cookie to a warning when issuance evidence is missing, because TLS
// interception ships off and that fallback would reopen the hole for every
// preset.
func headerDLPDecision(result *BodyScanResult, cfg *config.Config) (string, bool) {
	if result == nil {
		return "", false
	}
	action := result.Action
	if action == "" && cfg != nil {
		action = cfg.RequestBodyScanning.Action
	}
	hardBlock := shouldHardBlockRequestDLP(result.DLPMatches, cfg)
	if hardBlock {
		action = config.ActionBlock
	}
	return action, hardBlock
}

// bodyBlockCause names the body finding that blocks the request on its own.
type bodyBlockCause int

const (
	// bodyBlockCauseUnknown means no single finding blocks by itself, for
	// example when adaptive escalation upgraded a warning. Callers keep their
	// existing naming order.
	bodyBlockCauseUnknown bodyBlockCause = iota
	bodyBlockCauseInjection
	bodyBlockCauseDLP
	bodyBlockCauseEntropy
)

// blockingBodyFinding reports which finding stops the request. Any finding can
// ride along at warn level: a secret match under request_body_scanning.action
// or a pattern_actions override, a prompt-injection match to a request-body
// trusted host, or an entropy finding under content_entropy_action. The block
// reason, label, and receipt must name the finding that actually blocked, in
// the same precedence the enforcement paths apply.
func blockingBodyFinding(result BodyScanResult, hostname string, cfg *config.Config) bodyBlockCause {
	if cfg == nil {
		return bodyBlockCauseUnknown
	}
	switch {
	case shouldHardBlockBodyPromptInjection(result, hostname, cfg):
		return bodyBlockCauseInjection
	case len(result.DLPMatches) > 0 &&
		(requestBodyDLPAction(result.DLPMatches, cfg.RequestBodyScanning.Action, cfg.RequestBodyScanning.PatternActions) == config.ActionBlock ||
			shouldHardBlockBodyCriticalDLP(result, hostname, cfg)):
		return bodyBlockCauseDLP
	case result.EntropyFinding != nil && result.EntropyAction == config.ActionBlock:
		return bodyBlockCauseEntropy
	}
	return bodyBlockCauseUnknown
}

// bodyInspectionLimitDetail reports the DLP limit and whether it was the sole scan failure.
func bodyInspectionLimitDetail(result BodyScanResult, cause bodyBlockCause) (string, bool) {
	if cause != bodyBlockCauseDLP || result.RedactionBlockReason != "" ||
		len(result.DLPMatches) == 0 || slices.ContainsFunc(result.DLPMatches, func(m scanner.TextDLPMatch) bool {
		return !m.IsInspectionLimit()
	}) {
		return "", false
	}
	detail := scanner.WithCompressionInspectionDetail(scanner.RequestBodyInspectionLimitPrefix+strings.Join(dlpMatchNames(result.DLPMatches), ", "), result.DLPMatches)
	if result.ScanError != "" {
		detail += "; request body scan failed: " + result.ScanError
	}
	return appendUnreadUpload(detail, result.FileInspectionIncomplete), result.ScanError == ""
}

// A form has alternating keys and values. Keep the original generic
// texts for injection and address checks. Blank one value in a separate
// slice for the per-field and joined scans, including content entropy.
func microsoftRefreshTexts(ctx context.Context, req BodyScanRequest, buf []byte, extracted *bodyDLPTextExtraction, collect func(scanner.CredentialAudienceAllow)) bool {
	if req.audienceSurface() != "body" || extracted.Err != "" {
		return false
	}
	index, allows, excused := req.Scanner.MicrosoftRefreshAudience(ctx, buf, req.suppressTarget(), req.Method, req.ContentType)
	if index < 0 || index >= len(extracted.Texts) || microsoftRefreshJoinHasOther(ctx, req, buf, *extracted, index, excused) {
		return false
	}
	extracted.Texts = slices.Clone(extracted.Texts)
	extracted.Texts[index] = ""
	if collect != nil {
		for _, a := range allows {
			collect(a)
		}
	}
	return true
}

// microsoftRefreshJoinHasOther scans every body view twice: once as sent, so
// a rule matching across the refresh value and another field still runs, and
// once with only the excused ranges replaced by a space, so an excused span
// cannot hide a later match of the same pattern. Only an exact excused repeat
// is tolerated in either pass; anything else keeps ordinary scanning.
func microsoftRefreshJoinHasOther(ctx context.Context, req BodyScanRequest, buf []byte, extracted bodyDLPTextExtraction, index int, excused []scanner.MicrosoftRefreshExcused) bool {
	token := extracted.Texts[index]
	neutral := []byte(token)
	for _, e := range excused {
		if e.Start < 0 || e.End > len(neutral) || e.Start >= e.End {
			return true
		}
		for i := e.Start; i < e.End; i++ {
			neutral[i] = ' '
		}
	}
	original := extracted
	swap := func(texts []string) []string {
		out := slices.Clone(texts)
		for i, text := range out {
			if text == token {
				out[i] = string(neutral)
			}
		}
		return out
	}
	extracted.Texts = swap(extracted.Texts)
	extracted.GenericTexts = swap(extracted.GenericTexts)
	extracted.ProviderOpaqueTexts = swap(extracted.ProviderOpaqueTexts)
	groups := make([][]string, len(extracted.DLPFieldGroups))
	for i, group := range extracted.DLPFieldGroups {
		groups[i] = swap(group)
	}
	extracted.DLPFieldGroups = groups
	var matches []scanner.TextDLPMatch
	for _, pass := range []bodyDLPTextExtraction{original, extracted} {
		for _, view := range bodyDLPExtractionViews(buf, pass, nil) {
			matches = append(matches, scanBodyTextViewsForDLPWithAudience(ctx, req.Scanner, view, req.suppressTarget(), nil, nil, false, nil, "body", nil)...)
		}
		matches = append(matches, scanProviderOpaqueTextsForDLPWithAudience(ctx, req.Scanner, pass.ProviderOpaqueTexts, req.suppressTarget(), nil, nil, false, nil, "body", nil)...)
	}
	for _, match := range matches {
		identity, ok := match.ValueIdentity()
		if !ok || !slices.ContainsFunc(excused, func(e scanner.MicrosoftRefreshExcused) bool {
			return e.PatternName == match.PatternName && e.Identity == identity
		}) {
			return true
		}
	}
	return ctx.Err() != nil
}

// oauthRemainderHasCredential runs the ordinary body DLP views over the body
// with the one designated OAuth credential blanked. Any other Anthropic key
// those views can see, including one split across a value and the next key,
// denies the OAuth carrier so the whole body keeps its normal DLP result.
func oauthRemainderHasCredential(ctx context.Context, req BodyScanRequest, buf, raw []byte) bool {
	if len(raw) == 0 || bytes.Count(buf, raw) != 1 {
		return true
	}
	blank := bytes.Replace(buf, raw, []byte(`""`), 1)
	extracted := extractBodyTextForDLP(blank, req)
	var matches []scanner.TextDLPMatch
	for _, view := range bodyDLPExtractionViews(blank, extracted, nil) {
		matches = append(matches, scanBodyTextViewsForDLPWithAudience(ctx, req.Scanner, view, req.suppressTarget(), nil, nil, false, nil, "body", nil)...)
	}
	matches = append(matches, scanProviderOpaqueTextsForDLPWithAudience(ctx, req.Scanner, extracted.ProviderOpaqueTexts, req.suppressTarget(), nil, nil, false, nil, "body", nil)...)
	for _, match := range matches {
		if match.PatternName == "Anthropic API Key" {
			return true
		}
	}
	return ctx.Err() != nil
}

// bodyBlockCauseLabel returns the scanner label for a blocking finding, or
// current when no single finding blocks.
func bodyBlockCauseLabel(cause bodyBlockCause, current string) string {
	switch cause {
	case bodyBlockCauseInjection:
		return scannerLabelBodyPromptInjection
	case bodyBlockCauseDLP:
		return scannerLabelBodyDLP
	case bodyBlockCauseEntropy:
		return scannerLabelBodyEntropy
	}
	return current
}

// bodyParserFailureOnly identifies input that could not be fully scanned,
// without a credential, injection, entropy, address, or redaction finding. A nil
// body is the fail-closed scanRequestBody contract for unreadable, oversized,
// or malformed input. These failures use the existing parser/parse_error labels.
func bodyParserFailureOnly(result BodyScanResult, bodyBytes []byte) bool {
	unread := !result.Clean && bodyBytes == nil || result.UnscannedEncoding || (result.FileInspectionBlock && result.FileInspectionIncomplete != "")
	if unread && result.IsMemoryStopOnly() {
		return true // informational matches may be kept
	}
	return unread && result.ScanError == "" && len(result.DLPMatches) == 0 && len(result.InjectionMatches) == 0 &&
		len(result.AddressFindings) == 0 && result.EntropyFinding == nil &&
		result.RedactionBlockReason == ""
}

// bodyBlockDetail classifies only the audit event. A scan can stop after a
// finding. Keep that evidence visible, but don't treat an inspection limit
// stored in the match list as a detected credential.
func bodyBlockDetail(result BodyScanResult) audit.BlockDetail {
	detail := audit.BlockDetail{BodyBytes: result.BodyBytes}
	if result.ScanError == "" && !result.UnscannedEncoding && result.FileInspectionIncomplete == "" &&
		!result.isRequestMemoryStop() && !result.neverScanned && !scanner.HasInspectionLimit(result.DLPMatches) {
		return detail
	}
	if slices.ContainsFunc(result.DLPMatches, scanner.TextDLPMatch.IsAuditFinding) {
		return detail
	}
	result.DLPMatches = nil
	if !result.memoryStopHadEntropy && !bodyResultHasFinding(result) {
		detail.Class = audit.BlockClassInfrastructureError
	}
	return detail
}

// bodyFailureLayer keeps scanner failures distinct from malformed or unread input.
// Both retain the existing fail-closed body verdict and public parse_error reason.
func bodyFailureLayer(result BodyScanResult, bodyBytes []byte) string {
	if result.ScanError != "" {
		return scanner.ScannerContext
	}
	if bodyParserFailureOnly(result, bodyBytes) {
		return scanner.ScannerParser
	}
	return ""
}

// Classify the DLP event independently of other findings in the same body.
// A warning pattern is still evidence, even when a limit stops the scan.
func (result BodyScanResult) logBodyDLPObservation(logger *audit.Logger, ctx audit.LogContext, action string, count int, names []string, rules []audit.BundleRuleHit) {
	if scanner.HasInspectionLimit(result.DLPMatches) && !slices.ContainsFunc(result.DLPMatches, scanner.TextDLPMatch.IsAuditFinding) {
		logger.LogIncompleteBodyInspection(ctx, action, count, names)
		return
	}
	logger.LogBodyDLP(ctx, action, count, names, rules, result.CredentialAudienceMismatches...)
}

func recordBodyDLPObservation(m *metrics.Metrics, action, agent string, matches []scanner.TextDLPMatch) {
	if m == nil {
		return
	}
	// A mixed result still represents one observed match for this request.
	for _, match := range matches {
		if !match.IsInspectionLimit() {
			m.RecordBodyDLP(action, agent)
			return
		}
	}
	if len(matches) > 0 {
		m.RecordIncompleteBodyInspection(action, agent)
	}
}

func recordHeaderDLPObservation(m *metrics.Metrics, action, agent string, matches []scanner.TextDLPMatch) {
	if m == nil {
		return
	}
	// A mixed result still represents one observed match for this request.
	for _, match := range matches {
		if !match.IsInspectionLimit() {
			m.RecordHeaderDLP(action, agent)
			return
		}
	}
	if len(matches) > 0 {
		m.RecordIncompleteHeaderInspection(action, agent)
	}
}

// recordIncompleteFileObservation emits the body-DLP audit event and counter
// an inspection-limit warning already emits, for an unread upload or for a body
// audit mode delivers without a finished scan. An enforced hold is a block
// record, and a credential match has already emitted this counter.
func recordIncompleteFileObservation(m *metrics.Metrics, logger *audit.Logger, ctx audit.LogContext, action, agent string, result BodyScanResult) {
	if result.InspectionIncomplete != "" {
		// Delivered audit-mode incomplete bodies are always observed as warnings,
		// even when request_body_scanning.action is "block" alongside another finding.
		// A finding in the same body is an observation of its own.
		if m != nil {
			m.RecordIncompleteBodyInspection(config.ActionWarn, agent)
		}
		if logger != nil {
			logger.LogIncompleteBodyInspection(ctx, config.ActionWarn, 1, []string{appendUnreadUpload(result.incompleteNote(), result.FileInspectionIncomplete)})
		}
		return
	}
	if result.FileInspectionIncomplete == "" || result.FileInspectionBlock || len(result.DLPMatches) > 0 {
		return
	}
	if m != nil {
		m.RecordIncompleteBodyInspection(action, agent)
	}
	if logger != nil {
		logger.LogIncompleteBodyInspection(ctx, action, 1, []string{result.FileInspectionIncomplete})
	}
}

func shouldHardBlockBodyCriticalDLP(result BodyScanResult, hostname string, cfg *config.Config) bool {
	if !shouldHardBlockRequestDLP(result.DLPMatches, cfg) {
		return false
	}
	if result.RedactedDLPOnly &&
		result.RedactionReport != nil &&
		result.RedactionReport.Applied &&
		result.RedactionReport.TotalRedactions > 0 &&
		cfg != nil &&
		isRequestBodyTrustedHost(hostname, cfg.RequestBodyScanning.TrustedHosts) {
		return false
	}
	return true
}

func isBodyAdaptiveExempt(scannerLabel string, result BodyScanResult, hostname string, cfg *config.Config) bool {
	if result.IsEntropyOnly() || result.IsInformationalCardRuns() || result.IsIncompleteFileWarningOnly() || result.IsIncompleteScanOnly() {
		return true
	}
	return scannerLabel == scannerLabelBodyDLP && len(result.DLPMatches) > 0 && cfg != nil &&
		isAdaptiveExempt(hostname, cfg.AdaptiveEnforcement.ExemptDomains)
}

// IsIncompleteFileWarningOnly keeps an unreadable-file observation under the
// configured warn/audit delivery policy. Other findings and enforced file
// blocks retain their existing enforcement and adaptive behavior.
func (r BodyScanResult) IsIncompleteFileWarningOnly() bool {
	return r.FileInspectionIncomplete != "" && r.Reason == r.FileInspectionIncomplete &&
		r.Action == config.ActionWarn && !r.FileInspectionBlock &&
		len(r.DLPMatches) == 0 && len(r.InjectionMatches) == 0 && len(r.AddressFindings) == 0 &&
		r.EntropyFinding == nil && !r.RedactedDLPOnly && r.RedactionBlockReason == "" &&
		r.HeaderName == "" && r.CredentialAudienceReceiptErr == nil
}

// IsInformationalCardRuns excludes other evidence and incomplete inspection.
func (r BodyScanResult) IsInformationalCardRuns() bool {
	return scanner.OnlyInformational(r.DLPMatches) && len(r.InjectionMatches) == 0 && len(r.AddressFindings) == 0 && r.EntropyFinding == nil && r.Reason == "" && r.RedactionBlockReason == "" && r.CredentialAudienceReceiptErr == nil
}

// IsWordingOnly requires prompt-injection wording and no other body evidence,
// with the body fully inspected. A phrase match proves which words were
// present, not that the session is under attack, so a refusal it causes adds no
// session score that could block unrelated later requests (DR-489, DR-490).
func (r BodyScanResult) IsWordingOnly() bool {
	return len(r.InjectionMatches) > 0 &&
		(len(r.DLPMatches) == 0 || scanner.OnlyInformational(r.DLPMatches)) &&
		len(r.AddressFindings) == 0 && r.EntropyFinding == nil && !r.RedactedDLPOnly &&
		r.RedactionBlockReason == "" && r.HeaderName == "" && r.ScanError == "" &&
		!r.UnscannedEncoding && r.FileInspectionIncomplete == "" && !r.FileInspectionBlock &&
		r.CredentialAudienceReceiptErr == nil
}

// IsMemoryStopOnly reports a scan stopped for memory before it found anything
// that is a reason to refuse. The proxy's own memory pressure says nothing about
// the session.
func (r BodyScanResult) IsMemoryStopOnly() bool {
	return r.Reason == scanner.RequestMemoryReason
}

// bodyRefusalSignal keeps sig for a body refusal unless wording or a memory stop
// or a scan deadline alone caused it, in which case the refusal stands but neither scores nor
// resets recovery.
func bodyRefusalSignal(r BodyScanResult, sig session.SignalType) session.SignalType {
	if r.IsWordingOnly() || r.IsMemoryStopOnly() || r.ScanError == errRequestScanTimeout.Error() {
		return session.WordingRefusalSignal()
	}
	return sig
}

// IsEntropyOnly requires an actual entropy finding and no other body evidence.
func (r BodyScanResult) IsEntropyOnly() bool {
	return r.EntropyFinding != nil && len(r.DLPMatches) == 0 && len(r.InjectionMatches) == 0 &&
		len(r.AddressFindings) == 0 && !r.RedactedDLPOnly && r.RedactionBlockReason == "" && r.HeaderName == ""
}

// BodyScanResult describes the outcome of scanning a request body or headers.
type BodyScanResult struct {
	observed httpEgressObservation
	// Cleanup after a settled refusal can cancel the transport's request context.
	bodyCleanupCanceled bool
	// Preserve audit attribution without changing the memory refusal or its signed pattern.
	memoryStopHadEntropy bool
	// neverScanned marks, for audit only, a request that ended before its turn to be scanned.
	neverScanned bool
	// ScanError preserves ResponseScanResult.ScanError for incomplete scans.
	ScanError string
	// InspectionIncomplete names the limit that stopped the scan of a body that
	// audit mode still delivers. It is empty for a refused body.
	InspectionIncomplete string
	// continuedPastLimit marks an audit-mode scan that went on after ScanError
	// so its other checks could finish. The body still needs a decision.
	continuedPastLimit bool
	// beforeRedaction holds the findings from before redaction when the secret
	// scan of the redacted body did not finish.
	beforeRedaction []scanner.TextDLPMatch
	// FileInspectionIncomplete names a recognized upload that was not fully read.
	FileInspectionIncomplete string
	// FileInspectionBlock is set only for enforced request-body block policy.
	FileInspectionBlock bool
	// UnscannedEncoding marks a body withheld because its Content-Encoding is
	// not a single decoded gzip, x-gzip, or deflate coding, or because that
	// coding did not consume the whole body. It is withheld under every
	// action and enforce setting.
	UnscannedEncoding bool
	// ContentCoding is set when the returned buffer is the original compressed
	// body and InspectedBody is the decoded view that was scanned. Empty means
	// the returned buffer is the identity body.
	ContentCoding string
	// InspectedBody is the decoded body when ContentCoding is set. A decoded
	// empty body is a non-nil empty slice. Forwarding must use the returned
	// buffer, which keeps the original compressed bytes.
	InspectedBody    []byte
	Clean            bool
	Action           string
	DLPMatches       []scanner.TextDLPMatch
	InjectionMatches []scanner.ResponseMatch
	AddressFindings  []addressprotect.Finding // crypto address poisoning findings
	EntropyFinding   *ContentEntropyFinding
	EntropyAction    string
	EntropyWarnRoute *BodyEntropyWarnRouteMatch
	// RedactedDLPOnly is true when DLP matched the original body but the
	// post-redaction body scanned clean. Callers can use this to distinguish
	// "raw residual secret remains" from "secret was removed before forward".
	RedactedDLPOnly bool
	HeaderName      string // set when a header triggered the match
	Reason          string // human-readable block reason
	// BodyBytes is the size of the body as received, before decompression.
	// Zero means the body was empty or not read to its end. A refusal may
	// leave no replayable body to measure.
	BodyBytes int
	// RedactionReport is populated when ActionRedact ran against the body.
	// Nil when the feature is disabled or the body was blocked before
	// reaching the redaction step. Receipt emitters serialize a summary
	// into the signed action record.
	RedactionReport *redact.Report
	// RedactionBlockReason carries a redact.BlockReason value when the
	// fail-closed redaction path triggered a block. Empty otherwise.
	RedactionBlockReason redact.BlockReason
	// CredentialAudienceReceiptErr is set when a credential-audience-allow
	// receipt could not be durably confirmed and
	// flight_recorder.require_receipts is on. The body/header may otherwise
	// be Clean; callers MUST check this field before forwarding and block
	// the request (never send upstream bytes) when it is non-nil.
	CredentialAudienceReceiptErr error
	// CredentialAudienceMismatches explains only the surviving DLP findings.
	CredentialAudienceMismatches []scanner.CredentialAudienceMismatch
	// transformedDLPDrops identifies exempt values seen before redaction that
	// no longer match after the rewritten body was scanned. Keys are in-memory
	// match identities only and are never serialized.
	transformedDLPDrops map[string]struct{}
}

func (r BodyScanResult) withAudienceExplanation(reason string) string {
	reason = scanner.WithCompressionInspectionDetail(reason, r.DLPMatches)
	if explanation := scanner.CredentialAudienceMismatchExplanation(r.CredentialAudienceMismatches); explanation != "" {
		return reason + "; " + explanation
	}
	return reason
}

func (r BodyScanRequest) audienceSurface() string {
	if r.AudienceSurface != "" {
		return r.AudienceSurface
	}
	return "body"
}

// ContentEntropyFinding describes an opaque high-entropy body/frame value.
type ContentEntropyFinding = contententropy.Finding

// BodyEntropyWarnRouteMatch records the exact operator exception that changed
// an entropy finding from block to warn. It is kept on the result so audit and
// receipt surfaces can show why the warning was allowed through.
type BodyEntropyWarnRouteMatch struct {
	Host       string
	Path       string
	PathPrefix string
	Reason     string
	Owner      string
	Expires    string
}

// BodyScanRequest groups the parameters for scanRequestBody, keeping the
// function signature under the 6-parameter guideline (ctx is passed separately).
type BodyScanRequest struct {
	// responseWriter supplies the protocol-specific request body read deadline.
	// HTTP middleware must expose Unwrap so the controller reaches the transport.
	responseWriter http.ResponseWriter
	http1Body      bool
	// policy is the immutable caller snapshot used to preserve refusal policy across retries.
	policy *config.Config
	// AuditMode retains delivery for incomplete upload inspection.
	AuditMode bool
	// RefuseIncomplete refuses an unfinished scan even in AuditMode. A tunnel or
	// socket admitted in audit mode sets it once a reload turns enforcement on.
	RefuseIncomplete bool
	Body             io.Reader
	// Trailer is populated by net/http only after Body reaches EOF. Request
	// scanning does not yet inspect trailer fields, so a populated map must
	// fail closed rather than let values bypass the scanned body and headers.
	Trailer         http.Header
	Scheme          string
	Method          string
	ContentType     string
	ContentEncoding string
	MaxBytes        int
	Scanner         *scanner.Scanner
	AgentID         string
	// RedactMatcher is the pre-compiled matcher for the active redaction
	// profile. Nil disables redaction for this request. Callers construct
	// this once per config reload via redact.Config.BuildMatcher and reuse
	// it across requests.
	RedactMatcher *redact.Matcher
	// RedactLimits caps redaction-specific ceilings independently of the
	// body scan's MaxBytes. Zero values fall through to redact package
	// defaults.
	RedactLimits redact.Limits
	// RedactAllowlistUnparseable lists hostnames whose non-JSON bodies may use
	// raw-text redaction fallback. When the Host is not in this list and the
	// body is not JSON, redaction fails closed. Nil/empty = strict.
	RedactAllowlistUnparseable []string
	// RedactAllowlistUnparseableRoutes lists route-scoped raw-text fallback
	// exceptions for trusted non-JSON bodies. These are preferred over
	// host-only entries for OAuth token and upload endpoints.
	RedactAllowlistUnparseableRoutes []redact.UnparseableRouteSpec
	// RedactProviderRegistry selects the provider parser profile for JSON
	// redaction. Nil falls back to the generic JSON parser.
	RedactProviderRegistry *redact.ProviderRegistry
	// RedactionRequired indicates the request-scoped policy expects redaction
	// to run. When the matching runtime is unavailable during a reload window,
	// scanRequestBody fails closed instead of silently forwarding raw bytes.
	RedactionRequired bool
	// Host is the upstream hostname being forwarded to, used for allowlist
	// matching. Empty disables allowlist behavior (strict everywhere).
	Host string
	// Path is the upstream request path, used for provider parser selection.
	Path string
	// EntropyRoutePath is the escaped upstream path used only for exact entropy
	// warning route matching. It must retain encoded topology changes that the
	// decoded Path intentionally hides from provider and redaction dispatch.
	EntropyRoutePath string
	// TrustedProviderOpaqueRequest overrides provider-opaque request recognition.
	// Nil uses the production OpenAI/ChatGPT host and path allowlist.
	TrustedProviderOpaqueRequest func(host, path string) bool
	// Target is the full request URL used to evaluate scoped suppress rules.
	// When empty, Host/Path are joined into a best-effort target.
	Target string
	// Suppress contains config-level finding suppressions.
	Suppress []config.SuppressEntry
	// Action is the global request_body_scanning.action for DLP matches.
	Action string
	// DisablePatterns lists DLP pattern names skipped by body/header scanning.
	DisablePatterns []string
	// PatternActions maps DLP pattern names to body/header-specific actions.
	PatternActions map[string]string
	// OnDroppedDLP receives a match deliberately skipped by a request-body
	// policy. It is observational only and must never affect the verdict.
	OnDroppedDLP func(scanner.TextDLPMatch, string)
	// AudienceSurface identifies this body-like carrier to the bounded audience
	// allow metric. Empty means an HTTP request body.
	AudienceSurface string
	// OnCredentialAudienceAllows receives the distinct compiled credential
	// audience allows once the scan finishes cleanly. An error means the
	// allows could not be reserved or confirmed;
	// scanRequestBody surfaces it on BodyScanResult.CredentialAudienceReceiptErr
	// so the caller blocks before forwarding instead of losing the signal.
	OnCredentialAudienceAllows func([]scanner.CredentialAudienceAllow) error
	// Content entropy checks catch opaque non-credential-shaped exfiltration.
	// Destination trust/exclusions are supplied from the parsed upstream
	// authority, not from user-controlled Host headers.
	ContentEntropyEnabled    bool
	ContentEntropyAction     string
	ContentEntropyThreshold  float64
	ContentEntropyMinLength  int
	ContentEntropyTrusted    []string
	ContentEntropyExclusions []string
	ContentEntropyWarnRoutes []config.RequestBodyEntropyWarnRoute
	SigV4CredentialRoutes    []config.RequestBodySigV4CredentialRoute
}

// compressedRequestRewriteReason refuses a compressed request whose scanned
// bytes differ from the decoded body. The original compressed bytes cannot
// be updated in place, and this path does not re-encode.
const compressedRequestRewriteReason = "compressed request body would be rewritten and cannot be forwarded unchanged"

// scanReuseCredentialHeaders carry the credential a client authenticates to the
// upstream with.
var scanReuseCredentialHeaders = []string{headerNameAuthorization, "X-Api-Key", "X-Goog-Api-Key", "Api-Key"}

// requestFieldContext names the requester whose earlier scans this one may reuse.
// An infrastructure-bound identity is one. A caller-supplied label or a shared
// default cannot distinguish clients behind one address, but the credential they
// present to the upstream does: whoever holds it can already act as its owner
// there. The scanner keeps a salted digest of the name and nothing else. A client
// with neither gets no reuse.
func requestFieldContext(ctx context.Context, agent, clientIP string, auth envelope.ActorAuth, host string, headers http.Header) context.Context {
	if clientIP == "" || strings.ContainsRune(agent, 0) {
		return ctx
	}
	if auth == envelope.ActorAuthBound && agent != "" {
		return scanner.WithCleanScanScope(ctx, agent+"\x00"+clientIP)
	}
	var credential strings.Builder
	for _, name := range scanReuseCredentialHeaders {
		for _, value := range headers.Values(name) {
			if strings.TrimSpace(value) == "" {
				continue
			}
			fmt.Fprintf(&credential, "%s\x00%d\x00%s", name, len(value), value)
		}
	}
	if credential.Len() == 0 || host == "" {
		return ctx
	}
	return scanner.WithCleanScanScope(ctx, strings.Join([]string{"credential", agent, clientIP, strings.ToLower(host), credential.String()}, "\x00"))
}

// scanRequestBodyAttempt reads, buffers, and scans an HTTP request body for
// credential exfiltration and prompt injection.
// The returned buffer is what a caller re-wraps for forwarding. For a single
// gzip, x-gzip, or deflate coding that is the original compressed body, and
// BodyScanResult.InspectedBody is the decoded view that was scanned.
// Fail-closed: oversized bodies, unsupported codings, and bodies that cannot
// be decoded completely are always blocked.
func scanRequestBodyAttempt(ctx context.Context, req BodyScanRequest, input *requestBodyInput) (replay []byte, final BodyScanResult) {
	var observed httpEgressObservation
	ctx = observed.withContext(ctx)
	var audienceAllows []scanner.CredentialAudienceAllow
	dlpFinished := false
	received := 0
	var endTurn func()
	defer func() {
		if endTurn != nil {
			endTurn() // after the check below, since it ends ctx
		}
	}()
	defer func() {
		if input.finalize != nil {
			input.finalize(&replay, &final)
		}
	}()
	defer func() {
		// A redaction refusal stands by itself: more memory would not lift it.
		if endTurn != nil && final.RedactionBlockReason == "" && errors.Is(context.Cause(ctx), errRequestMemory) {
			replay, final = nil, requestMemoryResult(final)
			dlpFinished = false
		}
		// Early returns can skip the final DLP context check. A cancellation
		// during later processing cannot undo a completed DLP inspection.
		input.ended = !dlpFinished && ctx.Err() != nil
		if input.ended {
			observed.incomplete = true
		}
		observed.found = observed.found || len(audienceAllows) > 0
		final.observed = observed
		final.BodyBytes = received
		final.CredentialAudienceMismatches = scanner.TextDLPCredentialAudienceMismatches(final.DLPMatches, req.suppressTarget(), req.audienceSurface())
		// An audience allow is evidence that a credential was delivered. A
		// pre-redaction DLP pass can collect one before redaction, content
		// entropy, or injection scanning blocks the body, so emit only for a
		// body whose final result is clean.
		if req.OnCredentialAudienceAllows != nil && final.Clean && len(audienceAllows) != 0 {
			final.CredentialAudienceReceiptErr = req.OnCredentialAudienceAllows(uniqueCredentialAudienceAllows(audienceAllows))
		}
	}()
	audienceSurface := req.AudienceSurface
	if audienceSurface == "" {
		audienceSurface = "body"
	}
	// Credential audience remapping must not change the transport carrier.
	websocketFrame := audienceSurface == "websocket_frame"
	// Text and binary client messages share the WebSocket carrier; neither
	// takes the http_request_body injection surface.
	collectAudienceAllow := func(allow scanner.CredentialAudienceAllow) {
		audienceAllows = append(audienceAllows, allow)
	}
	// HTTP request bodies and WebSocket client frames share the unread-upload
	// policy for recognized formats that can't be read.
	ctx, decodedUploadReason := scanner.WithHTTPUploadCompression(ctx, req.MaxBytes)
	// A single gzip, x-gzip, or deflate coding is decoded and scanned.
	// Every other coding keeps the unread-body refusal.
	coding, codingErr := responseencoding.ParseRequestCoding([]string{req.ContentEncoding})
	if codingErr != nil {
		return unscannedRequestBodyResult(knownUnsupportedCoding(req.ContentEncoding))
	}

	// Read body with +1 byte to detect overflow. The same limit bounds the
	// compressed input and, after a supported coding, the decoded bytes.
	raw, err := input.read(ctx, req)
	if err != nil {
		result := BodyScanResult{
			Clean:  false,
			Action: config.ActionBlock,
			Reason: requestBodyReadFailureReason(err),
		}
		// A read that fails because the caller already went away is an
		// unfinished scan, not a separate finding. Other read errors stay
		// ordinary fail-closed blocks.
		if requestClientCanceled(ctx) {
			result.ScanError = context.Canceled.Error()
		} else if errors.Is(err, context.DeadlineExceeded) {
			result.ScanError = context.DeadlineExceeded.Error()
		}
		return nil, result
	}
	// A read below the overflow sentinel reached the end, even if the
	// subsequent trailer check refuses the request.
	if len(raw) <= req.MaxBytes {
		received = len(raw)
	}
	if len(req.Trailer) != 0 {
		// A Trailer header is hop-by-hop, but removing that header does not clear
		// Request.Trailer. The values become available only after the body drain
		// above, and they are not part of the body or header DLP surfaces yet.
		// Return no replayable bytes so every caller treats this as fail-closed,
		// including in audit mode.
		return nil, BodyScanResult{
			Clean:  false,
			Action: config.ActionBlock,
			Reason: "request trailers cannot be scanned for secrets",
		}
	}

	// Overflow: fail-closed block regardless of configured action.
	if len(raw) > req.MaxBytes {
		return nil, BodyScanResult{
			Clean:  false,
			Action: config.ActionBlock,
			Reason: fmt.Sprintf("request body exceeds max_body_bytes (%d)", req.MaxBytes),
		}
	}

	buf := raw
	var wire []byte
	if coding != "" {
		decoded, decErr := responseencoding.ReadDecoded(coding, raw, req.MaxBytes)
		if decErr != nil {
			return unscannedRequestBodyResult(coding)
		}
		if len(decoded) > req.MaxBytes {
			return nil, BodyScanResult{
				Clean:  false,
				Action: config.ActionBlock,
				Reason: fmt.Sprintf("request body exceeds max_body_bytes (%d)", req.MaxBytes),
			}
		}
		wire = raw
		buf = decoded
	}
	// Copied only for a decoded coding so an identity body is not duplicated
	// before redaction replaces buf.
	var decodedView []byte
	if coding != "" {
		decodedView = append([]byte(nil), buf...)
	}
	var redactReport *redact.Report
	var preRedactionDrops, postRedactionDrops []droppedBodyDLPMatch
	finish := func(scanned []byte, result BodyScanResult) ([]byte, BodyScanResult) {
		if redactReport != nil && redactReport.Applied {
			result.transformedDLPDrops = transformedBodyDLPDropKeys(preRedactionDrops, postRedactionDrops)
		}
		if coding == "" {
			return scanned, result
		}
		if !bytes.Equal(scanned, decodedView) {
			return nil, BodyScanResult{
				Clean:                false,
				Action:               config.ActionBlock,
				Reason:               compressedRequestRewriteReason,
				RedactionBlockReason: redact.ReasonInternalError,
			}
		}
		// scanned equals decodedView here, and nothing else holds either
		// buffer, so both are handed over without another copy.
		result.ContentCoding = coding
		result.InspectedBody = decodedView
		if result.InspectedBody == nil {
			result.InspectedBody = []byte{}
		}
		return wire, result
	}

	// Empty body: clean. A supported coding still forwards the original
	// compressed bytes and reports the decoded view separately. finish treats
	// a nil scanned buffer as an empty inspected view.
	if len(buf) == 0 {
		scanned := buf
		if coding != "" {
			scanned = nil
		}
		return finish(scanned, BodyScanResult{Clean: true})
	}

	admitted, done, err := processRequests.Load().admit(ctx, int64(len(buf)))
	if err != nil {
		result := BodyScanResult{Action: config.ActionBlock, Reason: "request body was not scanned: " + err.Error(), neverScanned: true}
		if requestClientCanceled(ctx) {
			result.ScanError = context.Canceled.Error()
		}
		return nil, result
	}
	ctx, endTurn = admitted, done

	if websocketFrame {
		var invalid bool
		audienceSurface, _, invalid = req.Scanner.WebSocketCredentialAudienceSurface(ctx, buf, req.suppressTarget())
		if invalid {
			return nil, BodyScanResult{Action: config.ActionBlock, Reason: "uninspectable Discord Gateway JSON frame"}
		}
	}

	oauthCredential := ""
	var oauthRaw []byte
	if req.RedactMatcher != nil && req.audienceSurface() == "body" {
		audienceSurface, oauthCredential, oauthRaw = req.Scanner.OAuthCredentialAudience(ctx, buf, req.suppressTarget(), req.Method, req.ContentType)
		if oauthCredential != "" && oauthRemainderHasCredential(ctx, req, buf, oauthRaw) {
			audienceSurface, oauthCredential = "body", ""
		}
	}

	// RFC 8484 DNS-over-HTTPS POST. A strict DNS message is read as its
	// names, record payloads and fixed-width fields. Those pieces join the
	// ordinary body DLP pipeline below, so suppressions, disabled patterns,
	// credential-audience allows and pattern actions apply as for any body,
	// and a critical match hard-blocks the same way. Entropy is measured on
	// the pieces, all in one ScanTexts call so its joined check still sees
	// data split across many short fields; the wire bytes themselves are not
	// scored as text. A body that is not a strict DNS message keeps the
	// opaque-body checks.
	var dnsInspection scanner.DNSPayloadInspection
	if isDNSMessageMediaType(req.ContentType) {
		dnsInspection = req.Scanner.InspectDNSPayload(buf)
	}

	allowEmbeddedSigV4 := matchBodySigV4CredentialRoute(req, time.Now().UTC())
	// One dropped finding can be seen by the pre-redaction pass, the
	// post-redaction pass, and both the plain and provider-opaque text sets.
	// Record it once per request so the dropped-match metric and dlp_warn
	// evidence count findings, not scan passes.
	onDropped := onceBodyDLPDrops(req.OnDroppedDLP)
	trackDrops := func(dst *[]droppedBodyDLPMatch) func(scanner.TextDLPMatch, string) {
		return func(match scanner.TextDLPMatch, reason string) {
			*dst = append(*dst, droppedBodyDLPMatch{match: match, reason: reason})
			if onDropped != nil {
				onDropped(match, reason)
			}
		}
	}
	preRedactionOnDropped := trackDrops(&preRedactionDrops)
	postRedactionOnDropped := trackDrops(&postRedactionDrops)
	var preRedactionDLP []scanner.TextDLPMatch
	if req.RedactMatcher != nil {
		extracted := extractBodyTextForDLP(buf, req)
		microsoftRefreshTexts(ctx, req, buf, &extracted, nil)
		// Do not scan partial pre-redaction extraction results. Redaction and
		// the mandatory post-redaction extraction below both fail closed when
		// this body cannot be parsed.
		if extracted.Err == "" {
			ctx = scanner.WithStructuredCompressionSources(ctx, extracted.GenericTexts)
			disabled := bodyDLPDisabledSet(req.DisablePatterns)
			// No allow is collected here: redaction may rewrite the credential
			// before forwarding, and a credential that survives redaction is
			// collected again by the post-redaction scan below.
			for _, view := range bodyDLPExtractionViews(buf, extracted, nil) {
				preRedactionDLP = append(preRedactionDLP, scanBodyTextViewsForDLPWithAudience(ctx, req.Scanner, view, req.suppressTarget(), req.Suppress, disabled, allowEmbeddedSigV4, preRedactionOnDropped, audienceSurface, nil)...)
			}
			preRedactionDLP = append(preRedactionDLP, scanProviderOpaqueTextsForDLPWithAudience(ctx, req.Scanner, extracted.ProviderOpaqueTexts, req.suppressTarget(), req.Suppress, disabled, allowEmbeddedSigV4, preRedactionOnDropped, audienceSurface, nil)...)
		}
	}

	// Redaction runs BEFORE DLP so that every forwarding path (including
	// non-block DLP actions like warn / strip) forwards the redacted buf.
	// Running redaction after DLP would mean a DLP-matched warn-mode
	// request forwards the ORIGINAL unredacted body - the bypass
	// reported in v1b round 1 review (2026-04-19). DLP then scans the
	// redacted buf and catches anything redaction did not cover.
	if req.RedactionRequired && req.RedactMatcher == nil {
		return finish(buf, BodyScanResult{
			Clean:                false,
			Action:               config.ActionBlock,
			Reason:               "redaction runtime unavailable during reload",
			RedactionBlockReason: redact.ReasonInternalError,
		})
	}
	if req.RedactMatcher != nil {
		rewritten, report, err := applyRedaction(buf, req)
		if err != nil {
			var be *redact.BlockError
			if errors.As(err, &be) {
				return finish(buf, BodyScanResult{
					Clean:                false,
					Action:               config.ActionBlock,
					Reason:               fmt.Sprintf("redaction blocked request: %s", be.Reason),
					RedactionBlockReason: be.Reason,
				})
			}
			// Non-BlockError from redact is currently unreachable because
			// RewriteJSON always wraps failures in *BlockError. Setting
			// the sentinel reason keeps isFailClosedBodyResult's check
			// (RedactionBlockReason != "") reachable if that contract
			// ever loosens, so audit-mode callers still block.
			return finish(buf, BodyScanResult{
				Clean:                false,
				Action:               config.ActionBlock,
				Reason:               "redaction error: rewrite failed",
				RedactionBlockReason: redact.ReasonInternalError,
			})
		}
		if report != nil {
			redactReport = report
			// A JSON rewrite re-encodes the document even when it redacts
			// nothing. For a compressed body the original bytes are what
			// is forwarded, so with no redaction the decoded body stays
			// the scanned view and the scan covers what the upstream
			// receives. A real redaction still replaces it and is refused
			// in finish.
			if coding == "" || report.TotalRedactions > 0 {
				buf = rewritten
			}
		}
	}

	if req.audienceSurface() == "body" {
		audienceSurface, oauthCredential, oauthRaw = req.Scanner.OAuthCredentialAudience(ctx, buf, req.suppressTarget(), req.Method, req.ContentType)
		if oauthCredential != "" && oauthRemainderHasCredential(ctx, req, buf, oauthRaw) {
			audienceSurface, oauthCredential = "body", ""
		}
	}

	// Extract text strings from body based on content type. The DLP extractor
	// also returns generic ordered text so JSON bodies are traversed once here.
	dlpExtracted := extractBodyTextForDLP(buf, req)
	microsoftRefresh := microsoftRefreshTexts(ctx, req, buf, &dlpExtracted, collectAudienceAllow)
	// Only form and JSON media types report a parse error here; any other
	// type is scanned as raw text. A receiver parses a structured body as its
	// declared type whatever its bytes are, so archive bytes keep that error.
	if dlpExtracted.Err != "" {
		return nil, BodyScanResult{
			Clean:  false,
			Action: config.ActionBlock,
			Reason: dlpExtracted.Err,
		}
	}
	// An archive reader takes the same bytes as a file. A decoded form keeps
	// its fields and also gets the raw view that an unstructured body already
	// has. Multipart parts and preamble are handled by upload inspection. The
	// media type is parsed exactly as extractBodyTextForDLP parses it.
	if mediaType, _, _ := mime.ParseMediaType(req.ContentType); mediaType != "multipart/form-data" && fileinspect.Kind(buf) != "" &&
		!slices.Equal(dlpExtracted.GenericTexts, []string{string(buf)}) {
		raw := string(buf)
		// Form extraction returns one slice for both views; clip so neither
		// append writes into the other.
		dlpExtracted.GenericTexts = append(slices.Clip(dlpExtracted.GenericTexts), raw)
		dlpExtracted.Texts = append(slices.Clip(dlpExtracted.Texts), raw)
		if len(dlpExtracted.CardTexts) > 0 {
			dlpExtracted.CardTexts = append(dlpExtracted.CardTexts, raw)
		}
		if len(dlpExtracted.Atoms) > 0 {
			dlpExtracted.Atoms = append(dlpExtracted.Atoms, extract.DLPAtom{Text: raw, Card: raw})
		}
	}
	ctx = scanner.WithStructuredCompressionSources(ctx, dlpExtracted.GenericTexts)
	fileInspection := inspectUploadTextViews(ctx, buf, req, dlpExtracted)
	fileTexts := fileInspection.texts
	for _, text := range fileTexts {
		dlpExtracted.Texts = append(dlpExtracted.Texts, text)
		if len(dlpExtracted.CardTexts) > 0 {
			dlpExtracted.CardTexts = append(dlpExtracted.CardTexts, text)
		}
		if len(dlpExtracted.Atoms) > 0 {
			dlpExtracted.Atoms = append(dlpExtracted.Atoms, extract.DLPAtom{Text: text, Card: text})
		}
	}
	// Multipart header tokens join the injection and address views; content
	// entropy scores them one at a time below.
	entropyTexts := dlpExtracted.GenericTexts
	if microsoftRefresh {
		entropyTexts = dlpExtracted.Texts
	}
	texts := append(slices.Clip(dlpExtracted.GenericTexts), dlpExtracted.HeaderTokens...)
	if dnsInspection.Parsed {
		dlpExtracted.Texts = append(dlpExtracted.Texts, dnsInspection.DLPTexts...)
	}

	// A multipart form with no parts can still carry text or a file in its
	// preamble or epilogue. These decide the result like any field.
	if len(texts) == 0 && len(dlpExtracted.Texts) == 0 && len(fileTexts) == 0 && fileInspection.unread == "" && fileInspection.limit == "" {
		if len(preRedactionDLP) > 0 {
			return finish(buf, BodyScanResult{
				Clean:           false,
				Action:          requestBodyDLPAction(preRedactionDLP, req.Action, req.PatternActions),
				DLPMatches:      preRedactionDLP,
				RedactedDLPOnly: redactReport != nil && redactReport.Applied,
				RedactionReport: redactReport,
			})
		}
		return finish(buf, BodyScanResult{Clean: true, RedactionReport: redactReport})
	}

	var result BodyScanResult
	var action string
	// Audit mode reports an unfinished check instead of refusing the body, so
	// the checks after it still run and can't be hidden by it.
	continuePast := func(scanErr string, limited bool) bool {
		if !req.deliversIncomplete() || !limited && !requestScanExpired(ctx) {
			return false
		}
		if result.ScanError == "" {
			result.ScanError = scanErr
		}
		result.continuedPastLimit = true
		return true
	}
	applyUnreadUpload := func() {
		if result.FileInspectionIncomplete != "" {
			return
		}
		reason := fileInspection.unread
		if reason == "" && decodedUploadReason != nil {
			if decoded := decodedUploadReason(); decoded != "" {
				reason = decoded + "; " + scanner.IncompleteFileGovernedSuffix
			}
		}
		if reason == "" {
			return
		}
		result.FileInspectionIncomplete = reason
		result.FileInspectionBlock = req.Action == config.ActionBlock && !req.AuditMode
		result.Reason = reason
		fileAction := req.Action
		if fileAction == "" || req.AuditMode {
			fileAction = config.ActionWarn
		}
		action = config.StrongestAction(action, fileAction)
	}
	applyUnreadUpload()

	// Two role/content messages have eight fields including keys. Avoid
	// allocating maps for tiny documents with little opportunity for reuse.
	const minMemoFields = 8
	if !websocketFrame && dlpExtracted.RawDocument != "" && len(texts) >= minMemoFields {
		ctx = req.Scanner.WithBodyFieldMemo(ctx)
	}

	// Redaction and extraction are complete, so texts and dlpExtracted are
	// immutable from here on. For larger bodies, overlap outbound prompt-injection
	// scanning with DLP and run joined injection views concurrently, buffering
	// injection warning hooks so outcomes, cancellations, and callbacks replay in
	// exact serial order. Small bodies stay inline to avoid goroutine overhead.
	const parallelBodyInjectionMinBytes = 4096
	sortedTexts := sortedBodyTexts(texts)
	joined := strings.Join(sortedTexts, "\n")
	// Joined injection views find wording split between fields, so a large
	// binary field joins with its edges, in the position its bytes sort to.
	edges := bodyFieldEdges(texts)
	joinEdges := func(fields []string) string { return strings.Join(edges(fields), "\n") }
	parallelInjection := len(joined) >= parallelBodyInjectionMinBytes
	type bodyInjectionOutcome struct {
		perFieldMatches []scanner.ResponseMatch
		perFieldErr     bodyInjectionStop
		replayPerField  func()
		inOrderMatches  []scanner.ResponseMatch
		inOrderErr      bodyInjectionStop
		replayInOrder   func()
		sortedMatches   []scanner.ResponseMatch
		sortedErr       bodyInjectionStop
		replaySorted    func()
		fieldMatches    []scanner.ResponseMatch
		fieldErr        bodyInjectionStop
		replayField     func()
	}
	pastLimits := req.deliversIncomplete()
	var injOutcome bodyInjectionOutcome
	var injPanic any
	var injWG sync.WaitGroup
	defer injWG.Wait()
	if parallelInjection {
		injWG.Go(func() {
			defer func() { injPanic = recover() }()
			if ctx.Err() != nil {
				return
			}
			injectionCtx := scanner.WithOutboundInjectionWork(ctx)
			perFieldCtx, replayPerField := scanner.BufferInjectionWarnings(injectionCtx)
			injOutcome.replayPerField = replayPerField
			for _, text := range texts {
				injectionResult := req.Scanner.ScanBodyFieldForInjection(perFieldCtx, text)
				// A failed scan can hold findings too; they name the refusal.
				if !injectionResult.Clean {
					injOutcome.perFieldMatches = append(injOutcome.perFieldMatches, injectionResult.Matches...)
				}
				if injOutcome.perFieldErr.stops(injectionResult, pastLimits) {
					return
				}
			}

			// Joined scan: catches instruction phrases split across multiple
			// fields. Run in-order, sorted, and optional field-only views
			// concurrently and reconcile in deterministic order after join.
			joinedInOrder := joinEdges(texts)
			inOrderCtx, replayInOrder := scanner.BufferInjectionWarnings(injectionCtx)
			sortedCtx, replaySorted := scanner.BufferInjectionWarnings(injectionCtx)
			injOutcome.replayInOrder = replayInOrder
			injOutcome.replaySorted = replaySorted

			var viewWG sync.WaitGroup
			defer viewWG.Wait()
			var sortedPanic, fieldPanic any
			viewWG.Go(func() {
				defer func() { sortedPanic = recover() }()
				if ctx.Err() != nil {
					return
				}
				res := req.Scanner.ScanJoinedTextForInjection(sortedCtx, joinEdges(sortedTexts))
				if injOutcome.sortedErr.stops(res, pastLimits) {
					return
				}
				if !res.Clean {
					injOutcome.sortedMatches = res.Matches
				}
			})
			if len(dlpExtracted.HeaderTokens) > 0 || len(dlpExtracted.MultipartFields) > 0 {
				fieldCtx, replayField := scanner.BufferInjectionWarnings(injectionCtx)
				injOutcome.replayField = replayField
				viewWG.Go(func() {
					defer func() { fieldPanic = recover() }()
					if ctx.Err() != nil {
						return
					}
					for _, jf := range bodyMultipartInjectionJoinedFields(dlpExtracted, joinEdges) {
						fieldResult := req.Scanner.ScanJoinedTextForInjection(fieldCtx, jf)
						if injOutcome.fieldErr.stops(fieldResult, pastLimits) {
							return
						}
						injOutcome.fieldMatches = mergeJoinedInjectionMatches(injOutcome.fieldMatches, fieldResult.Matches)
					}
				})
			}
			if ctx.Err() == nil {
				res := req.Scanner.ScanJoinedTextForInjection(inOrderCtx, joinedInOrder)
				if !injOutcome.inOrderErr.stops(res, pastLimits) && !res.Clean {
					injOutcome.inOrderMatches = res.Matches
				}
			}
			viewWG.Wait()
			if sortedPanic != nil {
				panic(sortedPanic)
			}
			if fieldPanic != nil {
				panic(fieldPanic)
			}
		})
	}

	// Scan each extracted string individually (catches per-field encoded secrets).
	disabledDLP := bodyDLPDisabledSet(req.DisablePatterns)
	var matches []scanner.TextDLPMatch
	// Only a signature still present after redaction leaves as an exemption.
	observed.sigV4 = false
	for _, view := range bodyDLPExtractionViews(buf, dlpExtracted, fileTexts) {
		if ctx.Err() != nil {
			break
		}
		matches = append(matches, scanBodyTextViewsForDLPWithAudience(ctx, req.Scanner, view, req.suppressTarget(), req.Suppress, disabledDLP, allowEmbeddedSigV4, postRedactionOnDropped, audienceSurface, collectAudienceAllow)...)
	}
	if ctx.Err() == nil {
		matches = append(matches, scanProviderOpaqueTextsForDLPWithAudience(ctx, req.Scanner, dlpExtracted.ProviderOpaqueTexts, req.suppressTarget(), req.Suppress, disabledDLP, allowEmbeddedSigV4, postRedactionOnDropped, audienceSurface, collectAudienceAllow)...)
	}
	applyUnreadUpload()
	matches = uniqueBodyDLPMatches(matches)
	if len(matches) > 0 {
		result.DLPMatches = matches
		action = config.StrongestAction(action, requestBodyDLPAction(matches, req.Action, req.PatternActions))
	}
	if len(preRedactionDLP) > 0 {
		postIncomplete := ctx.Err() != nil || slices.ContainsFunc(matches, isEncodedContentLimit)
		if postIncomplete {
			result.beforeRedaction = preRedactionDLP
		}
		if len(result.DLPMatches) == 0 {
			result.DLPMatches = preRedactionDLP
			result.RedactedDLPOnly = !postIncomplete && redactReport != nil && redactReport.Applied
			action = config.StrongestAction(action, requestBodyDLPAction(preRedactionDLP, req.Action, req.PatternActions))
		}
	}
	injectionJoined := false
	joinParallelInjection := func() {
		if injectionJoined {
			return
		}
		injectionJoined = true
		injWG.Wait()
		if injPanic != nil {
			panic(injPanic)
		}
		// All parallel injection views have finished. Merge every completed
		// finding once up front so no cancellation or view error can discard a
		// finding that another view already produced.
		if parallelInjection {
			result.InjectionMatches = mergeJoinedInjectionMatches(
				append(result.InjectionMatches, injOutcome.perFieldMatches...),
				injOutcome.inOrderMatches,
				injOutcome.sortedMatches,
				injOutcome.fieldMatches,
			)
		}
	}
	dlpCut := false
	if err := ctx.Err(); err != nil {
		joinParallelInjection()
		if !continuePast(err.Error(), false) {
			return stopIncompleteBodyScan(result, err.Error())
		}
		dlpCut = true
		// Audit mode sends this body. Read all of it once as it is first, which
		// takes a moment, so a credential in plain sight still stops it.
		written := req.Scanner.MatchTextAsWritten(dlpExtracted.RawDocument + "\n" + strings.Join(dlpExtracted.Texts, "\n"))
		written, _ = req.Scanner.FilterTextDLPMatchesForDestination(written, req.suppressTarget(), audienceSurface)
		written = filterBodyDLPMatches(written, req.suppressTarget(), req.Suppress, disabledDLP, postRedactionOnDropped)
		if result.DLPMatches = uniqueBodyDLPMatches(append(result.DLPMatches, written...)); len(written) > 0 {
			action = config.StrongestAction(action, requestBodyDLPAction(written, req.Action, req.PatternActions))
		}
	}
	if fileInspection.limit != "" {
		joinParallelInjection()
		return stopIncompleteBodyScan(result, fileInspection.limit)
	}
	dlpFinished = !dlpCut
	if dnsInspection.Parsed {
		entropyTexts = dnsInspection.EntropyTexts
	}
	if oauthCredential != "" {
		// The designated refresh or revocation credential is a high-entropy
		// secret by design and already passed its audience check; score the
		// rest of the body only.
		entropyTexts = slices.DeleteFunc(slices.Clone(entropyTexts), func(text string) bool { return text == oauthCredential })
	}
	entropyTexts = withoutMCPToolUseID(buf, entropyTexts, req.ContentEntropyMinLength)
	finding := scanBodyTextsForContentEntropy(entropyTexts, req)
	for _, token := range dlpExtracted.HeaderTokens {
		if finding != nil {
			break
		}
		finding = scanBodyTextsForContentEntropy([]string{token}, req)
	}
	if finding != nil {
		result.EntropyFinding = finding
		result.EntropyAction = req.ContentEntropyAction
		if matched := matchBodyEntropyWarnRoute(req, time.Now().UTC()); matched != nil {
			result.EntropyAction = config.ActionWarn
			result.EntropyWarnRoute = matched
		}
		action = config.StrongestAction(action, result.EntropyAction)
	}
	if parallelInjection {
		joinParallelInjection()
		if err := ctx.Err(); err != nil && !continuePast(err.Error(), false) {
			return stopIncompleteBodyScan(result, err.Error())
		}
		for _, stage := range []struct {
			replay func()
			stop   bodyInjectionStop
		}{
			{injOutcome.replayPerField, injOutcome.perFieldErr},
			{injOutcome.replayInOrder, injOutcome.inOrderErr},
			{injOutcome.replaySorted, injOutcome.sortedErr},
			{injOutcome.replayField, injOutcome.fieldErr},
		} {
			if stage.replay != nil {
				stage.replay()
			}
			if stage.stop.err != "" && !continuePast(stage.stop.err, stage.stop.limited) {
				return stopIncompleteBodyScan(result, stage.stop.err)
			}
			if err := ctx.Err(); err != nil && !continuePast(err.Error(), false) {
				return stopIncompleteBodyScan(result, err.Error())
			}
		}
	} else {
		injectionCtx := scanner.WithOutboundInjectionWork(ctx)
		for _, text := range texts {
			injectionResult := req.Scanner.ScanBodyFieldForInjection(injectionCtx, text)
			if !injectionResult.Clean {
				result.InjectionMatches = append(result.InjectionMatches, injectionResult.Matches...)
			}
			if injectionResult.Failed() && !continuePast(injectionResult.ScanError, injectionResult.InspectionIncomplete) {
				return stopIncompleteBodyScan(result, injectionResult.ScanError)
			}
		}
		var inOrderInjection, sortedInjection, fieldInjection []scanner.ResponseMatch
		stopJoinedScan := func(scanErr string) ([]byte, BodyScanResult) {
			result.InjectionMatches = mergeJoinedInjectionMatches(result.InjectionMatches, inOrderInjection, sortedInjection, fieldInjection)
			return stopIncompleteBodyScan(result, scanErr)
		}
		joinedInOrder := joinEdges(texts)
		joinedInOrderResult := req.Scanner.ScanJoinedTextForInjection(injectionCtx, joinedInOrder)
		if joinedInOrderResult.Failed() && !continuePast(joinedInOrderResult.ScanError, joinedInOrderResult.InspectionIncomplete) {
			return stopIncompleteBodyScan(result, joinedInOrderResult.ScanError)
		}
		if !joinedInOrderResult.Clean {
			inOrderInjection = joinedInOrderResult.Matches
		}
		joinedResult := req.Scanner.ScanJoinedTextForInjection(injectionCtx, joinEdges(sortedTexts))
		if joinedResult.Failed() && !continuePast(joinedResult.ScanError, joinedResult.InspectionIncomplete) {
			return stopJoinedScan(joinedResult.ScanError)
		}
		if !joinedResult.Clean {
			sortedInjection = joinedResult.Matches
		}
		if len(dlpExtracted.HeaderTokens) > 0 || len(dlpExtracted.MultipartFields) > 0 {
			for _, jf := range bodyMultipartInjectionJoinedFields(dlpExtracted, joinEdges) {
				fieldResult := req.Scanner.ScanJoinedTextForInjection(injectionCtx, jf)
				if fieldResult.Failed() && !continuePast(fieldResult.ScanError, fieldResult.InspectionIncomplete) {
					return stopJoinedScan(fieldResult.ScanError)
				}
				fieldInjection = mergeJoinedInjectionMatches(fieldInjection, fieldResult.Matches)
			}
		}
		result.InjectionMatches = mergeJoinedInjectionMatches(result.InjectionMatches, inOrderInjection, sortedInjection, fieldInjection)
	}
	applyUnreadUpload()

	// Keep address findings alongside DLP for transport-specific logging.
	if checker := req.Scanner.AddressChecker(); checker != nil {
		addrResult := checker.CheckText(joined, req.AgentID)
		if len(addrResult.Findings) > 0 {
			result.AddressFindings = addrResult.Findings
			action = config.StrongestAction(action, addressprotect.StrictestAction(addrResult.Findings))
		}
	}

	if result.continuedPastLimit || result.FileInspectionIncomplete != "" || len(result.DLPMatches) > 0 || len(result.InjectionMatches) > 0 || len(result.AddressFindings) > 0 || result.EntropyFinding != nil {
		result.Clean = false
		result.Action = action
		result.RedactionReport = redactReport
		if result.FileInspectionIncomplete != "" && containsCoreFloorMatch(result.DLPMatches) {
			result.Reason = ""
		} else if result.FileInspectionIncomplete != "" && len(result.DLPMatches) > 0 {
			// A non-core secret and an unread file share one free-text reason.
			// The secret finding is first. Callers copy Reason into the receipt
			// Pattern, so this needs no schema change.
			result.Reason = fmt.Sprintf("request body contains secret: %s; %s", strings.Join(dlpMatchNames(result.DLPMatches), ", "), result.FileInspectionIncomplete)
		} else if result.FileInspectionIncomplete != "" && len(result.InjectionMatches) > 0 {
			// The same order holds for an injection finding: the finding is
			// named first, so an injection block isn't reported as an unread file.
			result.Reason = fmt.Sprintf("request body contains prompt injection: %s; %s", strings.Join(responseMatchNames(result.InjectionMatches), ", "), result.FileInspectionIncomplete)
		}
		if len(result.AddressFindings) > 0 && len(result.DLPMatches) == 0 && len(result.InjectionMatches) == 0 {
			result.Reason = fmt.Sprintf("address poisoning detected: %s", result.AddressFindings[0].Explanation)
			result.Reason = appendUnreadUpload(result.Reason, result.FileInspectionIncomplete)
		}
		if result.EntropyFinding != nil && len(result.DLPMatches) == 0 && len(result.InjectionMatches) == 0 && len(result.AddressFindings) == 0 {
			result.Reason = appendUnreadUpload(bodyEntropyReason(result), result.FileInspectionIncomplete)
		}
		return finish(buf, result)
	}

	return finish(buf, BodyScanResult{Clean: true, RedactionReport: redactReport})
}

func unscannedRequestBodyResult(coding string) ([]byte, BodyScanResult) {
	return nil, BodyScanResult{
		Clean:             false,
		Action:            config.ActionBlock,
		Reason:            unscannedRequestBodyReason(coding),
		UnscannedEncoding: true,
	}
}

// knownUnsupportedCoding names a registered coding that Pipelock does not
// decode, so a refusal can say which one a client has to turn off. Anything
// else in the header is the client's own text and is not repeated.
func knownUnsupportedCoding(header string) string {
	switch coding := strings.ToLower(strings.TrimSpace(header)); coding {
	case "br", "compress", "zstd":
		return coding
	}
	return ""
}

// The coding is a canonical name or empty when no single known name applies.
func unscannedRequestBodyReason(coding string) string {
	if coding == "" {
		return "request body uses Content-Encoding that is unsupported or stacked; " + scanner.UnscannedEncodingSuffix
	}
	return fmt.Sprintf("request body uses Content-Encoding %q; %s", coding, scanner.UnscannedEncodingSuffix)
}

func requestBodyReadFailureReason(err error) string {
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "error reading request body: unexpected EOF"
	case errors.Is(err, context.Canceled):
		return "error reading request body: context canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "error reading request body: context deadline exceeded"
	default:
		return "error reading request body: read failed"
	}
}

// inspectedBodyBytes returns the decoded view when the scan decoded a
// supported content coding, and the forwarded buffer otherwise.
// inspectedBodyForCaller returns the decoded view only when a content coding
// was decoded. A nil result tells the caller to inspect the forwarded buffer.
func inspectedBodyForCaller(forward []byte, result BodyScanResult) []byte {
	if result.ContentCoding == "" {
		return nil
	}
	return inspectedBodyBytes(forward, result)
}

func inspectedBodyBytes(forward []byte, result BodyScanResult) []byte {
	if result.ContentCoding == "" {
		return forward
	}
	if result.InspectedBody == nil {
		return []byte{}
	}
	return result.InspectedBody
}

func scanBodyTextsForContentEntropy(texts []string, req BodyScanRequest) *ContentEntropyFinding {
	return contententropy.ScanTexts(texts, contententropy.Options{
		Enabled:    req.ContentEntropyEnabled,
		Action:     req.ContentEntropyAction,
		Threshold:  req.ContentEntropyThreshold,
		MinLength:  req.ContentEntropyMinLength,
		Host:       req.Host,
		Trusted:    req.ContentEntropyTrusted,
		Exclusions: req.ContentEntropyExclusions,
		Separator:  bodyDLPJoinSeparator,
	})
}

const providerOpaqueCiphertextMinBytes = 256

// providerOpaqueCiphertextMinEntropy is a Shannon-entropy floor (bits per
// character, base 2) genuine provider ciphertext must clear to qualify for
// the trusted-field DLP downgrade. Measured 2026-08-18 over base64/base64url
// random-byte samples at the 256-byte minimum (200 trials: min 5.71, max
// 5.91, mean 5.81 bits/char) versus deliberately low-effort padding shapes a
// real secret could be stretched to 256+ bytes with while staying inside the
// allowed alphabet (a-zA-Z0-9_-=+/.): repeated-character padding (~0.4-0.7),
// English-prose padding (~3.9-4.7), random hex padding (~3.95-3.98), and a
// varied-vocabulary/mixed-case/separator "word salad" built specifically to
// look less uniform (~4.78-4.98). 5.3 sits roughly midway between the
// highest observed padding shape (4.98) and the lowest observed genuine
// sample (5.71), so it does not accept any padding shape measured here while
// leaving comfortable margin below real ciphertext's observed floor.
//
// This floor does NOT close the gap completely: an attacker who pads with
// genuinely random bytes drawn from the same alphabet (or a same-size
// alphabet, e.g. base58) produces the same entropy profile as real
// ciphertext and still qualifies for the downgrade. That residual gap is
// accepted, not solved, by this change.
const providerOpaqueCiphertextMinEntropy = 5.3

type jsonBodyDLPFrame struct {
	kind       json.Delim
	expectKey  bool
	currentKey string
	path       []string
}

type bodyDLPTextExtraction struct {
	FileParts           [][]byte
	CardTexts           []string
	Atoms               []extract.DLPAtom
	GenericTexts        []string
	MultipartFields     []string
	MultipartRegions    bool
	MultipartPreamble   []byte
	MultipartEpilogue   []byte
	DLPFieldGroups      [][]string
	HeaderTokens        []string
	Texts               []string
	Values              []string // form or part values in written order, without their names
	ProviderOpaqueTexts []string
	// RawDocument preserves JSON source order, with string escapes canonicalized
	// and trusted provider ciphertext values emptied. A receiver reads strings
	// in source order; a credential split across strings needs that order.
	// The field views and the sorted join do not keep it.
	RawDocument string
	Err         string
}

// jsonBodyDLPStringRewrite replaces a complete quoted JSON token. Rewrites are
// in source order and never overlap.
type jsonBodyDLPStringRewrite struct {
	start, end int64
	quoted     []byte
}

// jsonBodyRawDocument preserves source order and JSON syntax while applying
// string rewrites. Canonical strings let the scanner verify image data URLs
// even when a producer escaped their slashes, scheme, or base64 payload.
func jsonBodyRawDocument(body []byte, rewrites []jsonBodyDLPStringRewrite) string {
	if len(rewrites) == 0 {
		return string(body)
	}
	var b strings.Builder
	b.Grow(len(body))
	var at int64
	for _, rewrite := range rewrites {
		b.Write(body[at:rewrite.start])
		b.Write(rewrite.quoted)
		at = rewrite.end
	}
	b.Write(body[at:])
	return b.String()
}

func extractBodyTextForDLP(body []byte, req BodyScanRequest) bodyDLPTextExtraction {
	mediaType, params, _ := mime.ParseMediaType(req.ContentType)
	if mediaType == "multipart/form-data" {
		if params["boundary"] == "" {
			return bodyDLPTextExtraction{Err: "multipart/form-data missing boundary"}
		}
		var files [][]byte
		m, errText := extractMultipartWithFiles(body, params["boundary"], req.MaxBytes, func(part []byte) { files = append(files, part) })
		if errText != "" {
			return bodyDLPTextExtraction{Err: errText}
		}
		// RFC 2046 section 5.1.1 excludes preamble and epilogue bytes from
		// parts, but a raw-body receiver still gets them. They are scanned
		// like a part body, in wire order, by DLP (including its decoded
		// views) and by the injection, entropy and address checks. Leaving
		// either view out would let a one-line multipart envelope carry text
		// that the same body sent as text/plain could not. Archive inspection
		// of these regions is separate (inspectUploadTextViews).
		preamble := multipartPreamble(body, params["boundary"])
		epilogue, ok := multipartEpilogue(body, params["boundary"], len(preamble))
		if !ok {
			return bodyDLPTextExtraction{Err: "multipart parse error: cannot locate the closing delimiter"}
		}
		var regionTexts []string
		if len(preamble) > 0 {
			regionTexts = append(regionTexts, string(preamble))
		}
		regionTexts = append(regionTexts, m.Fields...)
		if len(epilogue) > 0 {
			regionTexts = append(regionTexts, string(epilogue))
		}
		// Regions and tokens supplement the existing part-field reading. Keep
		// its sorted join free of either so they cannot interrupt a phrase.
		hasRegions := len(preamble) > 0 || len(epilogue) > 0
		var multipartFields []string
		if hasRegions {
			multipartFields = m.Fields
		}
		// Wire headers have their own DLP pass so they cannot interrupt the
		// existing region-and-field join. Keep each group as fields until the
		// scanner applies URL exceptions, before adding synthetic separators.
		var fieldGroups [][]string
		if len(m.Wire) > 0 {
			fieldGroups = append(fieldGroups, m.Wire)
		}
		return bodyDLPTextExtraction{GenericTexts: regionTexts, MultipartFields: multipartFields, MultipartRegions: hasRegions, MultipartPreamble: preamble, MultipartEpilogue: epilogue, DLPFieldGroups: fieldGroups, HeaderTokens: m.Tokens, Texts: regionTexts, Values: multipartValues(files), FileParts: files}
	}
	if mediaType != contentTypeJSON && !strings.HasSuffix(mediaType, "+json") {
		texts, errText := extractBodyText(body, req)
		return bodyDLPTextExtraction{GenericTexts: texts, Texts: texts, Values: formValues(mediaType, body), Err: errText}
	}
	textStrings, cardStrings, atoms, providerOpaqueTexts, genericTexts, stringRewrites, truncated, err := extractJSONBodyDLPStrings(body, req)
	if err != nil {
		return bodyDLPTextExtraction{Err: err.Error()}
	}
	if truncated {
		return bodyDLPTextExtraction{Err: "JSON body exceeds maximum inspectable nesting depth"}
	}
	return bodyDLPTextExtraction{GenericTexts: genericTexts, Texts: textStrings, CardTexts: cardStrings, Atoms: atoms, ProviderOpaqueTexts: providerOpaqueTexts, RawDocument: jsonBodyRawDocument(body, stringRewrites)}
}

func extractJSONBodyDLPStrings(body []byte, req BodyScanRequest) ([]string, []string, []extract.DLPAtom, []string, []string, []jsonBodyDLPStringRewrite, bool, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()

	var result, cards []string
	var atoms []extract.DLPAtom
	appendAtom := func(text, card string, number bool) {
		result = append(result, text)
		cards = append(cards, card)
		atoms = append(atoms, extract.DLPAtom{Text: text, Card: card, Number: number})
	}
	var providerOpaque []string
	var stringRewrites []jsonBodyDLPStringRewrite
	var generic []string
	var stack []jsonBodyDLPFrame
	depth := 0
	truncated := false
	rootStarted := false
	rootComplete := false

	for {
		before := dec.InputOffset()
		tok, err := dec.Token()
		if err == io.EOF {
			if !rootStarted {
				return nil, nil, nil, nil, nil, nil, false, fmt.Errorf("decoding JSON body for DLP: empty JSON body")
			}
			if depth > 0 || len(stack) > 0 || !rootComplete {
				return nil, nil, nil, nil, nil, nil, false, fmt.Errorf("decoding JSON body for DLP: %w", io.ErrUnexpectedEOF)
			}
			break
		}
		if err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, nil, nil, nil, nil, nil, false, fmt.Errorf("decoding JSON body for DLP: %w", io.ErrUnexpectedEOF)
			}
			return nil, nil, nil, nil, nil, nil, false, fmt.Errorf("decoding JSON body for DLP: invalid JSON syntax")
		}
		if rootComplete {
			return nil, nil, nil, nil, nil, nil, false, fmt.Errorf("decoding JSON body for DLP: multiple JSON values")
		}
		rootStarted = true

		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				depth++
				if depth > extractJSONMaxDepth {
					truncated = true
				}
				stack = append(stack, jsonBodyDLPFrame{
					kind:      v,
					expectKey: v == '{',
					path:      currentJSONBodyDLPPath(stack),
				})
			case '}', ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				if depth > 0 {
					depth--
				}
				markJSONBodyDLPValueConsumed(stack)
			}
		case string:
			isKey := len(stack) > 0 && stack[len(stack)-1].kind == '{' && stack[len(stack)-1].expectKey
			opaque := !isKey && depth <= extractJSONMaxDepth && isTrustedProviderOpaqueDLPField(req, currentJSONBodyDLPPath(stack), v)
			// Only separators and whitespace precede this quoted token. Keep its
			// original position, but normalize escapes before image verification.
			end := dec.InputOffset()
			open := before + int64(bytes.IndexByte(body[before:end], '"'))
			if opaque || bytes.IndexByte(body[open:end], '\\') >= 0 {
				value := v
				if opaque {
					value = ""
				}
				var quoted bytes.Buffer
				enc := json.NewEncoder(&quoted)
				// HTML escapes would hide URL query separators from the existing
				// structural SigV4 credential carve-out in this scan-only view.
				enc.SetEscapeHTML(false)
				_ = enc.Encode(value) // Encoding a string into bytes.Buffer cannot fail.
				stringRewrites = append(stringRewrites, jsonBodyDLPStringRewrite{start: open, end: end, quoted: quoted.Bytes()[:quoted.Len()-1]})
			}
			if isKey {
				if depth <= extractJSONMaxDepth {
					appendAtom(v, v, false)
					atoms[len(atoms)-1].Key = true
					generic = append(generic, v)
				}
				stack[len(stack)-1].currentKey = v
				stack[len(stack)-1].expectKey = false
				continue
			}
			if depth <= extractJSONMaxDepth {
				generic = append(generic, v)
				if opaque {
					providerOpaque = append(providerOpaque, v)
				} else {
					appendAtom(v, v, false)
				}
			}
			markJSONBodyDLPValueConsumed(stack)
		case json.Number:
			if depth <= extractJSONMaxDepth {
				text := v.String()
				appendAtom(text, jsonnumber.IntegralView(v), true)
				generic = append(generic, text)
			}
			markJSONBodyDLPValueConsumed(stack)
		case bool:
			if depth <= extractJSONMaxDepth {
				text := strconv.FormatBool(v)
				appendAtom(text, text, false)
				generic = append(generic, text)
			}
			markJSONBodyDLPValueConsumed(stack)
		case nil:
			if depth <= extractJSONMaxDepth {
				atoms = append(atoms, extract.DLPAtom{Card: "null"})
			}
			markJSONBodyDLPValueConsumed(stack)
		}
		if depth == 0 {
			rootComplete = true
		}
	}
	return result, cards, atoms, providerOpaque, generic, stringRewrites, truncated, nil
}

const extractJSONMaxDepth = extract.MaxExtractDepth

func currentJSONBodyDLPPath(stack []jsonBodyDLPFrame) []string {
	if len(stack) == 0 {
		return nil
	}
	top := stack[len(stack)-1]
	path := append([]string(nil), top.path...)
	if top.kind == '{' && top.currentKey != "" {
		path = append(path, top.currentKey)
	}
	return path
}

func markJSONBodyDLPValueConsumed(stack []jsonBodyDLPFrame) {
	if len(stack) == 0 {
		return
	}
	top := &stack[len(stack)-1]
	if top.kind == '{' {
		top.expectKey = true
		top.currentKey = ""
	}
}

func isTrustedProviderOpaqueDLPField(req BodyScanRequest, path []string, value string) bool {
	trustedRequest := req.TrustedProviderOpaqueRequest
	if trustedRequest == nil {
		trustedRequest = isTrustedOpenAIRequest
	}
	if !trustedRequest(req.Host, req.Path) || !isOpenAIOpaqueReasoningFieldPath(path) {
		return false
	}
	// The provider does not expose a local MAC or structural verifier for this
	// ciphertext. The downgrade therefore relies on the trusted endpoint,
	// expected field path, ciphertext alphabet, and size floor. A deliberately
	// padded secret can still be warn-capped; callers must preserve provenance
	// and must not widen any of these gates.
	return isProviderOpaqueCiphertext(value)
}

func trustedProviderPathMatch(path, endpoint string) bool {
	return path == endpoint ||
		strings.HasPrefix(path, endpoint+"/") ||
		strings.HasPrefix(path, endpoint+"?")
}

func isTrustedOpenAIRequest(host, path string) bool {
	host = canonicalBodyScanHost(host)
	switch host {
	case "api.openai.com":
		return trustedProviderPathMatch(path, "/v1/responses") ||
			trustedProviderPathMatch(path, "/v1/chat/completions")
	case "chatgpt.com":
		return trustedProviderPathMatch(path, "/backend-api/codex/responses")
	default:
		return false
	}
}

func canonicalBodyScanHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(host, ".")
}

func isOpenAIOpaqueReasoningFieldPath(path []string) bool {
	if len(path) == 0 || path[len(path)-1] != "encrypted_content" {
		return false
	}
	return pathContainsJSONKey(path, "content") && (pathContainsJSONKey(path, "input") || pathContainsJSONKey(path, "messages"))
}

func pathContainsJSONKey(path []string, key string) bool {
	for _, part := range path {
		if part == key {
			return true
		}
	}
	return false
}

func isProviderOpaqueCiphertext(value string) bool {
	if len(value) < providerOpaqueCiphertextMinBytes {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		switch {
		case b >= 'a' && b <= 'z':
		case b >= 'A' && b <= 'Z':
		case b >= '0' && b <= '9':
		case b == '_' || b == '-' || b == '=' || b == '+' || b == '/' || b == '.':
		default:
			return false
		}
	}
	// Length and alphabet alone accept a real secret padded with
	// low-effort filler out to the length floor - a repeated character,
	// English prose, or hex padding all stay inside this alphabet while
	// reading nothing like the near-uniform byte distribution genuine
	// ciphertext has. Require the value to actually look like random
	// bytes before it qualifies for the downgrade. This does not close
	// the gap against padding that is itself genuinely random within the
	// allowed alphabet - see the constant's doc comment.
	if scanner.ShannonEntropy(value) < providerOpaqueCiphertextMinEntropy {
		return false
	}
	return true
}

func contentEntropyReason(f *ContentEntropyFinding) string {
	return contententropy.Reason(f)
}

// appendUnreadUpload keeps an unread upload in a reason that names another
// finding first, so the receipt records both.
func appendUnreadUpload(reason, incomplete string) string {
	if incomplete == "" {
		return reason
	}
	return reason + "; " + incomplete
}

func bodyEntropyReason(result BodyScanResult) string {
	reason := contentEntropyReason(result.EntropyFinding)
	if result.EntropyWarnRoute == nil {
		return reason
	}
	return fmt.Sprintf("%s; route warning override: %s (owner %s, expires %s)", reason, result.EntropyWarnRoute.Reason, result.EntropyWarnRoute.Owner, result.EntropyWarnRoute.Expires)
}

func matchBodyEntropyWarnRoute(req BodyScanRequest, now time.Time) *BodyEntropyWarnRouteMatch {
	if !strings.EqualFold(req.Scheme, "https") || req.ContentEntropyAction != config.ActionBlock {
		return nil
	}
	path, ok := config.CanonicalUnscannablePassthroughPath(req.EntropyRoutePath)
	if !ok {
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(strings.ToLower(strings.TrimSpace(req.ContentType)))
	if err != nil || mediaType == "" {
		return nil
	}
	method := strings.ToUpper(req.Method)
	host := strings.ToLower(strings.TrimSuffix(req.Host, "."))
	today := now.UTC().Format("2006-01-02")
	for _, entry := range req.ContentEntropyWarnRoutes {
		if entry.Host != host || entry.Expires < today || !entropyWarnRouteCoversPath(entry, path) || !stringListContains(entry.ContentTypes, mediaType) {
			continue
		}
		if len(entry.Methods) > 0 && !stringListContains(entry.Methods, method) {
			continue
		}
		return &BodyEntropyWarnRouteMatch{Host: entry.Host, Path: entry.Path, PathPrefix: entry.PathPrefix, Reason: entry.Reason, Owner: entry.Owner, Expires: entry.Expires}
	}
	return nil
}

// entropyWarnRouteCoversPath reports whether a route covers the canonical
// request path. A route that sets both path and path_prefix, or neither, covers
// nothing: validation refuses it, and a config that skipped validation fails
// toward enforcement.
func entropyWarnRouteCoversPath(entry config.RequestBodyEntropyWarnRoute, path string) bool {
	switch {
	case entry.Path != "" && entry.PathPrefix == "":
		return entry.Path == path
	case entry.PathPrefix != "" && entry.Path == "":
		return config.RequestPathHasSegmentPrefix(path, entry.PathPrefix)
	}
	return false
}

func matchBodySigV4CredentialRoute(req BodyScanRequest, now time.Time) bool {
	if !strings.EqualFold(req.Scheme, "https") {
		return false
	}
	path, ok := config.CanonicalUnscannablePassthroughPath(req.EntropyRoutePath)
	if !ok {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(strings.ToLower(strings.TrimSpace(req.ContentType)))
	if err != nil || mediaType == "" {
		return false
	}
	method := strings.ToUpper(req.Method)
	host := strings.ToLower(strings.TrimSuffix(req.Host, "."))
	today := now.UTC().Format("2006-01-02")
	for _, entry := range req.SigV4CredentialRoutes {
		if entry.Host != host || entry.Path != path || entry.Expires < today ||
			!stringListContains(entry.ContentTypes, mediaType) || !stringListContains(entry.Methods, method) {
			continue
		}
		return true
	}
	return false
}

func stringListContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func applyContentEntropyConfig(req *BodyScanRequest, cfg *config.Config, extraExclusions ...[]string) {
	if req == nil || cfg == nil {
		return
	}
	req.ContentEntropyEnabled = cfg.RequestBodyScanning.ContentEntropyEnabled
	req.ContentEntropyAction = cfg.RequestBodyScanning.ContentEntropyAction
	req.ContentEntropyThreshold = cfg.RequestBodyScanning.ContentEntropyThreshold
	req.ContentEntropyMinLength = cfg.RequestBodyScanning.ContentEntropyMinLength
	req.ContentEntropyTrusted = cfg.TrustedDomains
	// Expiring host exclusions stop applying after their date even in a process
	// that has not reloaded, as the warn routes do.
	req.ContentEntropyExclusions = append(config.ActiveEntropyExclusionHosts(cfg.RequestBodyScanning.ContentEntropyExclusions, time.Now()), config.ShippedChallengeProviderHosts()...)
	req.ContentEntropyWarnRoutes = cfg.RequestBodyScanning.ContentEntropyWarnRoutes
	for _, exclusions := range extraExclusions {
		req.ContentEntropyExclusions = append(req.ContentEntropyExclusions, exclusions...)
	}
}

func applySigV4CredentialRouteConfig(req *BodyScanRequest, cfg *config.Config) {
	if req == nil || cfg == nil {
		return
	}
	req.SigV4CredentialRoutes = cfg.RequestBodyScanning.SigV4CredentialRoutes
}

func scanBodyTextsForDLP(ctx context.Context, sc *scanner.Scanner, texts []string, target string, suppress []config.SuppressEntry, disabled map[string]struct{}, allowEmbeddedSigV4 bool, onDropped func(scanner.TextDLPMatch, string)) []scanner.TextDLPMatch {
	return scanBodyTextsForDLPWithAudience(ctx, sc, texts, target, suppress, disabled, allowEmbeddedSigV4, onDropped, "", nil)
}

// scanBodyTextsForDLPWithAudience applies the compiled credential audience
// rule before operator-owned suppressions. A malformed or absent target leaves
// every match intact, so text-only and destination-free callers fail closed.
func scanBodyTextsForDLPWithAudience(ctx context.Context, sc *scanner.Scanner, texts []string, target string, suppress []config.SuppressEntry, disabled map[string]struct{}, allowEmbeddedSigV4 bool, onDropped func(scanner.TextDLPMatch, string), audienceSurface string, onAudienceAllow func(scanner.CredentialAudienceAllow)) []scanner.TextDLPMatch {
	return scanBodyTextViewsForDLPWithAudience(ctx, sc, bodyDLPViews{texts: texts, cards: texts}, target, suppress, disabled, allowEmbeddedSigV4, onDropped, audienceSurface, onAudienceAllow)
}

type bodyDLPViews struct {
	texts, cards []string
	values       []string // the values alone, when texts mixes them with names
	atoms        []extract.DLPAtom
	rawJSON      string
	// rawDocument is scanned after the field views without a card view;
	// card runs in raw JSON stay with ScanJSONCardRuns over rawJSON.
	rawDocument string
}

func bodyDLPExtractionViews(body []byte, extracted bodyDLPTextExtraction, fileTexts []string) []bodyDLPViews {
	views := []bodyDLPViews{{texts: extracted.Texts, values: extracted.Values, cards: extracted.CardTexts, atoms: extracted.Atoms, rawJSON: bodyJSONCardView(body, extracted.Atoms), rawDocument: extracted.RawDocument}}
	for _, fields := range extracted.DLPFieldGroups {
		views = append(views, bodyDLPViews{texts: fields})
	}
	// Multipart regions supplement the part reading: its fields and the text
	// recovered from uploaded files. Keep that join without the regions so a
	// preamble or epilogue cannot interrupt a split it detects.
	if extracted.MultipartRegions {
		if partTexts := slices.Concat(extracted.MultipartFields, fileTexts); len(partTexts) > 1 {
			views = append(views, bodyDLPViews{texts: partTexts})
		}
	}
	return views
}

func bodyJSONCardView(body []byte, atoms []extract.DLPAtom) string {
	if len(atoms) == 0 {
		return ""
	}
	return string(body)
}

func scanBodyTextViewsForDLPWithAudience(ctx context.Context, sc *scanner.Scanner, views bodyDLPViews, target string, suppress []config.SuppressEntry, disabled map[string]struct{}, allowEmbeddedSigV4 bool, onDropped func(scanner.TextDLPMatch, string), audienceSurface string, onAudienceAllow func(scanner.CredentialAudienceAllow)) []scanner.TextDLPMatch {
	// The scanner's direct API preserves findings for an already-canceled
	// context. A body caller must not start more work with that context; its
	// enclosing scan refuses incomplete inspection after retaining findings.
	if ctx.Err() != nil {
		return nil
	}
	texts := views.texts
	cards := views.cards
	if len(cards) != len(texts) {
		cards = texts
	}
	atoms := views.atoms
	joinTexts := texts
	if len(atoms) < len(texts) {
		atoms = make([]extract.DLPAtom, len(texts))
		for i := range texts {
			atoms[i] = extract.DLPAtom{Text: texts[i], Card: cards[i]}
		}
		// The joins below find values split between fields. The scan of each
		// field alone covers its interior, so a large binary field joins with
		// only the bytes next to its edges.
		joinTexts = make([]string, len(texts))
		for i, text := range texts {
			joinTexts[i] = scanner.OpaqueFieldEdges(text)
			if joinTexts[i] != text {
				atoms[i].Text = joinTexts[i]
				if cards[i] == text {
					atoms[i].Card = joinTexts[i]
				}
			}
		}
	}

	var allMatches []scanner.TextDLPMatch
	var dropped []droppedBodyDLPMatch
	collectDropped := func(match scanner.TextDLPMatch, reason string) {
		dropped = append(dropped, droppedBodyDLPMatch{match: match, reason: reason})
	}
	var audienceAllows []scanner.CredentialAudienceAllow
	observed, _ := ctx.Value(httpEgressKey{}).(*httpEgressObservation)
	// View workers are joined before filtering. The observation stays local
	// to the goroutine that applies the destination policy.
	filterMatches := func(matches []scanner.TextDLPMatch) []scanner.TextDLPMatch {
		observed.add(matches)
		matches, allows := sc.FilterTextDLPMatchesForDestination(matches, target, audienceSurface)
		audienceAllows = append(audienceAllows, allows...)
		return filterBodyDLPMatches(matches, target, suppress, disabled, collectDropped)
	}
	noteSigV4 := func(result scanner.TextDLPResult) {
		if observed != nil && result.SigV4Allowed {
			observed.sigV4 = true
		}
	}
	if views.rawJSON != "" {
		allMatches = append(allMatches, filterMatches(sc.ScanJSONCardRuns(ctx, views.rawJSON))...)
	}
	for i, text := range texts {
		if ctx.Err() != nil {
			break
		}
		var result scanner.TextDLPResult
		if allowEmbeddedSigV4 {
			result = sc.ScanRequestBodyTextPartsWithCardViews(ctx, []string{text}, []string{cards[i]}, "")
		} else {
			result = sc.ScanBodyFieldForDLP(ctx, text, cards[i])
		}
		noteSigV4(result)
		if len(result.Findings()) > 0 {
			if matches := filterMatches(result.Findings()); len(matches) > 0 {
				allMatches = append(allMatches, matches...)
			}
		}
	}
	if ctx.Err() != nil {
		recordUniqueBodyDLPDrops(dropped, onDropped)
		return uniqueBodyDLPMatches(allMatches)
	}
	// The joins below sort the fields, which can put other values between the
	// halves of a split AWS key.
	for _, id := range splitBodyAWSKeysWithContext(ctx, atoms, views.values) {
		if ctx.Err() != nil {
			break
		}
		result := sc.ScanTextForDLPWithCardView(ctx, id, "")
		allMatches = append(allMatches, filterMatches(result.Findings())...)
	}
	// These independent views share only the acquired scanner and immutable
	// input. Scan them together, then apply destination policy and callbacks
	// in source/sorted/cards/raw order, as on the serial path.
	var ordered, raw, result, cardsResult scanner.TextDLPResult
	orderedCtx, replayOrdered := scanner.BufferDLPWarnings(ctx)
	sortedCtx, replaySorted := scanner.BufferDLPWarnings(ctx)
	cardsCtx, replayCards := scanner.BufferDLPWarnings(ctx)
	rawCtx, replayRaw := scanner.BufferDLPWarnings(ctx)
	var scanOrdered, scanRaw, scanCards func()
	if views.rawDocument != "" {
		scanRaw = func() {
			if ctx.Err() != nil {
				return
			}
			if allowEmbeddedSigV4 {
				raw = sc.ScanRequestBodyTextPartsWithCardViews(rawCtx, []string{views.rawDocument}, []string{""}, "")
			} else {
				raw = sc.ScanRequestDocumentForDLP(rawCtx, views.rawDocument)
			}
		}
	}
	indices := make([]int, len(texts))
	for i := range indices {
		indices[i] = i
	}
	slices.SortStableFunc(indices, func(a, b int) int { return strings.Compare(texts[a], texts[b]) })
	sorted := make([]string, 0, len(texts))
	for _, i := range indices {
		sorted = append(sorted, joinTexts[i])
	}
	sortedText := strings.Join(sorted, bodyDLPJoinSeparator)
	cardView := extract.JoinCardAtoms(atoms, bodyDLPJoinSeparator)
	// When the alphabetically sorted text and source-ordered typed card view
	// differ, scan them as separate body views so each keeps its own
	// decode allowance rather than double-charging one budget across reordered
	// copies of the same fields.
	splitCardView := cardView != "" && sortedText != cardView
	if splitCardView {
		scanCards = func() {
			if ctx.Err() != nil {
				return
			}
			if allowEmbeddedSigV4 {
				cardsResult = sc.ScanRequestBodyTextPartsWithCardAtoms(cardsCtx, nil, atoms, bodyDLPJoinSeparator)
			} else {
				cardsResult = sc.ScanJoinedTextForDLP(cardsCtx, "", cardView)
			}
		}
	}
	// The sorted text join catches order-independent cross-field secrets.
	// Cards retain source value order, skipping keys and retaining null barriers.
	if len(atoms) > 1 {
		var hasNumber bool
		for _, atom := range atoms {
			hasNumber = hasNumber || atom.Number
		}
		if hasNumber {
			scanOrdered = func() {
				if ctx.Err() != nil {
					return
				}
				if allowEmbeddedSigV4 {
					// The card or sorted view scans atoms in the same parallel batch;
					// avoid duplicating that card pass on the ordered view's budget.
					ordered = sc.ScanRequestBodyTextPartsWithCardAtoms(orderedCtx, texts, nil, bodyDLPJoinSeparator)
				} else {
					// The card or sorted view scans extract.JoinCardAtoms(atoms, bodyDLPJoinSeparator)
					// in the same parallel batch; avoid duplicating that card pass here.
					ordered = sc.ScanJoinedTextForDLP(orderedCtx, strings.Join(texts, bodyDLPJoinSeparator), "")
				}
			}
		}
	}
	runBodyDLPViewScans(scanOrdered, scanRaw, scanCards, func() {
		if ctx.Err() != nil {
			return
		}
		if allowEmbeddedSigV4 {
			if splitCardView {
				result = sc.ScanRequestBodyTextPartsWithCardAtoms(sortedCtx, sorted, nil, bodyDLPJoinSeparator)
			} else {
				// The scanner scrubs Text and Card independently, so keep the sorted
				// non-card text alongside the original card sequence and provenance.
				result = sc.ScanRequestBodyTextPartsWithCardAtoms(sortedCtx, sorted, atoms, bodyDLPJoinSeparator)
			}
		} else if splitCardView {
			result = sc.ScanJoinedTextForDLP(sortedCtx, sortedText, "")
		} else {
			result = sc.ScanJoinedTextForDLP(sortedCtx, sortedText, cardView)
		}
	})
	noteSigV4(ordered)
	noteSigV4(raw)
	noteSigV4(result)
	replayOrdered()
	if len(ordered.Findings()) > 0 {
		allMatches = append(allMatches, filterMatches(ordered.Findings())...)
	}
	replaySorted()
	if len(result.Findings()) > 0 {
		if matches := filterMatches(result.Findings()); len(matches) > 0 {
			allMatches = append(allMatches, matches...)
		}
	}
	replayCards()
	if len(cardsResult.Findings()) > 0 {
		if matches := filterMatches(cardsResult.Findings()); len(matches) > 0 {
			allMatches = append(allMatches, matches...)
		}
	}
	replayRaw()
	if views.rawDocument != "" {
		if len(raw.Findings()) > 0 {
			allMatches = appendNewBodyDLPValues(allMatches, filterMatches(raw.Findings()))
		}
	}
	recordUniqueBodyDLPDrops(dropped, onDropped)
	// Emit audience allows only for a clean result, matching the header path.
	if onAudienceAllow != nil && len(allMatches) == 0 && ctx.Err() == nil {
		for _, allow := range uniqueCredentialAudienceAllows(audienceAllows) {
			onAudienceAllow(allow)
		}
	}
	return uniqueBodyDLPMatches(allMatches)
}

// splitBodyAWSKeys returns the AWS access key IDs split over the values of a
// body, read in the order they were written and again by field name. A message
// list repeats a field such as the role between two halves of a key.
func splitBodyAWSKeys(atoms []extract.DLPAtom, values []string) []string {
	return splitBodyAWSKeysWithContext(context.Background(), atoms, values)
}

func splitBodyAWSKeysWithContext(ctx context.Context, atoms []extract.DLPAtom, values []string) []string {
	ids := scanner.SplitAWSAccessKeyIDsWithContext(ctx, values)
	var written []string
	var name string // the last field name before the value
	var names []string
	byName := make(map[string][]string)
	for _, atom := range atoms {
		if atom.Key {
			name = atom.Text
			continue
		}
		written = append(written, atom.Text)
		if _, ok := byName[name]; !ok {
			names = append(names, name)
		}
		byName[name] = append(byName[name], atom.Text)
	}
	ids = append(ids, scanner.SplitAWSAccessKeyIDsWithContext(ctx, written)...)
	if len(names) > 1 {
		for _, name := range names {
			if values := byName[name]; len(values) > 1 {
				ids = append(ids, scanner.SplitAWSAccessKeyIDsWithContext(ctx, values)...)
			}
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// runBodyDLPViewScans joins optional workers before returning or propagating a
// panic on the caller. The calling HTTP surface retains its panic handling.
func runBodyDLPViewScans(ordered, raw, cards, sorted func()) {
	var workers sync.WaitGroup
	defer workers.Wait()
	var orderedPanic, rawPanic, cardsPanic any
	if raw != nil {
		workers.Go(func() {
			defer func() { rawPanic = recover() }()
			raw()
		})
	}
	if ordered != nil {
		workers.Go(func() {
			defer func() { orderedPanic = recover() }()
			ordered()
		})
	}
	if cards != nil {
		workers.Go(func() {
			defer func() { cardsPanic = recover() }()
			cards()
		})
	}
	sorted()
	workers.Wait()
	if orderedPanic != nil {
		panic(orderedPanic)
	}
	if cardsPanic != nil {
		panic(cardsPanic)
	}
	if rawPanic != nil {
		panic(rawPanic)
	}
}

type droppedBodyDLPMatch struct {
	match       scanner.TextDLPMatch
	reason      string
	transformed bool
}

func bodyDLPDropKey(m scanner.TextDLPMatch) string {
	if identity, ok := m.ValueIdentity(); ok {
		return m.PatternName + "\x00" + string(identity[:])
	}
	// Matches without a located value retain their existing representation key.
	return bodyDLPMatchKey(m)
}

func transformedBodyDLPDropKeys(before, after []droppedBodyDLPMatch) map[string]struct{} {
	if len(before) == 0 {
		return nil
	}
	post := make(map[string]struct{}, len(after))
	for _, drop := range after {
		post[bodyDLPDropIdentityKey(drop)] = struct{}{}
	}
	var transformed map[string]struct{}
	for _, drop := range before {
		key := bodyDLPDropIdentityKey(drop)
		if _, stillPresent := post[key]; stillPresent {
			continue
		}
		if transformed == nil {
			transformed = make(map[string]struct{})
		}
		transformed[key] = struct{}{}
	}
	return transformed
}

func bodyDLPDropIdentityKey(drop droppedBodyDLPMatch) string {
	return bodyDLPDropKey(drop.match) + "\x00" + drop.match.Bundle + "\x00" + drop.match.BundleVersion + "\x00" + drop.reason
}

func (r BodyScanResult) dlpDropWasTransformed(drop droppedBodyDLPMatch) bool {
	if len(r.transformedDLPDrops) == 0 {
		return false
	}
	_, ok := r.transformedDLPDrops[bodyDLPDropIdentityKey(drop)]
	return ok
}

// onceBodyDLPDrops wraps a dropped-match callback so each distinct dropped
// value reaches it once per request, however many scan passes or fields report
// it. Fields are not part of the identity: the joined-body pass reports matches
// that no single field owns, so counting per field would reintroduce the
// overcount this collapses. The key matches
// recordUniqueBodyDLPDrops, which collapses repeats within a single pass.
func onceBodyDLPDrops(onDropped func(scanner.TextDLPMatch, string)) func(scanner.TextDLPMatch, string) {
	if onDropped == nil {
		return nil
	}
	seen := make(map[string]struct{})
	return func(m scanner.TextDLPMatch, reason string) {
		key := bodyDLPDropIdentityKey(droppedBodyDLPMatch{match: m, reason: reason})
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		onDropped(m, reason)
	}
}

func recordUniqueBodyDLPDrops(dropped []droppedBodyDLPMatch, onDropped func(scanner.TextDLPMatch, string)) {
	if onDropped == nil {
		return
	}
	seen := make(map[string]struct{}, len(dropped))
	for _, drop := range dropped {
		key := bodyDLPDropKey(drop.match) + "\x00" + drop.match.Bundle + "\x00" + drop.match.BundleVersion + "\x00" + drop.reason
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		onDropped(drop.match, drop.reason)
	}
}

// recordUniqueHeaderDLPDrops collapses representation variants produced when
// the same header credential is scanned alone and again in joined header text.
func recordUniqueHeaderDLPDrops(dropped []droppedBodyDLPMatch, onDropped func(scanner.TextDLPMatch, string)) {
	if onDropped == nil {
		return
	}
	seen := make(map[string]struct{}, len(dropped))
	for _, drop := range dropped {
		keyMatch := drop.match
		if keyMatch.Encoded == "whitespace" {
			keyMatch.Encoded = ""
		}
		key := bodyDLPMatchKey(keyMatch) + "\x00" + drop.match.Bundle + "\x00" + drop.match.BundleVersion + "\x00" + drop.reason
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		onDropped(drop.match, drop.reason)
	}
}

func scanProviderOpaqueTextsForDLPWithAudience(ctx context.Context, sc *scanner.Scanner, texts []string, target string, suppress []config.SuppressEntry, disabled map[string]struct{}, allowEmbeddedSigV4 bool, onDropped func(scanner.TextDLPMatch, string), audienceSurface string, onAudienceAllow func(scanner.CredentialAudienceAllow)) []scanner.TextDLPMatch {
	if len(texts) == 0 {
		return nil
	}
	matches := scanBodyTextsForDLPWithAudience(ctx, sc, texts, target, suppress, disabled, allowEmbeddedSigV4, onDropped, audienceSurface, onAudienceAllow)
	for i := range matches {
		matches[i].ProviderOpaque = true
	}
	return matches
}

func uniqueCredentialAudienceAllows(allows []scanner.CredentialAudienceAllow) []scanner.CredentialAudienceAllow {
	seen := make(map[string]struct{}, len(allows))
	unique := make([]scanner.CredentialAudienceAllow, 0, len(allows))
	for _, allow := range allows {
		key := allow.PatternName + "\x00" + allow.Surface + "\x00" + allow.Destination + "\x00" + allow.QualifiedRule
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, allow)
	}
	return unique
}

func (req BodyScanRequest) suppressTarget() string {
	if req.Target != "" {
		return req.Target
	}
	if req.Host == "" {
		return req.Path
	}
	if req.Path == "" {
		return req.Host
	}
	return req.Host + req.Path
}

func filterBodyDLPMatches(matches []scanner.TextDLPMatch, target string, suppress []config.SuppressEntry, disabled map[string]struct{}, onDropped func(scanner.TextDLPMatch, string)) []scanner.TextDLPMatch {
	if len(matches) == 0 || len(suppress) == 0 || target == "" {
		if len(matches) == 0 || len(disabled) == 0 {
			return matches
		}
	}
	filtered := matches[:0]
	for _, match := range matches {
		if match.IsInspectionLimit() {
			filtered = append(filtered, match)
			continue
		}
		if _, skip := disabled[match.PatternName]; skip &&
			!config.IsCoreDLPPatternName(match.PatternName) {
			if onDropped != nil {
				onDropped(match, dropDisabled)
			}
			continue
		}
		// Credential-audience patterns honor disable and suppress like any
		// other configurable pattern. The operator controls are the decision
		// point, and each one warns at config load; the audience list makes the
		// scanner QUIETER at the vendor's own host rather than adding a floor
		// the operator cannot reach. Only the immutable CORE floor is excluded
		// here.
		if !config.IsCoreDLPPatternName(match.PatternName) &&
			config.IsSuppressed(match.PatternName, target, suppress) {
			if onDropped != nil {
				onDropped(match, dropSuppressed)
			}
			continue
		}
		filtered = append(filtered, match)
	}
	return filtered
}

func bodyDLPDisabledSet(patterns []string) map[string]struct{} {
	if len(patterns) == 0 {
		return nil
	}
	disabled := make(map[string]struct{}, len(patterns))
	for _, pattern := range patterns {
		// Credential-audience patterns honor this control like any other
		// configurable pattern. Validation ACCEPTS the entry with a warning
		// naming the audience it widens, so ignoring it here would make the
		// accepted control inert and keep blocking traffic the operator was
		// told they had allowed. Only the immutable CORE floor is excluded.
		if config.IsCoreDLPPatternName(pattern) {
			continue
		}
		disabled[pattern] = struct{}{}
	}
	return disabled
}

func uniqueBodyDLPMatches(matches []scanner.TextDLPMatch) []scanner.TextDLPMatch {
	if len(matches) <= 1 {
		return matches
	}
	seen := make(map[string]struct{}, len(matches))
	unique := make([]scanner.TextDLPMatch, 0, len(matches))
	for _, match := range matches {
		key := bodyDLPMatchKey(match)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, match)
	}
	return unique
}

// mergeJoinedInjectionMatches folds overlapping scan views into one list. Each
// view is a complete reading of the body, so the number of occurrences of a
// pattern and text is the largest count any single view reports. Every
// per-field match is kept, and a joined view contributes only occurrences
// beyond that count, so repeats across views collapse while separate
// occurrences inside one view survive. Position is not part of the key because
// it is relative to whichever view produced the match.
func mergeJoinedInjectionMatches(perField []scanner.ResponseMatch, joinedViews ...[]scanner.ResponseMatch) []scanner.ResponseMatch {
	kept := make(map[string]int, len(perField))
	for _, match := range perField {
		kept[bodyInjectionMatchKey(match)]++
	}
	merged := perField
	for _, view := range joinedViews {
		inView := make(map[string]int, len(view))
		for _, match := range view {
			key := bodyInjectionMatchKey(match)
			inView[key]++
			if inView[key] <= kept[key] {
				continue
			}
			kept[key] = inView[key]
			merged = append(merged, match)
		}
	}
	return merged
}

func bodyInjectionMatchKey(match scanner.ResponseMatch) string {
	return match.PatternName + "\x00" + match.MatchText
}

// appendNewBodyDLPValues adds the raw-document matches that report a value
// no earlier view reported. The raw document repeats every field, so most of
// its matches restate a field finding under another encoding label; keeping
// those would change the finding list of every body that already matched.
func appendNewBodyDLPValues(matches, raw []scanner.TextDLPMatch) []scanner.TextDLPMatch {
	if len(raw) == 0 {
		return matches
	}
	seen := make(map[string]struct{}, len(matches))
	for _, match := range matches {
		seen[bodyDLPDropKey(match)] = struct{}{}
	}
	for _, match := range raw {
		key := bodyDLPDropKey(match)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		matches = append(matches, match)
	}
	return matches
}

func bodyDLPMatchKey(match scanner.TextDLPMatch) string {
	return match.PatternName + "\x00" + match.Encoded + "\x00" + strconv.FormatBool(match.Warn) + "\x00" + strconv.FormatBool(match.ProviderOpaque)
}

func requestBodyDLPAction(matches []scanner.TextDLPMatch, defaultAction string, patternActions map[string]string) string {
	if scanner.HasInspectionLimit(matches) {
		return config.ActionBlock
	}
	action := ""
	for _, match := range matches {
		if match.IsInformational() {
			// A public identifier is logged by default. An operator who set the
			// rule to block still gets the block.
			if policyBlocksInformational(match, patternActions) {
				return config.ActionBlock
			}
			action = config.ActionWarn
			continue
		}
		matchAction := defaultAction
		if override := patternActions[match.PatternName]; override != "" &&
			!config.IsCoreDLPPatternName(match.PatternName) {
			matchAction = override
		}
		if matchAction == config.ActionBlock {
			return config.ActionBlock
		}
		if matchAction == config.ActionWarn {
			action = config.ActionWarn
		}
	}
	return action
}

// policyBlocksInformational reports a public identifier that is only logged by
// default and that the operator explicitly set to block. Other informational
// matches never gain enforcement from an override.
func policyBlocksInformational(match scanner.TextDLPMatch, patternActions map[string]string) bool {
	return match.IsPublicIdentifier() && patternActions[match.PatternName] == config.ActionBlock
}

// requestPolicyDLPMatches retains public identifiers explicitly configured to
// block, even though the scanner otherwise reports them as informational.
// Other informational matches must never acquire enforcement from an override.
func requestPolicyDLPMatches(result scanner.TextDLPResult, patternActions map[string]string) []scanner.TextDLPMatch {
	matches := slices.Clone(result.Matches)
	for _, match := range result.InformationalMatches {
		if policyBlocksInformational(match, patternActions) {
			matches = append(matches, match)
		}
	}
	return matches
}

func sortedBodyTexts(texts []string) []string {
	sorted := make([]string, len(texts))
	copy(sorted, texts)
	sort.Strings(sorted)
	return sorted
}

// bodyFieldEdges returns a mapping that keeps only the edges of each large
// binary field. Every field is reduced once, before views run concurrently, so
// the mapping is read-only.
func bodyFieldEdges(fields []string) func([]string) []string {
	reduced := make(map[string]string)
	for _, field := range fields {
		if edges := scanner.OpaqueFieldEdges(field); len(edges) != len(field) {
			reduced[field] = edges
		}
	}
	return func(fields []string) []string {
		if len(reduced) == 0 {
			return fields
		}
		out := slices.Clone(fields)
		for i, field := range out {
			if edges, ok := reduced[field]; ok {
				out[i] = edges
			}
		}
		return out
	}
}

func bodyMultipartInjectionJoinedFields(extracted bodyDLPTextExtraction, join func([]string) string) []string {
	joinedFields := []string{
		join(sortedBodyTexts(extracted.GenericTexts)),
		join(sortedBodyTexts(extracted.MultipartFields)),
	}
	if len(extracted.MultipartFields) > 0 {
		partTexts := append(slices.Clip(extracted.MultipartFields), extracted.HeaderTokens...)
		joinedFields = append(joinedFields, join(partTexts), join(sortedBodyTexts(partTexts)))
	}
	return joinedFields
}

// applyRedaction is the pre-DLP content-transformation step. JSON bodies are
// detected by declared media type or a valid JSON sniff and rewritten field-
// by-field. Non-JSON bodies fail closed unless the request host (or a
// configured route) appears on redaction.allowlist_unparseable, in which case
// the body is forwarded UNMODIFIED. The passthrough is what makes OAuth token
// exchanges work for hosts where the operator has declared the body trusted:
// a form-urlencoded client_secret like a vendor's 64-hex value would otherwise
// trip the broad hash-sha256 class matcher and be rewritten to a placeholder,
// which the upstream then rejects as "client_id and secret do not match."
// (Historical note: the legacy raw-text fallback used to apply class matchers
// to allowlisted non-JSON bodies; that contract violated the operator-visible
// promise of the allowlist and silently mangled OAuth credentials in transit.
// The fail-closed gate for non-JSON on non-allowlisted hosts is unchanged.)
func applyRedaction(buf []byte, req BodyScanRequest) ([]byte, *redact.Report, error) {
	if bodyIsJSONForRedaction(buf, req.ContentType) {
		rewritten, report, err := redact.RewriteRequestJSON(buf, req.RedactMatcher, redact.NewRedactor(), req.RedactLimits, redact.RequestMetadata{
			Host: req.Host,
			Path: req.Path,
		}, req.RedactProviderRegistry)
		if err != nil {
			return nil, nil, err
		}
		return rewritten, report, nil
	}

	if !unparseableBodyAllowlisted(req) {
		return nil, nil, &redact.BlockError{
			Reason: redact.ReasonNonJSONBody,
			Detail: fmt.Sprintf("redaction enabled but body Content-Type %q is not JSON and request host %q/path %q is not allowed by redaction.allowlist_unparseable or redaction.allowlist_unparseable_routes", req.ContentType, req.Host, req.Path),
		}
	}
	// Host is on allowlist_unparseable (or a matching route): pass the body
	// to the upstream byte-for-byte. Body DLP scanning still runs on the
	// downstream extraction path so operator-defined block/warn rules can
	// still fire on outbound leaks; what we drop here is only the silent
	// class-matcher rewrite that produced credential-mangling behavior.
	return buf, &redact.Report{
		Applied:  false,
		Provider: redact.ProviderUnparseableAllowed,
		Parser:   redact.ParserUnparseableAllowed,
	}, nil
}

func bodyIsJSONForRedaction(buf []byte, contentType string) bool {
	if isJSONContentType(contentType) {
		return true
	}
	return json.Valid(bytes.TrimSpace(buf))
}

func unparseableBodyAllowlisted(req BodyScanRequest) bool {
	if hostAllowlisted(req.Host, req.RedactAllowlistUnparseable) {
		return true
	}
	for _, route := range req.RedactAllowlistUnparseableRoutes {
		if unparseableRouteMatches(req, route) {
			return true
		}
	}
	return false
}

func unparseableRouteMatches(req BodyScanRequest, route redact.UnparseableRouteSpec) bool {
	if !hostAllowlisted(req.Host, []string{route.Host}) {
		return false
	}
	if len(route.Methods) > 0 {
		method := strings.ToUpper(req.Method)
		matched := false
		for _, candidate := range route.Methods {
			if method == strings.ToUpper(candidate) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(route.PathPrefixes) > 0 {
		matched := false
		for _, prefix := range route.PathPrefixes {
			if strings.HasPrefix(req.Path, prefix) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(route.PathSuffixes) > 0 {
		matched := false
		for _, suffix := range route.PathSuffixes {
			if strings.HasSuffix(req.Path, suffix) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(route.ContentTypes) > 0 {
		mt, _, err := mime.ParseMediaType(req.ContentType)
		if err != nil {
			return false
		}
		mt = strings.ToLower(mt)
		matched := false
		for _, candidate := range route.ContentTypes {
			candidateMT, _, err := mime.ParseMediaType(candidate)
			if err != nil {
				continue
			}
			if mt == strings.ToLower(candidateMT) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// isFailClosedBodyResult reports whether a body-scan result must block even
// when request enforcement is disabled. This covers cases where forwarding the
// request would violate the scanner's safety invariant, such as a consumed body
// that cannot be replayed or a redaction gate that explicitly failed closed.
func isFailClosedBodyResult(result BodyScanResult, bodyBytes []byte) bool {
	return bodyBytes == nil || result.RedactionBlockReason != "" || scanner.HasInspectionLimit(result.DLPMatches) || result.FileInspectionBlock
}

// isJSONContentType reports whether ct is a recognised JSON media type,
// tolerating parameters such as charset. Empty or unparseable types return
// false so the redaction allowlist check picks them up.
func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	mt = strings.ToLower(mt)
	if mt == contentTypeJSON || mt == "text/json" {
		return true
	}
	// +json suffix covers vendored variants like application/vnd.api+json.
	return strings.HasSuffix(mt, "+json")
}

// hostAllowlisted reports whether host matches any entry in allowlist.
// Supports exact hostname matches and leading-wildcard entries of the
// form "*.domain". Entries are expected to be canonicalised via the
// redact package's host validator at config load.
//
// host is normalised to lowercase and stripped of any port suffix before
// matching. The redact validator rejects port-bearing entries, so most
// real proxy traffic carries host:port (e.g. api.anthropic.com:443) and
// would false-negative against bare-host allowlist entries if we did not
// strip here.
func hostAllowlisted(host string, allowlist []string) bool {
	if host == "" || len(allowlist) == 0 {
		return false
	}
	host = strings.ToLower(host)
	// Trim trailing :port if present. net.SplitHostPort also handles
	// bracketed IPv6 literals, but proxy Host headers in pipelock are
	// hostname:port so a simple last-colon trim matches real traffic.
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, entry := range allowlist {
		entry = strings.ToLower(entry)
		if entry == host {
			return true
		}
		if strings.HasPrefix(entry, "*.") && strings.HasSuffix(host, entry[1:]) {
			return true
		}
	}
	return false
}

// hasNonIdentityEncoding returns true if the Content-Encoding header contains
// any encoding other than "identity" (which means no encoding).
func hasNonIdentityEncoding(ce string) bool {
	if ce == "" {
		return false
	}
	for _, enc := range strings.Split(ce, ",") {
		enc = strings.TrimSpace(strings.ToLower(enc))
		if enc != "" && enc != "identity" {
			return true
		}
	}
	return false
}

// extractBodyText dispatches body text extraction by content type.
// Returns extracted strings and an error string if parsing limits are exceeded
// (multipart only). Empty error means success.
func extractBodyText(body []byte, req BodyScanRequest) ([]string, string) {
	mediaType, params, _ := mime.ParseMediaType(req.ContentType)

	switch {
	case mediaType == "application/x-www-form-urlencoded":
		return extractFormURLEncoded(body)

	case mediaType == "multipart/form-data":
		if params["boundary"] == "" {
			return nil, "multipart/form-data missing boundary"
		}
		return extractMultipart(body, params["boundary"], req.MaxBytes)

	case strings.HasPrefix(mediaType, "text/") || strings.HasSuffix(mediaType, "+xml"):
		return []string{string(body)}, ""

	default:
		// Fallback: raw text scan. Never skip unknown content types. An
		// attacker can set Content-Type: application/octet-stream on a body
		// containing secrets. Raw scan catches plaintext patterns.
		return []string{string(body)}, ""
	}
}

// extractFormURLEncoded parses application/x-www-form-urlencoded bodies
// and extracts both keys and values. Returns an error string on parse failure
// (fail-closed: caller blocks).
func extractFormURLEncoded(body []byte) ([]string, string) {
	raw := string(body)
	var result []string
	for _, field := range strings.Split(raw, "&") {
		if field == "" {
			continue
		}
		if strings.Contains(field, ";") {
			return nil, invalidFormURLEncodedBody
		}
		keyPart, valuePart, _ := strings.Cut(field, "=")
		key, err := url.QueryUnescape(keyPart)
		if err != nil {
			return nil, invalidFormURLEncodedBody
		}
		result = append(result, key)
		if valuePart != "" || strings.Contains(field, "=") {
			value, err := url.QueryUnescape(valuePart)
			if err != nil {
				return nil, invalidFormURLEncodedBody
			}
			result = append(result, value)
		}
	}
	return result, ""
}

// formValues returns the values of a form body in written order, without their
// names. A malformed body returns nil; reading it for the scan reports that.
func formValues(mediaType string, body []byte) []string {
	if mediaType != "application/x-www-form-urlencoded" {
		return nil
	}
	var values []string
	for field := range strings.SplitSeq(string(body), "&") {
		if _, raw, ok := strings.Cut(field, "="); ok {
			value, err := url.QueryUnescape(raw)
			if err != nil {
				return nil
			}
			values = append(values, value)
		}
	}
	return values
}

// multipartValues returns the decoded part bodies in written order. A large
// binary part keeps only the bytes next to its edges, as the joins of whole
// fields do.
func multipartValues(parts [][]byte) []string {
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		values = append(values, scanner.OpaqueFieldEdges(string(part)))
	}
	return values
}

// extractMultipart parses multipart/form-data bodies with hard limits.
// Returns extracted strings and an error message if any limit is exceeded.
// On limit violation: fail-closed (returns error, caller blocks).
func extractMultipart(body []byte, boundary string, maxBytes int) ([]string, string) {
	m, errText := extractMultipartWithFiles(body, boundary, maxBytes, nil)
	return slices.Concat(m.Fields, m.Tokens, m.Wire), errText
}

// multipartText separates multipart texts by the request checks that read
// them. Whole raw header sections and name+value joins are DLP-only: as one
// string, ordinary upload headers exceed the default content-entropy
// threshold. Header names, media or disposition types and parameter names
// are tokens that injection and address checks read with the fields, because
// injection scanning reads a phrase joined by hyphens or underscores. Content
// entropy scores each token alone, since short structural tokens raise the
// entropy of a joined view of ordinary form fields.
type multipartText struct {
	Fields []string
	Tokens []string
	Wire   []string
}

func extractMultipartWithFiles(body []byte, boundary string, maxBytes int, onPart func([]byte)) (multipartText, string) {
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	remaining := body

	var result, tokens, headerTexts []string
	partCount := 0

	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			// The MIME reader may quote a line from the body.
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return multipartText{}, "multipart parse error: body ended before the next part"
			}
			return multipartText{}, "multipart parse error: malformed part header or delimiter"
		}
		partCount++
		if partCount > maxMultipartParts {
			return multipartText{}, fmt.Sprintf("multipart body exceeds %d parts limit", maxMultipartParts)
		}

		// Keep the wire spelling: textproto canonicalizes field names and
		// mime.ParseMediaType lowercases parameter names. RFC 5322 section 2.2
		// separates each field into its name, colon and value.
		rawHeaders, partBytes, ok := rawMultipartHeaders(remaining, boundary)
		if !ok {
			return multipartText{}, "multipart parse error: cannot locate part headers"
		}
		if len(rawHeaders) > maxBytes {
			return multipartText{}, fmt.Sprintf("multipart headers exceed max_body_bytes (%d)", maxBytes)
		}
		headerTexts = append(headerTexts, string(rawHeaders))
		// As with outer request headers, also scan name+value without the
		// field separator, so a credential split at the colon is inspected.
		wire := textproto.NewReader(bufio.NewReader(bytes.NewReader(rawHeaders)))
		for {
			// ReadContinuedLine unfolds values without canonicalizing names.
			line, err := wire.ReadContinuedLine()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return multipartText{}, "multipart header read error: cannot read part header"
			}
			if name, value, found := strings.Cut(line, ":"); found {
				tokens = append(tokens, name)
				headerTexts = append(headerTexts, name+strings.TrimSpace(value))
			}
		}
		// RFC 2045 section 6 defines one transfer mechanism per entity.
		// Refuse receiver-dependent first/last-value interpretations, even
		// when both values agree. RFC 7578 section 4.7 deprecates this field
		// in forms, but a single legacy encoding remains supported.
		if len(part.Header.Values("Content-Transfer-Encoding")) > 1 {
			return multipartText{}, "multipart parse error: multiple Content-Transfer-Encoding headers"
		}

		// Extract metadata before closing the part.
		formName := part.FormName()
		filename := part.FileName()
		if len(filename) > maxFilenameBytes {
			return multipartText{}, fmt.Sprintf("multipart filename exceeds %d bytes", maxFilenameBytes)
		}

		// Retain parsed values as well as wire headers, including decoded
		// MIME parameter values that may not appear verbatim on the wire.
		for name, values := range part.Header {
			canonical := textproto.CanonicalMIMEHeaderKey(name)
			if canonical == headerContentType || canonical == "Content-Disposition" {
				// Parse parameter values from structural headers.
				// On parse failure, fall back to scanning raw value
				// so malformed headers don't bypass inspection.
				for _, v := range values {
					_, params, parseErr := mime.ParseMediaType(v)
					if parseErr != nil {
						result = append(result, v)
						continue
					}
					tokens = append(tokens, multipartHeaderValueTokens(v)...)
					for _, pv := range params {
						result = append(result, pv)
					}
				}
				continue
			}
			if canonical == "Content-Transfer-Encoding" {
				continue // The raw field is already included above.
			}
			result = append(result, values...)
		}

		// Read ALL part bodies regardless of Content-Type. An attacker can
		// set Content-Type: image/png on a part whose body is plaintext
		// containing secrets. Binary data still receives the raw DLP scan;
		// neither a media label nor successful file inspection exempts it.
		partBody, readErr := io.ReadAll(io.LimitReader(part, int64(maxBytes)+1))
		_ = part.Close()

		if readErr != nil {
			if errors.Is(readErr, io.ErrUnexpectedEOF) {
				return multipartText{}, "error reading multipart part: unexpected EOF"
			}
			return multipartText{}, "error reading multipart part: read failed"
		}
		if len(partBody) > maxBytes {
			return multipartText{}, fmt.Sprintf("multipart part exceeds max_body_bytes (%d)", maxBytes)
		}
		// NextRawPart does not transfer-decode, so its consumed body length
		// identifies the next delimiter in the original bytes exactly.
		remaining = partBytes[len(partBody):]

		// Decode Content-Transfer-Encoding before scanning. NextRawPart
		// keeps CTE visible instead of transparently decoding quoted-printable,
		// so Pipelock can fail closed when encoded content is uninspectable.
		cte := strings.ToLower(part.Header.Get("Content-Transfer-Encoding"))
		rawBody := string(partBody)
		switch cte {
		case "base64":
			// Strip ALL ASCII whitespace (RFC 2045 allows 76-char lines + CRLF,
			// but real-world MIME may include tabs/spaces).
			cleaned := strings.Map(func(r rune) rune {
				if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
					return -1
				}
				return r
			}, rawBody)
			decoded, err := base64.StdEncoding.DecodeString(cleaned)
			if err != nil {
				return multipartText{}, fmt.Sprintf("error decoding multipart part content-transfer-encoding %q: %v", cte, err)
			}
			// Scan BOTH decoded (catches actual secrets) and raw
			// (catches patterns visible in encoded form).
			result = append(result, string(decoded))
			if onPart != nil {
				onPart(decoded)
			}
			result = append(result, rawBody)
		case "quoted-printable":
			if err := validateQuotedPrintable(partBody); err != nil {
				return multipartText{}, fmt.Sprintf("error decoding multipart part content-transfer-encoding %q: %v", cte, err)
			}
			decoded, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(partBody)))
			if err != nil {
				return multipartText{}, `error decoding multipart part content-transfer-encoding "quoted-printable": invalid encoded data`
			}
			result = append(result, string(decoded))
			if onPart != nil {
				onPart(decoded)
			}
			result = append(result, rawBody)
		case "", "7bit", "8bit", "binary":
			if onPart != nil {
				onPart(partBody)
			}
			if len(partBody) > 0 {
				result = append(result, rawBody)
			}
		default:
			return multipartText{}, "unsupported multipart part content-transfer-encoding"
		}

		// Include field name and filename in extracted text (can carry exfil data).
		if formName != "" {
			result = append(result, formName)
		}
		if filename != "" {
			result = append(result, filename)
		}
	}

	return multipartText{Fields: result, Tokens: tokens, Wire: headerTexts}, ""
}

// multipartHeaderValueTokens keeps the wire case of a value already accepted
// by mime.ParseMediaType. RFC 2045 section 5.1 permits semicolons and escaped
// quotes inside quoted parameter values; only unquoted semicolons separate
// parameters. Lowercasing tokens can conceal their original content entropy.
func multipartHeaderValueTokens(value string) []string {
	mediaType, rest, found := strings.Cut(value, ";")
	tokens := []string{strings.TrimSpace(mediaType)}
	if !found {
		return tokens
	}
	addParameter := func(parameter string) {
		if name, _, ok := strings.Cut(parameter, "="); ok {
			tokens = append(tokens, strings.TrimSpace(name))
		}
	}
	start := 0
	quoted, escaped := false, false
	for i := 0; i < len(rest); i++ {
		switch {
		case escaped:
			escaped = false
		case quoted && rest[i] == '\\':
			escaped = true
		case rest[i] == '"':
			quoted = !quoted
		case !quoted && rest[i] == ';':
			addParameter(rest[start:i])
			start = i + 1
		}
	}
	addParameter(rest[start:])
	return tokens
}

// rawMultipartHeaders locates the header section of a part already accepted by
// mime/multipart. The caller advances past exactly the raw body bytes read from
// that part. Reuse the delimiter rules in multipartPreamble (RFC 2046 section
// 5.1.1), including transport padding and Go's LF-only compatibility mode.
func rawMultipartHeaders(body []byte, boundary string) (headers, partBody []byte, ok bool) {
	body = body[len(multipartPreamble(body, boundary)):]
	_, body, found := bytes.Cut(body, []byte("\n"))
	if !found {
		return nil, nil, false
	}
	headers = body
	for len(body) > 0 {
		line, rest, found := bytes.Cut(body, []byte("\n"))
		if !found {
			break
		}
		if len(bytes.TrimSuffix(line, []byte("\r"))) == 0 {
			return headers[:len(headers)-len(body)], rest, true
		}
		body = rest
	}
	return nil, nil, false
}

func validateQuotedPrintable(body []byte) error {
	for i := 0; i < len(body); i++ {
		if body[i] != '=' {
			continue
		}
		if i+1 >= len(body) {
			return fmt.Errorf("invalid quoted-printable escape at byte %d", i)
		}
		if body[i+1] == '\n' {
			i++
			continue
		}
		if body[i+1] == '\r' {
			if i+2 >= len(body) || body[i+2] != '\n' {
				return fmt.Errorf("invalid quoted-printable escape at byte %d", i)
			}
			i += 2
			continue
		}
		if i+2 >= len(body) || !isHexDigit(body[i+1]) || !isHexDigit(body[i+2]) {
			return fmt.Errorf("invalid quoted-printable escape at byte %d", i)
		}
		i += 2
	}
	return nil
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// headerNameNoisyPrefixes are header name prefixes excluded from name scanning
// in "all" mode to avoid false positives. These carry browser/proxy metadata,
// not credential data.
var headerNameNoisyPrefixes = []string{
	"Sec-",
	"X-Forwarded-",
	"Traceparent",
	"Tracestate",
	"X-Request-Id",
	"X-Trace-Id",
	"X-Correlation-Id",
	"X-Amzn-Trace-Id",
}

// isNoisyHeaderName returns true if the header name matches a noisy prefix
// that should be excluded from header name DLP scanning.
func isNoisyHeaderName(name string) bool {
	canonical := http.CanonicalHeaderKey(name)
	for _, prefix := range headerNameNoisyPrefixes {
		if strings.HasPrefix(canonical, prefix) {
			return true
		}
	}
	return false
}

// headerValueForDLP returns the value that header DLP should scan. A
// structurally valid SigV4 Authorization envelope to an AWS endpoint has
// only its access-key ID replaced; the forwarded header is unchanged.
// Every other header, destination, or malformed envelope is scanned as-is.
// A repeated Authorization header is not valid HTTP and no AWS SDK emits one,
// so valueCount above one means the carve-out does not apply: scrubbing each
// value independently would leave the per-value AND joined scans with no
// access-key ID to find.
func headerValueForDLP(name, value, target string, valueCount int) string {
	if http.CanonicalHeaderKey(name) != headerNameAuthorization {
		return value
	}
	if valueCount != 1 {
		return value
	}
	return scanner.ScrubSigV4AuthorizationForTarget(value, target)
}

type joinedHeaderValue struct {
	original string
	scrubbed string
}

// joinHeaderValuesInOriginalOrder keeps each scrubbed value beside its original
// while sorting, so the two DLP scans see the same header boundaries.
func joinHeaderValuesInOriginalOrder(values []joinedHeaderValue) (string, string) {
	sort.SliceStable(values, func(i, j int) bool { return values[i].original < values[j].original })
	original := make([]string, len(values))
	scrubbed := make([]string, len(values))
	for i, value := range values {
		original[i] = value.original
		scrubbed[i] = value.scrubbed
	}
	return strings.Join(original, "\n"), strings.Join(scrubbed, "\n")
}

// scanRequestHeaders scans HTTP request headers for DLP patterns.
// Both modes inspect forwarded values for core credentials. "sensitive" runs
// full DLP on listed headers; "all" runs full DLP except on ignored headers.
// Headers are scanned regardless of destination
// (no allowlist skip) because agents can exfiltrate secrets in auth headers
// to any host.
func scanRequestHeaders(ctx context.Context, headers http.Header, cfg *config.Config, sc *scanner.Scanner) *BodyScanResult {
	return scanRequestHeadersWithSuppress(ctx, headers, cfg, sc, "", nil, nil)
}

func scanRequestHeadersForTarget(ctx context.Context, headers http.Header, cfg *config.Config, sc *scanner.Scanner, target string) *BodyScanResult {
	return scanRequestHeadersForTargetWithDropped(ctx, headers, cfg, sc, target, nil)
}

func scanRequestHeadersForTargetWithDropped(ctx context.Context, headers http.Header, cfg *config.Config, sc *scanner.Scanner, target string, onDropped func(scanner.TextDLPMatch, string)) *BodyScanResult {
	return scanRequestHeadersForTargetWithAudience(ctx, headers, cfg, sc, target, onDropped, nil)
}

func scanRequestHeadersForTargetWithAudience(ctx context.Context, headers http.Header, cfg *config.Config, sc *scanner.Scanner, target string, onDropped func(scanner.TextDLPMatch, string), onAudienceAllow func([]scanner.CredentialAudienceAllow) error) *BodyScanResult {
	return scanRequestHeadersWithAudience(ctx, headers, cfg, sc, target, cfg.Suppress, onDropped, onAudienceAllow)
}

func scanRequestHeadersWithSuppress(ctx context.Context, headers http.Header, cfg *config.Config, sc *scanner.Scanner, target string, suppress []config.SuppressEntry, onDropped func(scanner.TextDLPMatch, string)) *BodyScanResult {
	return scanRequestHeadersWithAudience(ctx, headers, cfg, sc, target, suppress, onDropped, nil)
}

// applyUnfinishedHeaderScan keeps a finding that was collected before a
// header scan stopped, and records the stop. A stop with no finding is an
// incomplete scan with nothing else on it. A finished scan is unchanged.
func applyUnfinishedHeaderScan(unfinished bool, result *BodyScanResult) *BodyScanResult {
	if !unfinished {
		return result
	}
	if result != nil && bodyResultHasFinding(*result) {
		result.Clean = false
		result.Action = config.ActionBlock
		if result.ScanError == "" {
			result.ScanError = scanner.ErrTextDLPIncomplete.Error()
		}
		return result
	}
	return &BodyScanResult{Action: config.ActionBlock, ScanError: scanner.ErrTextDLPIncomplete.Error()}
}

// headerDLPStopsRequest reports that a header scan must not be forwarded.
// An unfinished scan stops the request even when its action would only warn
// or enforcement is off. A finished scan stops for a hard block, or for a
// block action while enforcement is on.
func headerDLPStopsRequest(scanErr string, hardBlock bool, action string, enforce bool) bool {
	return scanErr != "" || hardBlock || (action == config.ActionBlock && enforce)
}

// headerDLPMethodKey carries the outbound HTTP method. Methodless scans
// (including CONNECT and /fetch inbound headers) cannot earn method-bound grants.
type headerDLPMethodKey struct{}

// headerDLPReverseKey carries the reverse proxy method for predicting which
// headers reach the origin. It does not grant method-bound DLP exceptions.
type headerDLPReverseKey struct{}

// headerDLPSentOnlyKey limits a header scan to the bytes sent upstream.
type headerDLPSentOnlyKey struct{}

// sentRequestHeaders returns the client's headers that go on to the upstream,
// using the same helpers that strip them from the outgoing request.
func sentRequestHeaders(headers http.Header, method string, reverse bool) http.Header {
	out := make(http.Header, len(headers))
	for name, values := range headers {
		canonical := http.CanonicalHeaderKey(name)
		out[canonical] = append(out[canonical], values...)
	}
	upgrade := ""
	if reverse && slices.ContainsFunc(connectionNominations(out), func(name string) bool { return strings.EqualFold(name, "Upgrade") }) {
		// httputil.ReverseProxy keeps the first value of an upgrade request.
		upgrade = out.Get("Upgrade")
	}
	removeHopByHopHeaders(out)
	if reverse {
		out.Del("Proxy-Connection") // httputil.ReverseProxy drops it too.
	} else {
		stripClientIdentityHeaders(out)
	}
	applyFullResponsePolicy(&http.Request{Method: method, Header: out}, nil)
	for _, name := range []string{"Host", "Content-Length", "Accept-Encoding"} {
		out.Del(name)
	}
	if upgrade != "" {
		out.Set("Upgrade", upgrade)
	}
	return out
}

// rewrittenRequestHeaders identifies bytes not forwarded from the client.
// The hop-by-hop set and Connection nominations follow RFC 7230 section 6.1,
// matching removeHopByHopHeaders and net/http/httputil (same ASCII-only trim);
// the remaining fields are rebuilt by transport. Upgrade is not in the set:
// httputil.ReverseProxy forwards the client's Upgrade value on an upgrade
// request, so it is always scanned.
func rewrittenRequestHeaders(headers http.Header) map[string]struct{} {
	out := make(map[string]struct{}, len(hopByHopHeaders)+3)
	for _, name := range hopByHopHeaders {
		out[http.CanonicalHeaderKey(name)] = struct{}{}
	}
	delete(out, "Upgrade")
	for _, name := range []string{"Host", "Content-Length", "Accept-Encoding"} {
		out[name] = struct{}{}
	}
	for _, name := range connectionNominations(headers) {
		if canonical := http.CanonicalHeaderKey(name); canonical != "Upgrade" {
			out[canonical] = struct{}{}
		}
	}
	return out
}

// scanRequestHeadersWithAudience applies the same destination-aware compiled
// credential exception as URL and body DLP. An empty or invalid target keeps
// the match, preserving the original fail-closed header behavior.
func scanRequestHeadersWithAudience(ctx context.Context, headers http.Header, cfg *config.Config, sc *scanner.Scanner, target string, suppress []config.SuppressEntry, onDropped func(scanner.TextDLPMatch, string), onAudienceAllow func([]scanner.CredentialAudienceAllow) error) (result *BodyScanResult) {
	defer func() {
		// A finding collected before the context ended stays on the result.
		// Replacing the result would let cancellation hide it.
		result = applyUnfinishedHeaderScan(ctx.Err() != nil, result)
	}()
	observed, _ := ctx.Value(httpEgressKey{}).(*httpEgressObservation)
	bodyCfg := cfg.RequestBodyScanning
	disabled := bodyDLPDisabledSet(bodyCfg.DisablePatterns)
	var allMatches []scanner.TextDLPMatch
	var dropped []droppedBodyDLPMatch
	var audienceAllows []scanner.CredentialAudienceAllow
	defer func() {
		// An audience allow is evidence that a credential was delivered. It is
		// emitted only when the whole header scan is clean, never for a request
		// another header, decoded view, or joined match goes on to block.
		if onAudienceAllow == nil || len(audienceAllows) == 0 || len(allMatches) > 0 || ctx.Err() != nil {
			return
		}
		audienceErr := onAudienceAllow(uniqueCredentialAudienceAllows(audienceAllows))
		if audienceErr == nil {
			return
		}
		// A required-receipt failure must reach the caller even though the
		// header scan itself found nothing to block; scanRequestHeadersWithAudience
		// otherwise returns nil for a clean scan.
		if result == nil {
			result = &BodyScanResult{Clean: true}
		}
		result.CredentialAudienceReceiptErr = audienceErr
	}()
	rewritten := rewrittenRequestHeaders(headers)
	requestMethod, _ := ctx.Value(headerDLPMethodKey{}).(string)
	sentMethod, reverse := ctx.Value(headerDLPReverseKey{}).(string)
	if !reverse {
		sentMethod = requestMethod
	}
	sentOnly, _ := ctx.Value(headerDLPSentOnlyKey{}).(bool)
	sent := sentRequestHeaders(headers, sentMethod, reverse)
	matchedHeaders := map[string]struct{}{}
	// source is the name reported for a finding. It differs from headerName,
	// which decides credential audience, when the name itself is matched text.
	addMatchesFrom := func(source, headerName, value string, matches []scanner.TextDLPMatch) {
		matches, allows := sc.FilterHTTPHeaderDLPMatches(matches, target, headerName, value, requestMethod)
		audienceAllows = append(audienceAllows, allows...)
		filtered := filterBodyDLPMatches(matches, target, suppress, disabled, func(match scanner.TextDLPMatch, reason string) {
			dropped = append(dropped, droppedBodyDLPMatch{match: match, reason: reason})
		})
		if len(filtered) == 0 {
			return
		}
		allMatches = append(allMatches, filtered...)
		matchedHeaders[source] = struct{}{}
	}
	addMatches := func(headerName, value string, matches []scanner.TextDLPMatch) {
		addMatchesFrom(headerName, headerName, value, matches)
	}

	// Select full scans by operator policy. Other forwarded values retain core DLP.
	var headersToScan map[string][]string

	switch bodyCfg.HeaderMode {
	case config.HeaderModeAll:
		// Scan all headers except those in the ignore list.
		ignoreSet := make(map[string]struct{}, len(bodyCfg.IgnoreHeaders))
		for _, h := range bodyCfg.IgnoreHeaders {
			ignoreSet[http.CanonicalHeaderKey(h)] = struct{}{}
		}
		headersToScan = make(map[string][]string)
		for name, values := range headers {
			canonical := http.CanonicalHeaderKey(name)
			if _, stripped := rewritten[canonical]; stripped {
				continue
			}
			if _, ignored := ignoreSet[canonical]; ignored {
				continue
			}
			headersToScan[canonical] = values
		}
	default: // sensitive
		// Scan only headers in the sensitive list.
		sensitiveSet := make(map[string]struct{}, len(bodyCfg.SensitiveHeaders))
		for _, h := range bodyCfg.SensitiveHeaders {
			sensitiveSet[http.CanonicalHeaderKey(h)] = struct{}{}
		}
		headersToScan = make(map[string][]string)
		for name, values := range headers {
			canonical := http.CanonicalHeaderKey(name)
			if _, sensitive := sensitiveSet[canonical]; sensitive {
				headersToScan[canonical] = values
			}
		}
	}

	unsentScanned := false
	for name, values := range headersToScan {
		if slices.Equal(values, sent[name]) {
			continue
		}
		unsentScanned = true
		if sentOnly {
			headersToScan[name] = sent[name]
			if len(sent[name]) == 0 {
				delete(headersToScan, name)
			}
		}
	}

	// Unselected headers receive core inspection only: no name+value or joined
	// representations enter the full pipeline here. The name is inspected too
	// when the client chose it. In "all" mode an unselected name is one the
	// operator listed in ignore_headers.
	unselectedNames := make([]string, 0, len(headers))
	unselectedHeaders := make(map[string][]string, len(headers))
	for name, values := range headers {
		canonical := http.CanonicalHeaderKey(name)
		if _, full := headersToScan[canonical]; full {
			continue
		}
		if _, stripped := rewritten[canonical]; stripped {
			continue
		}
		if _, seen := unselectedHeaders[canonical]; !seen {
			unselectedNames = append(unselectedNames, canonical)
		}
		unselectedHeaders[canonical] = append(unselectedHeaders[canonical], values...)
	}
	sort.Strings(unselectedNames)
	for _, canonical := range unselectedNames {
		source := canonical
		if _, fixed := commonRequestHeaderNames[canonical]; !fixed && bodyCfg.HeaderMode != config.HeaderModeAll {
			nameResult := sc.ScanTextForCoreDLP(ctx, scanner.HeaderNameForDLP(canonical))
			observed.text(nameResult)
			addMatchesFrom(matchedHeaderName, canonical, canonical, nameResult.Matches)
			if !nameResult.Clean {
				source = matchedHeaderName
			}
		}
		values := unselectedHeaders[canonical]
		for _, value := range values {
			scanVal := headerValueForDLP(canonical, value, target, len(values))
			if observed != nil && scanVal != value {
				observed.found = true
				observed.sigV4 = true
			}
			coreResult := sc.ScanTextForCoreDLP(ctx, scanVal)
			observed.text(coreResult)
			addMatchesFrom(source, canonical, scanVal, coreResult.Matches)
		}
	}

	// Per-value scanning: catches per-header encoded secrets.
	headerNames := make([]string, 0, len(headersToScan))
	for name := range headersToScan {
		headerNames = append(headerNames, name)
	}
	sort.Strings(headerNames)
	var originalFields []string
	for _, name := range headerNames {
		originalFields = append(originalFields, name)
		originalFields = append(originalFields, headersToScan[name]...)
	}
	ctx = scanner.WithStructuredCompressionSources(ctx, originalFields)

	var joinedValues []joinedHeaderValue
	var orderedValues []joinedHeaderValue
	scrubbed := false
	for _, name := range headerNames {
		values := headersToScan[name]
		source := name
		// In "all" mode, scan header names too (catches exfil via custom
		// header names like X-AKIA1234). No noisy prefix skip: agents
		// (unlike browsers) control all header names, including Sec-*.
		if bodyCfg.HeaderMode == config.HeaderModeAll {
			readName := scanner.HeaderNameForDLP(name)
			result := sc.ScanTextForDLP(ctx, readName)
			observed.text(result)
			// A value finding can also report this name. Withhold it
			// even when the name's own match is informational.
			if !result.Clean || len(result.InformationalMatches) > 0 {
				source = matchedHeaderName
			}
			addMatchesFrom(matchedHeaderName, name, readName, requestPolicyDLPMatches(result, bodyCfg.PatternActions))
			// Include header name in joined scan to catch secrets split
			// across the name:value boundary (e.g., X-AKIA1234: EXAMPLE).
			joinedValues = append(joinedValues, joinedHeaderValue{readName, readName})
		}

		for _, v := range values {
			scanVal := headerValueForDLP(name, v, target, len(values))
			if observed != nil && scanVal != v {
				observed.found = true
				observed.sigV4 = observed.sigV4 || slices.Contains(sent[name], v)
			}
			joinedVal := scanVal
			if scanner.CredentialAudienceHeaderSurface(name, scanVal) != "header" {
				joinedVal = sc.ScrubAuthorizedHTTPHeaderForJoinedScan(name, scanVal, target, requestMethod)
			}
			joinedValues = append(joinedValues, joinedHeaderValue{scanVal, joinedVal})
			orderedValues = append(orderedValues, joinedHeaderValue{scanVal, joinedVal})
			scrubbed = scrubbed || joinedVal != scanVal
			result := sc.ScanTextForDLP(ctx, scanVal)
			observed.text(result)
			addMatchesFrom(source, name, scanVal, requestPolicyDLPMatches(result, bodyCfg.PatternActions))
			// In "all" mode, scan name+value concatenation to catch secrets
			// split across the header name:value boundary.
			if bodyCfg.HeaderMode == config.HeaderModeAll {
				pairName, pairValue := scanner.HeaderPairForDLP(name, scanVal)
				combinedResult := sc.ScanTextForDLP(ctx, pairName+pairValue)
				observed.text(combinedResult)
				if matches := requestPolicyDLPMatches(combinedResult, bodyCfg.PatternActions); len(matches) > 0 {
					// A clean value means the name supplied part of the match.
					combinedSource := source
					if len(requestPolicyDLPMatches(result, bodyCfg.PatternActions)) == 0 {
						combinedSource = matchedHeaderName
					}
					addMatchesFrom(combinedSource, name, scanVal, matches)
				}
			}
		}
	}

	// Joined scan: catches split-secret attacks across multiple headers
	// or repeated values of the same header.
	// Sort to ensure deterministic ordering (Go map iteration is random).
	scanJoined := func(joined, scrubbedJoined string) {
		joinedResult := sc.ScanTextForDLP(ctx, joined)
		observed.text(joinedResult)
		matches := requestPolicyDLPMatches(joinedResult, bodyCfg.PatternActions)
		if scrubbed {
			scrubbedResult := sc.ScanTextForDLP(ctx, scrubbedJoined)
			observed.text(scrubbedResult)
			scrubbedMatches := requestPolicyDLPMatches(scrubbedResult, bodyCfg.PatternActions)
			matches = scanner.MergeJoinedHeaderMatches(matches, scrubbedMatches)
		}
		if len(matches) > 0 {
			addMatches("(joined)", joined, matches)
		}
	}
	if len(joinedValues) > 1 {
		joined, scrubbedJoined := joinHeaderValuesInOriginalOrder(joinedValues)
		scanJoined(joined, scrubbedJoined)
	}
	// Also inspect values in canonical header order without names interleaved
	// so ordinary forwarded headers (like User-Agent) do not split adjacent
	// header values in the value-sorted joined view.
	if bodyCfg.HeaderMode == config.HeaderModeAll && len(orderedValues) > 1 {
		originals := make([]string, len(orderedValues))
		scrubbedValues := make([]string, len(orderedValues))
		for i, value := range orderedValues {
			originals[i], scrubbedValues[i] = value.original, value.scrubbed
		}
		scanJoined(strings.Join(originals, "\n"), strings.Join(scrubbedValues, "\n"))
	}

	recordUniqueHeaderDLPDrops(dropped, onDropped)
	if observed != nil {
		observed.drops = dropped
		if unsentScanned && !sentOnly && (len(disabled) > 0 || len(suppress) > 0) {
			// The enforcing scan covered bytes that are stripped before sending,
			// which can add a match or split one. Scan what is sent, for the
			// record only.
			sentCtx, _ := scanner.BufferDLPWarnings(ctx)
			var evidence httpEgressObservation
			scanRequestHeadersWithAudience(context.WithValue(evidence.withContext(sentCtx), headerDLPSentOnlyKey{}, true), headers, cfg, sc, target, suppress, nil, nil)
			observed.drops = evidence.drops
		}
	}
	allMatches = uniqueBodyDLPMatches(allMatches)
	if len(allMatches) == 0 {
		return nil
	}
	return &BodyScanResult{
		Clean:                        false,
		Action:                       requestBodyDLPAction(allMatches, bodyCfg.Action, bodyCfg.PatternActions),
		DLPMatches:                   allMatches,
		HeaderName:                   headerDLPMatchSource(matchedHeaders),
		CredentialAudienceMismatches: scanner.TextDLPCredentialAudienceMismatches(allMatches, target, "header"),
	}
}

// commonRequestHeaderNames are fixed names ordinary clients send. A fixed name
// carries no client-chosen text, so scanning it on every request finds nothing.
// Leaving a name out costs one short scan and never skips a check.
var commonRequestHeaderNames = map[string]struct{}{
	"Accept": {}, "Accept-Language": {}, "Authorization": {}, "Cache-Control": {}, "Content-Encoding": {},
	"Content-Type": {}, "Cookie": {}, "Dnt": {}, "Idempotency-Key": {}, "If-Match": {},
	"If-Modified-Since": {}, "If-None-Match": {}, "Origin": {}, "Pragma": {}, "Priority": {},
	"Range": {}, "Referer": {}, "Sec-Ch-Ua": {}, "Sec-Ch-Ua-Mobile": {}, "Sec-Ch-Ua-Platform": {},
	"Sec-Fetch-Dest": {}, "Sec-Fetch-Mode": {}, "Sec-Fetch-Site": {}, "Sec-Fetch-User": {},
	"Traceparent": {}, "Tracestate": {}, "Upgrade": {}, "Upgrade-Insecure-Requests": {}, "User-Agent": {},
	"X-Request-Id": {}, "X-Requested-With": {},
}

// matchedHeaderName reports a finding in a header's name without repeating the
// name, which is the matched text.
const matchedHeaderName = "(header name)"

func headerDLPMatchSource(headers map[string]struct{}) string {
	switch len(headers) {
	case 0:
		return ""
	case 1:
		for header := range headers {
			return header
		}
	}
	return "(multiple)"
}

// evalHeaderDLP scans request headers, logs matches, and records metrics.
// Returns (blocked, hadFinding): blocked is true if the request must be
// blocked (match found, action=block, enforce enabled); hadFinding is true
// whenever a DLP match was detected, even in audit/warn mode. The caller
// handles the response format (http.Error vs writeJSON) since it differs
// between forward proxy and fetch handler.
// headerDLPParams carries the inputs for evalHeaderDLP. It keeps the parameter
// count within convention now that a bounded metric-label agent is threaded
// through the header DLP path.
type headerDLPParams struct {
	headers        http.Header
	cfg            *config.Config
	sc             *scanner.Scanner
	logger         *audit.Logger
	actx           audit.LogContext
	hostname       string
	target         string
	metricAgent    string
	start          time.Time
	reasonPrefix   string
	forwardHeaders bool
	egress         *httpEgressTracker
}

// evalHeaderDLP's last return value is an incomplete inspection or a
// require_receipts credential audience receipt confirmation failure, if any.
// The caller must block on this error before evaluating blocked/hadFinding;
// an incomplete inspection or an unconfirmed allow must never be forwarded.
func (p *Proxy) evalHeaderDLP(ctx context.Context, e headerDLPParams) (blocked bool, hadFinding bool, reason string, receiptErr error) {
	if !e.cfg.RequestBodyScanning.Enabled || !e.cfg.RequestBodyScanning.ScanHeaders {
		return false, false, "", nil
	}
	metricAgent := e.metricAgent
	if metricAgent == "" {
		metricAgent = e.actx.Agent()
	}
	var headerObservation httpEgressObservation
	headerCheck := p.metrics.BeginEgressCheck()
	headerResult := scanRequestHeadersWithAudience(headerObservation.withContext(ctx), e.headers, e.cfg, e.sc, e.target, e.cfg.Suppress, func(match scanner.TextDLPMatch, reason string) {
		if e.logger != nil {
			e.logger.LogDLPDropped(e.actx, match.PatternName, match.Severity, "header", reason)
		}
		p.metrics.RecordDLPDroppedMatch(match.PatternName, "header", reason)
	}, func(allows []scanner.CredentialAudienceAllow) error {
		e.egress.audience(httpHeaders, allows)
		selected := receiptShardFromContext(ctx)
		if e.forwardHeaders {
			selected = withReceiptCredentialContext(selected, ctx)
		}
		return p.recordCredentialAudienceAllows(e.cfg, e.actx, allows, TransportForward, e.actx.Method(), e.target, e.actx.RequestID(), e.actx.Agent(), selected)
	})
	e.egress.exemptions(httpHeaders, headerObservation.headerExemptions())
	status := headerObservation.header(headerResult)
	headerCheck.Finish(status)
	e.egress.check(status)
	if headerResult == nil {
		e.egress.matches(httpHeaders, headerObservation.informational, false, egressevidence.ByteFormOriginal)
		return false, false, "", nil
	}
	if headerResult.ScanError != "" && !bodyResultHasFinding(*headerResult) {
		e.egress.incomplete()
		return false, false, "", headerObservation.incompleteHeaderError(e.target, e.cfg)
	}
	if headerResult.CredentialAudienceReceiptErr != nil {
		e.egress.incomplete()
		return false, false, "", headerResult.CredentialAudienceReceiptErr
	}
	if headerResult.Clean {
		e.egress.matches(httpHeaders, headerObservation.informational, false, egressevidence.ByteFormOriginal)
		return false, false, "", nil
	}
	action, headerHardBlock := headerDLPDecision(headerResult, e.cfg)
	bundleRules := dlpBundleRules(headerResult.DLPMatches)

	e.logger.LogHeaderDLPMatches(e.actx, headerResult.HeaderName, action, headerResult.DLPMatches, bundleRules, headerResult.CredentialAudienceMismatches...)
	recordHeaderDLPObservation(p.metrics, action, metricAgent, headerResult.DLPMatches)

	reason = e.reasonPrefix
	if reason == "" {
		reason = "request header contains secret"
	}
	reason = headerResult.withAudienceExplanation(reason)
	// An unfinished header scan is not forwarded, including when a finding
	// was already recorded above and the configured action would only warn.
	blocked = headerDLPStopsRequest(headerResult.ScanError, headerHardBlock, action, e.cfg.EnforceEnabled())
	if headerResult.ScanError != "" {
		e.egress.incomplete()
	}
	e.egress.matches(httpHeaders, headerResult.DLPMatches, blocked, egressevidence.ByteFormOriginal)
	if len(headerObservation.informational) > 0 {
		e.egress.matches(httpHeaders, headerObservation.informational, false, egressevidence.ByteFormOriginal)
	}
	if blocked {
		p.metrics.RecordBlocked(e.hostname, "header_dlp", time.Since(e.start), metricAgent)
		return true, true, reason, nil
	}
	return false, true, reason, nil
}

// Header observations precede destination policy. Filter a copy to preserve
// the raw egress evidence and keep warnings out of enforcement decisions.
func (o *httpEgressObservation) headerWarnings(target string, cfg *config.Config) []scanner.TextDLPMatch {
	disabled := bodyDLPDisabledSet(cfg.RequestBodyScanning.DisablePatterns)
	return filterBodyDLPMatches(slices.Clone(o.informational), target, cfg.Suppress, disabled, nil)
}

// The marker carries only audit attribution. Keep the original error text
// for responses and signed receipts, and the same errors.Is cancellation path.
var errIncompleteHeaderWithWarning = fmt.Errorf("%w", scanner.ErrTextDLPIncomplete)

func (o *httpEgressObservation) incompleteHeaderError(target string, cfg *config.Config) error {
	if slices.ContainsFunc(o.headerWarnings(target, cfg), scanner.TextDLPMatch.IsAuditFinding) {
		return errIncompleteHeaderWithWarning
	}
	return scanner.ErrTextDLPIncomplete
}

func headerScanErrorDetail(err error) audit.BlockDetail {
	if errors.Is(err, errIncompleteHeaderWithWarning) {
		return audit.BlockDetail{}
	}
	return audit.BlockDetail{Class: audit.BlockClassInfrastructureError}
}

// refuseTextDLPScanError writes the existing parse_error/context refusal. It
// never emits a DLP finding or permits audit mode to release unverified input.
func refuseTextDLPScanError(w http.ResponseWriter, log *audit.Logger, actx audit.LogContext, requestID string, err error) bool {
	if !errors.Is(err, scanner.ErrTextDLPIncomplete) {
		return false
	}
	if log != nil {
		log.LogBlockedDetail(actx, scanner.ScannerContext, err.Error(), headerScanErrorDetail(err))
	}
	writeBlockedError(w, blockInfoFor(blockreason.ParseError, scanner.ScannerContext).WithRequestID(requestID), "request scan failed: "+err.Error(), http.StatusServiceUnavailable)
	return true
}

// refuseTextDLPScanErrorForContext is refuseTextDLPScanError except when the
// inbound request context itself was canceled. That case is a cancellation,
// not a block, and still does not forward the request.
func refuseTextDLPScanErrorForContext(ctx context.Context, w http.ResponseWriter, log *audit.Logger, actx audit.LogContext, requestID string, err error) bool {
	if !errors.Is(err, scanner.ErrTextDLPIncomplete) {
		return false
	}
	if requestClientCanceled(ctx) {
		logRequestCanceled(log, actx, err.Error())
		writeClientCanceled(w)
		return true
	}
	return refuseTextDLPScanError(w, log, actx, requestID, err)
}

// stopIncompleteBodyScan keeps findings already collected and fails closed.
// Returning no body means every caller refuses to forward the request.
// A result that already has a finding keeps its own reason so the finding
// stays visible; a result with no finding, or only an entropy warning, records
// the unfinished scan.
func stopIncompleteBodyScan(result BodyScanResult, scanErr string) ([]byte, BodyScanResult) {
	result.Clean = false
	result.continuedPastLimit = false
	result.Action = config.ActionBlock
	result.ScanError = scanErr
	// An entropy finding that only warns did not stop this request.
	warnOnly := result.IsEntropyOnly() && result.EntropyAction != config.ActionBlock
	if !bodyResultHasFinding(result) || warnOnly {
		result.Reason = "request body scan failed: " + scanErr
	}
	return nil, result
}
