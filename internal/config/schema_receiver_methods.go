// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"mime"
	"net"
	"net/url"
	"path"
	"strings"
)

// IsSuppressed checks if a finding with the given rule name and target path/URL
// matches any suppress entry. Supports exact match, glob (path.Match), directory
// prefix ("vendor/"), and basename glob ("*.txt" matches "dir/foo.txt").
func IsSuppressed(rule, target string, entries []SuppressEntry) bool {
	_, ok := SuppressedReason(rule, target, entries)
	return ok
}

// SuppressedReason returns the reason and true if the finding is suppressed,
// or ("", false) if not suppressed.
func SuppressedReason(rule, target string, entries []SuppressEntry) (string, bool) {
	if target == "" || len(entries) == 0 {
		return "", false
	}
	target = toSlash(target)
	for _, e := range entries {
		if !strings.EqualFold(e.Rule, rule) {
			continue
		}
		if matchesPath(target, e.Path) {
			return e.Reason, true
		}
	}
	return "", false
}

// matchesPath checks if target matches the given pattern.
func matchesPath(target, pattern string) bool {
	p := toSlash(pattern)
	if p == "" {
		return false
	}
	// Strip standard ports from both target and pattern so suppress
	// entries like "https://api.anthropic.com:443/*" match targets
	// without explicit ports, and vice versa.
	normalized := stripStandardPorts(target)
	p = stripStandardPorts(p)
	// Directory prefix: "vendor/" matches "vendor/foo/bar.go"
	if strings.HasSuffix(p, "/") {
		return strings.HasPrefix(normalized, p)
	}
	// Exact match (try both original and port-stripped).
	if normalized == p || target == p {
		return true
	}
	// Host-domain glob (e.g. "*.anthropic.com*", "*chatgpt.com*") against a URL
	// target: match the destination HOST only, with proper domain semantics, and
	// do NOT fall through to path/basename/substring globbing. Those operate on
	// the full URL string and can be satisfied by the domain appearing in a path,
	// query, or basename of an UNRELATED host -- a suppression bypass that would
	// let "*.provider.com*" suppress a DLP finding on an exfil request to any
	// host (allowlist/suppression must not bypass content scanning).
	if isHostDomainGlob(p) && strings.Contains(normalized, "://") {
		hostname, authority := urlHostParts(normalized)
		return (hostname != "" && hostMatchesDomainGlob(hostname, p)) ||
			(authority != "" && hostMatchesDomainGlob(authority, p))
	}
	// Glob on full path.
	if matched, _ := path.Match(p, normalized); matched {
		return true
	}
	// Glob on basename (e.g., "*.txt" matches "dir/foo.txt").
	if matched, _ := path.Match(p, path.Base(normalized)); matched {
		return true
	}
	// Substring match for URL-style patterns containing "://".
	// Enables "https://api.x.com/v1/*" to match a full URL where path.Match
	// fails because "*" doesn't cross "/" boundaries. Host-domain globs
	// ("*.anthropic.com*") are handled earlier (host-scoped) and never reach
	// here, so this cannot be fooled by a domain in a path or query.
	if strings.Contains(p, "://") || (strings.Contains(p, ".") && strings.Contains(normalized, "://")) {
		if matchGlobSubstring(normalized, p) {
			return true
		}
	}
	// URL suffix match: pattern without leading slash matches URL path suffix.
	// e.g., "robots.txt" matches "https://example.com/robots.txt"
	// A scheme-qualified pattern names a destination, not a path tail: letting
	// it match as a suffix would let a request to another host inherit the
	// entry just by ending its agent-chosen path with the approved URL.
	if !strings.HasPrefix(p, "/") && !strings.Contains(p, "://") && strings.HasSuffix(normalized, "/"+p) {
		return true
	}
	return false
}

// stripStandardPorts removes :443 and :80 from URLs so suppress patterns
// don't need to account for explicit default ports. Uses net/url parsing
// to correctly identify the host:port boundary.
func stripStandardPorts(u string) string {
	if !strings.Contains(u, "://") {
		return u
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return u
	}
	port := parsed.Port()
	if port == "443" || port == "80" {
		parsed.Host = parsed.Hostname()
		return parsed.String()
	}
	return u
}

// matchGlobSubstring does a simple glob match where "*" matches any character
// including "/". This is needed for URL patterns where path.Match's "*"
// (which stops at "/") is too restrictive.
func matchGlobSubstring(s, pattern string) bool {
	if pattern == "" {
		return false
	}
	// Convert glob to a simple check: split on "*" and verify all parts
	// appear in order in the string.
	// A literal pattern was already compared for equality by the caller. Without
	// a wildcard the prefix/suffix rules below would match any string that both
	// starts and ends with the pattern, such as an approved URL followed by a
	// query that repeats it.
	if !strings.Contains(pattern, "*") {
		return s == pattern
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 0 {
		return false
	}
	idx := 0
	for i, part := range parts {
		if part == "" {
			continue
		}
		pos := strings.Index(s[idx:], part)
		if pos < 0 {
			return false
		}
		// First part must be a prefix if pattern doesn't start with "*".
		if i == 0 && !strings.HasPrefix(pattern, "*") && pos != 0 {
			return false
		}
		idx += pos + len(part)
	}
	// Last part must be a suffix if pattern doesn't end with "*".
	if !strings.HasSuffix(pattern, "*") {
		lastPart := parts[len(parts)-1]
		if lastPart != "" && !strings.HasSuffix(s, lastPart) {
			return false
		}
	}
	return true
}

// isHostDomainGlob reports whether a suppress pattern is a wildcarded host glob
// over a multi-label domain (e.g. "*.anthropic.com*", "*chatgpt.com*") rather
// than a file/path glob ("*.txt", "*.tar.gz") or a scheme/path-qualified
// pattern. Such patterns are matched against the destination host only. The
// discriminator is intentionally limited to the host-substring style used by
// provider suppressions: wildcard on both sides, no scheme, no path separator,
// and a stripped core that is itself a dotted domain rather than a dotted
// version path glob. Basename globs like "*.tar.gz" still reach the path
// matchers below; ambiguous double-sided dotted globs like "*.tar.gz*" stay
// host-scoped because extensions and TLDs overlap.
func isHostDomainGlob(p string) bool {
	if strings.Contains(p, "://") || strings.Contains(p, "/") || !strings.HasPrefix(p, "*") || !strings.HasSuffix(p, "*") {
		return false
	}
	core := strings.TrimPrefix(strings.Trim(p, "*"), ".")
	return strings.Contains(core, ".") && !strings.Contains(core, "*") && !looksLikeDottedPathGlob(core)
}

// looksLikeDottedPathGlob excludes dotted version path-glob forms that are safe
// to distinguish from hostnames by syntax alone. File-extension names are not a
// safe discriminator because many extensions are also real TLDs.
func looksLikeDottedPathGlob(core string) bool {
	labels := strings.Split(core, ".")
	for _, label := range labels {
		if label == "" || isAllDigits(label) {
			return true
		}
	}
	return false
}

// isAllDigits reports whether s is non-empty and every rune is ASCII decimal.
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// urlHostParts returns the lowercased bare hostname and the lowercased
// authority (host[:port]) of a URL target, or ("","") if it does not parse as a
// URL with a host. Matching a host glob against the bare hostname covers
// portless patterns even on a ported URL; matching against the authority covers
// port-qualified patterns like "*.example.com:8443*".
func urlHostParts(target string) (hostname, authority string) {
	u, err := url.Parse(target)
	if err != nil {
		return "", ""
	}
	hostname = normalizeHostTrailingDot(strings.ToLower(u.Hostname()))
	if hostname == "" {
		return "", ""
	}
	if port := u.Port(); port != "" {
		return hostname, strings.ToLower(net.JoinHostPort(hostname, port))
	}
	return hostname, hostname
}

// hostMatchesDomainGlob matches a destination host against a bare host glob such
// as "*.anthropic.com*" or "*chatgpt.com*". Surrounding "*" and a leading "."
// are stripped to the bare domain, then matched as an exact host or a
// dot-bounded subdomain suffix, mirroring scanner domain-list semantics
// ("*.example.com" covers example.com and sub.example.com). Because it is
// host-scoped, the domain appearing elsewhere in a URL (path or query) cannot
// satisfy it.
func hostMatchesDomainGlob(host, pattern string) bool {
	d := strings.ToLower(pattern)
	d = strings.TrimPrefix(d, "*")
	d = strings.TrimSuffix(d, "*")
	d = strings.TrimPrefix(d, ".")
	d = normalizeHostTrailingDot(d)
	if d == "" || strings.ContainsAny(d, "*/") {
		return false
	}
	return host == d || strings.HasSuffix(host, "."+d)
}

func normalizeHostTrailingDot(host string) string {
	if h, p, err := net.SplitHostPort(host); err == nil {
		return net.JoinHostPort(strings.TrimSuffix(h, "."), p)
	}
	return strings.TrimSuffix(host, ".")
}

// toSlash normalizes path separators to forward slashes.
func toSlash(s string) string {
	return strings.ReplaceAll(s, "\\", "/")
}

// ScanNestedURLsEnabled reports whether URL-shaped query values are
// evaluated as destinations. Omitting the field or setting YAML null keeps
// the check enabled; only an explicit false disables it.
// The name matches the ScanNestedURLs field so the config-consumption gate
// can see the knob is read; that gate looks for .FieldName or
// .FieldNameEnabled() outside internal/config.
func (m Monitoring) ScanNestedURLsEnabled() bool {
	return m.ScanNestedURLs == nil || *m.ScanNestedURLs
}

// SNIVerificationEnabled returns whether SNI verification is active.
// Defaults to true when not explicitly set.
func (f ForwardProxy) SNIVerificationEnabled() bool {
	if f.SNIVerification == nil {
		return true
	}
	return *f.SNIVerification
}

// ConnectPortAllowed reports whether a CONNECT tunnel may open to port. An
// empty connect_ports list admits every port.
func (f ForwardProxy) ConnectPortAllowed(port uint16) bool {
	if len(f.ConnectPorts) == 0 {
		return true
	}
	for _, allowed := range f.ConnectPorts {
		if allowed == int(port) {
			return true
		}
	}
	return false
}

// SNIRequireTLSEnabled returns whether opaque CONNECT tunnels must present a
// TLS ClientHello carrying an SNI extension. When true, the SNI verifier
// fail-closes on the `not_tls` and `no_extension` categories instead of
// splicing an opaque tunnel. Defaults to false for compatibility with
// intentional non-TLS CONNECT protocols; security profiles enable it
// explicitly. This guard authenticates the initial protocol/name only and
// does not provide tunnel-body visibility without TLS interception.
func (f ForwardProxy) SNIRequireTLSEnabled() bool {
	if f.SNIRequireTLS == nil {
		return false
	}
	return *f.SNIRequireTLS
}

// EnforceEnabled returns whether blocking is enabled.
// Defaults to true when Enforce is nil (not set in config).
func (c *Config) EnforceEnabled() bool {
	return c.Enforce == nil || *c.Enforce
}

// ExplainBlocksEnabled returns whether block responses include hints.
// Defaults to false when ExplainBlocks is nil (opt-in only).
// Enabling this exposes scanner names and config field names in responses,
// which is useful for debugging but constitutes information disclosure.
func (c *Config) ExplainBlocksEnabled() bool {
	return c.ExplainBlocks != nil && *c.ExplainBlocks
}

// IsEnabled returns true if Sentry is explicitly enabled.
func (s *SentryConfig) IsEnabled() bool {
	return s.Enabled != nil && *s.Enabled
}

// EffectiveSampleRate returns the configured sample rate (nil defaults to 1.0).
// A value of 0.0 does not disable events in sentry-go; Validate rejects it when
// Sentry is enabled.
func (s *SentryConfig) EffectiveSampleRate() float64 {
	if s.SampleRate == nil {
		return 1.0
	}
	return *s.SampleRate
}

// HasDoWFields returns true if any denial-of-wallet tracking field is set.
func (b *BudgetConfig) HasDoWFields() bool {
	return b.MaxToolCallsPerSession > 0 ||
		b.MaxWallClockMinutes > 0 ||
		b.MaxRetriesPerTool > 0 ||
		b.LoopDetectionWindow > 0
}

// ValidateDoW rejects reserved, unenforced limits and checks that dow_action is
// a recognized value.
func (b *BudgetConfig) ValidateDoW() error {
	if err := b.validateReservedDoWLimits(); err != nil {
		return err
	}

	if _, ok := ParseDoWSubjectTrust(b.DoWMinSubjectTrust); !ok {
		return fmt.Errorf("invalid dow_min_subject_trust %q: must be one of %s",
			b.DoWMinSubjectTrust, strings.Join(DoWSubjectTrustValues, ", "))
	}

	switch b.DoWAction {
	case "", ActionBlock, ActionWarn:
		return nil
	default:
		return fmt.Errorf("invalid dow_action %q: must be block or warn", b.DoWAction)
	}
}

// MinSubjectTrust resolves the configured minimum. Validation rejects an
// unrecognised spelling at load, so an unparseable value here can only mean the
// config bypassed validation; it resolves to the strongest grade so that a
// bypass fails closed rather than silently billing an unidentified subject.
func (b *BudgetConfig) MinSubjectTrust() DoWSubjectTrust {
	trust, ok := ParseDoWSubjectTrust(b.DoWMinSubjectTrust)
	if !ok {
		return DoWTrustPrincipal
	}
	return trust
}

func (b *BudgetConfig) validateReservedDoWLimits() error {
	if b.MaxConcurrentToolCalls != 0 {
		return errors.New("max_concurrent_tool_calls is not yet enforced; it is reserved for future lease-based concurrency control. Unset it")
	}
	return nil
}

// ValidateReservedDoWLimits rejects agent budget fields that are present in
// the schema but do not yet have runtime enforcement. Admission boundaries
// that accept an already-constructed Config must call this before applying it.
func (c *Config) ValidateReservedDoWLimits() error {
	for name, profile := range c.Agents {
		if err := profile.Budget.validateReservedDoWLimits(); err != nil {
			return fmt.Errorf("agents.%s.budget: %w", name, err)
		}
	}
	return nil
}

// IsEnabled reports whether the media policy is active. Defaults to true
// when the field is unset (security-preserving default).
func (m *MediaPolicy) IsEnabled() bool {
	return m.Enabled == nil || *m.Enabled
}

// ShouldStripImages reports whether all image responses should be rejected.
// Defaults to false when unset (allow images with metadata stripping).
func (m *MediaPolicy) ShouldStripImages() bool {
	return m.StripImages != nil && *m.StripImages
}

// ShouldStripAudio reports whether all audio responses should be rejected.
// Defaults to true when unset.
func (m *MediaPolicy) ShouldStripAudio() bool {
	return m.StripAudio == nil || *m.StripAudio
}

// ShouldStripVideo reports whether all video responses should be rejected.
// Defaults to true when unset.
func (m *MediaPolicy) ShouldStripVideo() bool {
	return m.StripVideo == nil || *m.StripVideo
}

// ShouldStripImageMetadata reports whether metadata should be removed from
// JPEG and PNG images. Defaults to false when unset.
func (m *MediaPolicy) ShouldStripImageMetadata() bool {
	return m.StripImageMetadata != nil && *m.StripImageMetadata
}

// ShouldDeliverCheckedSVG reports whether an SVG that passes the SVG check is
// delivered when Browser Shield isn't rewriting its host. Defaults to true.
func (m *MediaPolicy) ShouldDeliverCheckedSVG() bool {
	return m.DeliverCheckedSVG == nil || *m.DeliverCheckedSVG
}

// ShouldLogExposure reports whether media_exposure events should be emitted.
// Defaults to true when unset.
func (m *MediaPolicy) ShouldLogExposure() bool {
	return m.LogMediaExposure == nil || *m.LogMediaExposure
}

// EffectiveMaxImageBytes returns the active size limit, applying the default
// when the configured value is zero or negative.
func (m *MediaPolicy) EffectiveMaxImageBytes() int64 {
	if m.MaxImageBytes <= 0 {
		return DefaultMaxImageBytes
	}
	return m.MaxImageBytes
}

// EffectiveAllowedImageTypes returns the active image type whitelist,
// applying DefaultAllowedImageTypes when the configured list is empty.
// Entries are canonicalized (lowercased, whitespace-trimmed, parameters
// stripped) so validation and runtime matching can never disagree on
// ambiguous YAML forms like " image/png " or "image/jpeg; charset=binary".
// Canonicalizing at read time - not at Load() - keeps Config free of
// side-effect mutation and lets hot reload pick up whatever the operator
// changed without re-canonicalizing the stored struct.
func (m *MediaPolicy) EffectiveAllowedImageTypes() []string {
	if len(m.AllowedImageTypes) == 0 {
		return DefaultAllowedImageTypes
	}
	out := make([]string, 0, len(m.AllowedImageTypes))
	for _, raw := range m.AllowedImageTypes {
		if c := canonicalizeMediaTypeEntry(raw); c != "" {
			out = append(out, c)
		}
	}
	return out
}

// canonicalizeMediaTypeEntry parses a media type string (optionally with
// parameters) and returns the lowercase "type/subtype" portion with
// whitespace trimmed. Returns "" if the input is empty or unparseable
// enough that no media type can be recovered. Shared between validation
// and runtime matching so both paths compute the same canonical form.
func canonicalizeMediaTypeEntry(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(trimmed)
	if err != nil {
		// Fallback for malformed entries: strip any parameter suffix and
		// lowercase. If that still has no media-type shape, return empty
		// so the validator can reject it.
		if idx := strings.IndexByte(trimmed, ';'); idx >= 0 {
			trimmed = trimmed[:idx]
		}
		return strings.ToLower(strings.TrimSpace(trimmed))
	}
	return strings.ToLower(mt)
}

// ImageTypeAllowed reports whether a specific media type string passes the
// allowed-image-types filter. Comparison is canonicalized on both sides:
// the input media type has parameters stripped and is lowercased, and the
// stored allowlist is piped through EffectiveAllowedImageTypes so both
// sides share one canonical form. Returns false when StripImages is set
// (either explicitly or by the caller's pre-check); the explicit check
// here makes the method self-consistent for any future caller that
// forgets to gate on ShouldStripImages first.
func (m *MediaPolicy) ImageTypeAllowed(mediaType string) bool {
	if m.ShouldStripImages() {
		return false
	}
	mt := canonicalizeMediaTypeEntry(mediaType)
	if mt == "" {
		return false
	}
	for _, allowed := range m.EffectiveAllowedImageTypes() {
		if mt == allowed {
			return true
		}
	}
	return false
}

func ptrBool(v bool) *bool { return &v }

func ptrStr(v string) *string { return &v }
