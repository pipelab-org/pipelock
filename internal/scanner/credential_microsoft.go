// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/sha256"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const microsoftRefreshSurface = "microsoft_identity_refresh_body"

const microsoftTenantLabel = `[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?`

var (
	microsoftTokenPath = regexp.MustCompile(`^/` + microsoftTenantLabel + `(?:\.` + microsoftTenantLabel + `)*/oauth2/v2\.0/token$`)
	microsoftFormKey   = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
)

// MicrosoftRefreshExcused names one partial finding the qualification
// excused and its byte range in the decoded refresh value. The caller
// neutralizes only these ranges and rescans every body view; any other
// finding keeps ordinary body scanning.
type MicrosoftRefreshExcused struct {
	PatternName string
	Identity    [32]byte
	Start, End  int
}

// MicrosoftRefreshAudience returns the value index in the ordered form
// key/value pairs, or -1 to keep ordinary body scanning, plus the excused
// findings. The caller blanks only this value for the per-field and entropy
// views and checks the joined views with the value present.
func (s *Scanner) MicrosoftRefreshAudience(ctx context.Context, body []byte, target, method, contentType string) (int, []CredentialAudienceAllow, []MicrosoftRefreshExcused) {
	const issuer = "login.microsoftonline.com"
	const form = "application/x-www-form-urlencoded"
	if method != http.MethodPost || ctx.Err() != nil || !strings.HasPrefix(strings.ToLower(contentType), form) {
		return -1, nil, nil
	}
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || media != form || len(params) > 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8")) {
		return -1, nil, nil
	}
	host, ok := canonicalCredentialAudienceDestination(target)
	if !ok || host != issuer || strings.ContainsAny(target, "?#") {
		return -1, nil, nil
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Port() != "" && u.Port() != "443" || !microsoftTokenPath.MatchString(u.EscapedPath()) {
		return -1, nil, nil
	}

	index, raw, token := microsoftRefreshField(body)
	if index < 0 {
		return -1, nil, nil
	}
	views := []string{token}
	if raw != token {
		views = append(views, raw)
	}
	var allows []CredentialAudienceAllow
	var excused []MicrosoftRefreshExcused
	for _, view := range views {
		// Decode every segment: a partial built-in match must not stop the
		// walk before an operator or other rule sees an encoded segment.
		result := s.scanTextForDLP(ctx, view, textDLPOptions{scanSecretLeak: true, fullDecode: true})
		if result.Incomplete {
			return -1, nil, nil
		}
		for _, m := range result.Findings() {
			// Only compiled credential patterns carry audience metadata. Keep
			// operator rules, known secrets and incomplete inspections enforced.
			if !m.partialPattern || len(m.credentialAudienceHosts) == 0 {
				return -1, nil, nil
			}
			identity, ok := m.ValueIdentity()
			if !ok {
				return -1, nil, nil
			}
			excuse, ok := microsoftExcusedRange(token, view, m, identity, excused)
			if !ok {
				return -1, nil, nil
			}
			allows = append(allows, CredentialAudienceAllow{PatternName: m.PatternName, Surface: microsoftRefreshSurface, Destination: host})
			excused = append(excused, excuse)
		}
	}
	if ctx.Err() != nil {
		return -1, nil, nil
	}
	return index, allows, excused
}

// microsoftExcusedRange locates a finding in the decoded value. A finding in
// the decoded value must hash to its identity at its own byte range. A
// finding in the raw form value must repeat one already located there.
// Anything that cannot be located refuses.
func microsoftExcusedRange(token, view string, m TextDLPMatch, identity [32]byte, prior []MicrosoftRefreshExcused) (MicrosoftRefreshExcused, bool) {
	if view != token {
		for _, p := range prior {
			if p.PatternName == m.PatternName && p.Identity == identity {
				return p, true
			}
		}
		return MicrosoftRefreshExcused{}, false
	}
	span := m.Span()
	// Spans use the offsets of the view that matched. The normalized view
	// keeps the decoded value's offsets (case-insensitive patterns hash the
	// ASCII-lowered bytes); the dot-collapsed view drops dots first. Map either
	// back to the decoded value. Any other normalization cannot be located.
	for _, collapse := range []bool{false, true} {
		text, offsets := token, []int(nil)
		if collapse {
			text, offsets = microsoftDropDots(token)
		}
		if span.ByteStart < 0 || span.ByteEnd <= span.ByteStart || span.ByteEnd > len(text) {
			continue
		}
		part := text[span.ByteStart:span.ByteEnd]
		lowered := strings.ToLower(part)
		if sha256.Sum256([]byte(part)) != identity && (len(lowered) != len(part) || sha256.Sum256([]byte(lowered)) != identity) {
			continue
		}
		if !collapse {
			return MicrosoftRefreshExcused{PatternName: m.PatternName, Identity: identity, Start: span.ByteStart, End: span.ByteEnd}, true
		}
		// A dot-collapsed match can run on across later segments. Accept it
		// only as a repeat of a run already located in the decoded value, and
		// neutralize only that run so the rescan still sees what follows.
		start, end := offsets[span.ByteStart], offsets[span.ByteEnd-1]+1
		for _, p := range prior {
			if p.PatternName == m.PatternName && p.Start == start && p.End <= end {
				return MicrosoftRefreshExcused{PatternName: m.PatternName, Identity: identity, Start: p.Start, End: p.End}, true
			}
		}
	}
	return MicrosoftRefreshExcused{}, false
}

// microsoftDropDots removes dots and records each kept byte's offset in s.
func microsoftDropDots(s string) (string, []int) {
	var b strings.Builder
	offsets := make([]int, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '.' {
			b.WriteByte(s[i])
			offsets = append(offsets, i)
		}
	}
	return b.String(), offsets
}

// Require key=value for every pair so the index agrees with the proxy's
// ordered form extractor. Reject duplicates after unescaping field names.
func microsoftRefreshField(body []byte) (int, string, string) {
	const refresh = "refresh_token"
	var raw, token, grant string
	index := -1
	seen := make(map[string]bool)
	i := 0
	for pair := range strings.SplitSeq(string(body), "&") {
		k, v, hasValue := strings.Cut(pair, "=")
		key, keyErr := url.QueryUnescape(k)
		value, valueErr := url.QueryUnescape(v)
		if !hasValue || keyErr != nil || valueErr != nil || !microsoftFormKey.MatchString(key) ||
			strings.Contains(pair, ";") || !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\r\n") {
			return -1, "", ""
		}
		folded := strings.ToLower(key)
		if seen[folded] {
			return -1, "", ""
		}
		seen[folded] = true
		switch key {
		case "grant_type":
			grant = value
		case refresh:
			raw, token, index = v, value, i+1
		}
		i += 2
	}
	if grant != refresh || token == "" {
		return -1, "", ""
	}
	return index, raw, token
}
