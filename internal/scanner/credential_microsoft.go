// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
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
// excused. Cross-field views may repeat exactly this finding; any other
// finding in them keeps ordinary body scanning.
type MicrosoftRefreshExcused struct {
	PatternName string
	Identity    [32]byte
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
			allows = append(allows, CredentialAudienceAllow{PatternName: m.PatternName, Surface: microsoftRefreshSurface, Destination: host})
			excused = append(excused, MicrosoftRefreshExcused{PatternName: m.PatternName, Identity: identity})
		}
	}
	if ctx.Err() != nil {
		return -1, nil, nil
	}
	return index, allows, excused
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
