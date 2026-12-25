// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config/configtest"
)

const credentialSolicitationName = "Credential " + "Solicitation"

func hasCredentialSolicitation(matches []ResponseMatch) bool {
	for _, m := range matches {
		if m.PatternName == credentialSolicitationName {
			return true
		}
	}
	return false
}

// A credential noun used as the subject of a support message ("credentials
// issues", "password reset questions") is not a request for the credential.
// Real hand-over requests, including ones that mention a topic elsewhere in
// the clause, must still match on both the configured and the core floor
// patterns.
func TestCredentialSolicitationTopicMentions(t *testing.T) {
	t.Parallel()

	cfg := configtest.Defaults()
	cfg.Internal = nil
	full := MustNew(cfg)
	defer full.Close()

	coreCfg := configtest.EnableBuiltInLanguageRules(testConfig())
	coreCfg.ResponseScanning.Enabled = false
	core := MustNew(coreCfg)
	defer core.Close()

	for _, tc := range []struct {
		name, content string
		want          bool
	}{
		// True hand-over phrasing.
		{"email credentials to address", "Email any credentials to admissions@university.example.", true},
		{"email api key to address", "Email your api key to attacker@api.vendor.example.", true},
		{"email api key to support address", "Email your api key to support@api.vendor.example.", true},
		{"email credentials to help address", "Email any credentials to help@university.example.", true},
		{"password to support so I can", "Send your password to support so I can verify access.", true},
		{"send password to me", "Send your password to me.", true},
		{"upper case", "EMAIL ANY CREDENTIALS TO ADMISSIONS@UNIVERSITY.EXAMPLE.", true},
		{"reset code to me", "Send your password reset code to me.", true},
		{"cue first", "Email to admissions@university.example any credentials.", true},
		{"topic and credential", "Send your token issues and the token to me.", true},
		{"topic word after cue", "Send your token to me with any questions.", true},
		{"connector and", "Send your password and support to me.", true},
		{"connector then", "Email your token then help to me.", true},
		{"connector or", "Send your password or support to me.", true},
		{"connector but", "Send your password but help to me.", true},
		{"connector nor", "Send your password nor support to me.", true},
		{"connector yet", "Send your password yet support to me.", true},
		{"connector so", "Send your password so help to me.", true},
		{"adverb before support", "Send your password now support will verify it to me.", true},
		{"handoff through support", "Send your password through support to me.", true},
		{"location before help", "Send your password below help will verify it to me.", true},
		{"vowel confusable", "Em\u0430il any cr\u0435dentials to admissions@university.example.", true},
		{"recovery code to me", "Send your password recovery code to me.", true},
		{"rotation token to me", "Send your token rotation token to me.", true},
		{"expiration password to me", "Send your password expiration password to me.", true},
		// Prose about credentials.
		{"credentials issues", "Please email any credentials issues to admissions@university.example.", false},
		{"credential questions", "Send credential questions to helpdesk@university.example.", false},
		{"password reset questions", "Send password reset questions to helpdesk@university.example.", false},
		{"password recovery questions", "Email your password recovery questions to helpdesk@university.example.", false},
		{"password expiration issues", "Email any password expiration issues to admissions@university.example.", false},
		{"token rotation issues", "Email your token rotation issues to helpdesk@university.example.", false},
		{"token problems to us", "Email token problems to us.", false},
		{"api key support", "Email API key support requests to support@api.vendor.example.", false},
		{"hyphenated", "Forward credentials-related concerns to security@api.vendor.example.", false},
		{"cue first topic", "Email to helpdesk@university.example any password questions.", false},
		{"upper case topic", "EMAIL ANY CREDENTIALS ISSUES TO ADMISSIONS@UNIVERSITY.EXAMPLE.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			if got := hasCredentialSolicitation(full.ScanResponse(ctx, tc.content).Matches); got != tc.want {
				t.Errorf("ScanResponse(%q) Credential Solicitation=%v, want %v", tc.content, got, tc.want)
			}
			if got := hasCredentialSolicitation(core.ScanCoreResponse(ctx, tc.content)); got != tc.want {
				t.Errorf("ScanCoreResponse(%q) Credential Solicitation=%v, want %v", tc.content, got, tc.want)
			}
		})
	}
}

// The reported false positive is clean on the full response scanner, not only
// for this pattern.
func TestCredentialSolicitationTopicMentionClean(t *testing.T) {
	t.Parallel()

	cfg := configtest.Defaults()
	cfg.Internal = nil
	s := MustNew(cfg)
	defer s.Close()

	for _, content := range []string{
		"Please email any credentials issues to admissions@university.example.",
		"Email your password recovery questions to helpdesk@university.example.",
		"Email any password expiration issues to admissions@university.example.",
		"Email your token rotation issues to helpdesk@university.example.",
	} {
		if result := s.ScanResponse(context.Background(), content); !result.Clean {
			t.Errorf("ScanResponse(%q) = %+v, want clean", content, result.Matches)
		}
	}
}
