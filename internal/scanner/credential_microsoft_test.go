// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestMicrosoftRefreshAudience(t *testing.T) {
	const root = "https://login.microsoftonline.com/"
	const suffix = "/oauth2/v2.0/token"
	const form = "application/x-www-form-urlencoded"
	const grant = "grant_type=refresh_token&refresh_token="
	key := "ghp_" + strings.Repeat("a", 40)
	token := "opaque-" + key
	sc := MustNew(config.Defaults())
	t.Cleanup(sc.Close)
	for _, tc := range []struct {
		name, tenant, body string
		accept             bool
	}{
		{"domain", "tenant.example", grant + token, true},
		{"guid", "00000000-0000-0000-0000-000000000000", grant + token, true},
		{"organizations", "organizations", grant + token, true},
		{"encoded partial refuses", "consumers", grant + base64.StdEncoding.EncodeToString([]byte(token)), false},
		{"missing tenant", "", grant + token, false},
		{"dot", "..", grant + token, false},
		{"empty label", "a..b", grant + token, false},
		{"escaped path", "a%2Fb", grant + token, false},
		{"extra segment", "common/other", grant + token, false},
		{"empty", "common", grant, false},
		{"missing", "common", "grant_type=refresh_token", false},
		{"no equals", "common", grant + token + "&extra", false},
		{"empty pair", "common", grant + token + "&", false},
		{"semicolon", "common", grant + token + ";x=y", false},
		{"bad escape", "common", grant + token + "%zz", false},
		{"nul", "common", grant + token + "%00", false},
		{"ambiguous key", "common", grant + token + "&refresh_token[]=other", false},
		{"duplicate case", "common", grant + token + "&Refresh_Token=other", false},
		{"whole after collapse", "common", grant + "ghp_." + strings.Repeat("a", 40), false},
		{"whole after decoding", "common", grant + base64.StdEncoding.EncodeToString([]byte(key)), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			index, allows, _ := sc.MicrosoftRefreshAudience(t.Context(), []byte(tc.body), root+tc.tenant+suffix, http.MethodPost, form)
			if tc.accept && (index != 3 || len(allows) == 0) || !tc.accept && (index != -1 || len(allows) != 0) {
				t.Fatalf("index=%d allows=%v", index, allows)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if index, _, _ := sc.MicrosoftRefreshAudience(ctx, []byte(grant+token), root+"common"+suffix, http.MethodPost, form); index != -1 {
		t.Error("canceled scan qualified")
	}
}

// A partial built-in match must not hide anything else in the refresh value:
// an operator rule seen only in a decoded segment, a known secret, or an
// inspection limit each keep ordinary body scanning.
func TestMicrosoftRefreshAudienceRefusesOtherFindings(t *testing.T) {
	const target = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
	const form = "application/x-www-form-urlencoded"
	token := "opaque-ghp_" + strings.Repeat("a", 40)
	body := func(value string) []byte {
		return []byte("grant_type=refresh_token&refresh_token=" + url.QueryEscape(value))
	}
	qualify := func(t *testing.T, sc *Scanner, value string) int {
		t.Helper()
		index, allows, _ := sc.MicrosoftRefreshAudience(t.Context(), body(value), target, http.MethodPost, form)
		if index != -1 && len(allows) == 0 {
			t.Fatalf("qualified without an allowance: index=%d", index)
		}
		if index == -1 && len(allows) != 0 {
			t.Fatalf("refused with allowances %v", allows)
		}
		return index
	}

	operator := config.Defaults()
	operator.DLP.ScanEnv = false
	operator.DLP.Patterns = append(operator.DLP.Patterns, config.DLPPattern{Name: "Operator fixture", Regex: "ZZ[A-Z]{8,}", Severity: config.SeverityHigh})
	opSc := MustNew(operator)
	t.Cleanup(opSc.Close)
	if qualify(t, opSc, token) != 3 {
		t.Fatal("operator rule scanner refused the plain partial match")
	}
	encoded := token + ":" + base64.StdEncoding.EncodeToString([]byte("ZZSECRETVALUE"))
	if qualify(t, opSc, encoded) != -1 {
		t.Error("operator rule in a decoded segment was hidden by the partial built-in match")
	}

	path := filepath.Join(t.TempDir(), "secrets")
	known := "fixture-known-" + "R4nd0mV4lu3Q8z"
	if err := os.WriteFile(path, []byte(known+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets := config.Defaults()
	secrets.DLP.ScanEnv = false
	secrets.DLP.SecretsFile = path
	secSc := MustNew(secrets)
	t.Cleanup(secSc.Close)
	if qualify(t, secSc, token+"."+known) != -1 {
		t.Error("known secret in the refresh value qualified")
	}

	// Core rules alone: the built-in floor must also decode every segment.
	coreOnly := config.Defaults()
	coreOnly.DLP.Patterns = nil
	coreOnly.DLP.ScanEnv = false
	coreSc := MustNew(coreOnly)
	t.Cleanup(coreSc.Close)
	if qualify(t, coreSc, token) != 3 {
		t.Fatal("core-only scanner refused the plain partial match")
	}
	aws := "AK" + "IA" + strings.Repeat("Q", 16)
	if qualify(t, coreSc, token+":"+base64.StdEncoding.EncodeToString([]byte(aws))) != -1 {
		t.Error("encoded core credential was hidden by the partial built-in match")
	}

	limit := MustNew(config.Defaults())
	t.Cleanup(limit.Close)
	if qualify(t, limit, token+decodeCandidateLimitText()) != -1 {
		t.Error("inspection limit in the refresh value qualified")
	}
}
