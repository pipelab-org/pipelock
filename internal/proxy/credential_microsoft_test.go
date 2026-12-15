// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestMicrosoftRefreshBody(t *testing.T) {
	const host = "login.microsoftonline.com"
	const path = "/common/oauth2/v2.0/token"
	const target = "https://" + host + path
	const prefix = "grant_type=refresh_token&refresh_token="
	const form = "application/x-www-form-urlencoded"
	token := strings.Repeat("x", 677) + "Ghu_" + strings.Repeat("a", 42) + "." + strings.Repeat("y", 676)
	body := prefix + token
	key := "ghp_" + strings.Repeat("a", 42)
	cfg := config.Defaults()
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	for _, tc := range []struct {
		name, input, dest, method, media string
		allow                            bool
	}{
		{name: "embedded", allow: true},
		{name: "escaped", input: strings.Replace(body, "Ghu_", "%47hu%5F", 1), allow: true},
		{name: "clean", input: prefix + "ordinary", allow: true},
		{name: "client shape", input: body + "&client_id=00000000-0000-0000-0000-000000000000&scope=https%3A%2F%2Fgraph.microsoft.com%2F.default+offline_access", allow: true},
		{name: "split next field", input: prefix + "opaque.ghp_" + strings.Repeat("b", 20) + "&scope=" + strings.Repeat("b", 22)},
		{name: "excused then split", input: prefix + "opaque.xGhu_" + strings.Repeat("a", 42) + "x.opaque.ghp_" + strings.Repeat("b", 20) + "&scope=" + strings.Repeat("b", 22)},
		{name: "excused partial short", input: prefix + "opaque.xGhu_" + strings.Repeat("a", 42) + "x.opaque", allow: true},
		{name: "excused then second", input: body + ".ghp_" + strings.Repeat("c", 40)},
		{name: "split previous field", input: "grant_type=refresh_token&client_id=opaque.ghp_" + strings.Repeat("b", 20) + "&refresh_token=" + strings.Repeat("b", 22) + "." + token},
		{name: "whole", input: prefix + key},
		{name: "uppercase", input: prefix + strings.ToUpper(key)},
		{name: "encoded whole", input: prefix + base64.StdEncoding.EncodeToString([]byte(key))},
		{name: "percent whole", input: prefix + "%67" + key[1:]},
		{name: "aws", input: prefix + "AKIA" + strings.Repeat("B", 16)},
		{name: "scope", input: body + "&scope=" + key},
		{name: "same value", input: body + "&other=" + token},
		{name: "client", input: body + "&client_id=" + key},
		{name: "duplicate", input: body + "&refresh_token=other"},
		{name: "duplicate encoded", input: body + "&refresh%5ftoken=other"},
		{name: "duplicate grant", input: body + "&grant_type=refresh_token"},
		{name: "malformed", input: body + "&other=%zz"},
		{name: "code", input: "grant_type=authorization_code&refresh_token=" + token},
		{name: "password", input: "grant_type=password&refresh_token=" + token},
		{name: "suffix", dest: "https://" + host + ".evil.example" + path},
		{name: "other host", dest: "https://login.live.com" + path},
		{name: "http", dest: "http://" + host + path},
		{name: "extra", dest: target + "/more"},
		{name: "query", dest: target + "?x=1"},
		{name: "fragment", dest: target + "#"},
		{name: "get", method: http.MethodGet},
		{name: "json", media: "application/json", input: `{"grant_type":"refresh_token","refresh_token":"` + token + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.input == "" {
				tc.input = body
			}
			if tc.dest == "" {
				tc.dest = target
			}
			if tc.method == "" {
				tc.method = http.MethodPost
			}
			if tc.media == "" {
				tc.media = form
			}
			var allows []scanner.CredentialAudienceAllow
			buf, r := scanRequestBody(t.Context(), BodyScanRequest{
				Body: strings.NewReader(tc.input), Method: tc.method, ContentType: tc.media,
				MaxBytes: cfg.RequestBodyScanning.MaxBodyBytes, Scanner: sc, Target: tc.dest, Action: config.ActionBlock,
				OnCredentialAudienceAllows: func(a []scanner.CredentialAudienceAllow) error {
					allows = append(allows, a...)
					return nil
				},
			})
			if r.Clean != tc.allow || !tc.allow && r.Action != config.ActionBlock {
				t.Fatalf("clean=%v action=%s critical=%v matches=%v reason=%s", r.Clean, r.Action, shouldHardBlockCriticalDLP(r.DLPMatches, true), r.DLPMatches, r.Reason)
			}
			if tc.allow && string(buf) != tc.input {
				t.Fatal("changed body")
			}
			if !tc.allow || tc.name == "clean" {
				if len(allows) != 0 {
					t.Fatalf("unexpected allows=%v", allows)
				}
				return
			}
			if len(allows) != 1 || allows[0].Surface != "microsoft_identity_refresh_body" || allows[0].Destination != host || allows[0].PatternName != "GitHub Token" {
				t.Fatalf("allows=%v", allows)
			}
		})
	}
}

func TestMicrosoftRefreshEntropy(t *testing.T) {
	cfg := testScannerConfig()
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	token := opaqueHighEntropyBodyValue()
	for _, tc := range []struct {
		name, extra string
		block       bool
	}{
		{"designated only", "", false},
		{"identical other field", "&scope=" + token, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := BodyScanRequest{
				Body:   strings.NewReader("refresh_token=" + token + "&grant_type=refresh_token" + tc.extra),
				Method: http.MethodPost, ContentType: "application/x-www-form-urlencoded",
				MaxBytes: cfg.RequestBodyScanning.MaxBodyBytes, Scanner: sc,
				Target: "https://login.microsoftonline.com/common/oauth2/v2.0/token", Action: config.ActionBlock,
			}
			applyContentEntropyConfig(&req, cfg)
			req.ContentEntropyEnabled = true
			req.ContentEntropyAction = config.ActionBlock
			_, r := scanRequestBody(t.Context(), req)
			if (r.EntropyFinding != nil) != tc.block || r.Clean == tc.block {
				t.Fatalf("clean=%v entropy=%v", r.Clean, r.EntropyFinding)
			}
		})
	}
}

// An operator rule that matches across the refresh value and another field
// must still run on the views as sent; neutralizing the excused span must not
// remove part of its match.
func TestMicrosoftRefreshOperatorRuleAcrossFields(t *testing.T) {
	const target = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Operator cross-field fixture", Regex: `(?i)ghu_[a-z0-9_]{36,}.*zzmarker`, Severity: config.SeverityHigh})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	value := "opaque.xGhu_" + strings.Repeat("a", 42) + "x.opaque"
	for _, tc := range []struct {
		scope string
		clean bool
	}{{"ordinary", true}, {"zzmarker", false}} {
		in := "grant_type=refresh_token&refresh_token=" + value + "&scope=" + tc.scope
		_, r := scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader(in), Method: http.MethodPost, ContentType: "application/x-www-form-urlencoded",
			MaxBytes: cfg.RequestBodyScanning.MaxBodyBytes, Scanner: sc, Target: target, Action: config.ActionBlock,
		})
		if r.Clean != tc.clean {
			t.Errorf("scope=%s clean=%v want %v", tc.scope, r.Clean, tc.clean)
		}
	}
}
