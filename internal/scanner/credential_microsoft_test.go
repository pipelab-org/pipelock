// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"net/http"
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
		{"encoded partial", "consumers", grant + base64.StdEncoding.EncodeToString([]byte(token)), true},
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
			index, allows := sc.MicrosoftRefreshAudience(t.Context(), []byte(tc.body), root+tc.tenant+suffix, http.MethodPost, form)
			if tc.accept && (index != 3 || len(allows) == 0) || !tc.accept && (index != -1 || len(allows) != 0) {
				t.Fatalf("index=%d allows=%v", index, allows)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if index, _ := sc.MicrosoftRefreshAudience(ctx, []byte(grant+token), root+"common"+suffix, http.MethodPost, form); index != -1 {
		t.Error("canceled scan qualified")
	}
}
