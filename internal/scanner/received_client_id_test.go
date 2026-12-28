// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// A client ID is public, so it is logged in both directions and never refuses.
// The secret beside it, the client's own secret and a raised severity still do.
func TestGoogleClientIDIsLoggedNotRefused(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	defer sc.Close()
	id := strings.Repeat("1", 12) + "-" + strings.Repeat("jkmn", 8) + ".apps.googleusercontent.com"
	encoded := base64.StdEncoding.EncodeToString([]byte(id))
	var pairs []string
	for _, b := range []byte(encoded) {
		pairs = append(pairs, hex.EncodeToString([]byte{b}))
	}
	awsKey := "AKIA" + "Z7QX3M9KP2WR8TVN"
	scans := map[string]func(context.Context, string) TextDLPResult{"received": sc.ScanTextForDLPInbound, "sent": sc.ScanTextForDLP}
	for direction, scan := range scans {
		for name, text := range map[string]string{
			"plain": "client_id " + id, "base64": encoded,
			// The leading word keeps the short-token normalizer from recovering it first.
			"reassembled": "note: " + strings.Join(pairs, ":"),
		} {
			if got := scan(t.Context(), text); !got.Clean || !OnlyInformational(got.Findings()) {
				t.Errorf("%s %s: clean=%v findings=%+v, want it logged only", direction, name, got.Clean, got.Findings())
			}
			for _, both := range []string{text + "\n" + awsKey, awsKey + "\n" + text} {
				if got := scan(t.Context(), both); got.Clean || !HasEnforcingMatch(got.Matches) {
					t.Errorf("%s %s beside a key: clean=%v, want enforcing", direction, name, got.Clean)
				}
			}
		}
		if got := scan(t.Context(), "GOCSPX-"+strings.Repeat("Ab3_", 7)); got.Clean {
			t.Errorf("%s client secret wasn't refused", direction)
		}
	}
	link := "https://accounts.google.com/o/oauth2/v2/auth?client_id=" + id + "&response_type=code&scope=openid"
	if got := sc.Scan(t.Context(), link); !got.Allowed {
		t.Errorf("sign-in link refused: %+v", got)
	}
	if got := sc.Scan(t.Context(), link+"&k="+awsKey); got.Allowed {
		t.Error("sign-in link holding a key was allowed")
	}
	for i := range cfg.DLP.Patterns {
		if cfg.DLP.Patterns[i].Name == patternNameGoogleOAuthClientID {
			cfg.DLP.Patterns[i].Severity = config.SeverityCritical
		}
	}
	strict := MustNew(cfg)
	defer strict.Close()
	if strict.Scan(t.Context(), link).Allowed || strict.ScanTextForDLPInbound(t.Context(), id).Clean {
		t.Error("a raised severity must keep refusing")
	}
}

// Retained-request rescans run on the outbound scanner. An informational
// client ID must not erase a secret that crosses those requests.
func TestFragmentRescanKeepsSecretBesideClientID(t *testing.T) {
	sc := rescanScanner(t)
	owner := testCEEIdentity(testSessionA)
	stream := testCEEStream(testSessionA)
	clientID := "123456789012-" + strings.Repeat("ab3d", 8) + ".apps.googleusercontent.com"
	keyHead, keyTail := "AKIA", testAWSKeySuffix
	fb := NewFragmentBuffer(65536, 10, testWindowSecs)
	scan := func(ctx context.Context, pieces ...string) []DLPMatch {
		t.Helper()
		var matches []DLPMatch
		for _, piece := range pieces {
			_, batch := fb.AppendAndScanOwnedBatch(ctx, owner, []FragmentAppend{{
				Group: stream, Stream: stream, Payload: []byte(piece),
			}}, sc)
			if len(batch) > 0 {
				matches = append(matches, batch[0]...)
			}
		}
		return matches
	}
	names := func(matches []DLPMatch) []string {
		out := make([]string, len(matches))
		for i, match := range matches {
			out[i] = match.PatternName
		}
		return out
	}
	if got := names(scan(WithInboundDirection(context.Background()), clientID+" "+keyHead, keyTail)); !slices.Contains(got, patternNameAWSAccessID) {
		t.Fatalf("secret beside a received client ID: %v", got)
	}
}
