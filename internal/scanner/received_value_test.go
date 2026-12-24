// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

const (
	receivedJWTLabel  = "[pipelock withheld: JWT Token]"
	receivedCardLabel = "[pipelock withheld: Credit Card Number]"
	receivedIDLabel   = "[pipelock withheld: Google OAuth Client ID]"
)

// Synthetic values, assembled at run time so no literal looks like a credential.
func receivedTestValues() (clientID, token, card, publicCard string) {
	segment := base64.RawURLEncoding.EncodeToString
	clientID = "123456789012-" + strings.Repeat("ab3d", 8) + ".apps.googleusercontent.com"
	token = segment([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + segment([]byte(`{"sub":"user-1001","x":1}`)) + "." + strings.Repeat("Sg4_", 10)
	card = "4019" + "0173" + "1500" + "1733"
	publicCard = "4242" + "4242" + "4242" + "4242"
	return clientID, token, luhnComplete(card), publicCard
}

// luhnComplete replaces the last digit so the number passes the checksum.
func luhnComplete(number string) string {
	sum := 0
	for i := range len(number) - 1 {
		n := int(number[len(number)-2-i] - '0')
		if i%2 == 0 {
			if n *= 2; n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	return number[:len(number)-1] + string(rune('0'+(10-sum%10)%10))
}

func receivedTestScanner(t *testing.T, change func(*config.Config)) *Scanner {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	if change != nil {
		change(cfg)
	}
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	return sc
}

func TestRemoveReceivedValues(t *testing.T) {
	sc := receivedTestScanner(t, nil)
	id, token, card, publicCard := receivedTestValues()
	const all = ReceivedPublic | ReceivedSensitive
	for name, tc := range map[string]struct {
		text, want string
		which      ReceivedValues
	}{
		"nothing to remove":         {"ordinary text", "ordinary text", all},
		"token":                     {"a " + token + " b", "a " + receivedJWTLabel + " b", all},
		"card":                      {"pay " + card + " now", "pay " + receivedCardLabel + " now", all},
		"published test card stays": {"pay " + publicCard + " now", "pay " + publicCard + " now", all},
		"every value, in order":     {card + " " + id + " " + token, receivedCardLabel + " " + receivedIDLabel + " " + receivedJWTLabel, all},
		"only public identifiers":   {id + " " + token, receivedIDLabel + " " + token, ReceivedPublic},
		"only sensitive values":     {id + " " + token, id + " " + receivedJWTLabel, ReceivedSensitive},
		"card inside a token":       {"a " + token + "-" + card + " b", "a " + receivedJWTLabel + " b", all},
	} {
		t.Run(name, func(t *testing.T) {
			got := sc.RemoveReceivedValues(tc.text, tc.which)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestReceivedValuesRemovable(t *testing.T) {
	const id, jwt, cardRule = "Google OAuth Client ID", "JWT Token", "Credit Card Number"
	match := func(names ...string) (out []TextDLPMatch) {
		for _, name := range names {
			out = append(out, TextDLPMatch{PatternName: name})
		}
		return out
	}
	raise := func(cfg *config.Config) {
		for i := range cfg.DLP.Patterns {
			if cfg.DLP.Patterns[i].Name == id || cfg.DLP.Patterns[i].Name == jwt {
				cfg.DLP.Patterns[i].Severity = config.SeverityCritical
			}
		}
	}
	duplicate := func(cfg *config.Config) {
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: id, Regex: `client_id=[0-9]{12}`, Severity: config.SeverityHigh, Bundle: "team"})
	}
	for name, tc := range map[string]struct {
		change                func(*config.Config)
		matches               []TextDLPMatch
		removable, publicOnly bool
	}{
		"no findings":              {nil, nil, false, false},
		"only informational":       {nil, []TextDLPMatch{{PatternName: jwt, Warn: true}}, false, false},
		"client ID":                {nil, match(id), true, true},
		"token and card":           {nil, match(jwt, cardRule), true, false},
		"client ID and token":      {nil, match(id, jwt), true, false},
		"key header matches part":  {nil, match(jwt, "Private Key Header"), false, false},
		"unknown rule":             {nil, match("Team rule"), false, false},
		"finding from a bundle":    {nil, []TextDLPMatch{{PatternName: id, Bundle: "team"}}, false, false},
		"raised severity":          {raise, match(id), false, false},
		"two rules share the name": {duplicate, match(id), false, false},
	} {
		t.Run(name, func(t *testing.T) {
			removable, publicOnly := receivedTestScanner(t, tc.change).ReceivedValuesRemovable(tc.matches)
			if removable != tc.removable || publicOnly != tc.publicOnly {
				t.Fatalf("removable=%v publicOnly=%v, want %v %v", removable, publicOnly, tc.removable, tc.publicOnly)
			}
		})
	}
}
