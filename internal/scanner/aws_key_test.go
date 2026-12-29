// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"net/url"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

const (
	awsKeyBase32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	awsKeyBase64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)

func randomText(r *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

// scrambleCase alternates the letter case of a key.
func scrambleCase(key string) string {
	b := []byte(key)
	for i := range b {
		if i%2 == 1 && b[i] >= 'A' && b[i] <= 'Z' {
			b[i] |= 0x20
		}
	}
	return string(b)
}

func eachRune(s, sep string) string { return strings.Join(strings.Split(s, ""), sep) }

// awsKeyForms lists how a key ID is written and whether that is found. The forms
// that aren't are the known limits of the rule.
func awsKeyForms() []struct {
	name  string
	write func(key string) string
	found bool
} {
	return []struct {
		name  string
		write func(key string) string
		found bool
	}{
		{"alone", func(k string) string { return k }, true},
		{"in a sentence", func(k string) string { return "the key is " + k + ", keep it" }, true},
		{"JSON value", func(k string) string { return `{"AccessKeyId":"` + k + `"}` }, true},
		{"env line with a line below", func(k string) string { return "AWS_ACCESS_KEY_ID=" + k + "\nREGION=us-east-1" }, true},
		{"env line with CRLF", func(k string) string { return "A=1\r\nAWS_ACCESS_KEY_ID=" + k + "\r\nREGION=x" }, true},
		{"table cell", func(k string) string { return "user\t" + k + "\tActive" }, true},
		{"CSV", func(k string) string { return "name,id\nbot," + k + ",Active" }, true},
		{"escaped line breaks", func(k string) string { return `one\n` + k + `\ntwo` }, true},
		{"line breaks escaped twice", func(k string) string { return `one\\n` + k + `\\ntwo` }, true},
		{"beside underscores", func(k string) string { return "prod_" + k + "_old" }, true},
		{"beside lowercase letters", func(k string) string { return "id" + k + "end" }, true},
		{"ARN-like path", func(k string) string { return "user/" + k + "/status" }, true},
		{"spaced letters", func(k string) string { return "the key is " + eachRune(k, " ") + " ok" }, true},
		{"groups of four", func(k string) string { return "key " + awsJoinedSpaced(k, 4) + " ok" }, true},
		{"wrapped over two lines", func(k string) string { return "key: " + k[:9] + "\n" + k[9:] + "\nnext" }, true},
		{"zero-width characters", func(k string) string { return "x " + eachRune(k, "\u200b") + " y" }, true},
		{"no-break spaces", func(k string) string { return "x " + eachRune(k, "\u00a0") + " y" }, true},
		{"combining marks", func(k string) string { return eachRune(k, "\u0301") }, true},
		{"fullwidth letters", func(k string) string {
			return "x " + strings.Map(func(r rune) rune { return r + 0xfee0 }, k) + " y"
		}, true},
		{"lowercase", strings.ToLower, true},
		{"lowercase with a line below", func(k string) string { return "id=" + strings.ToLower(k) + "\nnext" }, true},
		{"lowercase spaced", func(k string) string { return "id " + awsJoinedSpaced(strings.ToLower(k), 4) + " ok" }, true},
		{"scrambled case", scrambleCase, true},
		{"scrambled case in JSON", func(k string) string { return `{"note":"` + scrambleCase(k) + `"}` }, true},
		{"scrambled case with a line below", func(k string) string { return "id=" + scrambleCase(k) + "\nnext" }, true},
		{"percent escapes", func(k string) string { return "%" + hex.EncodeToString([]byte(k[:1])) + k[1:] + "%0Anext" }, true},
		{"HTML escapes", func(k string) string { return "&#65;" + k[1:] + "&#10;next" }, true},
		{"base64", func(k string) string { return base64.StdEncoding.EncodeToString([]byte("id " + k + "\nnext")) }, true},
		{"base64 twice", func(k string) string {
			return base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte("id " + k + " x"))))
		}, true},
		{"hex", func(k string) string { return hex.EncodeToString([]byte("id=" + k + "\nz")) }, true},
		{"split by dots", func(k string) string { return "lookup " + k[:6] + "." + k[6:13] + "." + k[13:] + ".evil.example" }, true},
		{"scope of a signed request", func(k string) string { return "Credential=" + k + "/20261228/us-east-1/s3/aws4_request" }, true},

		{"two keys with nothing between", func(k string) string { return k + "AKIA" + "Q9W8E7R6T5Y4U3I2" }, true},

		{"beside a digit", func(k string) string { return "7" + k }, false},
		{"beside a capital letter", func(k string) string { return "X" + k }, false},
		{"inside a longer run of capitals", func(k string) string { return k + "QRS2" }, false},
		{"scrambled case and spaced", func(k string) string { return "id " + awsJoinedSpaced(scrambleCase(k), 4) + " ok" }, false},
		{"scrambled case beside letters", func(k string) string { return "xyz" + scrambleCase(k) }, false},
	}
}

func TestAWSKeyFormats(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	r := rand.New(rand.NewPCG(20, 26)) // #nosec G404 -- repeatable made-up keys
	for _, form := range awsKeyForms() {
		t.Run(form.name, func(t *testing.T) {
			for i := range 6 {
				key := []string{"AKIA", "ASIA"}[i%2] + randomText(r, awsKeyBase32, 15) + "7"
				text := form.write(key)
				if got := hasAWSAccessIDMatch(s.ScanTextForDLP(t.Context(), text)); got != form.found {
					t.Errorf("scan of %q found = %v, want %v", text, got, form.found)
				}
				if got := len(s.scanCoreDLP(text)) > 0; form.found && !got {
					t.Errorf("core floor missed %q", text)
				}
				if got := hasAWSAccessIDMatch(s.ScanTextForDLPInbound(t.Context(), text)); got != form.found {
					t.Errorf("inbound scan of %q found = %v, want %v", text, got, form.found)
				}
			}
		})
	}
}

// A split ASIA key without a digit reads like words and isn't found. No word
// starts with AKIA, so a split key of that kind needs none.
func TestAWSKeySplitWithoutDigit(t *testing.T) {
	tail := "QRSTUVWXYZABCDEF"
	for prefix, split := range map[string]bool{"AKIA": true, "ASIA": false} {
		if got := len(awsKeyIDsIn("id "+awsJoinedSpaced(prefix+tail, 4)+" ok", false)) > 0; got != split {
			t.Errorf("split %s key without a digit found = %v, want %v", prefix, got, split)
		}
		if len(awsKeyIDsIn("id "+prefix+tail+" ok", false)) == 0 {
			t.Errorf("whole %s key without a digit was missed", prefix)
		}
	}
}

func TestAWSKeyLookalikesAreClean(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	role := "Q2W3E4R5T6Y7U2I3O"
	texts := map[string]string{
		"capital heading":           "ASIA PACIFIC REGION DEPLOYMENT SCHEDULE",
		"heading of 20 letters":     "ASIA PACIFIC MARKETING notes",
		"region name":               "southeast asia region sales forecast report",
		"region slug":               "msgid asia" + "pacificsupport2024teamlist",
		"region slug in mixed case": "Asia" + "PacificSupport2024TeamList",
		"prefix names in prose":     "Only AK" + "IA and AS" + "IA IDs count as keys, the same as in the ordinary pattern",
		"identifier in code":        "func TestAsia" + "RegionDeploymentSchedule(t *testing.T)",
		"sortable ID":               "task 01HQ" + "A3T" + "X7K9M2PQRSTVWXYZ012 updated",
		"role in a policy":          `{"Principal":{"AWS":"AROA` + role + `"},"Condition":{"StringLike":{"aws:userId":"AIDA` + role + `:*"}}}`,
		"policy and group":          "ANPA" + role + " AGPA" + role + " AIPA" + role + " ANVA" + role,
	}
	r := rand.New(rand.NewPCG(7, 28)) // #nosec G404 -- repeatable chance text
	texts["capitals and digits, 100 KB"] = randomText(r, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 100_000)
	texts["base32, 100 KB"] = randomText(r, awsKeyBase32, 100_000)
	// Every candidate the pattern finds here is chance: a capital key in base64
	// is one in tens of billions of characters.
	texts["chance match in base64"] = randomText(r, awsKeyBase64, 300) + "aKiA" + "q9W8e7R6t5Y4u3I2" + randomText(r, awsKeyBase64, 300)
	texts["chance match beside base64 marks"] = randomText(r, awsKeyBase64, 300) + "/aKiA" + "q9W8e7R6t5Y4u3I2+" + randomText(r, awsKeyBase64, 300)
	for name, text := range texts {
		t.Run(name, func(t *testing.T) {
			if hasAWSAccessIDMatch(s.ScanTextForDLP(t.Context(), text)) {
				t.Errorf("found a key in %.80q", text)
			}
			if hasAWSAccessIDMatch(s.ScanTextForDLPInbound(t.Context(), text)) {
				t.Errorf("found a key in received %.80q", text)
			}
		})
	}
}

func TestAWSKeyInURL(t *testing.T) {
	cfg := testConfig()
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	blob := url.QueryEscape("p" + strings.Repeat("Xy7", 6) + "aKiA" + "q9W8e7R6t5Y4u3I2" + "Zz9")
	for _, tc := range []struct {
		name, target string
		blocked      bool
	}{
		{"query value", "/p?id=" + key, true},
		{"path segment", "/k/" + key + "/x", true},
		{"lowercase", "/p?id=" + strings.ToLower(key), true},
		{"scrambled case", "/p?id=" + scrambleCase(key), true},
		{"hex path", "/" + hex.EncodeToString([]byte(key)), true},
		{"split over two values", "/p?a=" + key[:9] + "&b=" + key[9:], true},
		{"split over two values beside others", "/p?q=start&a=" + key[:9] + "&b=" + key[9:] + "&z=end", true},
		{"split with junk between", "/p?a=" + key[:9] + "&j=zz&b=" + key[9:], true},
		{"split over path and query", "/k/" + key[:9] + "?b=" + key[9:], true},
		{"split by punctuation in the path", "/k/" + key[:9] + "~" + key[9:], true},
		{"chance match in a token", "/p?code=" + blob, false},
		{"chance match in a token beside another value", "/p?code=" + blob + "&state=ok", false},
		{"role ID", "/p?role=AROA" + "Q2W3E4R5T6Y7U2I3O", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := s.Scan(t.Context(), "https://api.vendor.example"+tc.target)
			if blocked := !got.Allowed && strings.Contains(got.Reason, patternNameAWSAccessID); blocked != tc.blocked {
				t.Errorf("blocked for the key = %v, want %v (allowed %v, %s)", blocked, tc.blocked, got.Allowed, got.Reason)
			}
		})
	}
	host := strings.ToLower(key[:9]) + "." + strings.ToLower(key[9:]) + ".evil.example"
	if got := s.Scan(t.Context(), "https://"+host+"/"); got.Allowed || !strings.Contains(got.Reason, patternNameAWSAccessID) {
		t.Errorf("key split over hostname labels: allowed %v, %s", got.Allowed, got.Reason)
	}
}

// A proof that text is clean must not rest on the format check, because the
// proof can't see what normalization deleted.
func TestAWSKeyCandidateWithoutSourceCounts(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	view := "id=" + "AKIA" + "Q9W8E7R6T5Y4U3I2" + "NEXT=1"
	for name, p := range compiledAWSAccessIDPatterns(t, s) {
		if _, _, ok := p.matchSpan(view); !ok {
			t.Errorf("%s copy dropped a candidate it could not judge", name)
		}
		if _, _, ok := p.withAWSKeySource(strings.Replace(view, "NEXT", "\nNEXT", 1), awsKeyNormalized, nil).matchSpan(view); !ok {
			t.Errorf("%s copy missed a key with a line below", name)
		}
		if _, _, ok := p.withAWSKeySource(view, awsKeyNormalized, nil).matchSpan(view); ok {
			t.Errorf("%s copy accepted a run of 24 capitals", name)
		}
	}
}

// The finding has to be the key itself. A caller that weighs received text by
// the matched span would otherwise judge the words that come first.
func TestAWSKeyFindingIsTheKey(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	text := "southeast asia region planning notes for the assistant, then " + awsJoinedSpaced(key, 4) + " and more"
	result := s.ScanTextForDLPInbound(t.Context(), text)
	enforceable, low := PartitionInboundTextDLPMatches(text, result.Matches)
	if !hasAWSAccessIDMatch(TextDLPResult{Matches: enforceable}) || len(low) > 0 {
		t.Fatalf("enforceable %+v, low confidence %+v", enforceable, low)
	}
	compacted := compactTextDLPWhitespace(text)
	for _, m := range enforceable {
		if span := m.Span(); m.Encoded == "whitespace" && !strings.HasPrefix(compacted[span.ByteStart:span.ByteEnd], key) {
			t.Errorf("the finding covers %q", compacted[span.ByteStart:span.ByteEnd])
		}
	}
}
