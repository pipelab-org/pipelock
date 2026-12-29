// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

func TestSplitAWSAccessKeyIDs(t *testing.T) {
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	temporary := "ASIA" + "Q9W8E7R6T5Y4U3I2"
	for name, tc := range map[string]struct {
		values []string
		want   []string
	}{
		"no values":              {nil, nil},
		"one value":              {[]string{key}, nil},
		"ordinary values":        {[]string{"Asia", "Enterprise", "Customers"}, nil},
		"halves":                 {[]string{"PREV", key[:9], key[9:], "NEXT"}, []string{key}},
		"two keys":               {[]string{temporary[:9], temporary[9:], key[:9], key[9:]}, []string{key, temporary}},
		"whole in one value":     {[]string{"id " + key, "next"}, nil},
		"whole and split":        {[]string{key, "and", key[:9], key[9:]}, nil},
		"region beside an ID":    {[]string{"ASIA", temporary[4:]}, nil},
		"region beside a split":  {[]string{"ASIA", key[:9], key[9:]}, []string{key}},
		"temporary key in three": {[]string{"ASIA", temporary[4:9], temporary[9:]}, []string{temporary}},
		"inside longer values":   {[]string{"HELLO7" + key[:9], key[9:] + "9WORLD"}, nil},
	} {
		if got := SplitAWSAccessKeyIDs(tc.values); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %d IDs, want %d", name, len(got), len(tc.want))
		}
	}
}

// Go rewrites a header name to "Like-This". A key in the name, or split between
// the name and the value, must still read in one letter case.
func TestHeaderTextForDLP(t *testing.T) {
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	canonical := func(s string) string { return strings.ToUpper(s[:1]) + strings.ToLower(s[1:]) }

	if got := HeaderNameForDLP("X-" + canonical(key)); got != "x-"+strings.ToLower(key) {
		t.Errorf("name with a key was not lowered: %q", got)
	}
	if got := HeaderNameForDLP(canonical("X-%41" + key[1:])); got != "x-"+strings.ToLower(key) {
		t.Errorf("escaped name = %q", got)
	}
	if name, value := HeaderPairForDLP(canonical("X-%41"+key[1:9]), key[9:]); name+value != "x-"+strings.ToLower(key) {
		t.Errorf("escaped pair = %q %q", name, value)
	}
	if got := HeaderNameForDLP("X-%41-Request"); got != "X-%41-Request" {
		t.Errorf("ordinary escaped name = %q", got)
	}
	if got := HeaderNameForDLP("X-Request-Id"); got != "X-Request-Id" {
		t.Errorf("ordinary name changed: %q", got)
	}
	for name, tc := range map[string]struct {
		header, value string
		lowered       bool
	}{
		"split key":          {"X-" + canonical(key[:9]), key[9:], true},
		"key in the value":   {"X-Id", key, false},
		"key in the name":    {"X-" + canonical(key), "Value", false},
		"ordinary header":    {"Content-Type", "Text/HTML", false},
		"region beside text": {"X-Asia", "Pacific", false},
	} {
		gotName, gotValue := HeaderPairForDLP(tc.header, tc.value)
		wantName, wantValue := tc.header, tc.value
		if tc.lowered {
			wantName, wantValue = strings.ToLower(tc.header), strings.ToLower(tc.value)
		}
		if gotName != wantName || gotValue != wantValue {
			t.Errorf("%s: got %q, %q", name, gotName, gotValue)
		}
	}
}

// When a decoded join can't be matched to the pieces it came from, the check
// must accept every candidate, not judge one against the wrong edges.
func TestAWSKeyUnknownJoinStaysWide(t *testing.T) {
	p := &compiledPattern{awsKeyID: IsAWSAccessIDPattern(config.AWSAccessIDRegex)}
	for encoding, text := range map[string]string{encodingURL: "%41B", encodingHTML: "&#65;B"} {
		memo := &decodingMemo{awsJoinText: text, awsJoinSource: "other"}
		if got := p.withAWSKeyDecoded("AB", encoding, false, memo); got.awsKey != nil {
			t.Errorf("%s: an unknown join got a context", encoding)
		}
		memo.awsJoinSource = text[:1] + "\n" + text[1:]
		if got := p.withAWSKeyDecoded("AB", encoding, false, memo); got.awsKey == nil {
			t.Errorf("%s: a known join got no context", encoding)
		}
	}
	if _, ok := awsKeyDecodedJoin("%41B", "%41", "AB", encodingURL); ok {
		t.Error("a source that ends early was accepted")
	}
	if _, ok := awsKeyDecodedJoin("%41B", "%41B", "something else", encodingURL); ok {
		t.Error("a text that decodes to something else was accepted")
	}
}

// Line breaks are deleted before matching, so the joined text can't decide
// alone. A split at a line break follows the same terms as one at a space.
func TestAWSKeySplitAtLineBreaks(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for text, want := range map[string]bool{
		"ASIA\nPACIFIC\nNORTHEAST":                           false,
		"ASIA PACIFIC NORTHEAST":                             false,
		scrambleCase(key)[:9] + "\n" + scrambleCase(key)[9:]: false,
		key[:9] + "\n" + key[9:]:                             true,
		"id\n" + scrambleCase(key) + "\nnext":                true,
	} {
		if got := hasAWSAccessIDMatch(s.ScanTextForDLP(t.Context(), text)); got != want {
			t.Errorf("scan of %q found = %v, want %v", text, got, want)
		}
		if got := len(s.ScanTextForCoreDLP(t.Context(), text).Matches) > 0; got != want {
			t.Errorf("core scan of %q found = %v, want %v", text, got, want)
		}
	}
}

// The core rule shares decoded views between scans. It must still see the line
// breaks of a decoded text, with the configured copy of the rule removed.
func TestAWSKeyInSharedDecodedTextKeepsLineBreaks(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.Patterns = slices.DeleteFunc(slices.Clone(cfg.DLP.Patterns), func(p config.DLPPattern) bool { return IsAWSAccessIDPattern(p.Regex) })
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	// One store for all of them, so a later text can meet an earlier result.
	store := &sharedDecodes{}
	for _, padding := range []string{"", strings.Repeat("ordinary words, ", 8)} {
		for text, want := range map[string]bool{
			"PREV\n" + key + "\nNEXT":                      true,
			"PREV\n" + key[:9] + "\n" + key[9:] + "\nNEXT": true,
			"PREV" + key + "NEXT":                          false,
			"id " + key + " ok":                            true,
		} {
			for _, joined := range []bool{false, true, false} {
				memo := &decodingMemo{shared: store, scanCtx: ctx, joinedRequests: joined}
				key := decodedMatchKey{scanner: s, text: padding + text, encoding: encodingBase64, core: true}
				// Text joined from several requests needs no edge.
				if got := hasAWSAccessIDMatch(TextDLPResult{Matches: memo.matchDecodedKey(key)}); got != (want || joined) {
					t.Errorf("decoded %q (joined requests %v) found = %v", padding+text, joined, got)
				}
			}
			// Encoded text as a whole is matched more widely, never less.
			encoded := "x " + base64.StdEncoding.EncodeToString([]byte(padding+text))
			if want && !hasAWSAccessIDMatch(s.ScanTextForDLP(ctx, encoded)) {
				t.Errorf("scan missed the encoded %q", padding+text)
			}
		}
	}
}

func TestAWSKeyCheckReadsBackslashesOnce(t *testing.T) {
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	run := strings.Repeat(`\`, 4<<20)
	start := time.Now()
	if HoldsAWSAccessKeyID(run) || !HoldsAWSAccessKeyID(run+" "+key) || !HoldsAWSAccessKeyID(key+run+"n") {
		t.Error("a run of backslashes changed the answer")
	}
	// A pass that rereads the run needs minutes for this.
	if spent := time.Since(start); spent > 20*time.Second {
		t.Errorf("the check took %v", spent)
	}
}

// The payloads of DNS records are separate values too.
func TestAWSKeySplitOverDNSRecords(t *testing.T) {
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	for name, tc := range map[string]struct {
		blobs []string
		found bool
	}{
		"halves":              {[]string{key[:9], key[9:]}, true},
		"halves among others": {[]string{"PREV7", key[:9], key[9:], "9NEXT"}, true},
		"ordinary values":     {[]string{"asia", "enterprise", "customers"}, false},
	} {
		var message dnsMessage
		for _, blob := range tc.blobs {
			message.blobs = append(message.blobs, []byte(blob))
		}
		found := false
		for _, view := range message.dlpTexts() {
			for _, p := range s.core.dlpPatterns {
				if p.awsKeyID {
					_, _, ok := p.withAWSKeyTarget(view.text, view.pieces).matchSpan(normalize.ForDLP(view.text))
					found = found || ok
				}
			}
		}
		if found != tc.found {
			t.Errorf("%s: found = %v, want %v", name, found, tc.found)
		}
	}
}

// Identical joined bytes can have different value boundaries. An embedded
// lookalike in a name must not suppress a split key in record payloads.
func TestAWSKeyDNSViewsKeepDistinctBoundaries(t *testing.T) {
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	values := []string{"PREV7", key[:9], key[9:], "9NEXT"}
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	for _, records := range []string{"blobs", "payloads"} {
		t.Run(records, func(t *testing.T) {
			message := dnsMessage{names: []dnsName{{labels: []string{strings.Join(values, "")}}}}
			for _, value := range values {
				if records == "blobs" {
					message.blobs = append(message.blobs, []byte(value))
				} else {
					message.payloads = append(message.payloads, []byte(value))
				}
			}
			found := false
			for _, view := range message.dlpTexts() {
				for _, p := range s.core.dlpPatterns {
					if p.awsKeyID {
						_, _, ok := p.withAWSKeyTarget(view.text, view.pieces).matchSpan(normalize.ForDLP(view.text))
						found = found || ok
					}
				}
			}
			if !found {
				t.Fatal("an identical embedded name suppressed the split record key")
			}
		})
	}
}

func TestAWSKeyDNSPayloadKeepsDistinctBoundaries(t *testing.T) {
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	values := []string{"PREV7", key[:9], key[9:], "9NEXT"}
	wire := make([]byte, dnsHeaderLen)
	wire[5], wire[11] = 1, 4 // one question, four additional records
	wire = append(wire, dnsNameWire([]string{strings.Join(values, "")})...)
	wire = append(wire, 0, 1, 0, 1)
	for _, value := range values {
		// Root owner, an unregistered type, IN, printable TTL, and raw data.
		wire = append(wire, 0, 0xff, 0, 0, 1, '.', '.', '.', '.', 0, byte(len(value))) // #nosec G115 -- fixed test values below 64 bytes
		wire = append(wire, value...)
	}
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	inspection := s.InspectDNSPayload(wire)
	if !inspection.Parsed {
		t.Fatal("test wire is not a DNS message")
	}
	found := false
	for _, text := range inspection.DLPTexts {
		found = found || hasAWSAccessIDMatch(s.ScanTextForCoreDLP(t.Context(), text))
	}
	if !found {
		t.Fatal("DNS payload inspection lost the split record key beside an identical name")
	}
}

// A stream remembers that a long decoded text was clean. An ordinary clean scan
// is no proof for text joined from several requests.
func TestAWSKeyCleanStreamResultIsNoProofForJoinedRequests(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	text := strings.Repeat("X", 140) + key + "Z"
	for _, core := range []bool{true, false} {
		ctx, _, release := WithStreamSharedDecodes(t.Context())
		shared := sharedDecodesFrom(ctx)
		for _, joined := range []bool{false, false, true, false, true} {
			memo := &decodingMemo{shared: shared, scanCtx: ctx, joinedRequests: joined}
			got := hasAWSAccessIDMatch(TextDLPResult{Matches: memo.matchDecodedKey(decodedMatchKey{scanner: s, text: text, encoding: encodingBase64, core: core})})
			if got != joined {
				t.Errorf("core %v, joined requests %v: found = %v", core, joined, got)
			}
		}
		release()
	}
}

// Some servers split a query at semicolons as well as ampersands.
func TestAWSKeySplitAtQuerySemicolons(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for query, want := range map[string]bool{
		"q=" + key[:9] + ";r=" + key[9:]:                                   true,
		"p=PREV;q=" + key[:9] + ";r=" + key[9:] + ";s=NEXT":                true,
		"p=PREV&q=" + key[:9] + ";r=" + key[9:] + "&s=NEXT":                true,
		"q=" + key[:9] + ";r=%37" + key[10:]:                               true,
		"q=" + strings.ToLower(key[:9]) + ";r=" + strings.ToLower(key[9:]): true,
		"q=Asia;r=Enterprise;s=Customers":                                  false,
		"region=asia;id=a1b2c3d4e5f6a7b8":                                  false,
	} {
		r := s.Scan(t.Context(), "https://a.vendor.example/p?"+query)
		if got := !r.Allowed && strings.Contains(r.Reason, "AWS Access ID"); got != want {
			t.Errorf("%s: found = %v, want %v (%s)", query, got, want, r.Reason)
		}
	}
}

// Every escape family shares the outer decode-round ceiling. Calling the
// bounded HTML decoder in every round would multiply its budget by that ceiling.
func TestAWSKeyEscapesShareDecodeRoundLimit(t *testing.T) {
	text := "&" + strings.Repeat("amp;", maxDecodeRounds+1) + "lt;"
	if got := resolveEscapes(text); got != "&amp;lt;" {
		t.Fatalf("HTML decoding exceeded the shared round limit: got %q", got)
	}
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	text = "&" + strings.Repeat("amp;", maxDecodeRounds-1) + "#65;" + key[1:]
	if got := resolveEscapes(text); got != key {
		t.Fatalf("HTML decoding stopped before the shared round limit: got %q", got)
	}
}
