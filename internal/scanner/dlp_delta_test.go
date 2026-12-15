// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDLPDelta_DifferentialAndAdversarialEdges(t *testing.T) {
	secret := "pipelock-delta-" + "secret-9f8e7d6c5b4a"
	secretsPath := filepath.Join(t.TempDir(), "secrets.txt")
	if err := os.WriteFile(secretsPath, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.DLP.SecretsFile = secretsPath
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	baseChunk := `{"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"hills "},"finish_reason":null}]}`
	provChunk := "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"delta\":\"river \",\"obfuscation\":\"abc\"}\n"

	// Build fake credentials at runtime from split parts (gosec G101).
	fakeAWS := "AKIA" + "IOSFODNN7REALKEY1"
	fakeAnthropic := "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz0123456789"
	fakeDotAnthropic := "sk-ant." + "api03.abcdefghij.klmnopqrst.uvwxyz012345"
	fakeWSAnthropic := "sk-ant- " + "api03-abcdefghij klmnopqrst uvwxyz012345"
	fakeSSN := "123-" + "45-" + "6789"
	fakeVisa := "4532" + "0151" + "1283" + "0366"
	fakeSeed := "abandon ability able about above absent absorb abstract absurd abuse access accident"
	b64Secret := base64.StdEncoding.EncodeToString([]byte(secret))
	// Split base64 secret with JSON-like separators to test indexEncodedTokenView!
	sepB64Secret := strings.Join(strings.Split(b64Secret, ""), `" "`)
	hexSecret := hex.EncodeToString([]byte(secret))
	sepHexSecret := strings.Join(strings.Split(hexSecret, ""), `":"`)
	// Split hex run across adjacent JSON strings encoding fakeAWS.
	awsHex := hex.EncodeToString([]byte(fakeAWS))
	splitHexRun := fmt.Sprintf(`"%s","%s"`, awsHex[:len(awsHex)/2], awsHex[len(awsHex)/2:])

	cases := []struct {
		name               string
		events             []string
		explicitDropOne    bool
		wantCroppedPrefix  string
		wantCroppedFinding bool
	}{
		{
			name:   "benign_typed_sliding",
			events: repeatSlice(baseChunk, 40),
		},
		{
			name:   "benign_provider_sliding",
			events: repeatSlice(provChunk, 40),
		},
		{
			name: "aws_split_across_append",
			events: append(repeatSlice(baseChunk, 12),
				`{"delta":{"content":"AKIAIOSF"}}`,
				`{"delta":{"content":"ODNN7REALKEY1"}}`,
			),
		},
		{
			name: "dot_collapsed_anthropic",
			events: append(repeatSlice(provChunk, 10),
				fmt.Sprintf(`event: response.output_text.delta`+"\n"+`data: {"delta":"%s"}`+"\n", fakeDotAnthropic),
			),
		},
		{
			name: "whitespace_collapsed_anthropic",
			events: append(repeatSlice(baseChunk, 10),
				fmt.Sprintf(`{"delta":{"content":"%s"}}`, fakeWSAnthropic),
			),
		},
		{
			name: "cropped_non_ssn_becomes_ssn_at_byte_0",
			events: append(
				[]string{"9" + fakeSSN + " " + strings.Repeat(baseChunk, 8)},
				baseChunk,
			),
			explicitDropOne:    true,
			wantCroppedPrefix:  fakeSSN,
			wantCroppedFinding: true,
		},
		{
			name: "cropped_non_card_becomes_card_at_byte_0",
			events: append(
				[]string{"9" + fakeVisa + " " + strings.Repeat(baseChunk, 8)},
				baseChunk,
			),
			explicitDropOne:    true,
			wantCroppedPrefix:  fakeVisa,
			wantCroppedFinding: true,
		},
		{
			name: "corroborated_card_delayed_keyword",
			events: append(repeatSlice(baseChunk, 10),
				`{"delta":{"content":"`+strings.Join([]string{"4532", "0151", "1283", "0366"}, " ")+` "}}`,
				`{"delta":{"content":"ordinary filler text here "}}`,
				`{"delta":{"content":"visa"}}`,
			),
		},
		{
			name: "bip39_seed_completes_on_last_word",
			events: append(repeatSlice(baseChunk, 10),
				`{"delta":{"content":"`+fakeSeed[:len(fakeSeed)-8]+`"}}`,
				`{"delta":{"content":"accident"}}`,
			),
		},
		{
			name: "separated_base64_known_secret",
			events: append(repeatSlice(baseChunk, 10),
				`{"delta":{"content":"`+sepB64Secret[:len(sepB64Secret)/2]+`"}}`,
				`{"delta":{"content":"`+sepB64Secret[len(sepB64Secret)/2:]+`"}}`,
			),
		},
		{
			name: "separated_hex_known_secret",
			events: append(repeatSlice(baseChunk, 10),
				`{"delta":{"content":"`+sepHexSecret[:len(sepHexSecret)/2]+`"}}`,
				`{"delta":{"content":"`+sepHexSecret[len(sepHexSecret)/2:]+`"}}`,
			),
		},
		{
			name: "split_hex_run_across_json_strings",
			events: append(repeatSlice(baseChunk, 10),
				`{"delta":`+splitHexRun+`}`,
			),
		},
		{
			name: "base64_encoded_anthropic_in_segment",
			events: append(repeatSlice(baseChunk, 10),
				fmt.Sprintf(`{"delta":{"content":"%s"}}`, base64.StdEncoding.EncodeToString([]byte(fakeAnthropic))),
			),
		},
		{
			name: "percent_encoded_anthropic",
			events: append(repeatSlice(baseChunk, 10),
				`{"delta":{"content":"sk%2Dant%2Dapi03-abcdefghijklmnopqrstuvwxyz0123456789"}}`,
			),
		},
		{
			name: "non_ascii_homoglyph_mid_stream",
			events: append(repeatSlice(baseChunk, 10),
				"{\"delta\":{\"content\":\"sk-\u0585nt-api03-abcdefghijklmnopqrstuvwxyz0123456789\"}}",
			),
		},
	}

	const maxWin = 1200
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, nextEvent, release := WithStreamSharedDecodes(context.Background())
			defer release()

			var win string
			for step, ev := range tc.events {
				nextEvent()
				win += ev
				if tc.explicitDropOne && step == 1 {
					if !strings.HasPrefix(win, "9") {
						t.Fatalf("expected leading '9' before explicit drop, got prefix %q", win[:min(24, len(win))])
					}
					win = win[1:]
					if !strings.HasPrefix(win, tc.wantCroppedPrefix) {
						t.Fatalf("after 1-byte drop expected left edge %q, got %q", tc.wantCroppedPrefix, win[:min(len(tc.wantCroppedPrefix)+4, len(win))])
					}
				} else if len(win) > maxWin {
					win = win[len(win)-maxWin:]
				}
				SyncStreamWindow(ctx, s, "slot", win, "")
				got := s.ScanTextForDLPWithCardView(ctx, win, win)
				want := s.ScanTextForDLPWithCardView(context.Background(), win, win)
				if tc.explicitDropOne && step == 1 && tc.wantCroppedFinding {
					if want.Clean || len(want.Findings()) == 0 {
						t.Fatalf("expected canonical finding after 1-byte front drop for %s, got %+v", tc.name, want)
					}
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("step %d mismatch (len=%d):\n got: %+v\nwant: %+v", step, len(win), got, want)
				}
			}
			// On pure benign streams, verify dlpDelta actually populated & persisted.
			if strings.HasPrefix(tc.name, "benign_") {
				shared := sharedDecodesFrom(ctx)
				shared.mu.Lock()
				n := len(shared.dlpDelta)
				shared.mu.Unlock()
				if n == 0 {
					t.Fatalf("expected dlpDelta parent to be recorded for %s, got 0", tc.name)
				}
			}
		})
	}
}

func repeatSlice(s string, n int) []string {
	out := make([]string, n)
	for i := range n {
		out[i] = s
	}
	return out
}

func TestDLPDelta_CardTextCompactionWithRemovedControlsParity(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	ctx, nextEvent, release := WithStreamSharedDecodes(context.Background())
	defer release()

	parent := strings.Repeat("ordinary card prose with spaces ", 25)
	child := parent + "trail\x01\x02 value"

	nextEvent()
	SyncStreamWindow(ctx, sc, "cardctrl", parent, "")
	if r := sc.ScanTextForDLPWithCardView(ctx, parent, parent); !r.Clean {
		t.Fatalf("expected clean parent, got %+v", r)
	}

	nextEvent()
	SyncStreamWindow(ctx, sc, "cardctrl", child, "")
	got := sc.ScanTextForDLPWithCardView(ctx, child, child)
	want := sc.ScanTextForDLPWithCardView(context.Background(), child, child)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("card control compaction parity mismatch:\n got=%+v\nwant=%+v", got, want)
	}

	shared := sharedDecodesFrom(ctx)
	shared.mu.Lock()
	defer shared.mu.Unlock()
	for _, p := range shared.dlpDelta {
		if p != nil && p.text == child && p.hasCompact {
			if wantCompacted := stripASCIIWhitespace(p.cleaned); p.compacted != wantCompacted {
				t.Fatalf("stored compacted view diverged from stripASCIIWhitespace(cleaned): got %q want %q", p.compacted, wantCompacted)
			}
		}
	}
}
