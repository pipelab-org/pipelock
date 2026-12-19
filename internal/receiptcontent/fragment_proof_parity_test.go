// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receiptcontent

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func newParityScannerAndCache(t *testing.T, mutate func(*config.Config)) (*scanner.Scanner, *CachedDetector, *atomic.Int64) {
	t.Helper()
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.Internal = nil
	if mutate != nil {
		mutate(cfg)
	}
	sc, err := scanner.New(cfg)
	if err != nil {
		t.Fatalf("scanner.New: %v", err)
	}
	t.Cleanup(sc.Close)

	var calls atomic.Int64
	det := func(ctx context.Context, text string) scanner.TextDLPResult {
		calls.Add(1)
		return sc.ScanTextForReceiptDLP(ctx, text)
	}
	cached, err := NewCachedDetector(det, DefaultCleanCacheEntries)
	if err != nil {
		t.Fatalf("NewCachedDetector: %v", err)
	}
	cached.SetFragmentCleanProver(sc.ProveReceiptFragmentsClean)
	return sc, cached, &calls
}

func assertReportParity(t *testing.T, label string, gotReport Report, gotErr error, wantReport Report, wantErr error) {
	t.Helper()
	if (gotErr == nil) != (wantErr == nil) {
		t.Fatalf("%s: err mismatch: got=%v want=%v (gotReport=%+v wantReport=%+v)", label, gotErr, wantErr, gotReport, wantReport)
	}
	if wantErr != nil {
		var wantRej, gotRej *RejectionError
		if errors.As(wantErr, &wantRej) {
			if !errors.As(gotErr, &gotRej) || *gotRej != *wantRej || gotErr.Error() != wantErr.Error() {
				t.Fatalf("%s: RejectionError mismatch: got=%+v (%q) want=%+v (%q)", label, gotRej, gotErr.Error(), wantRej, wantErr.Error())
			}
		} else if !errors.Is(gotErr, wantErr) || gotErr.Error() != wantErr.Error() {
			t.Fatalf("%s: error mismatch: got=%v want=%v", label, gotErr, wantErr)
		}
	}
	if !reflect.DeepEqual(gotReport.Findings, wantReport.Findings) {
		t.Fatalf("%s: Findings mismatch:\n  got:  %+v\n  want: %+v", label, gotReport.Findings, wantReport.Findings)
	}
	if !reflect.DeepEqual(gotReport.InformationalMatches, wantReport.InformationalMatches) {
		t.Fatalf("%s: InformationalMatches mismatch:\n  got:  %+v\n  want: %+v", label, gotReport.InformationalMatches, wantReport.InformationalMatches)
	}
}

func buildTestProjection(t *testing.T, parts []string, bridges []string) *Projection {
	t.Helper()
	atoms := make([]Atom, 0, len(parts)+len(bridges))
	obj := make(map[string]any, len(parts)+len(bridges))
	for i, p := range parts {
		k := fmt.Sprintf("val%02d", i)
		obj[k] = p
		atoms = append(atoms, Atom{Path: "$." + k, Field: k, Text: p})
	}
	for i, b := range bridges {
		k := fmt.Sprintf("key%02d", i)
		obj[k] = b
		atoms = append(atoms, Atom{Path: "$." + k, Field: k, Text: b, Fixed: true})
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return &Projection{
		kind:       "test_receipt",
		structured: raw,
		atoms:      atoms,
	}
}

func TestFragmentCleanProver_DifferentialParity(t *testing.T) {
	sc, cached, calls := newParityScannerAndCache(t, nil)

	// Build runtime synthetic tokens so gosec G101 never flags literal secrets.
	ghToken := "ghp" + "_" + strings.Repeat("aB3dE6gH9", 4)
	stripeToken := "sk" + "_" + "live" + "_" + strings.Repeat("7kLmN9pQ", 3)
	awsExample := "AKIA" + "IOSFODNN7EXAMPLE"
	validCard := cardtest.Issuer("4111", 16)
	validIBAN := "GB82" + "WEST" + "1234" + "5698" + "7654" + "32"
	seedWords := []string{
		"abandon", "ability", "able", "about", "above", "absent",
		"absorb", "abstract", "absurd", "abuse", "access", "accident",
	}
	b64Token := base64.StdEncoding.EncodeToString([]byte(ghToken))
	slashB64Token := base64.StdEncoding.EncodeToString([]byte("\xff" + ghToken))
	if !strings.Contains(slashB64Token, "/") {
		t.Fatalf("precondition failed: slashB64Token %q must contain '/'", slashB64Token)
	}
	b32Token := base32.StdEncoding.EncodeToString([]byte(ghToken))
	hexToken := hex.EncodeToString([]byte(ghToken))
	b64Card := base64.RawStdEncoding.EncodeToString([]byte(validCard))
	b32Card := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(validCard))
	hexCard := hex.EncodeToString([]byte(validCard))

	defaultBridges := []string{
		"allow", "forward", "GET", "anonymous", "read",
		"external_read", "full", "trusted", "action_receipt",
		"receipt: allow read forward",
	}

	cases := []struct {
		name             string
		parts            []string
		bridges          []string
		expectProverSkip bool
	}{
		{
			name: "benign receipt-load workload",
			parts: []string{
				"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000042",
				"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000041",
				"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000040",
				"forward_response",
				"local",
			},
			bridges:          defaultBridges,
			expectProverSkip: true,
		},
		{
			name: "benign multi-param API URLs",
			parts: []string{
				"https://docs.vendor.example/guides/auth/oauth2-flows?lang=en&release=v3.9",
				"https://cdn.vendor.example/assets/bundle-9f8e7d6c.js?tag=v20271218",
				"https://status.vendor.example/v1/incidents/2027-12-18?zone=us-east-1&state=open",
				"https://users.vendor.example/v2/profile?fields=name,email,role&page=v3",
			},
			bridges:          defaultBridges,
			expectProverSkip: true,
		},
		{
			name: "benign authority-only per-request URLs",
			parts: []string{
				"http://r000001.load.example:33127",
				"http://r000002.load.example:42123",
				"http://r000003.load.example:40263",
				"forward_response",
				"local",
			},
			bridges:          defaultBridges,
			expectProverSkip: false,
		},
		{
			name: "benign authority-only short pair",
			parts: []string{
				"http://r000001.load.example:33127",
				"http://r000002.load.example:42123",
			},
			bridges:          []string{"allow", "forward"},
			expectProverSkip: true,
		},
		{
			name:    "2-way split GitHub token",
			parts:   []string{ghToken[:12], ghToken[12:]},
			bridges: defaultBridges,
		},
		{
			name:    "3-way split GitHub token",
			parts:   []string{ghToken[:10], ghToken[10:24], ghToken[24:]},
			bridges: defaultBridges,
		},
		{
			name:    "4-way split GitHub token",
			parts:   []string{ghToken[:8], ghToken[8:18], ghToken[18:29], ghToken[29:]},
			bridges: defaultBridges,
		},
		{
			name:    "split token across fixed bridge",
			parts:   []string{ghToken[:10], ghToken[15:]},
			bridges: []string{ghToken[10:15], "allow"},
		},
		{
			name:    "2-way split Stripe token",
			parts:   []string{stripeToken[:10], stripeToken[10:]},
			bridges: defaultBridges,
		},
		{
			name:    "2-way split valid IBAN",
			parts:   []string{validIBAN[:10], validIBAN[10:]},
			bridges: defaultBridges,
		},
		{
			name:    "2-way split credit card",
			parts:   []string{"acct:" + validCard[:8], validCard[8:]},
			bridges: defaultBridges,
		},
		{
			name:    "URL queryConcat split credit card across &key=",
			parts:   []string{"https://api.vendor.example/pay?a=" + validCard[:8], "&b=" + validCard[8:]},
			bridges: defaultBridges,
		},
		{
			name:    "URL pathQueryConcat split credit card across path and query",
			parts:   []string{"https://api.vendor.example/" + validCard[:8], "?v=" + validCard[8:]},
			bridges: defaultBridges,
		},
		{
			name:    "URL queryConcat Base64 encoded credit card",
			parts:   []string{"https://api.vendor.example/pay?a=" + b64Card[:10], "&b=" + b64Card[10:]},
			bridges: defaultBridges,
		},
		{
			name:    "URL pathQueryConcat Base32 encoded credit card",
			parts:   []string{"https://api.vendor.example/" + b32Card[:12], "?v=" + b32Card[12:]},
			bridges: defaultBridges,
		},
		{
			name:    "URL queryConcat Hex encoded credit card",
			parts:   []string{"https://api.vendor.example/pay?a=" + hexCard[:16], "&b=" + hexCard[16:]},
			bridges: defaultBridges,
		},
		{
			name:    "Base64 split GitHub token with phase shift",
			parts:   []string{"xx" + b64Token[:19], b64Token[19:] + "yy"},
			bridges: defaultBridges,
		},
		{
			name:    "Base32 split GitHub token",
			parts:   []string{b32Token[:23], b32Token[23:]},
			bridges: defaultBridges,
		},
		{
			name:    "Hex split GitHub token",
			parts:   []string{hexToken[:30], hexToken[30:]},
			bridges: defaultBridges,
		},
		{
			name:    "split BIP-39 seed phrase",
			parts:   []string{strings.Join(seedWords[:6], " ") + " ", strings.Join(seedWords[6:], " ")},
			bridges: defaultBridges,
		},
		{
			name:    "split public AWS example key informational match",
			parts:   []string{awsExample[:10], awsExample[10:]},
			bridges: defaultBridges,
		},
		{
			name:    "dotless subdomain split token",
			parts:   []string{ghToken[:10] + ".", ghToken[10:]},
			bridges: defaultBridges,
		},
		{
			name:    "whitespace-compacted split token",
			parts:   []string{ghToken[:10] + " ", ghToken[10:]},
			bridges: defaultBridges,
		},
		{
			name:    "HTML entity across seam",
			parts:   []string{"prefix&am", "p;suffix"},
			bridges: defaultBridges,
		},
		{
			name:    "legacy HTML5 entity without semicolon",
			parts:   []string{"https://api.vendor.example/v1?x=1&re", "g=us-east"},
			bridges: defaultBridges,
		},
		{
			name:    "quoted-printable across seam",
			parts:   []string{"a=6", "1b"},
			bridges: defaultBridges,
		},
		{
			name:    "percent escape in URL",
			parts:   []string{"https://api.vendor.example/p?v=ghp%5", "F" + strings.Repeat("aB3dE6gH9", 4)},
			bridges: defaultBridges,
		},
		{
			name:    "DoH dns param across seam",
			parts:   []string{"https://api.vendor.example/resolve?dn", "s=AAABAAABAAAAAAA"},
			bridges: defaultBridges,
		},
		{
			name:    "embedded URL userinfo across seam",
			parts:   []string{"https://user:pass", "@api.vendor.example/v1"},
			bridges: defaultBridges,
		},
		{
			name: "3-chunk URL separator via single-byte slash bridge (hostname exfil)",
			parts: []string{
				"http:",
				"/" + "4a7f9c2e8b1d6053e9a2c4f81d7b3e6094c2f8a1e7d5b3094f6a2c8e1d7b3a94.vendor.example/status",
			},
			bridges: []string{"/"},
		},
		{
			name: "3-chunk URL separator across plain parts (hostname exfil)",
			parts: []string{
				"http:",
				"/",
				"/" + "4a7f9c2e8b1d6053e9a2c4f81d7b3e6094c2f8a1e7d5b3094f6a2c8e1d7b3a94.vendor.example/status",
			},
			bridges: defaultBridges,
		},
		{
			name: "whitespace-compacted slash-containing base64 run across atoms",
			parts: []string{
				"p:" + slashB64Token[:10] + " ",
				slashB64Token[10:24] + " ",
				slashB64Token[24:],
			},
			bridges: defaultBridges,
		},
		{
			name: "decimal hex-float character codes across atoms",
			parts: []string{
				"0x67p0 0x68p0 0x70p0 0x5fp0",
				" 0x61p0 0x62p0 0x63p0 0x64p0",
			},
			bridges: defaultBridges,
		},
		{
			name: "reconstructed URL queryConcat quoted-printable encoded card",
			parts: []string{
				"https://api.vendor.example/p?a=" + validCard[:12] + "=",
				"&b=" + hex.EncodeToString([]byte(validCard[12:13])) + validCard[13:],
			},
			bridges: defaultBridges,
		},
		{
			name: "multi-chunk URL query value hex card terminated by ampersand",
			parts: []string{
				"https://api.vendor.example/p?v=-" + hexCard[:16],
				hexCard[16:] + "&ok=z",
			},
			bridges: defaultBridges,
		},
		{
			name: "URL query value with obfuscated terminal-reassembly card (empty ordinary decode)",
			parts: []string{
				"https://api.vendor.example/p?v=-" + strings.Join([]string{
					hexCard[:8], hexCard[8:16],
				}, "=z"),
				"=z" + hexCard[16:24] + "=z" + hexCard[24:] + "&ok=z",
			},
			bridges: defaultBridges,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proj := buildTestProjection(t, tc.parts, tc.bridges)
			wantReport, wantErr := Scan(t.Context(), sc.ScanTextForReceiptDLP, proj)

			beforeCalls := calls.Load()
			gotReport, gotErr := cached.Scan(t.Context(), proj)
			afterCalls := calls.Load()

			assertReportParity(t, tc.name, gotReport, gotErr, wantReport, wantErr)
			if tc.expectProverSkip {
				// Atom + structured + values scans are at most len(atoms)+2 calls;
				// fragment enumeration without the prover would add hundreds of calls.
				used := afterCalls - beforeCalls
				if maxExpected := int64(len(proj.atoms) + 4); used > maxExpected {
					t.Fatalf("%s: expected fragment prover to skip fragment loop, but detector ran %d times (max %d)",
						tc.name, used, maxExpected)
				}
			}
		})
	}
}

func TestFragmentCleanProver_EnvSecretKeywordsCanaryBudgetAndCancel(t *testing.T) {
	t.Run("active envSecrets parity", func(t *testing.T) {
		secretVal := "z9Xq8Lm2Kv7N" + "p4Wr1Ty6Bj3Hf5Dc0Gs"
		t.Setenv("PIPELOCK_PARITY_SECRET", secretVal)
		sc, cached, _ := newParityScannerAndCache(t, func(cfg *config.Config) {
			cfg.DLP.ScanEnv = true
		})

		splitRaw := buildTestProjection(t, []string{secretVal[:14], secretVal[14:]}, []string{"allow"})
		wantR, wantE := Scan(t.Context(), sc.ScanTextForReceiptDLP, splitRaw)
		gotR, gotE := cached.Scan(t.Context(), splitRaw)
		assertReportParity(t, "envSecret split raw", gotR, gotE, wantR, wantE)
		if gotR.Clean() {
			t.Fatal("expected split envSecret to be detected")
		}

		enc := base64.StdEncoding.EncodeToString([]byte(secretVal))
		splitB64 := buildTestProjection(t, []string{enc[:18], enc[18:]}, []string{"allow"})
		wantR, wantE = Scan(t.Context(), sc.ScanTextForReceiptDLP, splitB64)
		gotR, gotE = cached.Scan(t.Context(), splitB64)
		assertReportParity(t, "envSecret split b64", gotR, gotE, wantR, wantE)
		if gotR.Clean() {
			t.Fatal("expected split base64 envSecret to be detected")
		}
	})

	t.Run("keywords active declines prover and preserves parity", func(t *testing.T) {
		sc, cached, _ := newParityScannerAndCache(t, func(cfg *config.Config) {
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
				Name:     "Keyword Guarded Token",
				Regex:    `KWTOK_[0-9]{10}`,
				Severity: config.SeverityHigh,
				Keywords: []string{"secretctx"},
			})
		})
		proj := buildTestProjection(t, []string{"secretctx KWTOK_", "0123456789"}, []string{"allow"})
		wantR, wantE := Scan(t.Context(), sc.ScanTextForReceiptDLP, proj)
		gotR, gotE := cached.Scan(t.Context(), proj)
		assertReportParity(t, "keywords", gotR, gotE, wantR, wantE)
		if gotR.Clean() {
			t.Fatal("expected keyword-guarded split token to be detected")
		}
	})

	t.Run("canary tokens active declines prover and preserves parity", func(t *testing.T) {
		canary := "CANARY_TOKEN_9876543210"
		sc, cached, _ := newParityScannerAndCache(t, func(cfg *config.Config) {
			cfg.CanaryTokens.Enabled = true
			cfg.CanaryTokens.Tokens = []config.CanaryToken{{Name: "test-canary", Value: canary}}
		})
		proj := buildTestProjection(t, []string{canary[:11], canary[11:]}, []string{"allow"})
		wantR, wantE := Scan(t.Context(), sc.ScanTextForReceiptDLP, proj)
		gotR, gotE := cached.Scan(t.Context(), proj)
		assertReportParity(t, "canary", gotR, gotE, wantR, wantE)
		if gotR.Clean() {
			t.Fatal("expected split canary token to be detected")
		}
	})

	t.Run("ViewBudget rejection preserved before prover", func(t *testing.T) {
		sc, cached, _ := newParityScannerAndCache(t, nil)
		// Construct 20 large benign atoms whose 4-part combination work exceeds maxFragmentWorkBytes.
		big := strings.Repeat("w", 2048)
		parts := make([]string, 20)
		for i := range parts {
			parts[i] = fmt.Sprintf("item%02d-%s", i, big)
		}
		proj := buildTestProjection(t, parts, []string{"allow"})
		wantR, wantE := Scan(t.Context(), sc.ScanTextForReceiptDLP, proj)
		gotR, gotE := cached.Scan(t.Context(), proj)
		assertReportParity(t, "ViewBudget", gotR, gotE, wantR, wantE)
		var rej *RejectionError
		if !errors.As(gotE, &rej) || rej.View != ViewBudget {
			t.Fatalf("expected ViewBudget rejection, got report=%+v err=%v", gotR, gotE)
		}
	})

	t.Run("decoded known secret with control char preserves raw representation parity", func(t *testing.T) {
		ctrlSecret := "z9Xq8Lm2\x01Kv7N" + "p4Wr1Ty6Bj3Hf5Dc0Gs"
		t.Setenv("PIPELOCK_CTRL_SECRET", ctrlSecret)
		sc, cached, _ := newParityScannerAndCache(t, func(cfg *config.Config) {
			cfg.DLP.ScanEnv = true
		})
		// Prefix with 1 byte so the 3-byte Base64 phase shifts and does NOT match
		// phase-0 base64(ctrlSecret) directly, isolating the decoded-view check.
		enc := base64.StdEncoding.EncodeToString([]byte("x" + ctrlSecret))
		directEnc := base64.RawStdEncoding.EncodeToString([]byte(ctrlSecret))
		if strings.Contains(enc, directEnc[:16]) {
			t.Fatalf("precondition failed: phase-shifted encoding overlaps direct base64")
		}
		proj := buildTestProjection(t, []string{"x=" + enc[:16], enc[16:]}, []string{"allow"})
		wantR, wantE := Scan(t.Context(), sc.ScanTextForReceiptDLP, proj)
		gotR, gotE := cached.Scan(t.Context(), proj)
		assertReportParity(t, "ctrl envSecret split b64", gotR, gotE, wantR, wantE)
		if gotR.Clean() {
			t.Fatal("expected decoded control-byte envSecret to be detected")
		}
	})

	t.Run("custom Bitcoin WIF pattern without canonical validator preserves parity", func(t *testing.T) {
		sc, cached, _ := newParityScannerAndCache(t, func(cfg *config.Config) {
			// Copy canonical WIF display name & regex without ValidatorWIF so
			// case-insensitive regex matches lowercase 'l'/'o' (non-Base58) inputs.
			for i := range cfg.DLP.Patterns {
				if cfg.DLP.Patterns[i].Name == "Bitcoin WIF Private Key" {
					cfg.DLP.Patterns[i].Validator = ""
				}
			}
		})
		// 'l' and 'O' are excluded from Base58 but accepted by (?i)[KL][1-9A-HJ-NP-Za-km-z]{51}.
		fakeMatch := "k" + strings.Repeat("a", 25) + "l" + strings.Repeat("b", 25)
		proj := buildTestProjection(t, []string{"p=" + fakeMatch[:20], fakeMatch[20:]}, []string{"allow"})
		wantR, wantE := Scan(t.Context(), sc.ScanTextForReceiptDLP, proj)
		gotR, gotE := cached.Scan(t.Context(), proj)
		assertReportParity(t, "custom WIF without validator", gotR, gotE, wantR, wantE)
		if gotR.Clean() {
			t.Fatal("expected unvalidated custom WIF copy to match")
		}
	})

	t.Run("raw mixed-alphabet base64 prefix recovery with active envSecret preserves parity", func(t *testing.T) {
		// 4-byte prefix (\xfb\xef\xff\x01) shifts the 3-byte Base64 alignment by 1
		// so phase-0 matching does not recognize rawSecret directly, while replacing
		// '+' with '-' yields both '/' and '-' without '+' so appendMixedBase64 runs.
		rawSecret := "m9Kq4Vn7Rp2Xw8Tz" + "3Lb6Yd1Jf5Hc0Gs9"
		t.Setenv("PIPELOCK_MIXED_B64_SECRET", rawSecret)
		sc, cached, _ := newParityScannerAndCache(t, func(cfg *config.Config) {
			cfg.DLP.ScanEnv = true
		})
		stdEnc := base64.RawStdEncoding.EncodeToString([]byte("\xfb\xef\xff\x01" + rawSecret))
		mixed := strings.ReplaceAll(stdEnc, "+", "-")
		if !strings.Contains(mixed, "/") || !strings.ContainsAny(mixed, "-_") || strings.Contains(mixed, "+") {
			t.Fatalf("precondition failed: mixed %q must contain '/' and '-'/'_' without '+'", mixed)
		}
		proj := buildTestProjection(t, []string{mixed[:14], mixed[14:] + " tail"}, []string{"allow"})
		wantR, wantE := Scan(t.Context(), sc.ScanTextForReceiptDLP, proj)
		gotR, gotE := cached.Scan(t.Context(), proj)
		assertReportParity(t, "mixed b64 envSecret", gotR, gotE, wantR, wantE)
		if gotR.Clean() {
			t.Fatal("expected raw mixed-alphabet base64 envSecret prefix to be detected")
		}
	})

	t.Run("canceled context fails closed with ErrTextDLPIncomplete", func(t *testing.T) {
		_, cached, _ := newParityScannerAndCache(t, nil)
		proj := buildTestProjection(t, []string{
			"http://127.0.0.1:43443/ok?wk=s1-m000001",
			"http://127.0.0.1:43443/ok?wk=s1-m000002",
		}, []string{"allow"})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := cached.Scan(ctx, proj); !errors.Is(err, scanner.ErrTextDLPIncomplete) {
			t.Fatalf("expected ErrTextDLPIncomplete on canceled context, got %v", err)
		}
	})
}

func TestFragmentCleanProver_ConcurrentRaceSafety(t *testing.T) {
	_, cached, _ := newParityScannerAndCache(t, nil)
	ghToken := "ghp" + "_" + strings.Repeat("aB3dE6gH9", 4)

	cleanProj := buildTestProjection(t, []string{
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000042",
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000041",
		"forward_response",
		"local",
	}, []string{"allow", "forward", "GET", "action_receipt"})
	dirtyProj := buildTestProjection(t, []string{ghToken[:15], ghToken[15:]}, []string{"allow"})

	var wg sync.WaitGroup
	for g := range 12 {
		wg.Go(func() {
			for i := range 10 {
				if (g+i)%3 == 0 {
					rep, err := cached.Scan(t.Context(), dirtyProj)
					if err != nil || rep.Clean() {
						t.Errorf("dirty projection missed under concurrency: rep=%+v err=%v", rep, err)
					}
				} else {
					rep, err := cached.Scan(t.Context(), cleanProj)
					if err != nil || !rep.Clean() {
						t.Errorf("clean projection failed under concurrency: rep=%+v err=%v", rep, err)
					}
				}
			}
		})
	}
	wg.Wait()
}
