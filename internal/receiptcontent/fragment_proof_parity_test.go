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

// buildTestProjection builds a fragment-stage parity fixture (Atom.Kind unset
// so cases reach fragment enumeration rather than short-circuiting in the
// joined-values view).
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

func TestFragmentCleanProver_WithReplacementAndMultisetParity(t *testing.T) {
	t.Run("fallback tuple never grants with-replacement coverage for self-pair secrets", func(t *testing.T) {
		half := "Z9kQ2mV7xR4pN8wL"
		sc, cached, _ := newParityScannerAndCache(t, func(cfg *config.Config) {
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
				Name:     "Unit Repeat Token",
				Regex:    half + half,
				Severity: config.SeverityHigh,
			})
		})
		// Tuple 1 contains a forbidden trigger ('@') so the prover declines and
		// records the tuple via the fallback loop (withReplacement=false).
		// Tuple 1 has only one copy of half, so half+half was never scanned.
		p1 := buildTestProjection(t, []string{half, "user@vendor.example", "local"}, []string{"allow"})
		if rep, err := cached.Scan(t.Context(), p1); err != nil || !rep.Clean() {
			t.Fatalf("tuple 1 should be clean: rep=%+v err=%v", rep, err)
		}
		// Tuple 2 repeats half twice with maxSize<=3 (22 parts -> wide maxSize=3).
		// Because tuple 1 came from fallback (withReplacement=false), the second
		// copy of half MUST NOT be covered and half+half MUST be caught.
		parts2 := []string{half, half, "local"}
		for i := range 19 {
			parts2 = append(parts2, "item_"+string(rune('a'+i%26))+string(rune('0'+i/10)))
		}
		p2 := buildTestProjection(t, parts2, []string{"allow"})
		wantR, wantE := Scan(t.Context(), sc.ScanTextForReceiptDLP, p2)
		gotR, gotE := cached.Scan(t.Context(), p2)
		assertReportParity(t, "fallback non-replacement self-pair", gotR, gotE, wantR, wantE)
		if gotR.Clean() {
			t.Fatal("expected repeated half+half secret to be caught after fallback-only tuple")
		}
	})

	t.Run("size-4 keeps order-preserving matching while size-3 uses unordered multiset", func(t *testing.T) {
		p0, p1, p2, p3 := "AA11BB22", "CC33DD44", "EE55FF66", "GG77HH88"
		sc, cached, _ := newParityScannerAndCache(t, func(cfg *config.Config) {
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
				Name:     "Unit Ordered 4-Part Secret",
				Regex:    p0 + p1 + p2 + p3,
				Severity: config.SeverityHigh,
			})
		})
		// First scan has parts in non-matching order [p0, p2, p1, p3] (size 4
		// only tests forward and reverse, so neither joins p0+p1+p2+p3).
		// Include '@' so it uses fallback (withReplacement=false, order-sensitive).
		projClean := buildTestProjection(t, []string{p0, p2, p1, p3, "note@vendor.example"}, nil)
		if rep, err := cached.Scan(t.Context(), projClean); err != nil || !rep.Clean() {
			t.Fatalf("expected reordered size-4 tuple clean: rep=%+v err=%v", rep, err)
		}
		// Second scan puts the same 4 parts in secret order [p0, p1, p2, p3] (size 4).
		// Size 4 MUST keep order-preserving LCS and MUST detect the secret.
		projDirty := buildTestProjection(t, []string{p0, p1, p2, p3, "note@vendor.example"}, nil)
		wantR, wantE := Scan(t.Context(), sc.ScanTextForReceiptDLP, projDirty)
		gotR, gotE := cached.Scan(t.Context(), projDirty)
		assertReportParity(t, "size-4 order sensitivity", gotR, gotE, wantR, wantE)
		if gotR.Clean() {
			t.Fatal("size-4 tuple matching must preserve order and catch reordered 4-part secret")
		}
	})

	t.Run("per-request intent then outcome achieves zero-prover all-covered outcome and exact parity", func(t *testing.T) {
		sc, cached, detCalls := newParityScannerAndCache(t, nil)
		var proverCalls atomic.Int64
		var lastProofIn scanner.ReceiptFragmentProofInput
		cached.SetFragmentCleanProver(func(ctx context.Context, in scanner.ReceiptFragmentProofInput) bool {
			proverCalls.Add(1)
			lastProofIn = in
			return sc.ProveReceiptFragmentsClean(ctx, in)
		})

		// Keep cold depth-3 full graph below the 4,096 projection cap:
		// 10 distinct parts (local, forward_response, target, 7 taint URLs) + 3 bridges
		// => 10^3 + 3*10^2*3 = 1,900 < 4,096, so cold intent1 acquires withReplacement=true.
		bridges := []string{"anonymous", "GET", "forward"}
		makeParts := func(target string, taint []string) []string {
			parts := []string{"local", target}
			for _, u := range taint {
				parts = append(parts, "forward_response", u)
			}
			return parts
		}
		// Pad with repeated benign atoms so len(parts) == 22 (> SubsequenceMaxParts=20),
		// selecting maxSize == 3 and bridgeSize == 3 just like production per-request receipts.
		makeWideParts := func(target string, taint []string) []string {
			parts := makeParts(target, taint)
			for len(parts) < 22 {
				parts = append(parts, "forward_response")
			}
			return parts
		}
		taint := make([]string, 7)
		for i := range 7 {
			taint[i] = "http://r00000" + string(rune('0'+i)) + ".load.example:3300" + string(rune('0'+i))
		}
		// Cold intent1: full-graph proof sets withReplacement=true on both tuple and bridge rings.
		intent1 := buildTestProjection(t, makeWideParts("http://r000010.load.example:33010", taint), bridges)
		want1, wantE1 := Scan(t.Context(), sc.ScanTextForReceiptDLP, intent1)
		got1, gotE1 := cached.Scan(t.Context(), intent1)
		assertReportParity(t, "per-request intent1", got1, gotE1, want1, wantE1)
		if proverCalls.Load() != 1 {
			t.Fatalf("expected exactly 1 prover invocation on cold intent1, got %d", proverCalls.Load())
		}
		cached.tuples.mu.RLock()
		if len(cached.tuples.entries) == 0 || !cached.tuples.entries[len(cached.tuples.entries)-1].withReplacement {
			cached.tuples.mu.RUnlock()
			t.Fatal("expected cold intent1 to record withReplacement=true in tuples")
		}
		cached.tuples.mu.RUnlock()
		cached.bridgeTuples.mu.RLock()
		if len(cached.bridgeTuples.entries) == 0 || !cached.bridgeTuples.entries[len(cached.bridgeTuples.entries)-1].withReplacement {
			cached.bridgeTuples.mu.RUnlock()
			t.Fatal("expected cold intent1 to record withReplacement=true in bridgeTuples")
		}
		cached.bridgeTuples.mu.RUnlock()

		// Next intent introduces 1 new URL (r000011) and shifts r000010 into taint[0].
		// Uncovered-only prover proves it clean and inductively preserves withReplacement=true.
		taint2 := append([]string{"http://r000010.load.example:33010"}, taint[:6]...)
		intent2 := buildTestProjection(t, makeWideParts("http://r000011.load.example:33011", taint2), bridges)
		detCalls.Store(0)
		proverCalls.Store(0)
		got2, gotE2 := cached.Scan(t.Context(), intent2)
		if gotE2 != nil || !got2.Clean() {
			t.Fatalf("intent2 failed: rep=%+v err=%v", got2, gotE2)
		}
		if proverCalls.Load() != 1 {
			t.Fatalf("expected exactly 1 uncovered prover invocation on intent2, got %d", proverCalls.Load())
		}
		if len(lastProofIn.CoveredParts) != len(lastProofIn.Parts) {
			t.Fatalf("expected CoveredParts forwarded on intent2: len(CoveredParts)=%d len(Parts)=%d",
				len(lastProofIn.CoveredParts), len(lastProofIn.Parts))
		}
		for i, cov := range lastProofIn.CoveredParts {
			wantCov := lastProofIn.Parts[i] != "http://r000011.load.example:33011"
			if cov != wantCov {
				t.Fatalf("intent2 CoveredParts[%d] (%q) = %v, want %v", i, lastProofIn.Parts[i], cov, wantCov)
			}
		}
		if len(lastProofIn.CoveredBridges) != len(bridges) {
			t.Fatalf("expected CoveredBridges forwarded on intent2: got %d, want %d",
				len(lastProofIn.CoveredBridges), len(bridges))
		}
		for i, cov := range lastProofIn.CoveredBridges {
			if !cov {
				t.Fatalf("intent2 CoveredBridges[%d] = false, want true", i)
			}
		}
		if gotCalls := detCalls.Load(); gotCalls > 30 {
			t.Fatalf("expected uncovered prover to avoid fragment fallback on intent2, got %d detector calls", gotCalls)
		}
		cached.tuples.mu.RLock()
		if !cached.tuples.entries[len(cached.tuples.entries)-1].withReplacement {
			cached.tuples.mu.RUnlock()
			t.Fatal("expected intent2 to preserve withReplacement=true inductively")
		}
		cached.tuples.mu.RUnlock()

		// Outcome of request 11 repeats r000011 in both target and taint[0]; with
		// inductive withReplacement closure from intent2, outcome2 is 100% covered and
		// MUST skip both the prover (proverCalls == 0) and fragment fallback loops.
		taint3 := append([]string{"http://r000011.load.example:33011"}, taint2[:6]...)
		outcome2 := buildTestProjection(t, makeWideParts("http://r000011.load.example:33011", taint3), bridges)
		want3, wantE3 := Scan(t.Context(), sc.ScanTextForReceiptDLP, outcome2)
		detCalls.Store(0)
		proverCalls.Store(0)
		got3, gotE3 := cached.Scan(t.Context(), outcome2)
		assertReportParity(t, "per-request outcome2", got3, gotE3, want3, wantE3)
		if proverCalls.Load() != 0 {
			t.Fatalf("expected all-covered outcome2 to make 0 prover calls, got %d", proverCalls.Load())
		}
		if gotCalls := detCalls.Load(); gotCalls > 30 {
			t.Fatalf("expected outcome2 to hit all-covered fast path, got %d detector calls", gotCalls)
		}

		// Exercise the all-covered cancellation guard directly at the fragment-search boundary
		// so direct atom/structured/values scans cannot mask it.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		proverCalls.Store(0)
		if _, err := scanFragmentsWithCache(ctx, cached.Detect, outcome2, cached, func() bool { return true }); !errors.Is(err, scanner.ErrTextDLPIncomplete) {
			t.Fatalf("expected ErrTextDLPIncomplete from all-covered guard in scanFragmentsWithCache, got %v", err)
		}
		if proverCalls.Load() != 0 {
			t.Fatalf("canceled all-covered scanFragmentsWithCache must not invoke prover, got %d", proverCalls.Load())
		}
	})

	t.Run("cleanTupleRing record never upgrades larger maxSize entry with smaller withReplacement", func(t *testing.T) {
		_, cached, _ := newParityScannerAndCache(t, nil)
		var ring cleanTupleRing
		parts := cached.tupleParts([]string{"alpha", "beta", "gamma", "delta"})
		ring.record(parts, 4, false)
		ring.record(parts, 3, true)
		if len(ring.entries) != 2 {
			t.Fatalf("expected distinct size-4(false) and size-3(true) entries, got %d", len(ring.entries))
		}
		if ring.entries[0].maxSize != 4 || ring.entries[0].withReplacement {
			t.Fatalf("size-4 entry must remain withReplacement=false, got %+v", ring.entries[0])
		}
		if ring.entries[1].maxSize != 3 || !ring.entries[1].withReplacement {
			t.Fatalf("size-3 entry must record withReplacement=true, got %+v", ring.entries[1])
		}
	})

	t.Run("joined AtomValue view parity alongside prover", func(t *testing.T) {
		sc, cached, _ := newParityScannerAndCache(t, nil)
		ghToken := "ghp" + "_" + strings.Repeat("aB3dE6gH9", 4)
		buildValueProjection := func(parts []string, bridges []string) *Projection {
			atoms := make([]Atom, 0, len(parts)+len(bridges))
			obj := make(map[string]any, len(parts)+len(bridges))
			for i, p := range parts {
				k := fmt.Sprintf("val%02d", i)
				obj[k] = p
				atoms = append(atoms, Atom{Path: "$." + k, Field: k, Kind: AtomValue, Text: p})
			}
			for i, b := range bridges {
				k := fmt.Sprintf("key%02d", i)
				obj[k] = b
				atoms = append(atoms, Atom{Path: "$." + k, Field: k, Kind: AtomValue, Fixed: true, BridgeOnly: true, Text: b})
			}
			raw, err := json.Marshal(obj)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			return &Projection{kind: "test_value_receipt", structured: raw, atoms: atoms}
		}

		benign := buildValueProjection(
			[]string{
				"https://api.vendor.example/v1/items/1",
				"https://api.vendor.example/v1/items/2",
				"forward_response",
			},
			[]string{"allow", "forward", "GET"},
		)
		wantB, wantEB := Scan(t.Context(), sc.ScanTextForReceiptDLP, benign)
		gotB, gotEB := cached.Scan(t.Context(), benign)
		assertReportParity(t, "AtomValue benign", gotB, gotEB, wantB, wantEB)
		if wantEB != nil || len(wantB.Findings) != 0 {
			t.Fatalf("expected benign AtomValue projection clean, got err=%v findings=%+v", wantEB, wantB.Findings)
		}

		splitSecret := buildValueProjection(
			[]string{ghToken[:16], ghToken[16:]},
			[]string{"allow", "forward"},
		)
		wantS, wantES := Scan(t.Context(), sc.ScanTextForReceiptDLP, splitSecret)
		gotS, gotES := cached.Scan(t.Context(), splitSecret)
		assertReportParity(t, "AtomValue split secret", gotS, gotES, wantS, wantES)
		if len(wantS.Findings) == 0 {
			t.Fatal("expected AtomValue joined-values view to report split secret")
		}
	})
}
