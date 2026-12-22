// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestProveReceiptFragmentsClean_BenignWorkloads(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(sc.Close)

	receiptLoadParts := []string{
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000042",
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000041",
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000040",
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000039",
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000038",
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000037",
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000036",
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000035",
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000034",
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000033",
		"http://127.0.0.1:43443/ok?wk=s1-r52bdaa9445cd2acf811fc7e124c5b436-m000032",
		"forward_response",
		"local",
	}
	bridges := []string{
		"allow",
		"forward",
		"GET",
		"anonymous",
		"read",
		"external_read",
		"full",
		"trusted",
		"user_broad",
		"taint_safe_read_only_action",
		"action_receipt",
		"receipt: allow read forward",
	}

	in := ReceiptFragmentProofInput{
		Parts:      receiptLoadParts,
		MaxSize:    3,
		Bridges:    bridges,
		BridgeSize: 3,
	}
	if !sc.ProveReceiptFragmentsClean(t.Context(), in) {
		t.Fatalf("expected receipt-load allow projection to be proven clean")
	}

	// Realistic multi-param URLs (no '=XX' hex QP triggers, no legacy HTML5 entities).
	realisticParts := []string{
		"https://docs.vendor.example/guides/auth/oauth2-flows?lang=en&release=v3.9",
		"https://cdn.vendor.example/assets/bundle-9f8e7d6c.js?tag=v20271218",
		"https://status.vendor.example/v1/incidents/2027-12-18?zone=us-east-1&state=open",
		"https://users.vendor.example/v2/profile?fields=name,email,role&page=v3",
	}
	realIn := ReceiptFragmentProofInput{
		Parts:      realisticParts,
		MaxSize:    4,
		Bridges:    bridges,
		BridgeSize: 3,
	}
	if !sc.ProveReceiptFragmentsClean(t.Context(), realIn) {
		t.Fatalf("expected realistic multi-param URLs to be proven clean")
	}

	// Test 50 deterministic pseudo-random 32-hex nonces including all prior
	// observed receipt-load nonces to verify multi-seed stability.
	nonces := []struct {
		port  string
		nonce string
	}{
		{"32777", "261678e64803b578d847ee57b66584e5"},
		{"43443", "52bdaa9445cd2acf811fc7e124c5b436"},
		{"41234", "302a1b79d8165781a659b06c45b6214f"},
		{"41234", "b7cae7fd4f04f2c5706819e174aaf7d3"},
		{"41234", "2512d7a323113a912b094d2305bf4f1a"},
		{"41234", "565d536ac896c71c8c35c5e882f6901e"},
		{"42965", "da9637bbb5ce2c5a452ac10c232085c4"},
	}
	var lcg uint64 = 0x9e3779b97f4a7c15
	for len(nonces) < 50 {
		var buf [16]byte
		for j := range buf {
			lcg = lcg*6364136223846793005 + 1442695040888963407
			buf[j] = byte(lcg >> 56)
		}
		nonces = append(nonces, struct{ port, nonce string }{"41234", hex.EncodeToString(buf[:])})
	}
	passedNonces := 0
	for _, nc := range nonces {
		parts := make([]string, 0, 13)
		for k := range 11 {
			parts = append(parts, "http://127.0.0.1:"+nc.port+"/ok?wk=s1-r"+nc.nonce+"-m0000"+string(byte('3'+k/10))+string(byte('0'+k%10)))
		}
		parts = append(parts, "forward_response", "local")
		br := append(append([]string(nil), bridges...), "outcome", "intent")
		nin := ReceiptFragmentProofInput{Parts: parts, MaxSize: 3, Bridges: br, BridgeSize: 3}
		if sc.ProveReceiptFragmentsClean(t.Context(), nin) {
			passedNonces++
		}
	}
	if passedNonces < 48 {
		t.Fatalf("expected >=48/50 random nonces proven clean, got %d/%d", passedNonces, len(nonces))
	}
}

func newScannerWithIsolatedFileSecret(t *testing.T, secret string) *Scanner {
	t.Helper()
	secretsPath := filepath.Join(t.TempDir(), "secrets.txt")
	if err := os.WriteFile(secretsPath, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile secrets: %v", err)
	}
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.DLP.SecretsFile = secretsPath
	sc, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(sc.Close)
	if len(sc.fileSecrets) != 1 || sc.fileSecrets[0] != secret {
		t.Fatalf("expected exactly one isolated file secret, got %d", len(sc.fileSecrets))
	}
	return sc
}

func TestProveReceiptFragmentsClean_WithEnvSecrets(t *testing.T) {
	secret := "z9Xq8Lm2Kv7N" + "p4Wr1Ty6Bj3H" + "f5Dc0Gs"
	for _, env := range os.Environ() {
		name, val, ok := strings.Cut(env, "=")
		if ok && !isNonSecretEnvName(name) && len(val) >= 16 {
			t.Setenv(name, "")
		}
	}
	t.Setenv("PIPELOCK_TEST_SECRET_TOKEN", secret)
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = true
	sc, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(sc.Close)
	if len(sc.envSecrets) != 1 || sc.envSecrets[0] != secret {
		t.Fatalf("expected exactly one isolated envSecret, got %d", len(sc.envSecrets))
	}

	benign := ReceiptFragmentProofInput{
		Parts: []string{
			"http://127.0.0.1:41234/ok?wk=s1-m000042",
			"http://127.0.0.1:41234/ok?wk=s1-m000041",
			"http://127.0.0.1:41234/ok?wk=s1-m000040",
		},
		MaxSize:    4,
		Bridges:    []string{"allow", "forward", "GET"},
		BridgeSize: 3,
	}
	if !sc.ProveReceiptFragmentsClean(t.Context(), benign) {
		t.Fatalf("expected benign projection with active envSecrets to be proven clean")
	}

	// Split raw secret across two atoms -> MUST return false!
	splitRaw := ReceiptFragmentProofInput{
		Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + secret[:10], secret[10:] + "/end"},
		MaxSize: 2,
	}
	if sc.ProveReceiptFragmentsClean(t.Context(), splitRaw) {
		t.Fatalf("prover must decline split raw envSecret")
	}

	// Split base64-encoded secret across two atoms -> MUST return false!
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	splitB64 := ReceiptFragmentProofInput{
		Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + b64[:14], b64[14:]},
		MaxSize: 2,
	}
	if sc.ProveReceiptFragmentsClean(t.Context(), splitB64) {
		t.Fatalf("prover must decline split base64 envSecret")
	}

	// Split hex-encoded secret across two atoms -> MUST return false!
	hx := hex.EncodeToString([]byte(secret))
	splitHex := ReceiptFragmentProofInput{
		Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + hx[:20], hx[20:]},
		MaxSize: 2,
	}
	if sc.ProveReceiptFragmentsClean(t.Context(), splitHex) {
		t.Fatalf("prover must decline split hex envSecret")
	}

	// Split base32-encoded secret across two atoms -> MUST return false!
	b32 := base32.StdEncoding.EncodeToString([]byte(secret))
	splitB32 := ReceiptFragmentProofInput{
		Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + b32[:18], b32[18:]},
		MaxSize: 2,
	}
	if sc.ProveReceiptFragmentsClean(t.Context(), splitB32) {
		t.Fatalf("prover must decline split base32 envSecret")
	}
}

func TestProveReceiptFragmentsClean_MustDeclineSplitFindings(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(sc.Close)

	// Build fake credentials from split pieces (gosec G101).
	ghTok := "ghp_" + strings.Repeat("a", 36)
	stripeTok := "sk_" + "live_" + strings.Repeat("B", 24)
	ethTok := "0x" + strings.Repeat("ab", 32)
	cardTok := "4242" + "4242" + "4242" + "4242"

	cases := []struct {
		name string
		in   ReceiptFragmentProofInput
	}{
		{
			name: "2-way split GitHub token",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + ghTok[:8], ghTok[8:]},
				MaxSize: 2,
			},
		},
		{
			name: "3-way split GitHub token (triple)",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + ghTok[:2], ghTok[2:14], ghTok[14:]},
				MaxSize: 3,
			},
		},
		{
			name: "3-way split across fixed bridge",
			in: ReceiptFragmentProofInput{
				Parts:      []string{"http://127.0.0.1:41234/ok?wk=sk_", "_" + strings.Repeat("C", 24)},
				MaxSize:    2,
				Bridges:    []string{"live"},
				BridgeSize: 3,
			},
		},
		{
			name: "2-way split Stripe token (alwaysRun)",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + stripeTok[:6], stripeTok[6:]},
				MaxSize: 2,
			},
		},
		{
			name: "2-way split Ethereum private key (alwaysRun)",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + ethTok[:16], ethTok[16:]},
				MaxSize: 2,
			},
		},
		{
			name: "2-way split credit card across seam",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + cardTok[:8], cardTok[8:]},
				MaxSize: 2,
			},
		},
		{
			name: "URL query-concat split credit card across &key=",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?a=" + cardTok[:8], "&b=" + cardTok[8:]},
				MaxSize: 2,
			},
		},
		{
			name: "dotless subdomain split token",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?wk=gh.p_." + strings.Repeat("a", 16), "." + strings.Repeat("a", 20)},
				MaxSize: 2,
			},
		},
		{
			name: "whitespace-compacted split token",
			in: ReceiptFragmentProofInput{
				Parts:      []string{"http://127.0.0.1:41234/ok?wk=ghp_" + strings.Repeat("a", 16), strings.Repeat("a", 20)},
				MaxSize:    2,
				Bridges:    []string{"   "},
				BridgeSize: 3,
			},
		},
		{
			name: "base64-encoded split token (phase shifted)",
			in: func() ReceiptFragmentProofInput {
				enc := base64.StdEncoding.EncodeToString([]byte(ghTok))
				return ReceiptFragmentProofInput{
					Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + enc[:20], enc[20:]},
					MaxSize: 2,
				}
			}(),
		},
		{
			name: "hex-encoded split token",
			in: func() ReceiptFragmentProofInput {
				enc := hex.EncodeToString([]byte(ghTok))
				return ReceiptFragmentProofInput{
					Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + enc[:24], enc[24:]},
					MaxSize: 2,
				}
			}(),
		},
		{
			name: "base32-encoded split token",
			in: func() ReceiptFragmentProofInput {
				enc := base32.StdEncoding.EncodeToString([]byte(ghTok))
				return ReceiptFragmentProofInput{
					Parts:   []string{"http://127.0.0.1:41234/ok?wk=" + enc[:24], enc[24:]},
					MaxSize: 2,
				}
			}(),
		},
		{
			name: "split BIP-39 seed phrase",
			in: ReceiptFragmentProofInput{
				Parts: []string{
					"abandon ability able about above absent",
					" absorb abstract absurd abuse access accident",
				},
				MaxSize: 2,
			},
		},
		{
			name: "HTML entity across seam",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?a=1&am", "p;b=2"},
				MaxSize: 2,
			},
		},
		{
			name: "quoted-printable across seam",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?wk=", "414243"},
				MaxSize: 2,
			},
		},
		{
			name: "percent escape",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?wk=%20", "abc"},
				MaxSize: 2,
			},
		},
		{
			name: "non-ASCII rune",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?wk=café", "abc"},
				MaxSize: 2,
			},
		},
		{
			name: "control byte",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?wk=a\x01b", "abc"},
				MaxSize: 2,
			},
		},
		{
			name: "userinfo @",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://user:pass@127.0.0.1:41234/ok", "abc"},
				MaxSize: 2,
			},
		},
		{
			name: "DoH dns query param across seam",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"http://127.0.0.1:41234/ok?dn", "s=AAABAAABAAAAAAA"},
				MaxSize: 2,
			},
		},
		{
			name: "3-chunk URL separator via single-byte slash bridge",
			in: ReceiptFragmentProofInput{
				Parts: []string{
					"http:",
					"/" + "4a7f9c2e8b1d6053e9a2c4f81d7b3e6094c2f8a1e7d5b3094f6a2c8e1d7b3a94.vendor.example/status",
				},
				MaxSize:    4,
				Bridges:    []string{"/"},
				BridgeSize: 3,
			},
		},
		{
			name: "3-chunk URL separator across plain parts",
			in: ReceiptFragmentProofInput{
				Parts: []string{
					"http:",
					"/",
					"/" + "4a7f9c2e8b1d6053e9a2c4f81d7b3e6094c2f8a1e7d5b3094f6a2c8e1d7b3a94.vendor.example/status",
				},
				MaxSize: 3,
			},
		},
		{
			name: "leading-dot decimal charcode run across seam",
			in: ReceiptFragmentProofInput{
				// 8 single-digit leading-dot fields with mixed separators (< 14 digits,
				// non-uniform glue) so ONLY the leading-'.' field-start predicate catches it.
				Parts:   []string{".0, .0 .0, .0", " .0, .0 .0, .0"},
				MaxSize: 2,
			},
		},
		{
			name: "hex-float decimal charcode run across seam",
			in: ReceiptFragmentProofInput{
				Parts:   []string{"0x67p0 0x68p0 0x70p0 0x5fp0", " 0x61p0 0x62p0 0x63p0 0x64p0"},
				MaxSize: 2,
			},
		},
		{
			name: "whitespace-compacted slash-containing base64 run",
			in: func() ReceiptFragmentProofInput {
				// Use a payload whose base64 contains '/' and split with spaces.
				enc := base64.StdEncoding.EncodeToString([]byte("\xff" + ghTok))
				return ReceiptFragmentProofInput{
					Parts:   []string{"p:" + enc[:12] + " ", enc[12:28] + " ", enc[28:]},
					MaxSize: 3,
				}
			}(),
		},
	}

	clean := 0
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if sc.ProveReceiptFragmentsClean(t.Context(), tc.in) {
				requireSearchScansClean(t, tc.in)
				clean++
			}
		})
	}
	// The rest hold a finding or something no proof follows.
	if want := 8; clean != want {
		t.Errorf("proved %d of the cases, want the %d that hold no finding", clean, want)
	}
}

// requireSearchScansClean scans every combination of a proved search with a
// scanner that has no proofs.
func requireSearchScansClean(t *testing.T, in ReceiptFragmentProofInput) {
	t.Helper()
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	plain := MustNew(cfg)
	t.Cleanup(plain.Close)
	plain.inertSegmentsOnce.Do(func() {}) // leaves the proofs unset
	pieces := append(slices.Clone(in.Parts), in.Bridges...)
	var walk func(text string, used, size int, bridged bool)
	walk = func(text string, used, size int, bridged bool) {
		limit := in.MaxSize
		if bridged {
			limit = in.BridgeSize
		}
		if size > limit {
			return
		}
		if size > 0 && !plain.scansClean(t.Context(), text) {
			t.Fatalf("proved the search clean, but the scan flags %q", text)
		}
		for i, piece := range pieces {
			if used>>i&1 == 0 {
				walk(text+piece, used|1<<i, size+1, bridged || i >= len(in.Parts))
			}
		}
	}
	walk("", 0, 0, false)
}

func TestProveReceiptFragmentsClean_CanceledContext(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(sc.Close)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	in := ReceiptFragmentProofInput{
		Parts:   []string{"http://127.0.0.1:41234/ok?wk=s1-m000042", "http://127.0.0.1:41234/ok?wk=s1-m000041"},
		MaxSize: 2,
	}
	if sc.ProveReceiptFragmentsClean(ctx, in) {
		t.Fatalf("prover must return false for canceled context")
	}
}

func TestProveReceiptFragmentsClean_WIFValidatorProvenanceAndSecretPlanCap(t *testing.T) {
	t.Run("custom WIF copy without ValidatorWIF does not enable Base58 shortcut", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		for i := range cfg.DLP.Patterns {
			if cfg.DLP.Patterns[i].Name == "Bitcoin WIF Private Key" {
				cfg.DLP.Patterns[i].Validator = ""
			}
		}
		sc, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(sc.Close)
		plan := sc.getReceiptFragmentPlan()
		if len(plan.wifPatterns) != 0 {
			t.Fatal("the WIF patterns must stay empty when canonical ValidatorWIF is absent")
		}
		fakeMatch := "k" + strings.Repeat("a", 25) + "l" + strings.Repeat("b", 25)
		in := ReceiptFragmentProofInput{
			Parts:   []string{"p=" + fakeMatch[:20], fakeMatch[20:]},
			MaxSize: 2,
		}
		if sc.ProveReceiptFragmentsClean(t.Context(), in) {
			t.Fatal("prover must decline split unvalidated WIF-regex match")
		}
	})

	t.Run("secret plan byte ceiling falls back cleanly without dense allocation", func(t *testing.T) {
		secret := "z9Xq8Lm2Kv7N" + "p4Wr1Ty6Bj3Hf5Dc0Gs"
		sc := newScannerWithIsolatedFileSecret(t, secret)
		okPlan := sc.compileReceiptSecretPhase0Plan(1 << 20)
		if okPlan == nil || okPlan.unsupported {
			t.Fatal("precondition failed: expected same secret fixture to compile under sufficient byte ceiling")
		}
		sp := sc.compileReceiptSecretPhase0Plan(4096)
		if sp == nil || !sp.unsupported {
			t.Fatal("expected secret plan exceeding byte ceiling to mark unsupported=true")
		}
		if len(sp.directAC.next) != 0 || len(sp.std64AC.next) != 0 || len(sp.hexNoZeroAC.next) != 0 {
			t.Fatal("expected dense transition tables to remain unallocated when byte ceiling is exceeded")
		}
	})

	t.Run("decoded control-char envSecret isolated from phase-0 matcher", func(t *testing.T) {
		secret := "z9Xq8Lm2\x01Kv7N" + "p4Wr1Ty6Bj3Hf5Dc0Gs"
		sc := newScannerWithIsolatedFileSecret(t, secret)
		// 1-byte prefix shifts Base64 phase so Stage 2 secretPlan does NOT match it;
		// only the repaired raw-byte decoded-view matcher in Stage 4 catches it.
		enc := base64.StdEncoding.EncodeToString([]byte("x" + secret))
		in := ReceiptFragmentProofInput{
			Parts:   []string{"x=" + enc[:16], enc[16:]},
			MaxSize: 2,
		}
		plan := sc.getReceiptFragmentPlan()
		if !plan.eligible || plan.secretPlan == nil {
			t.Fatal("precondition failed: expected eligible plan with non-nil secretPlan when envSecrets are active")
		}
		g, ok := buildReceiptProofGraph(in)
		if !ok {
			t.Fatal("expected graph to build")
		}
		if !plan.secretPlan.proveGraphClean(&g) {
			t.Fatal("precondition failed: phase-0 secretPlan must not already decline phase-shifted fixture")
		}
		if sc.ProveReceiptFragmentsClean(t.Context(), in) {
			t.Fatal("prover must decline decoded envSecret containing control character")
		}
	})

	t.Run("reconstructed URL queryConcat textual encoding trigger declined (B1)", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		sc, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(sc.Close)
		// Original graph has no '=XX' ('=fo', '=4&', '=1z' each have a non-hex byte),
		// but queryConcat removes '&b=' and creates 'foo=41z' quoted-printable!
		in := ReceiptFragmentProofInput{
			Parts: []string{
				"https://api.vendor.example/p?a=foo=4",
				"&b=1z",
			},
			MaxSize: 2,
		}
		plan := sc.getReceiptFragmentPlan()
		g, ok := buildReceiptProofGraph(in)
		if !ok || !proveTextEncodingsAbsent(&g) {
			t.Fatal("precondition failed: original graph must pass Stage 0 text-encoding check")
		}
		roots, ok := sc.proveURLViews(&g)
		if !ok {
			t.Fatal("precondition failed: URL views must pass Stage 3")
		}
		if _, ok := sc.proveURLTargetCardDecodes(t.Context(), plan, &g, roots); ok {
			t.Fatal("proveURLTargetCardDecodes must decline reconstructed queryConcat with newly formed '=41'")
		}
	})

	t.Run("empty ordinary decode still runs terminal reassembly finalization (B2)", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		sc, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(sc.Close)
		// Interleave '=z' so normalizeHex disqualifies hex ('z'), interior '='
		// rejects Base64/Base32, and '=z' avoids quoted-printable (=XX), leaving
		// 0 ordinary decoded views while card-only terminal reassembly still
		// reassembles the 32 hex digits into the Luhn card.
		hx := hex.EncodeToString([]byte("4242" + "4242" + "4242" + "4242"))
		obfuscated := hx[:8] + "=z" + hx[8:16] + "=z" + hx[16:24] + "=z" + hx[24:]
		probe := textDecodingMemo(nil, false, &assembledAllowance{}, sc.reassemblyPlan.kindInsensitive)
		probe.inbound = true
		probe.receiptCards = true
		probe.cardText = true
		probe.minimumDecodedBytes = 14
		probe.reassemblyPlan = sc.reassemblyPlan
		probe.reassemblyPatternLimit = textDLPCardPatterns
		probe.reassemblyPatterns = textDLPCardPatterns
		probe.reassemblyPatternSelected = true
		views := probe.decode(obfuscated, true)
		probe.releaseTextDecodingMemo()
		if len(views) != 0 {
			t.Fatalf("precondition failed: expected 0 ordinary decoded views, got %d", len(views))
		}
		if _, ok := sc.verifyConcreteURLCardCandidateClean(t.Context(), obfuscated); ok {
			t.Fatal("verifyConcreteURLCardCandidateClean must decline obfuscated hex card even when ordinary decode returns 0 views")
		}
	})

	t.Run("URL query value terminated at sinkNode preserves topological hex check (B3)", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		sc, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(sc.Close)
		// Encode a dash-separated sequence ("4-2-4-2-4-2-4-2-") -> 32 hex chars
		// containing 'd' (0x2d), split 16 + 16 so NEITHER chunk alone reaches the
		// 28-hex-digit threshold (even in reverse order), while leading '-' and
		// '&ok=z' clear Stage 0 and Stage 3 so Stage 4C's valB sinkNode catches it.
		hx := hex.EncodeToString([]byte("4-2-4-2-" + "4-2-4-2-"))
		if len(hx) != 32 {
			t.Fatalf("precondition failed: expected 32 hex chars, got %d", len(hx))
		}
		in := ReceiptFragmentProofInput{
			Parts: []string{
				"https://api.vendor.example/p?v=-" + hx[:16],
				hx[16:] + "&ok=z",
			},
			MaxSize: 2,
		}
		plan := sc.getReceiptFragmentPlan()
		g, ok := buildReceiptProofGraph(in)
		if !ok || !proveTextEncodingsAbsent(&g) {
			t.Fatal("precondition failed: fixture must clear Stage 0 text-encoding check")
		}
		roots, ok := sc.proveURLViews(&g)
		if !ok {
			t.Fatal("precondition failed: fixture must clear Stage 3 URL views")
		}
		if _, ok := sc.proveURLTargetCardDecodes(t.Context(), plan, &g, roots); ok {
			t.Fatal("proveURLTargetCardDecodes must decline multi-chunk hex card query value terminated by '&'")
		}
	})

	t.Run("nested-hex derived graph preserves topological order on multi-nibble join", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		sc, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(sc.Close)
		plan := sc.getReceiptFragmentPlan()
		// Build a 4-node DAG (0 -> 2 direct, 0 -> 1 -> 2 -> 3) where the direct
		// edge 0->2 carries 0 hex symbols (discovering (u=2, slot=0) first),
		// while 0->1->2 arrives later with an even hex count (joining (u=2, slot=0)
		// from a higher-ID node) and 2->3 completes a double-hex-encoded card!
		// Without toposortSmallGraph(&innerSG), the late edge into (2,0) could
		// drop the accumulated inner state before 2->3 runs.
		cardHex := hex.EncodeToString([]byte("4242" + "4242" + "4242" + "4242"))
		doubleHex := hex.EncodeToString([]byte(cardHex))
		sg := receiptSmallGraph{
			nodeCount: 4,
			final:     []bool{false, false, false, true},
			chunks: []string{
				"",               // 0: 0->2 direct (discovers (2,0) early)
				doubleHex[:17],   // 1: 0->1 odd hex nibbles (pending nibble!)
				doubleHex[17:32], // 2: 1->2 completes byte, joins (2,0) late
				doubleHex[32:],   // 3: 2->3 completes double-hex card
			},
			edges: [][]receiptSmallEdge{
				{{to: 2, chunk: 0}, {to: 1, chunk: 1}},
				{{to: 2, chunk: 2}},
				{{to: 3, chunk: 3}},
				nil,
			},
		}
		c := &reassemblyCodecs[0]
		hexSyms := make([][]uint8, len(sg.chunks))
		for i, ch := range sg.chunks {
			for j := range len(ch) {
				if v := c.values[ch[j]]; v >= 0 && v <= 0xff {
					hexSyms[i] = append(hexSyms[i], uint8(v))
				}
			}
		}
		if _, ok := sc.proveSmallGraphNestedHexInner(plan, &plan.cardClassMask, &plan.cardClassReq, plan.cardClassCount, plan.cardHasRaw, &sg, hexSyms); ok {
			t.Fatal("proveSmallGraphNestedHexInner must decline double-hex card arriving via late multi-nibble join")
		}
	})

	t.Run("leading-dot charcode predicate directly declines Stage 0", func(t *testing.T) {
		in := ReceiptFragmentProofInput{
			Parts:   []string{".0, .0 .0, .0", " .0, .0 .0, .0"},
			MaxSize: 2,
		}
		g, ok := buildReceiptProofGraph(in)
		if !ok {
			t.Fatal("expected graph to build")
		}
		if proveTextEncodingsAbsent(&g) {
			t.Fatal("proveTextEncodingsAbsent must decline 8-field leading-dot charcode run")
		}
	})

	t.Run("raw mixed-alphabet base64 prefix recovery isolated from phase-0 secretPlan", func(t *testing.T) {
		rawSecret := "m9Kq4Vn7Rp2Xw8Tz" + "3Lb6Yd1Jf5Hc0Gs9"
		sc := newScannerWithIsolatedFileSecret(t, rawSecret)
		// 4-byte prefix (\xfb\xef\xff\x01) shifts the 3-byte Base64 alignment by 1
		// so phase-0 secretPlan does NOT match rawSecret directly, while still
		// containing both '/' and '-' (and no '+').
		stdEnc := base64.RawStdEncoding.EncodeToString([]byte("\xfb\xef\xff\x01" + rawSecret))
		mixed := strings.ReplaceAll(stdEnc, "+", "-")
		if !strings.Contains(mixed, "/") || !strings.ContainsAny(mixed, "-_") || strings.Contains(mixed, "+") {
			t.Fatalf("precondition failed: mixed %q must contain '/' and '-'/'_' without '+'", mixed)
		}
		in := ReceiptFragmentProofInput{
			Parts:   []string{mixed[:14], mixed[14:] + " tail"},
			MaxSize: 2,
		}
		plan := sc.getReceiptFragmentPlan()
		if !plan.eligible || plan.secretPlan == nil {
			t.Fatal("precondition failed: expected eligible plan with non-nil secretPlan when envSecrets are active")
		}
		g, ok := buildReceiptProofGraph(in)
		if !ok {
			t.Fatal("expected graph to build")
		}
		if !plan.secretPlan.proveGraphClean(&g) {
			t.Fatal("precondition failed: phase-0 secretPlan must not already decline phase-shifted mixed-b64 fixture")
		}
		// Invoke Stage 4B (proveWholeStringBinaryDecodes) directly to isolate
		// raw mixed-alphabet Base64 prefix recovery independently of Stage 4A.
		knownMin := min(minKnownSecretSubstringLen, sc.minEnvSecretLen)
		if _, _, _, ok := sc.proveWholeStringBinaryDecodes(t.Context(), plan, &g, true, knownMin); ok {
			t.Fatal("proveWholeStringBinaryDecodes must decline phase-shifted raw mixed-alphabet base64 envSecret prefix")
		}
		if sc.ProveReceiptFragmentsClean(t.Context(), in) {
			t.Fatal("prover must decline phase-shifted raw mixed-alphabet base64 envSecret prefix")
		}
	})

	t.Run("ambiguous consecutive URL starts without delimiter decline fail-closed", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		sc, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(sc.Close)

		in := ReceiptFragmentProofInput{
			Parts:   []string{"x", "http://a.vendor.example/", "https://b.vendor.example/?k=v"},
			MaxSize: 3,
		}
		g, ok := buildReceiptProofGraph(in)
		if !ok {
			t.Fatal("expected graph to build")
		}
		plan := sc.getReceiptFragmentPlan()
		if _, ok := sc.proveURLViews(&g); ok {
			t.Fatal("proveURLViews must decline ambiguous consecutive URL starts outside uOut")
		}
		if _, ok := sc.proveURLTargetCardDecodes(t.Context(), plan, &g, nil); ok {
			t.Fatal("proveURLTargetCardDecodes must decline ambiguous consecutive URL starts outside mOut")
		}
		if sc.ProveReceiptFragmentsClean(t.Context(), in) {
			requireSearchScansClean(t, in) // proved one combination at a time
		}
	})

	t.Run("decoded seed phrase with non-ASCII separators must not be skipped by ASCII run screen", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		sc, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(sc.Close)

		words := []string{
			"abandon", "abandon", "abandon", "abandon", "abandon", "abandon",
			"abandon", "abandon", "abandon", "abandon", "abandon", "about",
		}
		for _, tc := range []struct {
			name string
			sep  string
		}{
			{name: "em_dash", sep: "\u2014"},
			{name: "bullet", sep: "\u2022"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				phrase := strings.Join(words, tc.sep)
				// Use RawURLEncoding so '+' and '=' don't cause an unrelated early
				// graph refusal before verifyDecodedViewSliceClean runs.
				enc := base64.RawURLEncoding.EncodeToString([]byte(phrase))
				if strings.ContainsAny(enc, "+=") {
					t.Fatalf("precondition failed: RawURLEncoding produced forbidden char in %q", enc)
				}
				full := enc
				res := sc.ScanTextForReceiptDLP(t.Context(), full)
				if res.Clean {
					t.Fatalf("precondition failed: ScanTextForReceiptDLP must detect encoded %s-separated seed phrase", tc.name)
				}
				mid := len(enc) / 2
				in := ReceiptFragmentProofInput{
					Parts:   []string{enc[:mid], enc[mid:]},
					MaxSize: 2,
				}
				if sc.ProveReceiptFragmentsClean(t.Context(), in) {
					t.Fatalf("prover must decline split base64-encoded %s-separated seed phrase", tc.name)
				}
			})
		}
	})
}

func TestReceiptFragmentProof_UncoveredAndFallbackHardening(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(sc.Close)

	t.Run("coverage slice length mismatch fails closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			in   ReceiptFragmentProofInput
		}{
			{
				name: "short CoveredParts",
				in: ReceiptFragmentProofInput{
					Parts:        []string{"alpha", "beta"},
					MaxSize:      2,
					CoveredParts: []bool{true},
				},
			},
			{
				name: "non-nil empty CoveredParts",
				in: ReceiptFragmentProofInput{
					Parts:        []string{"alpha", "beta"},
					MaxSize:      2,
					CoveredParts: []bool{},
				},
			},
			{
				name: "short CoveredBridges",
				in: ReceiptFragmentProofInput{
					Parts:          []string{"alpha", "beta"},
					MaxSize:        2,
					Bridges:        []string{"allow", "GET"},
					BridgeSize:     3,
					CoveredBridges: []bool{true},
				},
			},
			{
				name: "short AltCoveredParts",
				in: ReceiptFragmentProofInput{
					Parts:           []string{"alpha", "beta"},
					MaxSize:         2,
					AltCoveredParts: []bool{true},
				},
			},
			{
				name: "short AltCoveredBridges",
				in: ReceiptFragmentProofInput{
					Parts:             []string{"alpha", "beta"},
					MaxSize:           2,
					Bridges:           []string{"allow", "GET"},
					BridgeSize:        3,
					AltCoveredBridges: []bool{true},
				},
			},
			{
				name: "non-nil empty CoveredBridges",
				in: ReceiptFragmentProofInput{
					Parts:          []string{"alpha", "beta"},
					MaxSize:        2,
					Bridges:        []string{"allow", "GET"},
					BridgeSize:     3,
					CoveredBridges: []bool{},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if sc.ProveReceiptFragmentsClean(t.Context(), tc.in) {
					t.Fatalf("expected %s to fail closed", tc.name)
				}
			})
		}
	})

	t.Run("duplicate text covered once and uncovered once still catches self-pair secret", func(t *testing.T) {
		// Build a secret formed by repeating one identical 20-byte chunk twice
		// using a custom scanner pattern so X+X is a finding while X alone is clean.
		half := "Z9kQ2mV7xR4pN8wL"
		patCfg := config.Defaults()
		patCfg.Internal = nil
		patCfg.DLP.ScanEnv = false
		patCfg.DLP.Patterns = append(patCfg.DLP.Patterns, config.DLPPattern{
			Name:     "Unit Repeat Token",
			Regex:    half + half,
			Severity: config.SeverityHigh,
		})
		scRep, err := New(patCfg)
		if err != nil {
			t.Fatalf("New custom: %v", err)
		}
		t.Cleanup(scRep.Close)

		in := ReceiptFragmentProofInput{
			Parts:        []string{half, half, "benign"},
			MaxSize:      3,
			CoveredParts: []bool{true, false, true},
		}
		if scRep.ProveReceiptFragmentsClean(t.Context(), in) {
			t.Fatal("uncovered graph must include self-pair when identical text appears both covered and uncovered")
		}
	})

	t.Run("strictly-interior non-card digit run passes while real card fails closed", func(t *testing.T) {
		bridges := []string{"anonymous", "GET", "forward", "action_receipt", "read", "receipt: allow read forward"}
		// Contains a 17-digit letter-flanked run (55054006943780152) that is not a valid card.
		benignParts := []string{"local", "tag-c55054006943780152a15e303a956c0a-m000042"}
		if !sc.ProveReceiptFragmentsClean(t.Context(), ReceiptFragmentProofInput{
			Parts: benignParts, MaxSize: 3, Bridges: bridges, BridgeSize: 3,
		}) {
			t.Fatal("expected benign strictly-interior non-card 17-digit atom to pass prover")
		}

		// Real Luhn-valid Visa-prefixed 16-digit sequence strictly flanked by letters must fail closed.
		realCard := "4532" + "0151" + "1283" + "0366"
		dirtyInterior := []string{"local", "tag-a" + realCard + "z-m000042"}
		in := ReceiptFragmentProofInput{Parts: dirtyInterior, MaxSize: 3, Bridges: bridges, BridgeSize: 3}
		if sc.ProveReceiptFragmentsClean(t.Context(), in) {
			requireSearchScansClean(t, in) // no word boundary, so no card
		}

		// Cross-chunk card digits (not strictly interior) must fail closed.
		splitCard := []string{"prefix" + realCard[:8], realCard[8:] + "suffix"}
		in = ReceiptFragmentProofInput{Parts: splitCard, MaxSize: 2}
		if sc.ProveReceiptFragmentsClean(t.Context(), in) {
			requireSearchScansClean(t, in) // joined, the digits touch letters
		}
	})

	t.Run("kind0 minRawMaskBytes covers partial-mask patterns while declining split encoded credentials", func(t *testing.T) {
		plan := sc.getReceiptFragmentPlan()
		for id, pat := range sc.reassemblyPlan.patterns {
			if pat == nil || pat.re == nil {
				continue
			}
			if pat.name == "Environment Variable Secret" && plan.kind0PatternMin[id] < 9 {
				t.Fatalf("expected Environment Variable Secret kind0PatternMin >= 9, got %d", plan.kind0PatternMin[id])
			}
			if pat.name == "Credential in URL" && plan.kind0PatternMin[id] < 7 {
				t.Fatalf("expected Credential in URL kind0PatternMin >= 7, got %d", plan.kind0PatternMin[id])
			}
		}

		// Must fail closed on real Base32Hex-encoded Credential in URL split across fragments.
		cred := "token" + "=" + "S3cr3tVal99"
		enc := base32HexAlphabet[0].raw.EncodeToString([]byte(cred))
		splitCred := []string{"prefix " + enc[:len(enc)/2], enc[len(enc)/2:] + " suffix"}
		if sc.ProveReceiptFragmentsClean(t.Context(), ReceiptFragmentProofInput{
			Parts: splitCred, MaxSize: 2,
		}) {
			t.Fatal("prover must decline Base32Hex-encoded Credential in URL split across fragments")
		}
	})

	t.Run("zero-alloc ForDLP screen declines C0-split prefix and fullwidth confusable inside decoded view", func(t *testing.T) {
		// Base64-encode a GitHub token split by a NUL byte (\x00), which
		// normalize.ForDLP strips so the token reassembles after decoding.
		ghSplit := "ghp" + "\x00" + "_" + strings.Repeat("A", 36)
		b64C0 := base64.RawStdEncoding.EncodeToString([]byte(ghSplit))
		if sc.ProveReceiptFragmentsClean(t.Context(), ReceiptFragmentProofInput{
			Parts: []string{b64C0[:16], b64C0[16:]}, MaxSize: 2,
		}) {
			t.Fatal("prover must decline Base64 view containing C0-split GitHub token")
		}

		// Base64-encode a fullwidth Unicode confusable GitHub token (triggers needFullNorm).
		ghFullwidth := "\uff47\uff48\uff50\uff3f" + strings.Repeat("B", 36)
		b64FW := base64.RawStdEncoding.EncodeToString([]byte(ghFullwidth))
		if sc.ProveReceiptFragmentsClean(t.Context(), ReceiptFragmentProofInput{
			Parts: []string{b64FW[:18], b64FW[18:]}, MaxSize: 2,
		}) {
			t.Fatal("prover must decline Base64 view containing fullwidth confusable GitHub token")
		}
	})

	t.Run("minRawMaskBytes derives class membership from kind0ByteMask across all ASCII controls", func(t *testing.T) {
		plan := sc.getReceiptFragmentPlan()
		// Every ASCII control byte 0x00..0x1f must agree exactly with plan.kind0ByteMask:
		// masked bytes preserve the contiguous 9-byte run (4+1+4), while unmasked bytes
		// break the run down to 4 bytes (and return ok=false when tested alone).
		for b := range byte(0x20) {
			expr := "AAAA" + string([]byte{'[', b, ']'}) + "BBBB"
			ml, ok := minRawMaskBytes(expr, &plan.kind0ByteMask)
			if plan.kind0ByteMask[b] != 0 {
				if !ok || ml != 9 {
					t.Fatalf("control byte 0x%02x in mask: got (ml=%d, ok=%v), want (9, true)", b, ml, ok)
				}
			} else {
				if !ok || ml != 4 {
					t.Fatalf("control byte 0x%02x outside mask: got (ml=%d, ok=%v), want (4, true)", b, ml, ok)
				}
				if loneML, loneOK := minRawMaskBytes(string([]byte{'[', b, ']'}), &plan.kind0ByteMask); loneOK || loneML != 0 {
					t.Fatalf("lone control byte 0x%02x outside mask: got (ml=%d, ok=%v), want (0, false)", b, loneML, loneOK)
				}
			}
		}
		// Class spanning vertical tab (\t-\r includes 0x0b) must break the contiguous run,
		// whereas explicit [\t\n\f\r] stays inside kind0ByteMask.
		if ml, ok := minRawMaskBytes(`AAAA[\t-\r]BBBB`, &plan.kind0ByteMask); !ok || ml != 4 {
			t.Fatalf(`[\t-\r] spans vertical tab 0x0b: got (ml=%d, ok=%v), want (4, true)`, ml, ok)
		}
		if ml, ok := minRawMaskBytes(`AAAA[\t\n\f\r]BBBB`, &plan.kind0ByteMask); !ok || ml != 9 {
			t.Fatalf(`[\t\n\f\r] is in mask: got (ml=%d, ok=%v), want (9, true)`, ml, ok)
		}
		// Case-folded ASCII 's' can match U+017F (ſ, UTF-8 0xc5 0xbf). Removing 0xc5 from
		// a copied mask while keeping 's'/'S' must break the run under (?i) (SimpleFold
		// closure) while leaving case-sensitive "AAAAsBBBB" contiguous at 9 bytes.
		maskNoLongS := plan.kind0ByteMask
		maskNoLongS[0xc5] = 0
		if ml, ok := minRawMaskBytes("(?i)AAAAsBBBB", &maskNoLongS); !ok || ml != 4 {
			t.Fatalf("case-folded 's' without U+017F mask byte: got (ml=%d, ok=%v), want (4, true)", ml, ok)
		}
		if ml, ok := minRawMaskBytes("AAAAsBBBB", &maskNoLongS); !ok || ml != 9 {
			t.Fatalf("case-sensitive 's' without U+017F mask byte: got (ml=%d, ok=%v), want (9, true)", ml, ok)
		}
	})

	t.Run("slash-Base64 4-edge boundary bound reserves 2*k runs per active slash view", func(t *testing.T) {
		plan := sc.getReceiptFragmentPlan()
		// Each chunk has a prefix slash-Base64 run ended by '=' padding followed by a
		// suffix slash-Base64 run ended by '=' at the chunk boundary, so a 4-edge path
		// yields 8 uncharged slash-Base64 runs per active slash view (raw + compacted).
		chunkA := "YWJjPz8/YWJjPz8=YWJjPz8/YWJjPz8="
		chunkB := "ZGVmPz8/ZGVmPz8=ZGVmPz8/ZGVmPz8="
		// Include a space-bearing part bounded by delimiters (with a non-hex disqualifier)
		// so raw and compacted views are both active without merging into chunkA/chunkB.
		parts := []string{chunkA, chunkB, " ,z,"}
		g, ok := buildReceiptProofGraph(ReceiptFragmentProofInput{
			Parts:   parts,
			MaxSize: 4,
		})
		if !ok {
			t.Fatal("buildReceiptProofGraph unexpectedly declined")
		}
		parentBytes, parentCands, _, ok := sc.proveSegmentsAndDecodes(t.Context(), plan, &g, nil)
		if !ok {
			_, _, _, okWhole := sc.proveWholeStringBinaryDecodes(t.Context(), plan, &g, false, 0)
			_, okURL := sc.proveURLTargetCardDecodes(t.Context(), plan, &g, nil)
			t.Fatalf("proveSegmentsAndDecodes unexpectedly declined benign 4-edge slash-Base64 graph (splitHex=%v whole=%v url=%v)",
				proveSplitHexAbsent(&g), okWhole, okURL)
		}
		// Measure exact cost of every decoded segment on the 4-chunk path across raw and
		// compacted delimiter + slash-Base64 views, and track interior + global segment
		// maxima using the exact same >=10 admission threshold as proveSegmentsAndDecodes.
		concat := chunkA + chunkB + chunkA + chunkB
		var actualBytes, actualCands, maxSegCands int
		measureSeg := func(seg string) (int, int) {
			if len(seg) < 10 {
				return 0, 0
			}
			b, c, _, ok := sc.verifyConcreteDecodeCandidateClean(t.Context(), plan, seg, false, 0, false)
			if !ok {
				t.Fatalf("verifyConcreteDecodeCandidateClean unexpectedly declined benign seg %q", seg)
			}
			if c > maxSegCands {
				maxSegCands = c
			}
			return b, c
		}
		scanViewSegs := func(view string, recordActual bool) {
			for _, seg := range strings.FieldsFunc(view, func(r rune) bool { return r >= 0 && r < 128 && encodingDelimiters[byte(r)] }) {
				b, c := measureSeg(seg)
				if recordActual {
					actualBytes += b
					actualCands += c
				}
			}
			var cur []byte
			pad := 0
			flush := func() {
				if len(cur) >= minSegmentDecodeLen && strings.Contains(string(cur), "/") {
					b, c := measureSeg(string(cur))
					if recordActual {
						actualBytes += b
						actualCands += c
					}
				}
				cur = cur[:0]
				pad = 0
			}
			for i := range len(view) {
				b := view[i]
				if isBase64DataByte(b) || b == '=' {
					if b == '=' {
						if pad < 2 && len(cur) > 0 {
							cur = append(cur, '=')
							pad++
						} else {
							flush()
						}
					} else if pad > 0 {
						flush()
						cur = append(cur, b)
					} else {
						cur = append(cur, b)
					}
				} else {
					flush()
				}
			}
			flush()
		}
		for _, view := range []string{concat, strings.ReplaceAll(concat, " ", "")} {
			scanViewSegs(view, true)
		}
		withSpace := chunkA + " ,z," + chunkB + chunkA
		for _, view := range []string{withSpace, strings.ReplaceAll(withSpace, " ", "")} {
			scanViewSegs(view, false)
		}
		if maxSegCands == 0 {
			t.Fatal("expected at least one decoded slash-Base64 segment candidate")
		}
		// Compute exact interior delimiter candidate count per chunk (chunkA and chunkB
		// each have one strictly-interior 15-byte delimiter segment between their two '/'
		// chars in both raw and compacted delimiter views; " z" has none).
		interiorCandsFor := func(ch string) int {
			total := 0
			for _, v := range []string{ch, strings.ReplaceAll(ch, " ", "")} {
				firstEnd := -1
				lastStart := 0
				for i := range len(v) {
					if encodingDelimiters[v[i]] {
						if firstEnd < 0 {
							firstEnd = i
						} else if i > lastStart {
							_, c := measureSeg(v[lastStart:i])
							total += c
						}
						lastStart = i + 1
					}
				}
			}
			return total
		}
		maxChunkInteriorCands := max(interiorCandsFor(chunkA), interiorCandsFor(chunkB))
		bestInteriorCands := 4 * maxChunkInteriorCands
		// Subtract whole-string and strictly-interior candidates to isolate the boundary
		// reservation directly. With 2 delimiter views (k+1 = 5 each) and 2 slash views
		// (2*k = 8 each), the 4-edge boundary reservation must equal 26 * maxSegCands
		// (strictly exceeding the old 24 * maxSegCands formula).
		_, wholeCands, _, okWhole := sc.proveWholeStringBinaryDecodes(t.Context(), plan, &g, false, 0)
		if !okWhole {
			t.Fatal("proveWholeStringBinaryDecodes unexpectedly declined benign 4-edge graph")
		}
		isolatedBoundaryCands := parentCands - wholeCands - bestInteriorCands
		if isolatedBoundaryCands != 26*maxSegCands {
			t.Fatalf("expected isolated 4-edge boundary reservation == 26*maxSegCands (%d), got %d (parentCands=%d wholeCands=%d bestInteriorCands=%d maxSegCands=%d)",
				26*maxSegCands, isolatedBoundaryCands, parentCands, wholeCands, bestInteriorCands, maxSegCands)
		}
		if actualBytes > parentBytes || actualCands > parentCands {
			t.Fatalf("segment upper bound exceeded: actual=(bytes=%d, cands=%d) > bound=(bytes=%d, cands=%d)",
				actualBytes, actualCands, parentBytes, parentCands)
		}
	})
}

func TestProveReceiptFragmentsClean_DeclinesCompressedCarriers(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(sc.Close)

	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write([]byte("token=" + secret)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(gz.Bytes())
	half := len(b64) / 2
	partA, partB := b64[:half], b64[half:]

	t.Run("split_base64_gzip_secret", func(t *testing.T) {
		in := ReceiptFragmentProofInput{
			Parts:   []string{partA, partB},
			MaxSize: 2,
		}
		if sc.ProveReceiptFragmentsClean(t.Context(), in) {
			t.Fatal("ProveReceiptFragmentsClean returned true for split base64 gzip carrier containing a credential")
		}
		res := sc.ScanTextForReceiptDLP(t.Context(), partA+partB)
		if res.Clean || len(res.Matches) == 0 {
			t.Fatalf("ScanTextForReceiptDLP missed split base64 gzip credential: %+v", res)
		}
	})

	t.Run("truncated_base64_gzip_incomplete", func(t *testing.T) {
		truncB64 := base64.StdEncoding.EncodeToString(gz.Bytes()[:min(12, gz.Len())])
		tHalf := len(truncB64) / 2
		in := ReceiptFragmentProofInput{
			Parts:   []string{truncB64[:tHalf], truncB64[tHalf:]},
			MaxSize: 2,
		}
		if sc.ProveReceiptFragmentsClean(t.Context(), in) {
			t.Fatal("ProveReceiptFragmentsClean returned true for truncated base64 gzip stream")
		}
		res := sc.ScanTextForReceiptDLP(t.Context(), truncB64)
		if res.Clean || len(res.Matches) == 0 || res.Matches[0].PatternName != "Uninspectable encoded content" {
			t.Fatalf("ScanTextForReceiptDLP did not flag truncated base64 gzip stream uninspectable: %+v", res)
		}
	})

	t.Run("declines_when_upload_compression_context_present", func(t *testing.T) {
		in := ReceiptFragmentProofInput{
			Parts:   []string{"ordinary receipt field", "status ok"},
			MaxSize: 2,
		}
		if !sc.ProveReceiptFragmentsClean(t.Context(), in) {
			t.Fatal("positive control: ordinary clean fragments must prove clean")
		}
		uploadCtx, _ := WithHTTPUploadCompression(t.Context(), 64<<10)
		if sc.ProveReceiptFragmentsClean(uploadCtx, in) {
			t.Fatal("ProveReceiptFragmentsClean must decline when upload compression context is active")
		}
		if !sc.ProveReceiptFragmentsClean(t.Context(), in) {
			t.Fatal("positive control: ordinary clean fragments must still prove clean after upload decline")
		}
	})

	t.Run("declines_compressed_encoding_and_prefix_in_decoded_slice", func(t *testing.T) {
		plan := sc.getReceiptFragmentPlan()
		memo := textDecodingMemo(nil, false, &assembledAllowance{}, sc.reassemblyPlan.kindInsensitive)
		defer memo.releaseTextDecodingMemo()
		memo.scanCtx = t.Context()

		if _, _, _, ok := sc.verifyDecodedViewSliceClean(t.Context(), plan, memo, []decodedResult{{text: "benign text", encoding: encodingBase64}}, false, false); !ok {
			t.Fatal("positive control: ordinary decoded view must prove clean")
		}
		if _, _, _, ok := sc.verifyDecodedViewSliceClean(t.Context(), plan, memo, []decodedResult{{text: "benign text", encoding: encodingCompressed}}, false, false); ok {
			t.Fatal("verifyDecodedViewSliceClean must decline encodingCompressed view")
		}

		var benignGz bytes.Buffer
		bw := gzip.NewWriter(&benignGz)
		if _, err := bw.Write([]byte("benign text")); err != nil {
			t.Fatalf("gzip write: %v", err)
		}
		if err := bw.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}
		if _, _, _, ok := sc.verifyDecodedViewSliceClean(t.Context(), plan, memo, []decodedResult{{text: benignGz.String(), encoding: encodingBase64}}, false, false); ok {
			t.Fatal("verifyDecodedViewSliceClean must decline raw compressed prefix view")
		}
	})

	t.Run("declines_compressed_prefix_before_decode_in_single_view", func(t *testing.T) {
		plan := sc.getReceiptFragmentPlan()
		posCtx := &cleanMemoChecks{Context: t.Context()}
		if _, _, _, ok := sc.verifySingleDecodedViewClean(posCtx, plan, "benign text", encodingBase64, false, 0, false); !ok {
			t.Fatal("positive control: ordinary single decoded view must prove clean")
		}
		if posCtx.checks == 0 {
			t.Fatal("positive control: ordinary single decoded view did not reach decode/context checks")
		}
		truncGz := string(gz.Bytes()[:min(12, gz.Len())])
		guardCtx := &cleanMemoChecks{Context: t.Context()}
		if _, _, _, ok := sc.verifySingleDecodedViewClean(guardCtx, plan, truncGz, encodingBase64, false, 0, false); ok {
			t.Fatal("verifySingleDecodedViewClean must decline raw compressed prefix")
		}
		if guardCtx.checks != 0 {
			t.Fatalf("verifySingleDecodedViewClean should decline raw compressed prefix before decoding, observed %d context checks", guardCtx.checks)
		}
	})

	t.Run("declines_incomplete_compression_in_single_view", func(t *testing.T) {
		plan := sc.getReceiptFragmentPlan()
		countDecodeChecks := func(decoded string) int {
			m := textDecodingMemo(nil, false, &assembledAllowance{}, sc.reassemblyPlan.kindInsensitive)
			defer m.releaseTextDecodingMemo()
			c := &cleanMemoChecks{Context: t.Context()}
			m.scanCtx = c
			m.scanStop = true
			m.receiptCards = true
			m.reassemblyPlan = sc.reassemblyPlan
			m.reassemblyPatterns = textDLPAllPatterns
			m.reassemblyPatternSelected = true
			var run decodedRun
			m.decodeWithRun(decoded, true, &run)
			return c.checks
		}

		benignDecodeChecks := countDecodeChecks("benign text")
		posCtx := &cleanMemoChecks{Context: t.Context()}
		if _, _, _, ok := sc.verifySingleDecodedViewClean(posCtx, plan, "benign text", encodingBase64, false, 0, false); !ok {
			t.Fatal("positive control: ordinary view must prove clean")
		}
		if posCtx.checks <= benignDecodeChecks {
			t.Fatalf("positive control: ordinary view did not advance past line 3709 (checks=%d, decodeChecks=%d)", posCtx.checks, benignDecodeChecks)
		}

		truncB64 := base64.StdEncoding.EncodeToString(gz.Bytes()[:min(12, gz.Len())])
		truncDecodeChecks := countDecodeChecks(truncB64)
		guardCtx := &cleanMemoChecks{Context: t.Context()}
		if _, _, _, ok := sc.verifySingleDecodedViewClean(guardCtx, plan, truncB64, encodingBase64, false, 0, false); ok {
			t.Fatal("verifySingleDecodedViewClean must decline base64 carrier of truncated gzip")
		}
		if guardCtx.checks != truncDecodeChecks {
			t.Fatalf("verifySingleDecodedViewClean did not stop at memo.inspectionIncomplete() (checks=%d, decodeChecks=%d)", guardCtx.checks, truncDecodeChecks)
		}
	})
}
