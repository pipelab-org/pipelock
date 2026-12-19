// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestProveReceiptFragmentsClean_BenignWorkloads(t *testing.T) {
	cfg := config.Defaults()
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

func TestProveReceiptFragmentsClean_WithEnvSecrets(t *testing.T) {
	secret := "z9Xq8Lm2Kv7N" + "p4Wr1Ty6Bj3H" + "f5Dc0Gs"
	t.Setenv("PIPELOCK_TEST_SECRET_TOKEN", secret)
	cfg := config.Defaults()
	sc, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(sc.Close)
	if len(sc.envSecrets) == 0 {
		t.Fatalf("expected non-empty envSecrets")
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
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if sc.ProveReceiptFragmentsClean(t.Context(), tc.in) {
				t.Fatalf("prover unexpectedly returned true for %s", tc.name)
			}
		})
	}
}

func TestProveReceiptFragmentsClean_CanceledContext(t *testing.T) {
	cfg := config.Defaults()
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
