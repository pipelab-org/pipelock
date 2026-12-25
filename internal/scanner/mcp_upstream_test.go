// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestScanMCPUpstreamLocalAndPrivateAllowed(t *testing.T) {
	t.Parallel()

	for _, cfgCase := range []struct {
		name   string
		mutate func(*config.Config)
	}{
		{
			name: "default_ssrf_enabled",
			mutate: func(cfg *config.Config) {
				cfg.DNS.HostOverrides = map[string][]string{
					"local-mcp.vendor.example": {"127.0.0.1"},
					"lan-mcp.vendor.example":   {"10.0.0.5"},
				}
			},
		},
		{
			name: "ssrf_disabled",
			mutate: func(cfg *config.Config) {
				cfg.Internal = nil
			},
		},
		{
			name: "strict_mode_unrelated_allowlist",
			mutate: func(cfg *config.Config) {
				cfg.Mode = config.ModeStrict
				cfg.APIAllowlist = []string{"other.vendor.example"}
				cfg.DNS.HostOverrides = map[string][]string{
					"local-mcp.vendor.example": {"127.0.0.1"},
					"lan-mcp.vendor.example":   {"10.0.0.5"},
				}
			},
		},
	} {
		t.Run(cfgCase.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.DLP.ScanEnv = false
			cfgCase.mutate(cfg)
			sc := MustNew(cfg)
			t.Cleanup(sc.Close)

			for _, target := range []string{
				"http://127.0.0.1:46267/mcp",
				"http://[::1]:46267/mcp",
				"http://10.0.0.5:8080/mcp",
				"http://192.168.1.5:8080/mcp",
				"http://local-mcp.vendor.example:8080/mcp",
				"http://lan-mcp.vendor.example:8080/mcp",
			} {
				res := sc.ScanMCPUpstream(t.Context(), target)
				if !res.Allowed {
					t.Fatalf("ScanMCPUpstream(%q) denied: scanner=%s reason=%s", target, res.Scanner, res.Reason)
				}
				dlpChecked := false
				res.Decisions.Range(func(check, _ string, decision Decision) {
					if check == ScannerDLP && decision != DecisionNotEvaluated {
						dlpChecked = true
					}
				})
				if !dlpChecked {
					t.Fatalf("ScanMCPUpstream(%q) did not record DLP evaluation", target)
				}
			}

			// Agent-chosen Scan must continue blocking private literals.
			agentRes := sc.Scan(t.Context(), "http://127.0.0.1:46267/mcp")
			if agentRes.Allowed {
				t.Fatal("Scan allowed literal loopback destination")
			}
		})
	}
}

func TestScanMCPUpstreamCloudMetadataHardFloor(t *testing.T) {
	t.Parallel()

	for _, disableInternal := range []bool{false, true} {
		name := "default_ssrf"
		if disableInternal {
			name = "ssrf_disabled"
		}
		t.Run(name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.DLP.ScanEnv = false
			// Place a non-metadata link-local IP first to ensure every resolved
			// address is checked for cloud metadata membership, even when
			// ordinary SSRF checks are disabled, alongside a benign private DNS
			// allow control.
			cfg.DNS.HostOverrides = map[string][]string{
				"metadata-mixed.vendor.example": {"169.254.0.1", "169.254.169.254"},
				"local-control.vendor.example":  {"127.0.0.1"},
			}
			if disableInternal {
				cfg.Internal = nil
			} else {
				cfg.Internal = []string{"169.254.0.0/16"}
				cfg.SSRF.IPAllowlist = []string{"169.254.0.0/16"}
			}
			sc := MustNew(cfg)
			t.Cleanup(sc.Close)

			targets := []string{
				"http://169.254.169.254/mcp",
				"http://0xa9.0xfea9fe/mcp",
				"http://[fd00:ec2::254]/mcp",
				"http://[::ffff:169.254.169.254]/mcp",
				"http://metadata-mixed.vendor.example/mcp",
				"http://metadata.google.internal/mcp",
				"http://metadata\u3002google\u3002internal/mcp",
			}
			for _, target := range targets {
				res := sc.ScanMCPUpstream(t.Context(), target)
				if res.Allowed || res.Scanner != ScannerSSRFMetadata {
					t.Fatalf("ScanMCPUpstream(%q) = allowed:%v scanner:%s reason:%s, want ssrf_metadata block", target, res.Allowed, res.Scanner, res.Reason)
				}
			}
			if res := sc.ScanMCPUpstream(t.Context(), "http://local-control.vendor.example/mcp"); !res.Allowed {
				t.Fatalf("ScanMCPUpstream(local-control) denied: scanner=%s reason=%s", res.Scanner, res.Reason)
			}
		})
	}
}

func TestScanMCPUpstreamAndURLDLPInspectSecretsAndFailClosed(t *testing.T) {
	t.Parallel()

	fakeToken := "ghp_" + strings.Repeat("A", 36)
	for _, cfgCase := range []struct {
		name   string
		mutate func(*config.Config)
	}{
		{"default", func(*config.Config) {}},
		{"ssrf_disabled", func(cfg *config.Config) { cfg.Internal = nil }},
		{"strict_mode", func(cfg *config.Config) {
			cfg.Mode = config.ModeStrict
			cfg.APIAllowlist = []string{"other.vendor.example"}
		}},
	} {
		t.Run(cfgCase.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.DLP.ScanEnv = false
			cfg.DLP.Patterns = []config.DLPPattern{
				{Name: "warn_marker", Regex: "LOCAL_WARN_MARKER", Severity: config.SeverityMedium, Action: config.ActionWarn},
			}
			cfgCase.mutate(cfg)
			sc := MustNew(cfg)
			t.Cleanup(sc.Close)

			// Core DLP credential in a local loopback upstream URL must be caught.
			secretURL := "http://127.0.0.1:46267/mcp?token=" + fakeToken
			for _, pair := range []struct {
				label string
				res   Result
			}{
				{"ScanMCPUpstream", sc.ScanMCPUpstream(t.Context(), secretURL)},
				{"ScanURLDLP", sc.ScanURLDLP(t.Context(), secretURL)},
			} {
				if pair.res.Allowed || (pair.res.Scanner != ScannerCoreDLP && pair.res.Scanner != ScannerDLP) {
					t.Fatalf("%s(%q) = allowed:%v scanner:%s reason:%s, want DLP block", pair.label, secretURL, pair.res.Allowed, pair.res.Scanner, pair.res.Reason)
				}
			}

			// Warn-only DLP match on a local loopback upstream URL must preserve WarnMatches.
			warnURL := "http://127.0.0.1:46267/mcp?tag=LOCAL_WARN_MARKER"
			for _, pair := range []struct {
				label string
				res   Result
			}{
				{"ScanMCPUpstream", sc.ScanMCPUpstream(t.Context(), warnURL)},
				{"ScanURLDLP", sc.ScanURLDLP(t.Context(), warnURL)},
			} {
				if !pair.res.Allowed || len(pair.res.WarnMatches) == 0 {
					t.Fatalf("%s(%q) = allowed:%v warns:%+v, want allowed with warn match", pair.label, warnURL, pair.res.Allowed, pair.res.WarnMatches)
				}
			}

			// Decode-limit URL must fail closed as an inspection limit.
			encoded := "%41"
			for range maxDecodeRounds + 2 {
				encoded = strings.ReplaceAll(encoded, "%", "%25")
			}
			deeplyEncoded := "http://127.0.0.1:46267/mcp?x=" + encoded
			for _, pair := range []struct {
				label string
				res   Result
			}{
				{"ScanMCPUpstream", sc.ScanMCPUpstream(t.Context(), deeplyEncoded)},
				{"ScanURLDLP", sc.ScanURLDLP(t.Context(), deeplyEncoded)},
			} {
				if pair.res.Allowed || !IsURLInspectionLimitResult(pair.res) {
					t.Fatalf("%s(deeplyEncoded) = allowed:%v scanner:%s reason:%s, want inspection limit", pair.label, pair.res.Allowed, pair.res.Scanner, pair.res.Reason)
				}
			}

			// Cancelled context and invalid URL/scheme fail closed.
			canceledCtx, cancel := context.WithCancel(t.Context())
			cancel()
			if res := sc.ScanMCPUpstream(canceledCtx, "http://127.0.0.1:46267/mcp"); res.Allowed || res.Scanner != ScannerContext {
				t.Fatalf("cancelled ScanMCPUpstream = allowed:%v scanner:%s, want context block", res.Allowed, res.Scanner)
			}
			if res := sc.ScanURLDLP(canceledCtx, "http://127.0.0.1:46267/mcp"); res.Allowed || res.Scanner != ScannerContext {
				t.Fatalf("cancelled ScanURLDLP = allowed:%v scanner:%s, want context block", res.Allowed, res.Scanner)
			}
			if res := sc.ScanMCPUpstream(t.Context(), "://bad"); res.Allowed || res.Scanner != ScannerParser {
				t.Fatalf("invalid URL ScanMCPUpstream = allowed:%v scanner:%s, want parser block", res.Allowed, res.Scanner)
			}
			if res := sc.ScanMCPUpstream(t.Context(), "ftp://127.0.0.1/mcp"); res.Allowed || res.Scanner != ScannerScheme {
				t.Fatalf("bad scheme ScanMCPUpstream = allowed:%v scanner:%s, want scheme block", res.Allowed, res.Scanner)
			}
		})
	}

	t.Run("long_url_still_dlp_inspected", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.DLP.ScanEnv = false
		cfg.FetchProxy.Monitoring.MaxURLLength = 32
		sc := MustNew(cfg)
		t.Cleanup(sc.Close)

		longClean := "http://127.0.0.1:46267/mcp/" + strings.Repeat("a", 40)
		if res := sc.Scan(t.Context(), longClean); res.Allowed || res.Scanner != ScannerLength {
			t.Fatalf("Scan(longClean) = allowed:%v scanner:%s, want length block", res.Allowed, res.Scanner)
		}
		for _, pair := range []struct {
			label string
			res   Result
		}{
			{"ScanMCPUpstream", sc.ScanMCPUpstream(t.Context(), longClean)},
			{"ScanURLDLP", sc.ScanURLDLP(t.Context(), longClean)},
		} {
			if !pair.res.Allowed {
				t.Fatalf("%s(longClean) denied: scanner=%s reason=%s", pair.label, pair.res.Scanner, pair.res.Reason)
			}
		}

		longSecret := "http://127.0.0.1:46267/mcp/" + strings.Repeat("a", 40) + "?token=" + fakeToken
		for _, pair := range []struct {
			label string
			res   Result
		}{
			{"ScanMCPUpstream", sc.ScanMCPUpstream(t.Context(), longSecret)},
			{"ScanURLDLP", sc.ScanURLDLP(t.Context(), longSecret)},
		} {
			if pair.res.Allowed || (pair.res.Scanner != ScannerCoreDLP && pair.res.Scanner != ScannerDLP) {
				t.Fatalf("%s(longSecret) = allowed:%v scanner:%s, want DLP block past max_url_length", pair.label, pair.res.Allowed, pair.res.Scanner)
			}
		}
	})
}
