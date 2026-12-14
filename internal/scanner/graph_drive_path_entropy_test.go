// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestGraphDrivePathEntropy(t *testing.T) {
	t.Parallel()
	const (
		origin = "https://graph.microsoft.com"
		prefix = "/v1.0/drives/"
		route  = origin + prefix
		drive  = "b!zC9j1EXfhsxqluCQEPNqWjBrrQvmZ2YBveD_OLJWK0QVTLLMoKx_nt9w3VY2TumT"
		item   = "01H3ZPH4YB4AOA4NGTKDFMFOZ2IZB3BPLA"
		site   = "files.example,12345678-abcd-4321-a123-123456789abc,abcdef01-2345-4678-9abc-def012345678"
		suffix = "/items/" + item + ":/Some%20Folder?$select=name,folder"
	)
	s := pathExclusionScanner(t, config.ShippedPathEntropyExclusions()...)
	t.Cleanup(s.Close)
	for _, tc := range []struct {
		name, id string
		block    bool
	}{
		{"drive", drive, true}, {"item", item, false}, {"site", site, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, blocked := s.requestPathEntropy("/"+tc.id, nil)
			t.Logf("entropy %.2f, blocked=%t", ShannonEntropy(tc.id), blocked)
			if blocked != tc.block {
				t.Fatal("unexpected fixture score")
			}
		})
	}
	for _, tc := range []struct{ name, target, want string }{
		{"v1", route + drive + suffix, ""},
		{"beta", origin + "/beta/drives/" + drive + suffix, ""},
		{"site listing", origin + "/v1.0/sites/" + site + "/drives", ""},
		{"escaped bang", route + "b%21" + drive[2:] + suffix, ""},
		{"subdomain", "https://sub.graph.microsoft.com" + prefix + drive, ScannerEntropy},
		{"other host", "https://graph.microsoft.com.evil.example" + prefix + drive, ScannerEntropy},
		{"http", "http://graph.microsoft.com" + prefix + drive, ScannerEntropy},
		{"port", origin + ":8443" + prefix + drive, ScannerEntropy},
		{"other route", origin + "/v1.0/users/" + drive, ScannerEntropy},
		{"wrong prefix", route + "a!" + drive[2:], ScannerEntropy},
		{"short", route + drive[:65], ScannerEntropy},
		{"long", route + drive + "x", ScannerEntropy},
		{"illegal", route + drive[:65] + "~", ScannerEntropy},
		{"joined", route + drive + drive, ScannerEntropy},
		{"encoded separator", route + drive + "%2Ftail", ScannerEntropy},
		{"escaped route", origin + "/v1.0%2Fdrives/" + drive, ScannerEntropy},
		{"second ID", route + drive + "/" + drive, ScannerEntropy},
		{"filename", route + drive + "/items/" + item + ":/" + highEntropyID + ".txt", ScannerEntropy},
		{"folder", route + drive + "/items/" + item + ":/" + highEntropyID + "/file", ScannerEntropy},
		{"query", route + drive + "?name=" + highEntropyID, ScannerEntropy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := s.Scan(t.Context(), tc.target)
			if got.Allowed != (tc.want == "") || (!got.Allowed && got.Scanner != tc.want) {
				t.Fatalf("allowed=%t scanner=%q reason=%q, want %q", got.Allowed, got.Scanner, got.Reason, tc.want)
			}
		})
	}
	t.Run("opt out", func(t *testing.T) {
		off := pathExclusionScanner(t, []config.PathEntropyExclusion{}...)
		t.Cleanup(off.Close)
		if got := off.Scan(t.Context(), route+drive+suffix); got.Allowed || got.Scanner != ScannerEntropy {
			t.Fatal(got.Reason)
		}
	})
	t.Run("credential", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Synthetic credential", Regex: "credential_[A-Za-z0-9_-]{53}", Severity: config.SeverityHigh})
		guarded := MustNew(cfg)
		t.Cleanup(guarded.Close)
		if got := guarded.Scan(t.Context(), route+"b!credential_"+strings.Repeat("x", 53)); got.Allowed || got.Scanner != ScannerDLP {
			t.Fatal(got.Reason)
		}
	})
}
