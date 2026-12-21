// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"math/rand/v2"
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

const (
	graphOrigin = "https://graph.microsoft.com"
	graphMe     = "/v1.0/me/drive/items/"
	graphDrive  = "b!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	graphItems  = "/v1.0/drives/" + graphDrive + "/items/"
)

func TestGraphItemPathEntropy(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.FetchProxy.Monitoring.MaxReqPerMinute = 0
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	rng := rand.New(rand.NewPCG(17, 43)) // #nosec G404 -- reproducible synthetic item IDs.
	ids := make([]string, 256)
	blocked := 0
	var peak float64
	for i := range ids {
		var body [32]byte
		for j := range body {
			body[j] = alphabet[rng.IntN(len(alphabet))]
		}
		ids[i] = "01" + string(body[:])
		if score, block := s.requestPathEntropy("/"+ids[i], nil); block {
			blocked++
			peak = max(peak, score)
		}
	}
	t.Logf("unfiltered %d/%d blocked, peak %.4f", blocked, len(ids), peak)
	if blocked == 0 || peak <= 4.5 {
		t.Fatal("seed does not exercise path entropy")
	}
	for _, route := range []string{graphItems, graphMe, "/beta/drives/" + graphDrive + "/items/", "/beta/me/drive/items/"} {
		t.Run(route, func(t *testing.T) {
			failures := 0
			for _, id := range ids {
				got := s.Scan(t.Context(), graphOrigin+route+id+"?$select=name")
				if !got.Allowed {
					if failures == 0 || got.Scanner != ScannerEntropy {
						t.Log(got.Scanner, got.Reason)
					}
					failures++
				}
			}
			if failures != 0 {
				t.Fatalf("%d/%d blocked", failures, len(ids))
			}
		})
	}
}

func TestGraphItemBoundaries(t *testing.T) {
	t.Parallel()
	const (
		id    = "01ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
		me    = graphOrigin + graphMe
		items = graphOrigin + graphItems
	)
	s := pathExclusionScanner(t, config.ShippedPathEntropyExclusions()...)
	t.Cleanup(s.Close)
	for _, tc := range []struct {
		name, target string
		allow        bool
	}{
		{"escaped ID", me + "%30" + id[1:], true},
		{"escaped drive", graphOrigin + "/v1.0/drives/b%21" + graphDrive[2:] + "/items/" + id + "/children", true},
		{"relative path", items + id + ":/Folder%20Name:", true},
		{"escaped colon upper", items + id + "%3A/Folder%20Name%3A/content", true},
		{"escaped colon lower", me + id + "%3a/file.txt%3a/content", true},
		{"escaped colon no slash", me + id + "%3A", false},
		{"double escaped colon", me + id + "%3A%3A/file.txt:/content", false},
		{"escaped colon high entropy file", items + id + "%3A/" + highEntropyID + ".txt:/content", false},
		{"default port", graphOrigin + ":443" + graphMe + id + "/content", true},
		{"short", me + id[:33], false},
		{"long", me + id + "A", false},
		{"prefix", me + "10" + id[2:], false},
		{"joined", me + id + id, false},
		{"encoded slash", me + id[:33] + "%2F7", false},
		{"double escape", me + "%2530" + id[1:], false},
		{"other host", "https://files.example" + graphMe + id, false},
		{"cleartext", "http://graph.microsoft.com" + graphMe + id, false},
		{"port", graphOrigin + ":8443" + graphMe + id, false},
		{"invalid drive", graphOrigin + "/v1.0/drives/invalid/items/" + id, false},
		{"wrong collection", graphOrigin + "/v1.0/drives/" + graphDrive + "/other/" + id, false},
		{"repeated", items + id + "/" + id, false},
		{"filename", items + id + ":/" + highEntropyID + ".txt", false},
		{"content", me + id + "/content/" + highEntropyID, false},
		{"query", me + id + "?name=" + highEntropyID, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := s.Scan(t.Context(), tc.target)
			if got.Allowed != tc.allow || (!tc.allow && got.Scanner != ScannerEntropy) {
				t.Fatalf("allowed=%t scanner=%s reason=%s", got.Allowed, got.Scanner, got.Reason)
			}
		})
	}
	for _, ch := range "a0189" {
		t.Run("body "+string(ch), func(t *testing.T) {
			if got := s.Scan(t.Context(), me+"01"+string(ch)+id[3:]); got.Allowed || got.Scanner != ScannerEntropy {
				t.Fatal(got.Reason)
			}
		})
	}
	t.Run("credential", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Synthetic item credential", Regex: "01ABCDEFGH[A-Z2-7]{24}", Severity: config.SeverityHigh})
		guarded := MustNew(cfg)
		t.Cleanup(guarded.Close)
		if got := guarded.Scan(t.Context(), items+id); got.Allowed || got.Scanner != ScannerDLP {
			t.Fatal(got.Reason)
		}
	})
}

// An operator entry for a Graph drive route sits before the shipped entries.
// Its result must not depend on that order: a drive-only entry is not applied,
// and a combined entry skips the same spans as the shipped one.
func TestGraphDriveRouteOrderIndependent(t *testing.T) {
	t.Parallel()
	// A synthetic 01 + 32 base32 item ID that scores above the threshold alone.
	const item = "01NKFP4MGOUYU225JTIRLVULSK7CQTGHPY"
	probe := pathExclusionScanner(t, []config.PathEntropyExclusion{}...)
	t.Cleanup(probe.Close)
	if _, block := probe.requestPathEntropy("/"+item, nil); !block {
		t.Fatal("fixture item ID no longer exercises path entropy")
	}
	target := graphOrigin + graphItems + item + "?$select=name"
	for _, tc := range []struct {
		name  string
		entry config.PathEntropyExclusion
	}{
		{"combined first", config.PathEntropyExclusion{Host: "graph.microsoft.com", PathPrefix: "/v1.0/drives/", GraphDriveID: true, GraphItemID: true}},
		{"drive only first", config.PathEntropyExclusion{Host: "graph.microsoft.com", PathPrefix: "/v1.0/drives/", GraphDriveID: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := pathExclusionScanner(t, tc.entry)
			t.Cleanup(s.Close)
			if got := s.Scan(t.Context(), target); !got.Allowed {
				t.Fatalf("scanner=%q reason=%q", got.Scanner, got.Reason)
			}
		})
	}
}
