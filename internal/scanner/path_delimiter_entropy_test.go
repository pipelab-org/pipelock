// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"net/url"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

const (
	pathDelimGraphBase  = "https://graph.microsoft.com/v1.0/me/drive/"
	pathDelimSiteHost   = "contoso.sharepoint.com"
	pathDelimLowerUUID1 = "0b5f8d3e-6a91-4c27-9e44-1d2c3b4a5f60"
	pathDelimLowerUUID2 = "7e19c0a2-3b8d-4f56-a1e7-9c0d2b3e4f81"
	pathDelimRandAlpha  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

func pathDelimScanner(t *testing.T) *Scanner {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	return s
}

// pathDelimRandom returns a deterministic pseudo-random alphanumeric string.
func pathDelimRandom(seed uint64, n int) string {
	b := make([]byte, n)
	var block [8]byte
	binary.BigEndian.PutUint64(block[:], seed)
	sum := sha256.Sum256(block[:])
	for i := range b {
		if i > 0 && i%len(sum) == 0 {
			sum = sha256.Sum256(sum[:])
		}
		b[i] = pathDelimRandAlpha[int(sum[i%len(sum)])%len(pathDelimRandAlpha)]
	}
	return string(b)
}

// TestPathDelimiterEntropy_BenignStructure covers ordinary file-transfer and
// addressing URLs whose path punctuation pushed a segment over the entropy
// threshold. Each case is checked to block on its raw segment score first, so
// the test proves the fix rather than an already-passing input.
func TestPathDelimiterEntropy_BenignStructure(t *testing.T) {
	s := pathDelimScanner(t)
	tests := []struct {
		name    string
		url     string
		segment string
	}{
		{
			name:    "Graph upload by item ID with a document name",
			url:     pathDelimGraphBase + "items/SAMPLEFOLDERID0000000000000000000:/Fixture_Export_QM7-2026_vB2_drafts.pdf:/content",
			segment: "Fixture_Export_QM7-2026_vB2_drafts.pdf:",
		},
		{
			name:    "Graph upload by path with spaces and parentheses",
			url:     pathDelimGraphBase + "root:/Finance/Q4%202026%20Budget%20Report%20(Final).xlsx:/content",
			segment: "Q4 2026 Budget Report (Final).xlsx:",
		},
		{
			name:    "Graph upload session by path",
			url:     pathDelimGraphBase + "root:/2026-Q4_BudgetPlan_v3.Final.xlsx:/createUploadSession",
			segment: "2026-Q4_BudgetPlan_v3.Final.xlsx:",
		},
		{
			name:    "SharePoint REST file add",
			url:     "https://" + pathDelimSiteHost + "/sites/company/_api/web/GetFolderByServerRelativeUrl('Shared%20Documents')/Files/add(url='Q4_2026_Budget_v2.xlsx',overwrite=false)",
			segment: "add(url='Q4_2026_Budget_v2.xlsx',overwrite=false)",
		},
		{
			name:    "Matrix parameters",
			url:     "https://api.example.com/v1/reports;version=2026.11-rc1;format=xlsx;tz=UTC+0",
			segment: "reports;version=2026.11-rc1;format=xlsx;tz=UTC+0",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, blocked := s.pathSegmentEntropy(tt.segment); !blocked {
				t.Fatalf("fixture no longer exercises the fix: raw segment passes")
			}
			if got := s.Scan(context.Background(), tt.url); !got.Allowed {
				t.Fatalf("Allowed = false (%s %s), want true", got.Scanner, got.Reason)
			}
		})
	}
}

// TestPathDelimiterEntropy_HighEntropyStillBlocks keeps credential-shaped and
// random content blocked whether or not path punctuation surrounds it.
func TestPathDelimiterEntropy_HighEntropyStillBlocks(t *testing.T) {
	s := pathDelimScanner(t)
	random := pathDelimRandom(1, 40)
	tests := []struct {
		name string
		url  string
	}{
		{"random name in a Graph upload path", pathDelimGraphBase + "root:/" + random + ".txt:/content"},
		{"random value in a matrix parameter", "https://api.example.com/v1/items;id=" + random},
		{"random value as an OData argument", "https://" + pathDelimSiteHost + "/_api/web/add(url='" + random + "')"},
		{"download token in query", "https://" + pathDelimSiteHost + "/download.aspx?tempauth=" + pathDelimRandom(2, 64)},
		{"storage signature in query", "https://account.blob.core.windows.net/c/b.pdf?sv=2023-11-03&sig=" + pathDelimRandom(3, 44)},
		{"session token in query", "https://bucket.s3.amazonaws.com/k.pdf?X-Amz-Security-Token=" + pathDelimRandom(4, 96)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.Scan(context.Background(), tt.url); got.Allowed || got.Scanner != ScannerEntropy {
				t.Fatalf("Allowed = %v (%s %s), want an entropy block", got.Allowed, got.Scanner, got.Reason)
			}
		})
	}
}

// TestPathSegmentStructureAllows_Invariants checks each condition the
// structure rule requires before it clears a block.
func TestPathSegmentStructureAllows_Invariants(t *testing.T) {
	s := pathDelimScanner(t)
	random := pathDelimRandom(5, 48)

	tests := []struct {
		name    string
		segment string
		want    bool
	}{
		{"no delimiters is never cleared", random, false},
		{"benign Graph name is cleared", "Fixture_Export_QM7-2026_vB2_drafts.pdf:", true},
		{"each component is scored on its own", "name=" + random + ";note=" + strings.Repeat("a", 120), false},
		{"high-entropy content across components is not cleared", strings.Join([]string{random[:16], random[16:32], random[32:]}, ","), false},
		{"more delimiters than the fixed bound are not cleared", strings.Repeat("Quarterly-", 3) + strings.Repeat("a=b;", 5) + "x=" + strings.Repeat("Report", 4), false},
		{"composite site IDs are left to issued-ID relief", pathDelimSiteHost + "," + pathDelimLowerUUID1 + "," + pathDelimLowerUUID2, false},
		{"content too short to be judged keeps the raw verdict", strings.Join([]string{random[:7], random[7:14], random[14:21]}, ":") + ":", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.pathSegmentStructureAllows(tt.segment); got != tt.want {
				t.Fatalf("pathSegmentStructureAllows = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestPathDelimiterEntropy_NeverAddsBlock confirms segments that pass on their
// raw score are unaffected.
func TestPathDelimiterEntropy_NeverAddsBlock(t *testing.T) {
	s := pathDelimScanner(t)
	for _, u := range []string{
		pathDelimGraphBase + "items/ABC:/report.pdf:/content",
		"https://api.example.com/v1/items;page=2;size=50",
		"https://example.com/a(b)/c,d",
	} {
		t.Run(u, func(t *testing.T) {
			if got := s.Scan(context.Background(), u); !got.Allowed {
				t.Fatalf("Allowed = false (%s %s), want true", got.Scanner, got.Reason)
			}
		})
	}
}

// TestPathDelimiterEntropy_QueryValuesUnchanged confirms the rule applies only
// to the request URL's own path, not to URLs carried inside query values.
func TestPathDelimiterEntropy_QueryValuesUnchanged(t *testing.T) {
	s := pathDelimScanner(t)
	inner := pathDelimGraphBase + "items/SAMPLEFOLDERID0000000000000000000:/Fixture_Export_QM7-2026_vB2_drafts.pdf:/content"
	if got := s.Scan(context.Background(), inner); !got.Allowed {
		t.Fatalf("request path: Allowed = false (%s %s), want true", got.Scanner, got.Reason)
	}
	carried := "https://api.example.com/redirect?to=" + url.QueryEscape(inner)
	if got := s.Scan(context.Background(), carried); got.Allowed || got.Scanner != ScannerEntropy {
		t.Fatalf("URL carried in a query value: Allowed = %v (%s %s), want the existing entropy block", got.Allowed, got.Scanner, got.Reason)
	}
}

// TestPathDelimiterEntropy_IssuerSkipKeepsStructure confirms a segment cleared
// for addressing syntax stays cleared when another segment in the same path is
// relieved as an origin-issued ID.
func TestPathDelimiterEntropy_IssuerSkipKeepsStructure(t *testing.T) {
	s := pathDelimScanner(t)
	issued := pathDelimRandom(8, 40)
	ctx := WithIssuerSegmentAllowance(context.Background(), func(segment string) bool { return segment == issued })
	u := pathDelimGraphBase[:len(pathDelimGraphBase)-len("me/drive/")] + "drives/" + issued + "/root:/Fixture_Export_QM7-2026_vB2_drafts.pdf:/content"
	if got := s.Scan(context.Background(), u); got.Allowed {
		t.Fatal("fixture no longer exercises issuer relief: path passes without it")
	}
	if got := s.Scan(ctx, u); !got.Allowed {
		t.Fatalf("Allowed = false (%s %s), want true", got.Scanner, got.Reason)
	}
}
