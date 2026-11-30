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
	pathDelimUpperUUID1 = "0B5F8D3E-6A91-4C27-9E44-1D2C3B4A5F60"
	pathDelimUpperUUID2 = "7E19C0A2-3B8D-4F56-A1E7-9C0D2B3E4F81"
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
			name:    "Graph composite site ID with lower-case GUIDs",
			url:     "https://graph.microsoft.com/v1.0/sites/" + pathDelimSiteHost + "," + pathDelimLowerUUID1 + "," + pathDelimLowerUUID2 + "/drives",
			segment: pathDelimSiteHost + "," + pathDelimLowerUUID1 + "," + pathDelimLowerUUID2,
		},
		{
			name:    "Graph composite site ID with upper-case GUIDs",
			url:     "https://graph.microsoft.com/v1.0/sites/" + pathDelimSiteHost + "," + pathDelimUpperUUID1 + "," + pathDelimUpperUUID2 + "/drives",
			segment: pathDelimSiteHost + "," + pathDelimUpperUUID1 + "," + pathDelimUpperUUID2,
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
			if got := s.Scan(context.Background(), tt.url); got.Allowed {
				t.Fatalf("Allowed = true, want blocked")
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
		{"content too short to be judged keeps the raw verdict", strings.Join([]string{random[:7], random[7:14], random[14:21]}, ":") + ":", false},
		{"short random content beside a GUID keeps the raw verdict", random[:19] + "," + pathDelimLowerUUID1, false},
		{"short lower-case content beside a GUID keeps the raw verdict", strings.ToLower(pathDelimRandom(6, 19)) + "," + pathDelimLowerUUID1, false},
		{"short lower-case content beside two GUIDs keeps the raw verdict", strings.ToLower(pathDelimRandom(7, 19)) + "," + pathDelimLowerUUID1 + "," + pathDelimLowerUUID2, false},
		{"GUID list longer than the delimiter bound is cleared", pathDelimSiteHost + "," + strings.Join([]string{pathDelimLowerUUID1, pathDelimUpperUUID2, pathDelimLowerUUID2, pathDelimUpperUUID1, pathDelimLowerUUID1, pathDelimUpperUUID2, pathDelimLowerUUID2, pathDelimUpperUUID1, pathDelimLowerUUID1}, ","), true},
		{"mixed-case GUID is not treated as a GUID", pathDelimSiteHost + ",0b5F8d3E-6a91-4C27-9e44-1D2c3B4a5F60," + pathDelimLowerUUID2, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.pathSegmentStructureAllows(tt.segment); got != tt.want {
				t.Fatalf("pathSegmentStructureAllows = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestPathSegmentStructureAllows_LowThresholdScoresGUIDs confirms GUID
// components are scored, not skipped, when an operator lowers the threshold.
func TestPathSegmentStructureAllows_LowThresholdScoresGUIDs(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.FetchProxy.Monitoring.EntropyThreshold = 3.5
	s := MustNew(cfg)
	defer s.Close()
	seg := pathDelimSiteHost + "," + pathDelimLowerUUID1 + "," + pathDelimLowerUUID2
	if s.pathSegmentStructureAllows(seg) {
		t.Fatal("GUID components must be scored against the configured threshold")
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

func TestIsUniformHexUUID(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{pathDelimLowerUUID1, true},
		{pathDelimUpperUUID1, true},
		{"0b5F8d3E-6a91-4C27-9e44-1D2c3B4a5F60", false},
		{"0b5f8d3e6a914c279e441d2c3b4a5f60", false},
		{"0b5f8d3e-6a91-4c27-9e44-1d2c3b4a5f6g", false},
		{"0b5f8d3e-6a91-4c27-9e44_1d2c3b4a5f60", false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := isUniformHexUUID(tt.in); got != tt.want {
				t.Fatalf("isUniformHexUUID(%q) = %v, want %v", tt.in, got, tt.want)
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
	if got := s.Scan(context.Background(), carried); got.Allowed {
		t.Fatal("URL carried in a query value: Allowed = true, want the existing block")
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
