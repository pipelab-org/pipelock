// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"encoding/binary"
	"net/url"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
)

func TestCompressionInspectionGuidance(t *testing.T) {
	for _, tc := range []struct {
		name        string
		reason      string
		instruction string
	}{
		{"unsupported", injectionInspectionPrefix + "compressed content (zstd) cannot be inspected", "Unpack the content"},
		{"encrypted", "Uninspectable encoded content; " + compressionIssueFor(fileinspect.Result{Type: "ZIP", Reason: "encrypted member"}).reason(), "unencrypted archive"},
		{"limit", RequestBodyInspectionLimitPrefix + UninspectableEncodedContentPattern + "; " + compressionLimitReason, "expanded size"},
		// The same limit covers nesting depth, which size advice alone cannot fix.
		{"depth limit", RequestBodyInspectionLimitPrefix + UninspectableEncodedContentPattern + "; " + compressionLimitReason, "nested archives"},
		{"HTTP upload", "compressed content (xz) cannot be inspected; " + IncompleteFileGovernedSuffix, "request_body_scanning.action"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			guidance, ok := GuidanceForResultWithPatterns(ScannerBodyDLP, tc.reason, []string{UninspectableEncodedContentPattern})
			if !ok || !strings.Contains(guidance.OperatorKnob, tc.instruction) || strings.Contains(guidance.OperatorKnob, "stacked encoding") || strings.Contains(guidance.OperatorKnob, "suppress") {
				t.Fatalf("guidance for %q = %+v", tc.reason, guidance)
			}
		})
	}
	// Combined secret + unread compressed upload keeps the secret finding first.
	combined := "request body contains secret: Stripe Live Key; compressed content (zstd) cannot be inspected; " + IncompleteFileGovernedSuffix
	if g, ok := GuidanceForResult(ScannerBodyDLP, combined); !ok || !strings.Contains(g.OperatorKnob, "secret finding and then an unread upload") {
		t.Fatalf("combined secret+unread compressed guidance = %+v", g)
	}
	if g, ok := GuidanceForResultWithPatterns(ScannerBodyDLP, combined, []string{"Stripe Live Key"}); !ok || !strings.Contains(g.OperatorKnob, "secret finding and then an unread upload") {
		t.Fatalf("combined secret+unread compressed pattern guidance = %+v", g)
	}
	// Newline-joined MCP input refusal keeps compression guidance instead of falling back to stacked encoding.
	mcpReason := UninspectableEncodedContentPattern + "\ncompressed content (zstd) cannot be inspected"
	if g, ok := GuidanceForResultWithPatterns(ScannerDLP, mcpReason, []string{UninspectableEncodedContentPattern}); !ok || !strings.Contains(g.OperatorKnob, "Unpack the content") || strings.Contains(g.OperatorKnob, "stacked encoding") {
		t.Fatalf("MCP newline-joined compression guidance = %+v", g)
	}
	// A custom DLP pattern name containing a compression clause must keep normal DLP guidance.
	customName := "Provider Key; " + compressionLimitReason
	if g, ok := GuidanceForResultWithPatterns(ScannerBodyDLP, "request header contains secret: "+customName, []string{customName}); !ok || strings.Contains(g.OperatorKnob, "expanded size") {
		t.Fatalf("custom pattern name hijacked into compression guidance: %+v", g)
	}
}

func TestCompressionURLRefusalReason(t *testing.T) {
	s := inspectionLimitScanner(t)
	value := base64.StdEncoding.EncodeToString([]byte("\xfd\x37\x7a\x58\x5a\x00"))
	target := "https://api.vendor.example/?note=" + url.QueryEscape(value)
	got := s.Scan(t.Context(), target)
	if got.Allowed || !IsURLInspectionLimitResult(got) || !strings.Contains(got.Reason, "compressed content (xz) cannot be inspected") {
		t.Fatalf("unexpected URL verdict: %+v", got)
	}
	if inbound := s.ScanURLCoreFloorWithContext(WithInboundDirection(t.Context()), target); !inbound.Allowed {
		t.Fatalf("unreadable inbound compression alone refused URL: %+v", inbound)
	}
}

func TestCompressionCarrierBoundaryLinearOnManyMagicTokens(t *testing.T) {
	s := inspectionLimitScanner(t)
	var b strings.Builder
	var raw [8]byte
	raw[0], raw[1], raw[2], raw[3] = 0x28, 0xb5, 0x2f, 0xfd // zstd magic
	for i := range uint32(15000) {
		if i > 0 {
			b.WriteByte(' ')
		}
		binary.LittleEndian.PutUint32(raw[4:], i)
		b.WriteString(base64.StdEncoding.EncodeToString(raw[:]))
	}
	payload := b.String()

	res := s.ScanTextForDLP(t.Context(), payload)
	foundLimit := false
	for _, m := range res.Matches {
		if m.PatternName == UninspectableEncodedContentPattern && strings.Contains(m.InspectionDetail(), compressionLimitReason) {
			foundLimit = true
			break
		}
	}
	if !foundLimit {
		t.Fatalf("expected candidate-limit refusal on many distinct zstd-magic tokens, got %+v", res)
	}

	// Inbound response scan must also stay bounded without quadratic stalls.
	resp := s.ScanResponse(WithInboundDirection(t.Context()), payload)
	if resp.ScanError != "" {
		t.Fatalf("unexpected inbound scan error: %s", resp.ScanError)
	}
}
