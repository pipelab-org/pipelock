// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"net/url"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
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
	if g, ok := GuidanceForResult(ScannerBodyDLP, "request header contains secret: "+customName); !ok || strings.Contains(g.OperatorKnob, "expanded size") {
		t.Fatalf("generic path hijacked custom pattern name into compression guidance: %+v", g)
	}
	// Governed-upload limit guidance (e.g., JSON ZIP exceeding budget) keeps upload policy guidance.
	governedLimit := compressionLimitReason + "; " + IncompleteFileGovernedSuffix
	if g, ok := GuidanceForResult(ScannerBodyDLP, governedLimit); !ok || g.Immutable || !strings.Contains(g.OperatorKnob, "request_body_scanning.action") {
		t.Fatalf("governed-upload limit guidance = %+v", g)
	}
	combinedLimit := "request body contains secret: Stripe Live Key; " + governedLimit
	if g, ok := GuidanceForResult(ScannerBodyDLP, combinedLimit); !ok || !strings.Contains(g.OperatorKnob, "secret finding and then an unread upload") {
		t.Fatalf("combined secret+governed-upload limit guidance = %+v", g)
	}
	// Proxy and MCP cross-request fragment compression refusals get compression guidance,
	// not the generic action: warn knob that cannot lift an inspection-limit block.
	for _, tc := range []struct {
		name        string
		reason      string
		instruction string
	}{
		{"proxy CEE unsupported", "fragment reassembly DLP match: " + UninspectableEncodedContentPattern + "; compressed content (zstd) cannot be inspected", "Unpack the content"},
		{"proxy CEE limit", "fragment reassembly DLP match: " + UninspectableEncodedContentPattern + "; " + compressionLimitReason, "expanded size"},
		{"mcp CEE unsupported", "cross-request fragment refused: " + UninspectableEncodedContentPattern + "; compressed content (zstd) cannot be inspected", "Unpack the content"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, ok := GuidanceForResult(AuditCrossRequestFragment, tc.reason)
			if !ok || !strings.Contains(g.OperatorKnob, tc.instruction) || strings.Contains(g.OperatorKnob, "cross_request_detection.action") {
				t.Fatalf("CEE compression guidance for %q = %+v", tc.reason, g)
			}
		})
	}
	if g, ok := GuidanceForResult(AuditCrossRequestFragment, "fragment reassembly DLP match: "+customName); !ok || strings.Contains(g.OperatorKnob, "expanded size") {
		t.Fatalf("custom pattern name on CEE hijacked into compression guidance: %+v", g)
	}
}

func TestCachedDamagedZlibReplayPreservesTextAndLimit(t *testing.T) {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	payload := strings.Repeat("note ", 64) + "AK" + "IA" + "Q9W8E7R6T5Y4U3I2"
	if _, err := zw.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	damaged := buf.Bytes()
	damaged[len(damaged)-1] ^= 0xff // corrupt Adler-32 trailer so zlib returns errWeakSignature with recovered Texts

	ctx, _ := WithHTTPUploadCompression(t.Context(), 64<<10)
	u := httpUploadCompressionFrom(ctx)
	key := uploadCompressionRead{digest: sum256String(string(damaged)), depth: 0}
	first, _ := u.read(ctx, key, damaged, fileinspect.Limits{MaxBytes: 64 << 10, MaxDepth: 4}, 32)
	if first.Recognized || len(first.Texts) == 0 {
		t.Fatalf("expected unconfirmed zlib with recovered text, got %+v", first)
	}
	// Replay with a smaller budget must neither drop Texts nor clear Recognized+Limited,
	// and must retain a concrete Type so outbound compression refusal fires.
	second, zipLimit := u.read(ctx, key, damaged, fileinspect.Limits{MaxBytes: 16, MaxDepth: 4}, 32)
	if zipLimit || second.Type != "zlib" || !second.Recognized || !second.Limited || len(second.Texts) == 0 {
		t.Fatalf("cached damaged-zlib replay failed open: result=%+v zipLimit=%v", second, zipLimit)
	}
	if !compressionIssueFor(second).refuses(ctx) {
		t.Fatalf("cached damaged-zlib replay must refuse outbound upload: issue=%+v", compressionIssueFor(second))
	}
}

func makeTestZIPBase64(t *testing.T, members []struct{ name, body string }) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		f, err := zw.Create(m.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(m.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestUploadZIPEntryBudgetRefusesFailClosed(t *testing.T) {
	carrier := makeTestZIPBase64(t, []struct{ name, body string }{
		{"a.txt", "first member"},
		{"b.txt", "second member"},
		{"c.txt", "third member"},
	})

	t.Run("member count exceeding remaining slots fails closed", func(t *testing.T) {
		ctx, unread := WithHTTPUploadCompression(t.Context(), 64<<10)
		w := &compressionWalk{ctx: ctx}
		out := w.expandDLP(nil, carrier, 0, maxDecodeCandidates-2)
		if len(out) != 0 {
			t.Fatalf("expected no recovered views when preflight entry budget fails, got %d", len(out))
		}
		if !w.issue.limited || w.issue.uploadZIPLimit || !w.issue.refuses(ctx) {
			t.Fatalf("ZIP entry-budget exhaustion must record mandatory fail-closed refusal: issue=%+v", w.issue)
		}
		if got := unread(); got != "" {
			t.Fatalf("ZIP entry-budget exhaustion must not downgrade to governed upload unread: %q", got)
		}
	})

	t.Run("sufficient slots control recovers all members cleanly", func(t *testing.T) {
		ctx, unread := WithHTTPUploadCompression(t.Context(), 64<<10)
		w := &compressionWalk{ctx: ctx}
		out := w.expandDLP(nil, carrier, 0, 0)
		if w.issue.refuses(ctx) || w.issue.kind != "" || unread() != "" {
			t.Fatalf("sufficient-slot control failed unexpectedly: issue=%+v unread=%q", w.issue, unread())
		}
		var joined strings.Builder
		for _, item := range out {
			joined.WriteString(item.text)
			joined.WriteByte('\n')
		}
		for _, want := range []string{"first member", "second member", "third member"} {
			if !strings.Contains(joined.String(), want) {
				t.Fatalf("sufficient-slot control missing %q in %q", want, joined.String())
			}
		}
	})
}

func TestSlotLimitOverflowProducersRefuseFailClosed(t *testing.T) {
	// One-member ZIP with nonempty name and body yields two nonempty texts,
	// so it passes 1-entry preflight and then overflows 1 remaining text slot.
	carrier := makeTestZIPBase64(t, []struct{ name, body string }{
		{"note.txt", "member payload body"},
	})

	t.Run("expandDLP slot overflow fails closed under upload context", func(t *testing.T) {
		ctx, unread := WithHTTPUploadCompression(t.Context(), 64<<10)
		w := &compressionWalk{ctx: ctx}
		w.expandDLP(nil, carrier, 0, maxDecodeCandidates-1)
		if !w.issue.limited || w.issue.uploadZIPLimit || !w.issue.refuses(ctx) {
			t.Fatalf("expandDLP slot overflow must refuse fail-closed: issue=%+v", w.issue)
		}
		if got := unread(); got != "" {
			t.Fatalf("expandDLP slot overflow must not record governed upload unread: %q", got)
		}
	})

	t.Run("expandDLP sufficient slots control", func(t *testing.T) {
		ctx, unread := WithHTTPUploadCompression(t.Context(), 64<<10)
		w := &compressionWalk{ctx: ctx}
		out := w.expandDLP(nil, carrier, 0, maxDecodeCandidates-2)
		if w.issue.refuses(ctx) || w.issue.kind != "" || unread() != "" {
			t.Fatalf("expandDLP control failed unexpectedly: issue=%+v unread=%q", w.issue, unread())
		}
		if len(out) != 2 {
			t.Fatalf("expandDLP control recovered %d views, want 2: %+v", len(out), out)
		}
	})

	t.Run("expandResponseDecodeStep slot overflow fails closed under upload context", func(t *testing.T) {
		ctx, unread := WithHTTPUploadCompression(t.Context(), 64<<10)
		w := &compressionWalk{ctx: ctx}
		expandResponseDecodeStep(ctx, carrier, responseDecodeStepOptions{
			compression: w,
			usedSlots:   maxDecodeCandidates - 1,
		})
		if !w.issue.limited || w.issue.uploadZIPLimit || !w.issue.refuses(ctx) {
			t.Fatalf("expandResponseDecodeStep slot overflow must refuse fail-closed: issue=%+v", w.issue)
		}
		if got := unread(); got != "" {
			t.Fatalf("expandResponseDecodeStep slot overflow must not record governed upload unread: %q", got)
		}
	})

	t.Run("expandResponseDecodeStep sufficient slots control", func(t *testing.T) {
		ctx, unread := WithHTTPUploadCompression(t.Context(), 64<<10)
		w := &compressionWalk{ctx: ctx}
		views, outcome := expandResponseDecodeStep(ctx, carrier, responseDecodeStepOptions{
			compression: w,
			usedSlots:   maxDecodeCandidates - 2,
		})
		if outcome.Canceled != nil || w.issue.refuses(ctx) || w.issue.kind != "" || unread() != "" {
			t.Fatalf("expandResponseDecodeStep control failed unexpectedly: outcome=%+v issue=%+v unread=%q", outcome, w.issue, unread())
		}
		if len(views) < 2 {
			t.Fatalf("expandResponseDecodeStep control recovered %d views, want >= 2: %+v", len(views), views)
		}
	})
}

func TestNamedGzipPreservesWholeMultilineCarrier(t *testing.T) {
	gzipBytes := func(name string, payload []byte) []byte {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		gw.Name = name
		if _, err := gw.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	wrapLines := func(s string) string {
		var b strings.Builder
		for i := 0; i < len(s); i += 64 {
			if i > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(s[i:min(len(s), i+64)])
		}
		return b.String()
	}
	s := inspectionLimitScanner(t)
	innerSecret := gzipBytes("", []byte(strings.Repeat("note ", 20)+"AK"+"IA"+"Q9W8E7R6T5Y4U3I2"))
	outerSecret := gzipBytes("file.txt", []byte(wrapLines(base64.StdEncoding.EncodeToString(innerSecret))))
	gotSecret := s.ScanTextForDLP(t.Context(), base64.StdEncoding.EncodeToString(outerSecret))
	if gotSecret.Clean || !strings.Contains(gotSecret.Matches[0].PatternName, "AWS Access ID") {
		t.Fatalf("multiline base64 gzip inside named gzip missed inner secret: %+v", gotSecret)
	}
	innerClean := gzipBytes("", []byte(strings.Repeat("ordinary reference note ", 10)))
	outerClean := gzipBytes("file.txt", []byte(wrapLines(base64.StdEncoding.EncodeToString(innerClean))))
	gotClean := s.ScanTextForDLP(t.Context(), base64.StdEncoding.EncodeToString(outerClean))
	if !gotClean.Clean {
		t.Fatalf("clean multiline base64 gzip inside named gzip falsely refused: %+v", gotClean)
	}
}

func TestAnchoredCustomDLPMatchesIndividualArchiveMembers(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "Anchored Member Marker",
		Regex:    `^INTERNAL-TAG-[0-9]{5}$`,
		Severity: config.SeverityHigh,
	})
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range []struct{ name, body string }{
		{"a.txt", "ordinary note"},
		{"b.txt", "INTERNAL-TAG-12345"},
	} {
		f, err := zw.Create(m.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(m.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	payload := `{"attachment":"` + base64.StdEncoding.EncodeToString(buf.Bytes()) + `"}`
	got := s.ScanTextForDLP(t.Context(), payload)
	if got.Clean || len(got.Matches) == 0 || got.Matches[0].PatternName != "Anchored Member Marker" {
		t.Fatalf("anchored custom DLP rule missed individual ZIP member: %+v", got)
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
	if g, ok := GuidanceForResult(got.Scanner, got.Reason); !ok || !strings.Contains(g.OperatorKnob, "Unpack the content") || strings.Contains(g.OperatorKnob, "suppress") {
		t.Fatalf("unexpected URL compression guidance: %+v", g)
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
