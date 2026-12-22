// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	crand "crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func compressedScannerText(t *testing.T, text string) string {
	t.Helper()
	return compressedScannerGzipMembers(t, text)
}

func compressedScannerGzipMembers(t *testing.T, parts ...string) string {
	t.Helper()
	var buf bytes.Buffer
	for _, part := range parts {
		w := gzip.NewWriter(&buf)
		if _, err := w.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestDLPCompressedText(t *testing.T) {
	s := inspectionLimitScanner(t)
	ctx := t.Context()
	clean := compressedScannerText(t, "The blue notebook is on the shelf.")
	if got := s.ScanTextForDLP(ctx, clean); !got.Clean || len(got.InformationalMatches) != 0 {
		t.Fatalf("clean compressed text: %+v", got)
	}
	wire := "note=" + compressedScannerText(t, strings.Repeat("General reference notes. ", 32)+"reference="+inspectionLimitAWSKey())
	if got := s.ScanTextForDLP(ctx, wire); !ContainsCoreCriticalMatch(got.Matches) {
		t.Fatalf("missing compressed core finding: %+v", got)
	}
	if got := s.ScanTextForDLPInbound(ctx, wire); !ContainsCoreCriticalMatch(got.Matches) {
		t.Fatalf("missing inbound compressed finding: %+v", got)
	}
}

func TestDLPCompressionIncomplete(t *testing.T) {
	s := inspectionLimitScanner(t)
	ctx := t.Context()
	wire := base64.StdEncoding.EncodeToString([]byte("\x28\xb5\x2f\xfd"))
	const detail = "compressed content (zstd) cannot be inspected"
	got := s.ScanTextForDLP(ctx, wire)
	if got.Clean || !slices.ContainsFunc(got.Matches, func(m TextDLPMatch) bool {
		return m.PatternName == UninspectableEncodedContentPattern && m.InspectionDetail() == detail
	}) {
		t.Fatalf("outbound compressed finding: %+v", got)
	}
	got = s.ScanTextForDLPInbound(ctx, wire)
	if !got.Clean || !slices.ContainsFunc(got.InformationalMatches, func(m TextDLPMatch) bool {
		return m.PatternName == PartialEncodedContentPattern && m.InspectionDetail() == detail
	}) {
		t.Fatalf("inbound compressed finding: %+v", got)
	}
}

func TestDLPCompressionCacheAndCancellation(t *testing.T) {
	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	text := compressedScannerText(t, "The blue notebook is on the shelf.")
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	truncated := base64.StdEncoding.EncodeToString(data[:len(data)-1])
	shared := sharedDecodesFrom(ctx)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	memo := decodingMemo{scanCtx: canceled, shared: shared}
	if views := memo.decode(truncated, true); slices.ContainsFunc(views, func(v decodedResult) bool { return v.encoding == encodingCompressed }) || len(shared.store.views) != 0 {
		t.Fatal("canceled decode ran or stored a partial result")
	}
	for range 2 {
		memo := decodingMemo{scanCtx: ctx, shared: shared}
		got := memo.decode(truncated, true)
		if !memo.inspectionIncomplete() || memo.compressionIssue.kind != "gzip" || !slices.ContainsFunc(got, func(v decodedResult) bool { return v.encoding == encodingCompressed }) {
			t.Fatalf("gzip reason or recovered view lost: %+v", memo.compressionIssue)
		}
	}
	if len(shared.store.views) != 1 {
		t.Fatalf("expected one retained decode, got %d", len(shared.store.views))
	}
}

func TestDLPCompressionOutputLimit(t *testing.T) {
	text := compressedScannerText(t, strings.Repeat(" ", maxDecodeTotalBytes+1))
	var issue compressionIssue
	decodeEncodingsForScan(text, true, 0, decodeBudgetMode{ctx: t.Context(), issue: &issue}, nil)
	if !issue.limited || issue.reason() != compressionLimitReason {
		t.Fatalf("gzip output limit lost: %+v", issue)
	}
}

func TestDLPCompressionFormatsRefuseAndWarn(t *testing.T) {
	s := inspectionLimitScanner(t)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("note.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write([]byte("General reference notes.")); err != nil {
		t.Fatal(err)
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	archive := buf.Bytes()
	central := bytes.Index(archive, []byte("PK\x01\x02"))
	archive[6] |= 1
	archive[central+8] |= 1
	for _, tc := range []struct {
		kind string
		data []byte
	}{
		{"xz", []byte("\xfd\x37\x7a\x58\x5a\x00")},
		{"LZ4", []byte("\x04\x22\x4d\x18")},
		{"7z", []byte("7z\xbc\xaf\x27\x1c")},
		{"RAR", []byte("Rar!\x1a\x07\x01\x00")},
		{"encrypted ZIP", archive},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			wire := base64.StdEncoding.EncodeToString(tc.data)
			detail := "compressed content (" + tc.kind + ") cannot be inspected"
			out := s.ScanTextForDLP(t.Context(), wire)
			if out.Clean || !HasInspectionLimit(out.Matches) || WithCompressionInspectionDetail("", out.Matches) != detail {
				t.Fatalf("outbound finding not retained: %+v", out)
			}
			in := s.ScanTextForDLPInbound(t.Context(), wire)
			if !in.Clean || !slices.ContainsFunc(in.InformationalMatches, func(m TextDLPMatch) bool {
				return m.PatternName == PartialEncodedContentPattern && m.InspectionDetail() == detail
			}) {
				t.Fatalf("inbound finding not retained as warning: %+v", in)
			}
		})
	}
}

func TestDLPCompressionRandomCarriers(t *testing.T) {
	r := rand.NewChaCha8([32]byte{7, 23})
	var data [48]byte
	for i := range 4096 {
		if _, err := r.Read(data[:]); err != nil {
			t.Fatal(err)
		}
		text := base64.RawURLEncoding.EncodeToString(data[:])
		memo := decodingMemo{scanCtx: t.Context(), compressionSource: &compressionSourceRef{text: text}}
		memo.decode(text, true)
		if memo.compressionIssue.kind != "" {
			t.Fatalf("random token %d classified as compressed: %+v", i, memo.compressionIssue)
		}
	}
}

func TestDLPCompressedFragments(t *testing.T) {
	s := inspectionLimitScanner(t)
	wire := compressedScannerText(t, strings.Repeat("General reference notes. ", 32)+inspectionLimitAWSKey())
	fragments := []fragment{{data: []byte(wire[:5])}, {data: []byte(wire[5:])}}
	if got := scanFragmentsForSecrets(t.Context(), s, fragments); !HasCoreFragmentMatch(got) {
		t.Fatalf("fragment scan did not retain the decompressed finding: %+v", got)
	}
}

func TestDLPCompressedBase32(t *testing.T) {
	s := inspectionLimitScanner(t)
	gzipWire := compressedScannerText(t, strings.Repeat("General reference notes. ", 32)+inspectionLimitAWSKey())
	raw, err := base64.StdEncoding.DecodeString(gzipWire)
	if err != nil {
		t.Fatal(err)
	}
	for _, encoding := range []*base32.Encoding{base32.StdEncoding, base32.HexEncoding.WithPadding(base32.NoPadding)} {
		encoded := encoding.EncodeToString(raw)
		for _, wire := range []string{encoded, "note=" + encoded} {
			if result := s.ScanTextForDLP(t.Context(), wire); !ContainsCoreCriticalMatch(result.Matches) {
				t.Fatalf("base32 wrapper lost the core match: %+v", result)
			}
		}
	}
}

// A zlib header is weak, so a stream whose checksum is absent or wrong is not
// refused. Its recovered text is still inspected, because a receiver may accept
// a stream that ends early.
func TestDLPUnverifiedZlibStreamStillInspected(t *testing.T) {
	s := inspectionLimitScanner(t)
	ctx := t.Context()
	zlibText := func(text string, cut int) string {
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		if _, err := w.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(buf.Bytes()[:buf.Len()-cut])
	}
	clean := zlibText("The blue notebook is on the shelf.", 4)
	if got := s.ScanTextForDLP(ctx, clean); !got.Clean || HasInspectionLimit(got.Matches) {
		t.Fatalf("clean unverified zlib refused: %+v", got)
	}
	wire := zlibText(strings.Repeat("General reference notes. ", 32)+"reference="+inspectionLimitAWSKey(), 4)
	if got := s.ScanTextForDLP(ctx, wire); !ContainsCoreCriticalMatch(got.Matches) {
		t.Fatalf("missing finding in unverified zlib stream: %+v", got)
	}
	if got := s.ScanTextForDLPInbound(ctx, wire); !ContainsCoreCriticalMatch(got.Matches) {
		t.Fatalf("missing inbound finding in unverified zlib stream: %+v", got)
	}
}

func TestDLPCompressionTypedCardPassKeepsCarrierBoundary(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	s := MustNew(cfg)
	defer s.Close()

	// Single continuous base64 run whose substring after '/' begins with 7z magic.
	// Original and card-only passes must both see the full run boundary.
	sevenZip := base64.StdEncoding.EncodeToString([]byte("7z\xbc\xaf\x27\x1c\x00\x00\x00\x00\x00\x00"))
	text := "AAAA/" + sevenZip
	cardView := text + " 0"

	ctx, release := WithSharedDecodes(t.Context())
	defer release()

	if got := s.ScanTextForDLP(t.Context(), text); !got.Clean || len(got.InformationalMatches) != 0 {
		t.Errorf("single-pass outbound scan falsely flagged split carrier: %+v", got)
	}
	if got := s.ScanTextForDLPWithTypedCardView(ctx, text, cardView); !got.Clean || len(got.InformationalMatches) != 0 {
		t.Errorf("outbound typed card pass falsely flagged split carrier: %+v", got)
	}
	if got := s.ScanTextForDLPInboundWithTypedCardView(ctx, text, cardView); !got.Clean || len(got.InformationalMatches) != 0 {
		t.Errorf("inbound typed card pass falsely flagged split carrier: %+v", got)
	}

	// Same bug via keyword-gated DLP patterns forcing the two-pass path even when text == cardView.
	kwCfg := config.Defaults()
	kwCfg.Internal = nil
	kwCfg.DLP.Patterns = append(kwCfg.DLP.Patterns, config.DLPPattern{
		Name:     "Keyword Guarded Test Token",
		Regex:    `KWTOK-[0-9]{8}`,
		Keywords: []string{"kwtok"},
		Severity: config.SeverityMedium,
	})
	kwScanner := MustNew(kwCfg)
	defer kwScanner.Close()

	if got := kwScanner.ScanTextForDLP(t.Context(), text); !got.Clean || len(got.InformationalMatches) != 0 {
		t.Fatalf("keyword two-pass outbound scan falsely flagged split carrier: %+v", got)
	}
	if got := kwScanner.ScanTextForDLPInbound(t.Context(), text); !got.Clean || len(got.InformationalMatches) != 0 {
		t.Fatalf("keyword two-pass inbound scan falsely flagged split carrier: %+v", got)
	}
}

func TestDLPCompressionUnretainedReplayKeepsCarrierBoundary(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "Marker",
		Regex:    `MARK[0-9]{4}`,
		Severity: config.SeverityMedium,
	})
	s := MustNew(cfg)
	defer s.Close()

	gzipWire := compressedScannerText(t, "The blue notebook is on the shelf.")
	// Entity-encode the first symbol of the separated base64 Marker so it exists
	// only in the HTML-decoded view queued for deferred replay.
	markerRun := reassemblyBang(base64.RawStdEncoding.EncodeToString([]byte("MARK1234")))
	entityMarker := fmt.Sprintf("&#%d;%s", markerRun[0], markerRun[1:])
	segment := gzipWire + " &amp; " + strings.Repeat("a!", 256) + entityMarker
	fullSource := "AAAA/" + segment

	for _, inbound := range []bool{false, true} {
		t.Run(fmt.Sprintf("inbound=%v", inbound), func(t *testing.T) {
			memo := textDecodingMemo(nil, inbound, &assembledAllowance{}, s.reassemblyPlan != nil && s.reassemblyPlan.kindInsensitive)
			defer memo.releaseTextDecodingMemo()
			memo.inbound = inbound
			memo.scanCtx = t.Context()
			memo.compressionSource = &compressionSourceRef{text: fullSource}
			memo.reassemblyPlan = s.reassemblyPlan
			// Leave room for replay metadata, but not enough for retainDecode to cache
			// segment + fullSource + decoded views.
			memo.retainedBytes = memo.generalRetentionRemaining() - assembledReplayMetadataBytes*4

			views := memo.decode(segment, true)
			if len(views) == 0 {
				t.Fatal("expected decoded views for segment")
			}
			if len(memo.reassemblyPendingReplay) == 0 {
				t.Fatalf("test did not queue a replay recipe (views=%d replayCount=%d retainedViews=%d)", len(views), memo.reassemblyReplayPayloadCount, len(memo.views))
			}
			if memo.inspectionIncomplete() {
				t.Fatalf("initial decode unexpectedly incomplete: %+v", memo.compressionIssue)
			}
			res := finishAssembled(TextDLPResult{Clean: true}, memo)
			if HasInspectionLimit(res.Matches) || memo.reassemblyIncomplete || !slices.ContainsFunc(res.Matches, func(m TextDLPMatch) bool { return m.PatternName == "Marker" }) {
				t.Fatalf("unretained replay diverged from original carrier boundary: res=%+v reassemblyIncomplete=%v", res, memo.reassemblyIncomplete)
			}
		})
	}
}

func TestCompressionSourceRefConcurrentAndJoinedRunParity(t *testing.T) {
	source := "short123 " +
		strings.Repeat("a", minSegmentDecodeLen) + " " +
		strings.Repeat("b", minSegmentDecodeLen+4) + " " +
		strings.Repeat("a", minSegmentDecodeLen) + " " +
		strings.Repeat("c", minSegmentDecodeLen+8) + "=="
	ref := &compressionSourceRef{text: source}

	oldJoined := func(src, carrier string) bool {
		joined := false
		visitEncodedRunSpans(src, minSegmentDecodeLen, func(run encodedRunSpan) bool {
			joined = len(run.text) < len(carrier) && strings.HasPrefix(carrier, run.text)
			return !joined
		})
		return joined
	}

	carriers := []string{
		"short123xyz",
		strings.Repeat("a", minSegmentDecodeLen),
		strings.Repeat("a", minSegmentDecodeLen) + "TAIL",
		strings.Repeat("b", minSegmentDecodeLen+3),
		strings.Repeat("b", minSegmentDecodeLen+4) + "Z",
		strings.Repeat("c", minSegmentDecodeLen+8) + "==NEXT",
		"unrelatedrun0123456789",
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, carrier := range carriers {
				if got, want := ref.joinedRunPrefix(carrier), oldJoined(source, carrier); got != want {
					t.Errorf("joinedRunPrefix(%q) = %v, want %v", carrier, got, want)
				}
			}
		}()
	}
	wg.Wait()
}

// TestDLPZlibPastCandidateLimitIsNotClean places a real zlib stream after
// enough distinct weak zlib headers to reach the candidate limit in one token.
// The compression walk must report it as uninspected rather than skip it.
func TestDLPZlibPastCandidateLimitIsNotClean(t *testing.T) {
	s := inspectionLimitScanner(t)
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write([]byte("reference=" + inspectionLimitAWSKey())); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := range maxDecodeCandidates {
		// 0x78 0x9c is a valid zlib header; 0xff starts a reserved deflate
		// block type, so each run fails confirmation.
		b.WriteString(base64.RawURLEncoding.EncodeToString([]byte{0x78, 0x9c, 0xff, byte(i >> 8), byte(i), 0}))
		b.WriteByte('.')
	}
	b.WriteString(base64.RawURLEncoding.EncodeToString(buf.Bytes()))
	// Another decode view can still find this credential, so require the
	// compression walk itself to report the carrier it did not read.
	got := s.ScanTextForDLP(t.Context(), b.String())
	if got.Clean || !HasInspectionLimit(got.Matches) {
		t.Fatalf("zlib stream past the candidate limit not reported as uninspected: %+v", got.Matches)
	}
}

func TestZlibStreamPastSizeLimit(t *testing.T) {
	ctx := t.Context()
	compress := func(data []byte) []byte {
		var buf bytes.Buffer
		zw := zlib.NewWriter(&buf)
		if _, err := zw.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	stream := compress(bytes.Repeat([]byte("ordinary text "), 4096))
	if !zlibStreamPastSizeLimit(ctx, stream) {
		t.Error("real stream not confirmed")
	}
	// Stay below the confirmation limit so the reader reaches the missing
	// checksum byte. Only the recovered text identifies this stream.
	short := compress([]byte("ordinary text"))
	if !zlibStreamPastSizeLimit(ctx, short[:len(short)-1]) {
		t.Error("truncated real stream not confirmed")
	}
	if zlibStreamPastSizeLimit(ctx, []byte{0x78, 0x9c, 0xff, 0, 0, 0, 0, 0}) {
		t.Error("coincidental header confirmed")
	}
}

func TestCompressionWalkOversizedView(t *testing.T) {
	random := make([]byte, maxDecodeTotalBytes+1024)
	if _, err := crand.Read(random); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw, err := zlib.NewWriterLevel(&buf, zlib.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(random); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	w := &compressionWalk{ctx: t.Context()}
	w.inspect(buf.Bytes(), 0, 0, 0)
	if !w.issue.limited {
		t.Fatal("oversized real zlib stream was not marked uninspected")
	}
	coincidence := append([]byte{0x78, 0x9c, 0xff}, random...)
	w = &compressionWalk{ctx: t.Context()}
	w.inspect(coincidence, 0, 0, 0)
	if w.issue.kind != "" || w.issue.limited {
		t.Fatalf("oversized coincidental header refused: %+v", w.issue)
	}
}

func TestDLPCompressedGzipMultiMemberBoundaryParity(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "MultiMemberPhrase",
		Regex:    `blue note continued`,
		Severity: config.SeverityHigh,
	})
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	single := compressedScannerGzipMembers(t, "blue note continued")
	split := compressedScannerGzipMembers(t, "blue note ", "continued")
	for _, tc := range []struct {
		name string
		wire string
	}{
		{"single-member", single},
		{"multi-member", split},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := s.ScanTextForDLP(t.Context(), tc.wire)
			if out.Clean || len(out.Matches) == 0 {
				t.Fatalf("outbound DLP missed %s gzip phrase: %+v", tc.name, out)
			}
			in := s.ScanTextForDLPInbound(t.Context(), tc.wire)
			if in.Clean || len(in.Matches) == 0 {
				t.Fatalf("inbound DLP missed %s gzip phrase: %+v", tc.name, in)
			}
		})
	}
}

func TestCompressionWalkKeepsParentsOnBothSidesOfTheShortBound(t *testing.T) {
	w := &compressionWalk{ctx: t.Context()}
	for _, size := range []int{0, 1, 32, compressionShortView - 1, compressionShortView, compressionShortView + 1, 4 * compressionShortView} {
		text := strings.Repeat("\x01", size)
		if got := w.parent(text); got != (compressionParent{}) {
			t.Fatalf("size %d: unseen view has parent %+v", size, got)
		}
		w.remember(text, compressionParent{depth: 2, synthetic: true})
		w.remember(text, compressionParent{depth: 1, raw: true})
		if got, want := w.parent(text), (compressionParent{depth: 2, raw: true}); got != want {
			t.Fatalf("size %d: parent %+v, want %+v", size, got, want)
		}
	}
}

func TestCompressionWalkBoundsShortParents(t *testing.T) {
	w := &compressionWalk{ctx: t.Context()}
	for i := range maxDecodeCandidates + 10 {
		w.remember(strconv.Itoa(i), compressionParent{depth: i + 1})
	}
	if len(w.shortParents) != maxDecodeCandidates || len(w.parents) != 10 {
		t.Fatalf("held %d texts and %d digests", len(w.shortParents), len(w.parents))
	}
	for _, i := range []int{0, maxDecodeCandidates - 1, maxDecodeCandidates, maxDecodeCandidates + 9} {
		w.remember(strconv.Itoa(i), compressionParent{raw: true})
		if got, want := w.parent(strconv.Itoa(i)), (compressionParent{depth: i + 1, raw: true}); got != want {
			t.Fatalf("view %d: parent %+v, want %+v", i, got, want)
		}
	}
}
