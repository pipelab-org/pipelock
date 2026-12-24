// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// uploadText is ordinary text of size bytes with carrier in the middle.
func uploadText(rng *rand.Rand, size int, carrier string) string {
	text := ordinaryText(rng, "prose", size)
	at := strings.LastIndexAny(text[:len(text)/2], " \n") + 1
	return text[:at] + carrier + " " + text[at:]
}

func gzipText(text string) []byte {
	var file bytes.Buffer
	archive := gzip.NewWriter(&file)
	_, _ = archive.Write([]byte(text))
	_ = archive.Close()
	return file.Bytes()
}

// TestLargeTextKeepsUploadLimit holds the proof to the limit a request body has for
// reading its attachments. An attachment over the limit is reported, and one within
// it leaves less for the next, whichever way the text around it was cleared.
func TestLargeTextKeepsUploadLimit(t *testing.T) {
	proofs, full := inertTestScanner(t, false), inertTestScanner(t, false)
	full.textProofsOff = true
	proofs.inertSegmentsFor("").offered.Store(largeTextPayoff)
	rng := testrand.New(11, 4)
	read, over := 0, 0
	const contents = 3000
	// Next to some characters a file is found by the reader of compressed data alone,
	// and not by the decoders that read the words of a text.
	for _, around := range []string{" % ", "@%@", "a|%|b", "data:application/gzip;base64,%"} {
		for _, encode := range []func([]byte) string{base64.URLEncoding.EncodeToString, base32.StdEncoding.EncodeToString, hex.EncodeToString} {
			var texts []string
			for range 2 {
				attachment := encode(gzipText(ordinaryText(rng, "prose", contents)[:contents]))
				texts = append(texts, uploadText(rng, largeTextMinBytes, strings.Replace(around, "%", attachment, 1)))
			}
			texts = append(texts, texts[0]) // reading it again is free
			for _, limit := range []int{0, contents - 1, contents, 2*contents - 1, 2 * contents, maxDecodeTotalBytes} {
				type outcome struct {
					clean  [3]bool
					left   int
					reads  int
					reason string
				}
				scan := func(s *Scanner) (out outcome) {
					ctx, unread := WithHTTPUploadCompression(s.WithBodyFieldMemo(t.Context()), limit)
					for i, text := range texts {
						out.clean[i] = s.ScanTextForDLP(ctx, text).Clean
					}
					record := httpUploadCompressionFrom(ctx)
					out.left, out.reads, out.reason = record.remaining, len(record.reads), unread()
					return out
				}
				got, want := scan(proofs), scan(full)
				if got != want {
					t.Errorf("%q with a limit of %d: with the proof %+v, without it %+v", around, limit, got, want)
				}
				if want.clean == [3]bool{true, true, true} {
					read++
				} else {
					over++
				}
			}
		}
	}
	if read < 10 || over < 10 {
		t.Fatalf("one-sided cases: %d read, %d over the limit", read, over)
	}
}

// chanceHeader is a word that decodes to the first bytes of a compressed stream and
// a few bytes of contents, and to no stream.
func chanceHeader(t *testing.T) string {
	t.Helper()
	var stream bytes.Buffer
	writer, _ := zlib.NewWriterLevel(&stream, zlib.HuffmanOnly)
	_, _ = writer.Write([]byte("each page holds"))
	_ = writer.Close()
	return base64.RawStdEncoding.EncodeToString(stream.Bytes()[:12])
}

// TestLargeTextBooksChanceHeaders covers words that only look compressed. The proof
// clears the text around them and books what it read of them as the scan does.
func TestLargeTextBooksChanceHeaders(t *testing.T) {
	s, full := inertTestScanner(t, false), inertTestScanner(t, false)
	full.textProofsOff = true
	s.inertSegmentsFor("").offered.Store(largeTextPayoff)
	text := uploadText(testrand.New(2, 9), 6<<10, " "+chanceHeader(t))
	scan := func(s *Scanner, limit int) (context.Context, *uploadCompression) {
		ctx, _ := WithHTTPUploadCompression(t.Context(), limit)
		if result := s.ScanTextForDLP(ctx, text); !result.Clean {
			t.Fatalf("limit %d: ordinary text was not clean: %+v", limit, result.Matches)
		}
		return ctx, httpUploadCompressionFrom(ctx)
	}
	ctx, got := scan(s, 1<<20)
	_, want := scan(full, 1<<20)
	if want.remaining == 1<<20 || len(want.reads) == 0 {
		t.Fatal("the scan read nothing, so the case tests nothing")
	}
	if got.remaining != want.remaining || !reflect.DeepEqual(got.reads, want.reads) {
		t.Fatalf("booked %d bytes in %d reads, the scan %d in %d", 1<<20-got.remaining, len(got.reads), 1<<20-want.remaining, len(want.reads))
	}
	if !s.cleanLargeField(ctx, text, text, cleanTextPolicy{}) {
		t.Fatal("the proof does not apply, so the case tests nothing")
	}
	if got.remaining != want.remaining {
		t.Fatal("booked the same read twice")
	}
}

// TestLargeTextForgetsAttachments checks that nothing is remembered about a text
// with compressed data in it. A later body has a limit of its own to charge.
func TestLargeTextForgetsAttachments(t *testing.T) {
	for name, carrier := range map[string]string{
		"attachment": "a|" + base64.URLEncoding.EncodeToString(gzipText(strings.Repeat("quarterly operations summary. ", 20))) + "|b",
		"chance":     chanceHeader(t),
	} {
		t.Run(name, func(t *testing.T) {
			s := inertTestScanner(t, false)
			s.inertSegmentsFor("").offered.Store(largeTextPayoff)
			text := uploadText(testrand.New(2, 9), 6<<10, carrier)
			requester := WithCleanScanScope(t.Context(), "requester")
			read := func(ctx context.Context) bool {
				ctx, touched := withCleanScanCompressionObserver(ctx)
				if result := s.ScanTextForDLP(ctx, text); !result.Clean {
					t.Fatalf("ordinary text was not clean: %+v", result.Matches)
				}
				return touched.Load()
			}
			for body := range 2 {
				ctx := s.WithBodyFieldMemo(requester)
				for pass := range 3 {
					if !read(ctx) {
						t.Fatalf("body %d, pass %d: cleared without reading the compressed data", body, pass)
					}
				}
			}
		})
	}
}

// TestLargeTextBooksWhatOthersProved scans one body without a limit and then as an
// upload whose limit is too small. What the first scan proved must not stand in for
// the second one's reading, even after the upload booked something of its own.
func TestLargeTextBooksWhatOthersProved(t *testing.T) {
	s := inertTestScanner(t, false)
	s.inertSegmentsFor("").offered.Store(largeTextPayoff)
	rng := testrand.New(2, 9)
	attachment := "a|" + base64.URLEncoding.EncodeToString(gzipText(strings.Repeat("quarterly operations summary. ", 20))) + "|b"
	file, chance := uploadText(rng, 6<<10, attachment), uploadText(rng, 6<<10, " "+chanceHeader(t))
	body := s.WithBodyFieldMemo(t.Context())
	upload, _ := WithHTTPUploadCompression(body, 100)
	if !s.ScanTextForDLP(body, file).Clean || !s.ScanTextForDLP(upload, chance).Clean {
		t.Fatal("ordinary text was not clean")
	}
	if len(httpUploadCompressionFrom(upload).reads) == 0 {
		t.Fatal("the upload booked nothing, so the case tests nothing")
	}
	if s.ScanTextForDLP(upload, file).Clean {
		t.Fatal("cleared an attachment over the limit")
	}
}

// TestLargeTextReadsShortPiecesApart covers a URL that the proof hands to the full
// scan on its own. What that reads must not reach the record of an upload unless
// the whole text is proved, nor stand in for a later upload's own reading.
func TestLargeTextReadsShortPiecesApart(t *testing.T) {
	attachment := base64.RawURLEncoding.EncodeToString(gzipText(strings.Repeat("quarterly operations summary. ", 4)))
	for name, secret := range map[string]string{"file": attachment, "chance": chanceHeader(t)} {
		t.Run(name, func(t *testing.T) {
			s := inertTestScanner(t, false)
			s.inertSegmentsFor("").offered.Store(largeTextPayoff)
			link := "https://reader:" + secret + "@files.vendor.example/report"
			ctx, unread := WithHTTPUploadCompression(s.WithBodyFieldMemo(t.Context()), 1<<20)
			proof := newLargeText(ctx, &inertVerdicts{c: s.inertSegmentsFor("")}, cleanTextPolicy{}, len(link))
			if proof.cleanAlone(link) {
				t.Error("cleared a link with data that looks compressed")
			}
			if record := httpUploadCompressionFrom(ctx); record.remaining != 1<<20 || len(record.reads) != 0 || unread() != "" {
				t.Errorf("an unfinished proof used %d bytes and %d reads of the upload's record", 1<<20-record.remaining, len(record.reads))
			}
			if !proof.cleanAlone("https://reader@files.vendor.example/report") {
				t.Error("refused a link with nothing compressed in it")
			}
		})
	}
}

// TestLargeTextKeepsLimitedReads scans two texts with one word that looks compressed
// after the upload's limit left no room to tell whether it is. The full scan refuses
// both, and what a proof could read with room of its own must not change that.
func TestLargeTextKeepsLimitedReads(t *testing.T) {
	s, full := inertTestScanner(t, false), inertTestScanner(t, false)
	full.textProofsOff = true
	s.inertSegmentsFor("").offered.Store(largeTextPayoff)
	rng := testrand.New(2, 9)
	header := chanceHeader(t)
	for _, size := range []int{1 << 10, 6 << 10} { // a short text and a large one
		texts := []string{uploadText(rng, size, " "+header), uploadText(rng, size, " "+header)}
		refused, limits := 0, []int{0, 1, 2, 4, 5, 6, 64, zlibConfirmBytes}
		for _, limit := range limits {
			scan := func(s *Scanner) (clean [2]bool, left int) {
				ctx, _ := WithHTTPUploadCompression(s.WithBodyFieldMemo(t.Context()), limit)
				for i, text := range texts {
					clean[i] = s.ScanTextForDLP(ctx, text).Clean
				}
				return clean, httpUploadCompressionFrom(ctx).remaining
			}
			got, left := scan(s)
			want, wantLeft := scan(full)
			if got != want || left != wantLeft {
				t.Errorf("%d bytes, limit %d: with the proof %v and %d bytes left, without it %v and %d", size, limit, got, left, want, wantLeft)
			}
			if !want[1] {
				refused++
			}
		}
		if refused == 0 || refused == len(limits) {
			t.Fatalf("%d bytes: the full scan refused %d of %d limits: one-sided", size, refused, len(limits))
		}
	}
}
