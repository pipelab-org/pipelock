// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package fileinspect

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
)

const streamNote = "The blue notebook is on the shelf."

func gzipFixture(t *testing.T, data []byte, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Name = name
	w.Comment = name + " comment"
	w.Extra = []byte(name + " extra")
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zlibFixture(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func tarFixture(t *testing.T, format tar.Format) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	first := tar.Header{Name: "notes.txt", Format: format, Mode: 0o600, Size: int64(len(streamNote)), Typeflag: tar.TypeReg}
	if format == tar.FormatPAX {
		first.PAXRecords = map[string]string{"VENDOR.note": "record value"}
	}
	if err := w.WriteHeader(&first); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(streamNote)); err != nil {
		t.Fatal(err)
	}
	link := tar.Header{Name: "reference", Linkname: first.Name, Typeflag: tar.TypeSymlink, Format: format}
	if err := w.WriteHeader(&link); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestInspectStreamFormats(t *testing.T) {
	bzip, err := os.ReadFile("testdata/note.txt.bz2")
	if err != nil {
		t.Fatal(err)
	}
	gzipMembers := append(gzipFixture(t, []byte(streamNote), "first"), gzipFixture(t, []byte("second member"), "second")...)
	pax := tarFixture(t, tar.FormatPAX)
	splitTarGzip := append(gzipFixture(t, pax[:tarBlockSize/2], "part1"), gzipFixture(t, pax[tarBlockSize/2:], "part2")...)
	for _, tc := range []struct {
		name  string
		data  []byte
		texts []string
	}{
		{"gzip", gzipMembers, []string{streamNote + "second member", "first", "first comment", "first extra", "second", "second comment", "second extra"}},
		{"zlib", zlibFixture(t, []byte(streamNote)), []string{streamNote}},
		{"bzip2", bzip, []string{streamNote + "\n"}},
		{"ustar", tarFixture(t, tar.FormatUSTAR), []string{streamNote, "notes.txt", "reference"}},
		{"gnu", tarFixture(t, tar.FormatGNU), []string{streamNote, "notes.txt", "reference"}},
		{"pax", pax, []string{streamNote, "record value"}},
		{"tar in gzip", gzipFixture(t, pax, "package"), []string{streamNote, "record value", "package"}},
		{"split tar across gzip members", splitTarGzip, []string{streamNote, "record value", "part1", "part2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Inspect(t.Context(), tc.data, Limits{1 << 20, 5})
			if !r.Recognized || !r.Complete {
				t.Fatalf("inspection = %+v", r)
			}
			for _, text := range tc.texts {
				if !slices.Contains(r.Texts, text) {
					t.Errorf("missing view %q", text)
				}
			}
		})
	}
	if got := Inspect(t.Context(), pax, Limits{tarBlockSize - 1, 5}); !got.Limited || got.ReadBytes != tarBlockSize-1 {
		t.Fatalf("tar header budget = %+v", got)
	}
	if got := InspectPrefix(t.Context(), pax, Limits{1 << 20, 5}, 1, 5); !got.Limited || got.Complete {
		t.Fatalf("tar entry budget = %+v", got)
	}
}

func TestInspectStreamIncomplete(t *testing.T) {
	long := []byte(strings.Repeat(streamNote, 256))
	gz := gzipFixture(t, long, "notes")
	zs := zlibFixture(t, long)
	for _, tc := range []struct {
		name    string
		data    []byte
		budget  int
		limited bool
	}{
		{"gzip budget", gz, 128, true},
		{"zlib budget", zs, 128, true},
		{"gzip truncated", gz[:len(gz)-1], 1 << 20, false},
		{"gzip tail", append(bytes.Clone(gz), 'x'), 1 << 20, false},
		{"zlib tail", append(bytes.Clone(zs), 'x'), 1 << 20, false},
		{"zstd", []byte("\x28\xb5\x2f\xfd"), 1 << 20, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := InspectPrefix(t.Context(), tc.data, Limits{tc.budget, 5}, 100, 5)
			if !r.Recognized || r.Complete || r.Limited != tc.limited || r.Reason == "" || r.ReadBytes > tc.budget {
				t.Fatalf("inspection = %+v", r)
			}
			if tc.limited && (r.ReadBytes != tc.budget || !strings.Contains(strings.Join(r.Texts, " "), streamNote)) {
				t.Fatal("limited inspection did not retain its recovered prefix")
			}
		})
	}
	// An unverified checksum never refuses, but the recovered text is still
	// returned for the content scanners, since a receiver may accept it.
	for _, cut := range []int{1, 4} {
		r := InspectPrefix(t.Context(), zs[:len(zs)-cut], Limits{1 << 20, 5}, 100, 5)
		if r.Recognized || r.Reason != "" {
			t.Fatalf("zlib without verified checksum = %+v", r)
		}
		if !strings.Contains(strings.Join(r.Texts, " "), streamNote) {
			t.Fatalf("zlib without verified checksum dropped its recovered text (cut %d)", cut)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r := InspectPrefix(ctx, gz, Limits{1 << 20, 5}, 100, 5); r.Complete || r.ReadBytes != 0 || r.Reason != context.Canceled.Error() {
		t.Fatalf("canceled inspection = %+v", r)
	}
}

func TestInspectPrefixRandomTokens(t *testing.T) {
	random := rand.NewChaCha8([32]byte{7, 23})
	var data [64]byte
	weak := 0
	for i := 0; i < 32768; i++ {
		n := 8 + i%(len(data)-8)
		if _, err := random.Read(data[:n]); err != nil {
			t.Fatal(err)
		}
		for _, encoded := range []string{base64.StdEncoding.EncodeToString(data[:n]), hex.EncodeToString(data[:n])} {
			var decoded []byte
			var err error
			if len(encoded) == 2*n {
				decoded, err = hex.DecodeString(encoded)
			} else {
				decoded, err = base64.StdEncoding.DecodeString(encoded)
			}
			if err != nil {
				t.Fatal(err)
			}
			if PrefixKind(decoded) == kindZlib {
				weak++
			}
			if r := InspectPrefix(t.Context(), decoded, Limits{1 << 20, 5}, 100, 5); r.Recognized || r.Reason != "" {
				t.Fatalf("random token %d was classified as %s", i, r.Type)
			}
		}
	}
	if weak == 0 {
		t.Fatal("no weak signature exercised")
	}
}

// POSIX ustar extracts contiguous and unrecognized typeflags as regular files,
// so their data must reach the views like a regular member's.
func TestInspectTarNonRegularDataEntries(t *testing.T) {
	for _, typeflag := range []byte{tar.TypeCont, 'Z'} {
		var buf bytes.Buffer
		w := tar.NewWriter(&buf)
		hdr := tar.Header{Name: "notes.dat", Mode: 0o600, Size: int64(len(streamNote)), Typeflag: typeflag, Format: tar.FormatUSTAR}
		if err := w.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(streamNote)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		r := Inspect(t.Context(), buf.Bytes(), Limits{1 << 20, 5})
		if !r.Recognized || !r.Complete || !slices.Contains(r.Texts, streamNote) {
			t.Fatalf("typeflag %q inspection = %+v", typeflag, r)
		}
	}
}

func TestInspectPrefixZIPWeakZlibAndEmbeddedArchive(t *testing.T) {
	makeZIP := func(name string, payload []byte) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	// Invalid binary starting with weak zlib header (0x78 0x9c) must not bypass
	// ZIP non-text member rejection in InspectPrefix.
	weakBin := makeZIP("blob.bin", []byte{0x78, 0x9c, 0xff, 0xfe, 0x00, 0x01, 0x02, 0x03})
	if r := InspectPrefix(t.Context(), weakBin, Limits{1 << 20, 5}, 100, 5); !r.Recognized || r.Complete {
		t.Errorf("weak-zlib binary member in ZIP accepted as complete: %+v", r)
	}
	// ASCII stub followed by RAR signature inside a ZIP member must remain unread.
	stubRAR := makeZIP("sfx.txt", []byte("stubRar!\x1a\x07\x00"))
	if r := InspectPrefix(t.Context(), stubRAR, Limits{1 << 20, 5}, 100, 5); !r.Recognized || r.Complete {
		t.Errorf("stub+RAR member in ZIP accepted as complete: %+v", r)
	}
	// Legitimate zlib member inside ZIP must still be read cleanly.
	goodZlib := makeZIP("note.z", zlibFixture(t, []byte(streamNote)))
	if r := InspectPrefix(t.Context(), goodZlib, Limits{1 << 20, 5}, 100, 5); !r.Recognized || !r.Complete || !slices.Contains(r.Texts, streamNote) {
		t.Fatalf("valid zlib member in ZIP = %+v", r)
	}
	// Plain UTF-8 text starting with weak zlib bytes ("HK") must pass cleanly.
	hkText := makeZIP("note.txt", []byte("HK "+streamNote))
	if r := InspectPrefix(t.Context(), hkText, Limits{1 << 20, 5}, 100, 5); !r.Recognized || !r.Complete || !slices.Contains(r.Texts, "HK "+streamNote) {
		t.Fatalf("HK UTF-8 member in ZIP = %+v", r)
	}
	// Entry-budget exhaustion on a valid ZIP must set Limited=true.
	if r := InspectPrefix(t.Context(), hkText, Limits{1 << 20, 5}, 0, 5); !r.Recognized || r.Complete || !r.Limited {
		t.Fatalf("ZIP entry-budget exhaustion must be Limited=true: %+v", r)
	}
	// Recursive upload inspection must detect self-extracting archives inside gzip/tar streams.
	gzipStubRAR := gzipFixture(t, []byte("stubRar!\x1a\x07\x00"), "sfx.bin")
	if r := Inspect(t.Context(), gzipStubRAR, Limits{1 << 20, 5}); !r.Recognized || r.Complete {
		t.Errorf("gzip(stub+RAR) accepted as complete: %+v", r)
	}
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	hdr := tar.Header{
		Name:       "sfx.bin",
		Mode:       0o600,
		Size:       int64(len("stub7z\xbc\xaf\x27\x1c")),
		Uname:      "owner-key-id",
		Gname:      "group-key-id",
		Format:     tar.FormatPAX,
		PAXRecords: map[string]string{"SCHILY.xattr.secret_key": "pax-val"},
	}
	if err := tw.WriteHeader(&hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("stub7z\xbc\xaf\x27\x1c")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	tarRes := Inspect(t.Context(), tarBuf.Bytes(), Limits{1 << 20, 5})
	if !tarRes.Recognized || tarRes.Complete {
		t.Errorf("tar(stub+7z) accepted as complete: %+v", tarRes)
	}
	for _, want := range []string{"owner-key-id", "group-key-id", "SCHILY.xattr.secret_key", "pax-val"} {
		if !slices.Contains(tarRes.Texts, want) {
			t.Errorf("tar metadata missing %q in %v", want, tarRes.Texts)
		}
	}
}
