// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	releasetrust "github.com/luckyPipewrench/pipelock/internal/release"
)

// releaseArchive builds an archive laid out like a published one. Each extra
// name adds an entry holding other bytes.
func releaseArchive(t *testing.T, name, executable string, extra ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	entries := [][2]string{{"README.md", "docs"}}
	for _, n := range extra {
		entries = append(entries, [2]string{n, "other"})
	}
	if strings.HasSuffix(name, ".zip") {
		if executable != "" {
			entries = append(entries, [2]string{"pipelock.exe", executable})
		}
		zw := zip.NewWriter(&buf)
		for _, e := range entries {
			w, err := zw.Create(e[0])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(e[1])); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	if executable != "" {
		entries = append(entries, [2]string{"pipelock", executable})
	}
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e[0], Mode: 0o600, Size: int64(len(e[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestArchivedBinarySHA256(t *testing.T) {
	const body = "the executable"
	for name, tc := range map[string]struct {
		file string
		data []byte
		ok   bool
	}{
		"tar":             {"a.tar.gz", releaseArchive(t, "a.tar.gz", body), true},
		"zip":             {"a.zip", releaseArchive(t, "a.zip", body), true},
		"tar nested":      {"a.tar.gz", releaseArchive(t, "a.tar.gz", body, "x/pipelock"), true},
		"tar missing":     {"a.tar.gz", releaseArchive(t, "a.tar.gz", ""), false},
		"zip missing":     {"a.zip", releaseArchive(t, "a.zip", ""), false},
		"tar two":         {"a.tar.gz", releaseArchive(t, "a.tar.gz", body, "pipelock"), false},
		"zip two":         {"a.zip", releaseArchive(t, "a.zip", body, "pipelock.exe"), false},
		"tar malformed":   {"a.tar.gz", []byte("x"), false},
		"zip malformed":   {"a.zip", []byte("x"), false},
		"tar cut short":   {"a.tar.gz", releaseArchive(t, "a.tar.gz", body)[:60], false},
		"missing on disk": {"", nil, false},
	} {
		path := filepath.Join(t.TempDir(), "missing.tar.gz")
		if tc.file != "" {
			path = filepath.Join(t.TempDir(), tc.file)
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		binary := "pipelock"
		if strings.HasSuffix(tc.file, ".zip") {
			binary = "pipelock.exe"
		}
		got, err := archivedBinarySHA256(path, binary)
		if (err == nil) != tc.ok || tc.ok && got != sha256Hex([]byte(body)) {
			t.Fatalf("%s: got %q, %v", name, got, err)
		}
	}
}

func TestManifestListsExecutablesAndRegistryArtifacts(t *testing.T) {
	dist, ed := buildDist(t, false)
	const image = "registry.vendor.example/team/pipelock"
	digest := "sha256:" + strings.Repeat("a", 64)
	generate := func(oci ...string) error {
		args := []string{"-dist", dist, "-tag", "v3.9.9", "-commit", "c", "-signer-key-id", ed}
		for _, o := range oci {
			args = append(args, "-oci", o)
		}
		return run(args, ioDiscard{}, ioDiscard{})
	}
	if err := generate(image+"@"+digest, image+"-init@"+digest); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dist, releasetrust.ManifestFile)) // #nosec G304 -- test-owned file
	if err != nil {
		t.Fatal(err)
	}
	var m releasetrust.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.OCI) != 2 || m.OCI[0] != (releasetrust.OCIArtifact{Name: image, Digest: digest}) || m.Assets[0].BinarySHA256 != sha256Hex([]byte("fake executable")) {
		t.Fatalf("manifest = %+v", m)
	}
	if err := generate("registry.vendor.example:5000/team/pipelock@" + digest); err != nil {
		t.Fatalf("registry with a port: %v", err)
	}
	for _, bad := range [][]string{
		{"registry.vendor.example:/team/pipelock@" + digest},
		{"registry.vendor.example/team:5000/pipelock@" + digest},
		{image},
		{image + ":3.9.9@" + digest},
		{"pipelock@" + digest},
		{image + "@sha256:abc"},
		{image + "@" + strings.Repeat("a", 64)},
		{image + "@" + digest, image + "@" + digest},
	} {
		if err := generate(bad...); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
