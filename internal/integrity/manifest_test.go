// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package integrity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestLoadVerifiedSignatureBoundaries(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "manifest.json")
	if _, err := LoadVerified(path, signing.VerifyKey{Ed25519: pub}); err == nil || !strings.Contains(err.Error(), "reading manifest") {
		t.Fatalf("missing manifest: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"files":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadVerified(path, signing.VerifyKey{Ed25519: pub}); err == nil {
		t.Fatal("missing signature accepted")
	}
	if err := signing.SaveSignature(ed25519.Sign(priv, []byte("other")), path+signing.SigExtension); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadVerified(path, signing.VerifyKey{Ed25519: pub}); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("wrong signature: %v", err)
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.SaveSignature(ed25519.Sign(priv, data), path+signing.SigExtension); err != nil {
		t.Fatal(err)
	}
	if manifest, err := LoadVerified(path, signing.VerifyKey{Ed25519: pub}); err != nil || manifest.Version != 1 {
		t.Fatalf("valid signature: %+v, %v", manifest, err)
	}
}

func TestHashFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.txt")

	content := "hello, integrity\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	entry, err := HashFile(path)
	if err != nil {
		t.Fatalf("HashFile: %v", err)
	}

	if entry.SHA256 == "" {
		t.Error("expected non-empty SHA256")
	}
	if entry.Size != int64(len(content)) {
		t.Errorf("expected size %d, got %d", len(content), entry.Size)
	}
	if entry.Mode != "0600" {
		t.Errorf("expected mode 0600, got %s", entry.Mode)
	}
}

func TestHashFile_Deterministic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "det.txt")

	if err := os.WriteFile(path, []byte("same content"), 0o600); err != nil {
		t.Fatal(err)
	}

	e1, err := HashFile(path)
	if err != nil {
		t.Fatal(err)
	}

	e2, err := HashFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if e1.SHA256 != e2.SHA256 {
		t.Error("expected identical hashes for same content")
	}
}

func TestHashFile_Empty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.txt")

	if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	entry, err := HashFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// SHA256 of empty input is well-known.
	const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if entry.SHA256 != emptySHA256 {
		t.Errorf("expected empty file hash %s, got %s", emptySHA256, entry.SHA256)
	}
	if entry.Size != 0 {
		t.Errorf("expected size 0, got %d", entry.Size)
	}
}

func TestHashFile_Nonexistent(t *testing.T) {
	_, err := HashFile("/nonexistent/file.txt")
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}

func TestManifest_SaveLoad_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")

	now := time.Now().UTC().Truncate(time.Second)
	original := &Manifest{
		Version: ManifestVersion,
		Created: now,
		Updated: now,
		Files: map[string]FileEntry{
			"README.md":   {SHA256: "abc123", Size: 100, Mode: "0644"},
			"src/main.go": {SHA256: "def456", Size: 200, Mode: "0644"},
		},
		Excludes: []string{"*.log", ".git/**"},
	}

	if err := original.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if loaded.Version != original.Version {
		t.Errorf("version: got %d, want %d", loaded.Version, original.Version)
	}
	if !loaded.Created.Equal(original.Created) {
		t.Errorf("created: got %v, want %v", loaded.Created, original.Created)
	}
	if len(loaded.Files) != len(original.Files) {
		t.Errorf("files count: got %d, want %d", len(loaded.Files), len(original.Files))
	}
	for path, expected := range original.Files {
		actual, ok := loaded.Files[path]
		if !ok {
			t.Errorf("missing file entry: %s", path)
			continue
		}
		if actual.SHA256 != expected.SHA256 {
			t.Errorf("%s SHA256: got %s, want %s", path, actual.SHA256, expected.SHA256)
		}
	}
	if len(loaded.Excludes) != len(original.Excludes) {
		t.Errorf("excludes count: got %d, want %d", len(loaded.Excludes), len(original.Excludes))
	}
}

func TestManifest_Save_Permissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")

	m := &Manifest{
		Version: ManifestVersion,
		Files:   map[string]FileEntry{},
	}

	if err := m.Save(path); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Errorf("expected permissions 0600, got %04o", info.Mode().Perm())
	}
}

func TestManifest_Save_ValidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")

	m := &Manifest{
		Version: ManifestVersion,
		Files: map[string]FileEntry{
			"test.txt": {SHA256: "abc", Size: 10, Mode: "0644"},
		},
		Excludes: []string{"*.log"},
	}

	if err := m.Save(path); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Errorf("saved manifest is not valid JSON: %v", err)
	}
}

func TestLoad_Nonexistent(t *testing.T) {
	_, err := Load("/nonexistent/manifest.json")
	if err == nil {
		t.Error("expected error for nonexistent manifest")
	}
}

func TestLoad_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")

	if err := os.WriteFile(path, []byte("{invalid json}"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestLoad_PermissionPolicy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on Windows")
	}
	body := []byte(`{"version":1,"files":{}}`)
	for _, tt := range []struct {
		name    string
		mode    os.FileMode
		wantErr bool
	}{
		{name: "world readable is allowed", mode: 0o644},
		{name: "group writable is rejected", mode: 0o620, wantErr: true},
		{name: "world writable is rejected", mode: 0o602, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "manifest.json")
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tt.mode); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Load mode %04o error = %v, wantErr=%v", tt.mode, err, tt.wantErr)
			}
		})
	}
}

func TestLoad_RejectsDuplicateAndOversizedManifest(t *testing.T) {
	for _, tt := range []struct {
		name string
		body []byte
		want string
	}{
		{name: "duplicate files", body: []byte(`{"version":1,"files":{},"files":{"tool":{"sha256":"bad"}}}`), want: "duplicate object key"},
		// A run of "x" is not JSON, so the decoder rejects it with or without the
		// size ceiling and the case proves nothing. Pad valid JSON with
		// insignificant whitespace so exceeding maxManifestBytes is the only
		// reason this can fail, and match the message so a decode error cannot
		// masquerade as a size rejection.
		{
			name: "oversized valid prefix",
			body: append([]byte(`{"version":1,"files":{}}`), bytes.Repeat([]byte(" "), maxManifestBytes)...),
			want: "exceeds",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "manifest.json")
			if err := os.WriteFile(path, tt.body, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil {
				t.Fatal("Load accepted hostile integrity manifest")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestLoad_WrongVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")

	data := `{"version":99,"files":{}}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if err == nil {
		t.Error("expected error for wrong manifest version")
	}
}

func TestSave_TargetIsDirectory(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "subdir")
	if err := os.MkdirAll(target, 0o750); err != nil {
		t.Fatal(err)
	}

	m := &Manifest{Version: ManifestVersion, Files: map[string]FileEntry{}}
	// Rename(tempFile, directory) fails with EISDIR on Linux.
	err := m.Save(target)
	if err == nil {
		t.Fatal("expected error when target path is a directory")
	}
}

func TestHashFile_Directory(t *testing.T) {
	dir := t.TempDir()

	// Passing a directory to HashFile - io.Copy from dir fd fails with EISDIR.
	_, err := HashFile(dir)
	if err == nil {
		t.Fatal("expected error when hashing a directory")
	}
}

func TestSave_BadDirectory(t *testing.T) {
	m := &Manifest{
		Version: ManifestVersion,
		Files:   map[string]FileEntry{},
	}

	err := m.Save("/nonexistent/dir/manifest.json")
	if err == nil {
		t.Fatal("expected error for non-existent directory")
	}
}

func TestSave_ReadOnlyDirectory(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("cannot test permission errors as root")
	}
	dir := t.TempDir()
	roDir := filepath.Join(dir, "readonly")
	if err := os.Mkdir(roDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) }) //nolint:gosec // restore for cleanup

	m := &Manifest{Version: ManifestVersion, Files: map[string]FileEntry{}}
	err := m.Save(filepath.Join(roDir, "manifest.json"))
	if err == nil {
		t.Fatal("expected error when directory is read-only")
	}
}

func TestSave_Overwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")

	m1 := &Manifest{
		Version: ManifestVersion,
		Files:   map[string]FileEntry{"a.txt": {SHA256: "abc", Size: 10, Mode: "0600"}},
	}
	if err := m1.Save(path); err != nil {
		t.Fatal(err)
	}

	m2 := &Manifest{
		Version: ManifestVersion,
		Files:   map[string]FileEntry{"b.txt": {SHA256: "def", Size: 20, Mode: "0600"}},
	}
	if err := m2.Save(path); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded.Files["b.txt"]; !ok {
		t.Error("expected b.txt in manifest after overwrite")
	}
	if _, ok := loaded.Files["a.txt"]; ok {
		t.Error("unexpected a.txt in manifest after overwrite")
	}
}

func TestLoad_NilFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")

	data := `{"version":1}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if err == nil {
		t.Error("expected error for manifest with null files")
	}
}

func TestSave_OversizedLinkManifestPreservesBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultManifestFile)
	m := &Manifest{Version: ManifestVersion, Files: map[string]FileEntry{}}
	if err := m.Save(path); err != nil {
		t.Fatal(err)
	}

	// The limit applies to the encoded manifest, including JSON escapes.
	target := strings.Repeat("&", 2048)
	for i := 0; i*len(target)*len(`\u0026`) < maxManifestBytes; i++ {
		m.Files[strconv.Itoa(i)] = FileEntry{Symlink: target}
	}
	if err := m.Save(path); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected a size error, got %v", err)
	}
	if saved, err := Load(path); err != nil || len(saved.Files) != 0 {
		t.Fatalf("original baseline was lost: %v", err)
	}
}

func TestManifestVersionCarriesItsContent(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != ManifestVersion {
		t.Fatalf("generated manifest version = %d, want %d", m.Version, ManifestVersion)
	}
	link := FileEntry{SHA256: "ab", Size: 1, Symlink: "t"}
	for _, tc := range []struct {
		name string
		m    Manifest
		want int
	}{
		// Saving an old manifest must not claim coverage it never had.
		{"plain stays old", Manifest{Version: 1, Files: map[string]FileEntry{}}, 1},
		{"symlink", Manifest{Version: 1, Files: map[string]FileEntry{"l": link}}, ManifestVersionSymlinks},
		{"git directory", Manifest{Version: 1, Files: map[string]FileEntry{}, GitDirs: []string{".git"}}, ManifestVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mPath := filepath.Join(t.TempDir(), DefaultManifestFile)
			if err := tc.m.Save(mPath); err != nil {
				t.Fatal(err)
			}
			loaded, err := Load(mPath)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.Version != tc.want {
				t.Fatalf("saved version = %d, want %d", loaded.Version, tc.want)
			}
		})
	}
}

func TestParseManifestGitDirs(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"listed", `{"version":3,"files":{},"git_dirs":[".git","sub/.git"]}`, ""},
		{"none", `{"version":3,"files":{}}`, ""},
		{"null", `{"version":3,"files":{},"git_dirs":null}`, ""},
		{"version 1", `{"version":1,"files":{},"git_dirs":[".git"]}`, "cannot carry"},
		{"version 2", `{"version":2,"files":{},"git_dirs":[".git"]}`, "cannot carry"},
		{"root", `{"version":3,"files":{},"git_dirs":["."]}`, "not a path inside"},
		{"empty", `{"version":3,"files":{},"git_dirs":[""]}`, "not a path inside"},
		{"parent", `{"version":3,"files":{},"git_dirs":["../.git"]}`, "not a path inside"},
		{"absolute", `{"version":3,"files":{},"git_dirs":["/.git"]}`, "not a path inside"},
		{"unclean", `{"version":3,"files":{},"git_dirs":["a//.git"]}`, "not a path inside"},
		{"duplicate", `{"version":3,"files":{},"git_dirs":[".git",".git"]}`, "not sorted and unique"},
		{"unsorted", `{"version":3,"files":{},"git_dirs":["b/.git","a/.git"]}`, "not sorted and unique"},
		{"case alias", `{"version":3,"files":{},"Git_Dirs":[".git"]}`, "parsing manifest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseManifest([]byte(tc.body))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestParseManifestRejectsSymlinkEntriesAtVersion1(t *testing.T) {
	data := []byte(`{"version":1,"created":"2026-01-01T00:00:00Z","updated":"2026-01-01T00:00:00Z","files":{"l":{"sha256":"ab","size":1,"mode":"","symlink":"t"}},"excludes":null}`)
	if _, err := parseManifest(data); err == nil {
		t.Fatal("expected version 1 manifest with a symlink entry to be rejected")
	}
	data = []byte(`{"version":4,"created":"2026-01-01T00:00:00Z","updated":"2026-01-01T00:00:00Z","files":{},"excludes":null}`)
	if _, err := parseManifest(data); err == nil {
		t.Fatal("expected unknown version to be rejected")
	}
}

func TestLoadVerifiedPairedSignatureBounds(t *testing.T) {
	ks := signing.NewKeystore(t.TempDir())
	if _, err := ks.GenerateAgent("tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.AddPartner("tester"); err != nil {
		t.Fatal(err)
	}
	key, err := ks.ResolveVerifyKey("tester")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), DefaultManifestFile)
	if err := (&Manifest{Version: ManifestVersion, Files: map[string]FileEntry{}}).Save(path); err != nil {
		t.Fatal(err)
	}
	sign := func() {
		t.Helper()
		if _, err := ks.SignFile("tester", path, ""); err != nil {
			t.Fatal(err)
		}
	}
	sign()
	if _, err := LoadVerified(path, key); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, suffix string
		limit        int
	}{
		{"classical", signing.SigExtension, signing.MaxSignatureFileBytes},
		{"partner", signing.SigExtension + signing.PartnerSigExtension, pqsig.MaxFileBytes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sign()
			if err := os.WriteFile(path+tc.suffix, []byte(strings.Repeat(" ", tc.limit+1)), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadVerified(path, key); err == nil || !strings.Contains(err.Error(), "exceeds") {
				t.Fatalf("oversize signature: %v", err)
			}
		})
	}
}
