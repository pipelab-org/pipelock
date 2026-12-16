// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package integrity

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestGenerate_SimpleDirectory(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "README.md", "# Hello\n")
	writeFile(t, dir, "main.go", "package main\n")

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if m.Version != ManifestVersion {
		t.Errorf("version: got %d, want %d", m.Version, ManifestVersion)
	}
	if len(m.Files) != 2 {
		t.Errorf("expected 2 files, got %d", len(m.Files))
	}
	if _, ok := m.Files["README.md"]; !ok {
		t.Error("missing README.md in manifest")
	}
	if _, ok := m.Files["main.go"]; !ok {
		t.Error("missing main.go in manifest")
	}
}

func TestGenerate_NestedDirectories(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "top.txt", "top\n")
	mkdirAll(t, dir, "sub/deep")
	writeFile(t, dir, "sub/mid.txt", "mid\n")
	writeFile(t, dir, "sub/deep/bottom.txt", "bottom\n")

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	expected := []string{"top.txt", "sub/mid.txt", "sub/deep/bottom.txt"}
	if len(m.Files) != len(expected) {
		t.Fatalf("expected %d files, got %d", len(expected), len(m.Files))
	}
	for _, name := range expected {
		if _, ok := m.Files[name]; !ok {
			t.Errorf("missing %s in manifest", name)
		}
	}
}

func TestGenerate_EmptyDirectory(t *testing.T) {
	dir := t.TempDir()

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if len(m.Files) != 0 {
		t.Errorf("expected 0 files, got %d", len(m.Files))
	}
}

func TestGenerate_ExcludeGlobs(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "keep.txt", "keep\n")
	writeFile(t, dir, "skip.log", "skip\n")
	writeFile(t, dir, "also.log", "also skip\n")

	m, err := Generate(dir, []string{"*.log"})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if len(m.Files) != 1 {
		t.Errorf("expected 1 file, got %d", len(m.Files))
	}
	if _, ok := m.Files["keep.txt"]; !ok {
		t.Error("expected keep.txt in manifest")
	}
}

func TestGenerate_ExcludeRecursive(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "keep.txt", "keep\n")
	mkdirAll(t, dir, "vendor/pkg")
	writeFile(t, dir, "vendor/dep.go", "package dep\n")
	writeFile(t, dir, "vendor/pkg/sub.go", "package sub\n")

	m, err := Generate(dir, []string{"vendor/**"})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if len(m.Files) != 1 {
		t.Fatalf("expected 1 file, got %d: %v", len(m.Files), fileNames(m))
	}
	if _, ok := m.Files["keep.txt"]; !ok {
		t.Error("expected keep.txt in manifest")
	}
}

func TestGenerate_ExcludeDoublestarPrefix(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "keep.txt", "keep\n")
	mkdirAll(t, dir, "a/b")
	writeFile(t, dir, "a/test.log", "log\n")
	writeFile(t, dir, "a/b/test.log", "log\n")

	m, err := Generate(dir, []string{"**/*.log"})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if len(m.Files) != 1 {
		t.Fatalf("expected 1 file, got %d: %v", len(m.Files), fileNames(m))
	}
}

func TestGenerate_SkipsGitDir(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "keep.txt", "keep\n")
	mkdirAll(t, dir, ".git/objects")
	writeFile(t, dir, ".git/HEAD", "ref: refs/heads/main\n")
	writeFile(t, dir, ".git/objects/pack", "binary\n")

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if len(m.Files) != 1 {
		t.Fatalf("expected 1 file, got %d: %v", len(m.Files), fileNames(m))
	}
}

func TestGenerate_SkipsManifestFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "keep.txt", "keep\n")
	writeFile(t, dir, DefaultManifestFile, `{"version":1}`)

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if _, ok := m.Files[DefaultManifestFile]; ok {
		t.Error("manifest file should be excluded from its own contents")
	}
	if len(m.Files) != 1 {
		t.Errorf("expected 1 file, got %d", len(m.Files))
	}
}

func TestGenerate_RecordsSymlinks(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "real.txt", "real\n")

	if err := os.Symlink("real.txt", filepath.Join(dir, "link.txt")); err != nil {
		t.Skip("symlinks not supported on this platform")
	}

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	link, ok := m.Files["link.txt"]
	if !ok {
		t.Fatal("symlink should be recorded")
	}
	if link.Symlink != "real.txt" {
		t.Errorf("Symlink = %q, want %q", link.Symlink, "real.txt")
	}
	if link.Mode != "" {
		t.Errorf("Mode = %q, want empty for a link", link.Mode)
	}
	if link.SHA256 == m.Files["real.txt"].SHA256 {
		t.Error("link entry must not carry its target file's content hash")
	}
	if len(m.Files) != 2 {
		t.Errorf("expected 2 entries, got %d", len(m.Files))
	}
}

func TestGenerate_StoresExcludes(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "file.txt", "content\n")

	excludes := []string{"*.log", "tmp/**"}
	m, err := Generate(dir, excludes)
	if err != nil {
		t.Fatal(err)
	}

	if len(m.Excludes) != 2 {
		t.Errorf("expected 2 excludes, got %d", len(m.Excludes))
	}
}

func TestCheck_NoViolations(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "file.txt", "hello\n")

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	violations, err := Check(dir, m)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	if len(violations) != 0 {
		t.Errorf("expected 0 violations, got %d", len(violations))
	}
}

func TestCheck_Modified(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file.txt")
	writeFile(t, dir, "file.txt", "original\n")

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with the file.
	if err := os.WriteFile(path, []byte("tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	violations, err := Check(dir, m)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	if len(violations) != 1 {
		t.Fatalf("expected 1 violation, got %d", len(violations))
	}
	v := violations[0]
	if v.Path != "file.txt" {
		t.Errorf("expected path file.txt, got %s", v.Path)
	}
	if v.Type != ViolationModified {
		t.Errorf("expected type modified, got %s", v.Type)
	}
	if v.Expected == "" || v.Actual == "" {
		t.Error("expected both expected and actual hashes")
	}
	if v.Expected == v.Actual {
		t.Error("expected different hashes for modified file")
	}
}

func TestCheck_Added(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "original.txt", "original\n")

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Add a new file.
	writeFile(t, dir, "new.txt", "new file\n")

	violations, err := Check(dir, m)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	if len(violations) != 1 {
		t.Fatalf("expected 1 violation, got %d", len(violations))
	}
	v := violations[0]
	if v.Path != "new.txt" {
		t.Errorf("expected path new.txt, got %s", v.Path)
	}
	if v.Type != ViolationAdded {
		t.Errorf("expected type added, got %s", v.Type)
	}
}

func TestCheck_Removed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file.txt")
	writeFile(t, dir, "file.txt", "content\n")

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Delete the file.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	violations, err := Check(dir, m)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	if len(violations) != 1 {
		t.Fatalf("expected 1 violation, got %d", len(violations))
	}
	v := violations[0]
	if v.Path != "file.txt" {
		t.Errorf("expected path file.txt, got %s", v.Path)
	}
	if v.Type != ViolationRemoved {
		t.Errorf("expected type removed, got %s", v.Type)
	}
}

func TestCheck_MultipleViolations(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "modify.txt", "original\n")
	writeFile(t, dir, "delete.txt", "will be deleted\n")
	writeFile(t, dir, "keep.txt", "stays the same\n")

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Modify, delete, and add.
	if err := os.WriteFile(filepath.Join(dir, "modify.txt"), []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "delete.txt")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "added.txt", "surprise\n")

	violations, err := Check(dir, m)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	if len(violations) != 3 {
		t.Fatalf("expected 3 violations, got %d", len(violations))
	}

	types := map[ViolationType]bool{}
	for _, v := range violations {
		types[v.Type] = true
	}
	if !types[ViolationModified] {
		t.Error("expected a modified violation")
	}
	if !types[ViolationAdded] {
		t.Error("expected an added violation")
	}
	if !types[ViolationRemoved] {
		t.Error("expected a removed violation")
	}
}

func TestCheck_RespectsExcludes(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "tracked.txt", "tracked\n")

	m, err := Generate(dir, []string{"*.log"})
	if err != nil {
		t.Fatal(err)
	}

	// Add a .log file - should not appear as a violation.
	writeFile(t, dir, "debug.log", "log output\n")

	violations, err := Check(dir, m)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	if len(violations) != 0 {
		t.Errorf("expected 0 violations (log excluded), got %d", len(violations))
	}
}

func TestCheck_BinaryFile(t *testing.T) {
	dir := t.TempDir()

	// Write binary content with null bytes.
	binary := []byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD}
	if err := os.WriteFile(filepath.Join(dir, "binary.bin"), binary, 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := m.Files["binary.bin"]; !ok {
		t.Fatal("expected binary.bin in manifest")
	}

	violations, err := Check(dir, m)
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 0 {
		t.Errorf("expected 0 violations, got %d", len(violations))
	}
}

func TestMatchExclude_Patterns(t *testing.T) {
	tests := []struct {
		pattern string
		path    string
		want    bool
	}{
		// Simple basename globs.
		{"*.log", "debug.log", true},
		{"*.log", "app/debug.log", true},
		{"*.log", "file.txt", false},

		// Path globs.
		{"dir/*.txt", "dir/file.txt", true},
		{"dir/*.txt", "other/file.txt", false},

		// Recursive (**).
		{"vendor/**", "vendor/dep.go", true},
		{"vendor/**", "vendor/pkg/sub.go", true},
		{"vendor/**", "src/main.go", false},

		// Doublestar prefix.
		{"**/*.log", "a/b/debug.log", true},
		{"**/*.log", "debug.log", true},
		{"**/*.log", "file.txt", false},
	}

	for _, tt := range tests {
		t.Run(tt.pattern+"_"+tt.path, func(t *testing.T) {
			got := matchExclude(tt.pattern, tt.path)
			if got != tt.want {
				t.Errorf("matchExclude(%q, %q) = %v, want %v",
					tt.pattern, tt.path, got, tt.want)
			}
		})
	}
}

func TestGenerate_NoPathTraversal(t *testing.T) {
	dir := t.TempDir()
	// Create a file in a directory with dots in the name (not actual traversal).
	mkdirAll(t, dir, "..something")
	writeFile(t, dir, "..something/file.txt", "content\n")
	writeFile(t, dir, "normal.txt", "normal\n")

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	// No manifest key should start with "../".
	for key := range m.Files {
		if strings.HasPrefix(key, "../") {
			t.Errorf("manifest key escapes workspace root: %s", key)
		}
	}

	// The ..something directory should still be tracked.
	if _, ok := m.Files["..something/file.txt"]; !ok {
		t.Error("expected ..something/file.txt in manifest")
	}
}

func TestMatchDoublestar_MultipleStars(t *testing.T) {
	// Patterns with more than one "**" segment return false.
	if matchDoublestar("a/**/b/**/c", "a/x/b/y/c") {
		t.Error("expected false for multiple ** segments")
	}
}

func TestMatchDoublestar_PrefixWithSuffix(t *testing.T) {
	// Pattern like "src/**/*.go" should match files under src/.
	tests := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"src/**/*.go", "src/main.go", true},
		{"src/**/*.go", "src/pkg/util.go", true},
		{"src/**/*.go", "src/readme.md", false},
		{"src/**/*.go", "other/main.go", false},
	}
	for _, tt := range tests {
		t.Run(tt.pattern+"_"+tt.path, func(t *testing.T) {
			got := matchDoublestar(tt.pattern, tt.path)
			if got != tt.want {
				t.Errorf("matchDoublestar(%q, %q) = %v, want %v",
					tt.pattern, tt.path, got, tt.want)
			}
		})
	}
}

func TestMatchDoublestar_ExactPrefix(t *testing.T) {
	// When relPath exactly equals the prefix (no trailing slash).
	if !matchDoublestar("vendor/**", "vendor/anything") {
		t.Error("expected true for path under vendor/")
	}
}

func TestGenerate_UnreadableFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "readable.txt", "ok\n")

	// Create a subdirectory that's unreadable.
	unreadable := filepath.Join(dir, "secret")
	if err := os.MkdirAll(unreadable, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "secret/data.txt", "hidden\n")
	if err := os.Chmod(unreadable, 0o000); err != nil { //nolint:gosec // test: intentionally restricting permissions
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(unreadable, 0o700) }) //nolint:errcheck,gosec // best-effort cleanup

	_, err := Generate(dir, nil)
	if err == nil {
		t.Fatal("expected error for unreadable directory")
	}
}

func TestGenerate_HashFileError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "readable.txt", "ok\n")

	// Create a file that WalkDir finds but HashFile can't open.
	unreadable := filepath.Join(dir, "noperm.txt")
	if err := os.WriteFile(unreadable, []byte("secret"), 0o000); err != nil { //nolint:gosec // test: intentionally restricting permissions
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(unreadable, 0o600) }) //nolint:errcheck,gosec // best-effort cleanup

	_, err := Generate(dir, nil)
	if err == nil {
		t.Fatal("expected error for unreadable file")
	}
}

func TestGenerate_ExcludeDirectory(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "keep.txt", "keep\n")
	mkdirAll(t, dir, "logs/archive")
	writeFile(t, dir, "logs/app.log", "log\n")
	writeFile(t, dir, "logs/archive/old.log", "old\n")

	// Exclude with path-based glob (directory + file pattern).
	m, err := Generate(dir, []string{"logs/**"})
	if err != nil {
		t.Fatal(err)
	}

	if len(m.Files) != 1 {
		t.Fatalf("expected 1 file, got %d: %v", len(m.Files), fileNames(m))
	}
}

func TestGenerate_InvalidExcludePattern(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "file.txt", "content\n")

	_, err := Generate(dir, []string{"[unclosed"})
	if err == nil {
		t.Error("expected error for malformed exclude pattern")
	}
}

func TestGenerate_PathSeparators(t *testing.T) {
	dir := t.TempDir()
	mkdirAll(t, dir, "sub")
	writeFile(t, dir, "sub/file.txt", "content\n")

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Manifest keys should always use forward slashes.
	if _, ok := m.Files["sub/file.txt"]; !ok {
		t.Errorf("expected forward-slash path, got keys: %v", fileNames(m))
	}
}

func TestCheck_GenerateError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "file.txt", "content\n")

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Make the directory unreadable so Check's internal Generate fails.
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) }) //nolint:errcheck,gosec // best-effort cleanup

	_, err = Check(dir, m)
	if err == nil {
		t.Fatal("expected error when directory becomes unreadable")
	}
}

func TestValidateExcludes_PureDoublestar(t *testing.T) {
	// A pattern of just "**" should be valid (cleaned to empty string → skip).
	if err := validateExcludes([]string{"**"}); err != nil {
		t.Errorf("expected no error for **, got: %v", err)
	}
}

func TestValidateExcludes_Valid(t *testing.T) {
	patterns := []string{"*.log", "vendor/**", "**/*.tmp", "dir/*.txt"}
	if err := validateExcludes(patterns); err != nil {
		t.Errorf("expected no error, got: %v", err)
	}
}

func TestMatchExclude_PathGlob(t *testing.T) {
	// Path glob with a slash matches against full relative path.
	if !matchExclude("config/secret.yaml", "config/secret.yaml") {
		t.Error("expected exact path match")
	}
	if matchExclude("config/secret.yaml", "other/secret.yaml") {
		t.Error("expected no match for different path")
	}
}

// --- helpers ---

func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	parent := filepath.Dir(full)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mkdirAll(t *testing.T, dir, rel string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(rel)), 0o750); err != nil {
		t.Fatal(err)
	}
}

func fileNames(m *Manifest) []string {
	names := make([]string, 0, len(m.Files))
	for k := range m.Files {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// --- Permission Violation Tests ---

func TestCheck_PermissionViolation(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "script.sh", "#!/bin/bash\necho hello\n")

	// Generate initial manifest
	manifest, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	// Change file permissions
	path := filepath.Join(dir, "script.sh")
	if err := os.Chmod(path, 0o755); err != nil { //nolint:gosec // G302: testing permission change detection
		t.Fatal(err)
	}

	// Re-generate to get the updated mode, then manually set manifest to expect old mode
	current, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	// Set expected mode to something different from current
	entry := manifest.Files["script.sh"]
	entry.Mode = "0600"
	entry.SHA256 = current.Files["script.sh"].SHA256 // keep hash same
	manifest.Files["script.sh"] = entry

	violations, err := Check(dir, manifest)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	found := false
	for _, v := range violations {
		if v.Type == ViolationPermissions && v.Path == "script.sh" {
			found = true
			if v.Expected != "0600" {
				t.Errorf("expected mode '0600', got %q", v.Expected)
			}
			break
		}
	}
	if !found {
		t.Error("expected permissions violation for script.sh")
	}
}

func TestCheck_NoPermissionViolation_MatchingMode(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "readme.txt", "hello\n")

	manifest, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	// Check with unchanged permissions - should have no violations
	violations, err := Check(dir, manifest)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	for _, v := range violations {
		if v.Type == ViolationPermissions {
			t.Errorf("unexpected permissions violation for %s", v.Path)
		}
	}
}

func TestCheck_NoPermissionViolation_EmptyMode(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "old.txt", "content\n")

	manifest, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	// Simulate an old manifest without Mode field (backward compat)
	entry := manifest.Files["old.txt"]
	entry.Mode = "" // old manifest format
	manifest.Files["old.txt"] = entry

	violations, err := Check(dir, manifest)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}

	for _, v := range violations {
		if v.Type == ViolationPermissions {
			t.Error("should not report permissions when manifest has empty Mode")
		}
	}
}

// --- Manifest Save Tests ---

func TestManifest_Save_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "test.txt", "hello\n")

	manifest, err := Generate(dir, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	savePath := filepath.Join(dir, ".manifest.json")
	if err := manifest.Save(savePath); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := Load(savePath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if len(loaded.Files) != len(manifest.Files) {
		t.Errorf("file count: got %d, want %d", len(loaded.Files), len(manifest.Files))
	}
	for path, entry := range manifest.Files {
		loadedEntry, ok := loaded.Files[path]
		if !ok {
			t.Errorf("missing file %s in loaded manifest", path)
			continue
		}
		if loadedEntry.SHA256 != entry.SHA256 {
			t.Errorf("%s: hash mismatch", path)
		}
	}
}

func TestManifest_Save_BadDirectory(t *testing.T) {
	m := &Manifest{
		Version: ManifestVersion,
		Files:   map[string]FileEntry{},
	}
	err := m.Save("/nonexistent/dir/manifest.json")
	if err == nil {
		t.Fatal("expected error for bad directory")
	}
}

func TestHashFile_NonexistentFile(t *testing.T) {
	_, err := HashFile("/nonexistent/file.txt")
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
	if !strings.Contains(err.Error(), "opening file") {
		t.Errorf("expected 'opening file' error, got: %v", err)
	}
}

func TestHashFile_ValidFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.txt")
	content := "hello world\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	entry, err := HashFile(path)
	if err != nil {
		t.Fatalf("HashFile: %v", err)
	}
	if entry.SHA256 == "" {
		t.Error("expected non-empty hash")
	}
	if entry.Size != int64(len(content)) {
		t.Errorf("expected size %d, got %d", len(content), entry.Size)
	}
	if entry.Mode == "" {
		t.Error("expected non-empty mode")
	}
}

func TestManifest_Load_NullFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	// Valid JSON with version but files is null.
	if err := os.WriteFile(path, []byte(`{"version":1,"files":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for null files field")
	}
	if !strings.Contains(err.Error(), "null") {
		t.Errorf("expected error about null files, got: %v", err)
	}
}

func TestManifest_Load_WrongVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v2.json")
	if err := os.WriteFile(path, []byte(`{"version":99,"files":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for wrong version")
	}
}

func TestManifest_Load_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(path, []byte(`{not json}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestManifest_Load_NonexistentFile(t *testing.T) {
	_, err := Load("/nonexistent/manifest.json")
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
}

func TestManifest_Save_ReadOnlyDir(t *testing.T) {
	dir := t.TempDir()
	subdir := filepath.Join(dir, "readonly")
	if err := os.MkdirAll(subdir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Make dir read-only so CreateTemp fails.
	if err := os.Chmod(subdir, 0o500); err != nil { //nolint:gosec // intentionally restrictive for test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(subdir, 0o700) }) //nolint:gosec // restore for cleanup

	m := &Manifest{
		Version: ManifestVersion,
		Files:   map[string]FileEntry{"a.txt": {SHA256: "abc", Size: 3, Mode: "0644"}},
	}
	err := m.Save(filepath.Join(subdir, "manifest.json"))
	if err == nil {
		t.Fatal("expected error for read-only directory")
	}
}

func TestGenerate_SymlinkToDirectoryNotFollowed(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linkdir")); err != nil {
		t.Skip("symlinks not supported on this platform")
	}

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Files["linkdir"].Symlink; got != outside {
		t.Errorf("linkdir Symlink = %q, want %q", got, outside)
	}
	if _, ok := m.Files["linkdir/secret.txt"]; ok {
		t.Error("directory symlink must not be followed")
	}
	if len(m.Files) != 1 {
		t.Errorf("expected 1 entry, got %d", len(m.Files))
	}
}

func TestGenerate_HashErrorOnUnreadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "noperm.txt")
	if err := os.WriteFile(path, []byte("secret"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(path, 0o600) }) //nolint:errcheck,gosec // cleanup

	_, err := Generate(dir, nil)
	if err == nil {
		t.Fatal("expected error for unreadable file")
	}
}

func TestCheck_ModifiedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.txt")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Modify the file.
	if err := os.WriteFile(path, []byte("modified"), 0o600); err != nil {
		t.Fatal(err)
	}

	violations, err := Check(dir, m)
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) == 0 {
		t.Fatal("expected violations for modified file")
	}

	found := false
	for _, v := range violations {
		if v.Path == "data.txt" && v.Type == ViolationModified {
			found = true
		}
	}
	if !found {
		t.Error("expected ViolationModified for data.txt")
	}
}

func TestCheck_AddedFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "one.txt"), []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Add a new file.
	if err := os.WriteFile(filepath.Join(dir, "two.txt"), []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}

	violations, err := Check(dir, m)
	if err != nil {
		t.Fatal(err)
	}

	found := false
	for _, v := range violations {
		if v.Path == "two.txt" && v.Type == ViolationAdded {
			found = true
		}
	}
	if !found {
		t.Error("expected ViolationAdded for two.txt")
	}
}

func TestCheck_RemovedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gone.txt")
	if err := os.WriteFile(path, []byte("temp"), 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Remove the file.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	violations, err := Check(dir, m)
	if err != nil {
		t.Fatal(err)
	}

	found := false
	for _, v := range violations {
		if v.Path == "gone.txt" && v.Type == ViolationRemoved {
			found = true
		}
	}
	if !found {
		t.Error("expected ViolationRemoved for gone.txt")
	}
}

func TestMatchDoublestar_MultipleDoubleStars(t *testing.T) {
	// Multiple ** segments should return false.
	if matchDoublestar("a/**/b/**/c", "a/x/b/y/c") {
		t.Error("expected false for multiple ** segments")
	}
}

func TestMatchDoublestar_PrefixExactMatch(t *testing.T) {
	// relPath equals prefix exactly (without trailing path).
	if !matchDoublestar("dir/**", "dir/file.txt") {
		t.Error("expected match for dir/**")
	}
}

func TestMatchDoublestar_SuffixPattern(t *testing.T) {
	// **/pattern matching nested files.
	if !matchDoublestar("**/*.go", "internal/pkg/file.go") {
		t.Error("expected match for **/*.go")
	}
	if matchDoublestar("**/*.go", "internal/pkg/file.txt") {
		t.Error("expected no match for .txt file")
	}
}

func TestManifest_SaveAndLoad_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test-manifest.json")

	m := &Manifest{
		Version: ManifestVersion,
		Files: map[string]FileEntry{
			"a.txt": {SHA256: "abc123", Size: 6, Mode: "0644"},
			"b.txt": {SHA256: "def456", Size: 9, Mode: "0600"},
		},
	}
	if err := m.Save(path); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Version != ManifestVersion {
		t.Errorf("expected version %d, got %d", ManifestVersion, loaded.Version)
	}
	if len(loaded.Files) != 2 {
		t.Errorf("expected 2 files, got %d", len(loaded.Files))
	}
	if loaded.Files["a.txt"].SHA256 != "abc123" {
		t.Errorf("expected abc123, got %s", loaded.Files["a.txt"].SHA256)
	}
}

func TestCheck_HashError(t *testing.T) {
	// Check should report an error when a file in the manifest can't be read.
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Make the file unreadable so hash fails during Check.
	if err := os.Chmod(path, 0o000); err != nil { //nolint:gosec // intentionally restrictive for test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) }) //nolint:gosec // restore

	violations, err := Check(dir, m)
	if err == nil && len(violations) == 0 {
		t.Fatal("expected either an error or a violation for unreadable file")
	}
}

func TestGenerate_WalkError(t *testing.T) {
	// Generate should handle errors from the file walker gracefully.
	dir := t.TempDir()
	subdir := filepath.Join(dir, "readable")
	if err := os.MkdirAll(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subdir, "ok.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Make the subdir unreadable so WalkDir can't list its contents.
	if err := os.Chmod(subdir, 0o000); err != nil { //nolint:gosec // intentionally restrictive for test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(subdir, 0o700) }) //nolint:gosec // restore

	_, err := Generate(dir, nil)
	if err == nil {
		t.Fatal("expected error for unreadable subdirectory")
	}
}

// TestMatchDoublestar_PatternWithoutStars covers the early-return branch
// that fires when a caller passes a pattern that lacks the "**" wildcard.
// strings.SplitN with no occurrence returns a single-element slice; the
// function must refuse to match rather than treat the whole pattern as a
// prefix. Other matchDoublestar tests only exercise patterns that already
// contain "**".
func TestMatchDoublestar_PatternWithoutStars(t *testing.T) {
	if matchDoublestar("plain-pattern", "plain-pattern") {
		t.Error("matchDoublestar must reject patterns with no '**' wildcard")
	}
	if matchDoublestar("dir/file.txt", "dir/file.txt") {
		t.Error("matchDoublestar must reject literal path patterns")
	}
}

func TestCheck_SymlinkChanges(t *testing.T) {
	type setupFn func(t *testing.T, dir string)
	symlink := func(t *testing.T, target, link string) {
		t.Helper()
		if err := os.Symlink(target, link); err != nil {
			t.Skip("symlinks not supported on this platform")
		}
	}
	remove := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name     string
		before   setupFn
		after    setupFn
		excludes []string
		want     map[string]ViolationType
	}{
		{
			name:  "added link",
			after: func(t *testing.T, dir string) { symlink(t, "/etc/passwd", filepath.Join(dir, "new")) },
			want:  map[string]ViolationType{"new": ViolationAdded},
		},
		{
			name:  "added broken link",
			after: func(t *testing.T, dir string) { symlink(t, "missing-target", filepath.Join(dir, "dangling")) },
			want:  map[string]ViolationType{"dangling": ViolationAdded},
		},
		{
			name:   "retargeted link",
			before: func(t *testing.T, dir string) { symlink(t, "a.txt", filepath.Join(dir, "l")) },
			after: func(t *testing.T, dir string) {
				remove(t, filepath.Join(dir, "l"))
				symlink(t, "/etc/passwd", filepath.Join(dir, "l"))
			},
			want: map[string]ViolationType{"l": ViolationModified},
		},
		{
			name:   "removed link",
			before: func(t *testing.T, dir string) { symlink(t, "a.txt", filepath.Join(dir, "l")) },
			after:  func(t *testing.T, dir string) { remove(t, filepath.Join(dir, "l")) },
			want:   map[string]ViolationType{"l": ViolationRemoved},
		},
		{
			name: "file replaced by link",
			after: func(t *testing.T, dir string) {
				remove(t, filepath.Join(dir, "a.txt"))
				symlink(t, "/etc/passwd", filepath.Join(dir, "a.txt"))
			},
			want: map[string]ViolationType{"a.txt": ViolationModified},
		},
		{
			name:   "link replaced by file",
			before: func(t *testing.T, dir string) { symlink(t, "a.txt", filepath.Join(dir, "l")) },
			after: func(t *testing.T, dir string) {
				remove(t, filepath.Join(dir, "l"))
				writeFile(t, dir, "l", "a.txt")
			},
			want: map[string]ViolationType{"l": ViolationModified},
		},
		{
			name:     "excluded link ignored",
			excludes: []string{"*.lnk"},
			after:    func(t *testing.T, dir string) { symlink(t, "/etc/passwd", filepath.Join(dir, "x.lnk")) },
			want:     map[string]ViolationType{},
		},
		{
			name:   "unchanged link",
			before: func(t *testing.T, dir string) { symlink(t, "a.txt", filepath.Join(dir, "l")) },
			want:   map[string]ViolationType{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "a.txt", "content")
			if tt.before != nil {
				tt.before(t, dir)
			}
			m, err := Generate(dir, tt.excludes)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			// Round-trip through disk so the stored form is what Check sees.
			mPath := filepath.Join(t.TempDir(), DefaultManifestFile)
			if err := m.Save(mPath); err != nil {
				t.Fatalf("Save: %v", err)
			}
			loaded, err := Load(mPath)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if tt.after != nil {
				tt.after(t, dir)
			}
			violations, err := Check(dir, loaded)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			got := map[string]ViolationType{}
			for _, v := range violations {
				got[v.Path] = v.Type
			}
			if len(got) != len(tt.want) {
				t.Fatalf("violations = %v, want %v", got, tt.want)
			}
			for path, typ := range tt.want {
				if got[path] != typ {
					t.Errorf("%s: violation %q, want %q (all: %v)", path, got[path], typ, got)
				}
			}
		})
	}
}

func TestHashSymlink_Errors(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "plain.txt", "x")
	if _, err := HashSymlink(filepath.Join(dir, "plain.txt")); err == nil {
		t.Error("expected error for a regular file")
	}
	if _, err := HashSymlink(filepath.Join(dir, "missing")); err == nil {
		t.Error("expected error for a missing path")
	}
}

func TestGenerate_ResolvesSymlinkRoot(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "tracked", "data")
	link := filepath.Join(t.TempDir(), "workspace")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("directory symlink unavailable: %v", err)
	}
	m, err := Generate(link, nil)
	if err != nil {
		t.Fatalf("Generate through a symlinked root: %v", err)
	}
	if _, ok := m.Files["tracked"]; !ok || len(m.Files) != 1 {
		t.Fatalf("symlinked root must be walked, got %v", m.Files)
	}
	// An empty baseline checked through the link must report the file.
	v, err := Check(link, &Manifest{Files: map[string]FileEntry{}})
	if err != nil || len(v) != 1 || v[0].Type != ViolationAdded {
		t.Fatalf("check through a symlinked root: violations %v, error %v", v, err)
	}
}

func TestGenerate_RootMustBeDirectory(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "file", "data")
	if _, err := Generate(filepath.Join(dir, "file"), nil); err == nil || !strings.Contains(err.Error(), "must be a directory") {
		t.Fatalf("expected a non-directory root to be refused, got %v", err)
	}
	if _, err := Generate(filepath.Join(dir, "missing"), nil); err == nil {
		t.Fatal("expected a missing root to be refused")
	}
}

func TestGenerate_UnrepresentableLink(t *testing.T) {
	for _, tc := range []struct{ name, target string }{
		{"link", "target\xff"},
		{"link\xff", "target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, tc.name)
			if err := os.Symlink(tc.target, path); err != nil {
				t.Skipf("cannot create link: %v", err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			target, err := os.Readlink(path)
			if err != nil {
				t.Fatal(err)
			}
			if entries[0].Name() != tc.name || target != tc.target {
				t.Skip("filesystem did not preserve the original bytes")
			}
			if _, err := Generate(dir, nil); err == nil || !strings.Contains(err.Error(), "UTF-8") {
				t.Fatalf("Generate should reject lossy JSON, got %v", err)
			}
			if m, err := Generate(dir, []string{"link*"}); err != nil || len(m.Files) != 0 {
				t.Fatalf("excluded link: manifest %v, error %v", m, err)
			}
		})
	}
}

func TestCheck_SameHashDifferentKind(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "item", "pipelock-integrity-symlink-v1\x00dest")
	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "item")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dest", filepath.Join(dir, "item")); err != nil {
		t.Skipf("cannot create link: %v", err)
	}
	v, err := Check(dir, m)
	if err != nil || len(v) != 1 || v[0].Type != ViolationModified || v[0].Actual != v[0].Expected {
		t.Fatalf("expected a kind change with equal hashes, got %v, %v", v, err)
	}
}

func TestCheck_ReportsUnrepresentableAndKeepsGoing(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "tracked.txt", "original")
	if err := os.Symlink("good", filepath.Join(dir, "badlink")); err != nil {
		t.Skipf("cannot create link: %v", err)
	}
	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Tamper with a tracked file, add a non-UTF-8 name, retarget a tracked
	// link to a non-UTF-8 target.
	writeFile(t, dir, "tracked.txt", "tampered")
	badName := "new\xff"
	if err := os.WriteFile(filepath.Join(dir, badName), []byte("x"), 0o600); err != nil {
		t.Skipf("cannot create non-UTF-8 name: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "badlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("bad\xff", filepath.Join(dir, "badlink")); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); func() bool {
		for _, e := range entries {
			if e.Name() == badName {
				return false
			}
		}
		return true
	}() {
		t.Skip("filesystem did not preserve the original bytes")
	}

	v, err := Check(dir, m)
	if err != nil {
		t.Fatalf("Check must report, not fail: %v", err)
	}
	got := map[string]Violation{}
	for _, x := range v {
		got[x.Path] = x
	}
	if got["tracked.txt"].Type != ViolationModified {
		t.Errorf("tampered file not reported: %v", v)
	}
	if x := got[strconv.Quote(badName)]; x.Type != ViolationAdded || x.Actual != unrepresentableActual {
		t.Errorf("non-UTF-8 name not reported as added: %v", v)
	}
	if x := got["badlink"]; x.Type != ViolationModified || x.Actual != unrepresentableActual ||
		x.Expected != m.Files["badlink"].SHA256 || x.ExpectedSymlink != "good" {
		t.Errorf("tracked link with non-UTF-8 target not reported as modified: %v", v)
	}
	if len(v) != 3 {
		t.Errorf("want 3 violations, got %v", v)
	}
	if _, err := Generate(dir, nil); err == nil {
		t.Error("Generate must still refuse what it cannot store")
	}
}

func TestCheck_QuotedNameIsNotAPathKey(t *testing.T) {
	dir := t.TempDir()
	raw := "new\xff"
	literal := strconv.Quote(raw)
	if err := os.WriteFile(filepath.Join(dir, literal), []byte("original"), 0o600); err != nil {
		t.Skipf("quoted names unavailable: %v", err)
	}
	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, literal), filepath.Join(dir, raw)); err != nil {
		t.Skipf("non-UTF-8 names unavailable: %v", err)
	}
	v, err := Check(dir, m)
	if err != nil {
		t.Fatal(err)
	}
	var added, removed bool
	for _, x := range v {
		added = added || (x.Type == ViolationAdded && x.Path == literal && x.Actual == unrepresentableActual)
		removed = removed || (x.Type == ViolationRemoved && x.Path == literal && x.Expected == m.Files[literal].SHA256)
	}
	if len(v) != 2 || !added || !removed {
		t.Fatalf("want separate addition and removal, got %+v", v)
	}
}

func TestCheck_ViolationCarriesLinkTargets(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "f", "data")
	if err := os.Symlink("old", filepath.Join(dir, "l")); err != nil {
		t.Skipf("cannot create link: %v", err)
	}
	m, err := Generate(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "l")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("new", filepath.Join(dir, "l")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "f")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", filepath.Join(dir, "f")); err != nil {
		t.Fatal(err)
	}
	v, err := Check(dir, m)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Violation{}
	for _, x := range v {
		got[x.Path] = x
	}
	if x := got["l"]; x.ExpectedSymlink != "old" || x.ActualSymlink != "new" {
		t.Errorf("retarget: %+v", x)
	}
	if x := got["f"]; x.ExpectedSymlink != "" || x.ActualSymlink != "elsewhere" {
		t.Errorf("file to link: %+v", x)
	}
}
