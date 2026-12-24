// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package display

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testwalk"
)

func TestDisplayDoesNotFeedVerificationPaths(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	allowed := []string{
		filepath.Join("internal", "evidence", "display"),
		filepath.Join("internal", "report", "render.go"),
		filepath.Join("internal", "report", "render_test.go"),
		filepath.Join("internal", "cli", "evidence", "doctor_render.go"),
		filepath.Join("internal", "cli", "explain.go"),
		filepath.Join("internal", "cli", "explain_test.go"),
		filepath.Join("internal", "cli", "signing", "receipt.go"),
		filepath.Join("internal", "cli", "signing", "receipt_test.go"),
	}
	paths, err := displaySourcePaths(root)
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if !containsDisplaySymbol(data) {
			continue
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			t.Fatalf("rel %s: %v", path, err)
		}
		rel = filepath.Clean(rel)
		allowedPath := false
		for _, prefix := range allowed {
			if rel == prefix || strings.HasPrefix(rel, prefix+string(filepath.Separator)) {
				allowedPath = true
				break
			}
		}
		if allowedPath {
			continue
		}
		t.Errorf("display symbol in non-render path: %s", rel)
	}
}

func displaySourcePaths(root string) ([]string, error) {
	var paths []string
	err := testwalk.WalkGoFiles(root, testwalk.Options{IncludeTests: true}, func(file testwalk.GoFile) error {
		paths = append(paths, filepath.Clean(file.Path))
		return nil
	})
	return paths, err
}

func TestDisplaySourcePathsExcludesScratchDirectories(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const forbidden = "package verify\nimport _ \"" + displayImportPath + "\"\n"
	write("go.mod", "module example.com/project\n\ngo 1.26\n")
	write("internal/verify/source.go", forbidden)
	write("sdk/sub/go.mod", "module example.com/project/sdk/sub\n\ngo 1.26\n")
	write("sdk/sub/source.go", forbidden)
	for _, dir := range []string{".runtime-conductor-apply-123/audit-queue", "_scratch", "vendor/example", "testdata"} {
		write(dir+"/source.go", forbidden)
	}
	// Non-project Go toolchain and standalone module must be skipped.
	write("go/VERSION", "go1.27.3\n")
	write("go/pkg/tool/linux_amd64/compile", "")
	write("go/src/go.mod", "module std\n\ngo 1.27\n")
	write("go/test/bad.go", "package p\nfunc broken( {\n")
	write("tools/demo/go.mod", "module example.com/other/demo\n\ngo 1.26\n")
	write("tools/demo/main.go", forbidden)

	paths, err := displaySourcePaths(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		filepath.Join(root, "internal", "verify", "source.go"),
		filepath.Join(root, "sdk", "sub", "source.go"),
	}
	if len(paths) != len(want) || paths[0] != want[0] || paths[1] != want[1] {
		t.Fatalf("source paths = %v, want %v", paths, want)
	}
	data, err := os.ReadFile(filepath.Clean(want[0]))
	if err != nil {
		t.Fatal(err)
	}
	if !containsDisplaySymbol(data) {
		t.Fatal("ordinary source directory must still expose forbidden display imports")
	}
}

// displayImportPath is how a file reaches this package's symbols. The guard
// reads the file's parsed import list, so an aliased or dot import is caught
// and the path appearing in a comment or string literal is not.
const displayImportPath = "github.com/luckyPipewrench/pipelock/internal/evidence/display"

func containsDisplaySymbol(data []byte) bool {
	file, err := parser.ParseFile(token.NewFileSet(), "", data, parser.ImportsOnly)
	if err != nil {
		// A file the parser cannot read is reported rather than skipped.
		return true
	}
	for _, spec := range file.Imports {
		if path, err := strconv.Unquote(spec.Path.Value); err == nil && path == displayImportPath {
			return true
		}
	}
	return false
}
