// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package testwalk

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func writeFixtureFile(t *testing.T, base, rel, content string) {
	t.Helper()
	full := filepath.Join(base, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func collectRels(t *testing.T, root string, opts Options) []string {
	t.Helper()
	var rels []string
	err := WalkGoFiles(root, opts, func(f GoFile) error {
		if _, err := f.Read(); err != nil {
			return err
		}
		rels = append(rels, f.Rel)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkGoFiles(%s): %v", root, err)
	}
	slices.Sort(rels)
	return rels
}

func TestWalkGoFilesProjectBoundary(t *testing.T) {
	parent := t.TempDir()
	repo := filepath.Join(parent, "repo")
	const src = "package p\n"

	writeFixtureFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")

	// Project files that must stay in scope.
	writeFixtureFile(t, repo, "internal/proxy/forward.go", src)
	writeFixtureFile(t, repo, "internal/proxy/forward_test.go", src)
	writeFixtureFile(t, repo, "pkg/newfeature/feature.go", src)
	writeFixtureFile(t, repo, "scripts/fixture.go", "//go:build ignore\n\npackage main\n")
	writeFixtureFile(t, repo, "pkg/tool/helper.go", src) // pkg/tool without Go toolchain markers
	writeFixtureFile(t, repo, "sub/src/go.mod", "module example.com/external-sub\n\ngo 1.26\n")
	writeFixtureFile(t, repo, "sub/src/skip.go", src)
	writeFixtureFile(t, repo, "sub/other/keep.go", src)

	// Nested first-party sub-modules (canonical path and v2+ suffix) stay in scope by default.
	writeFixtureFile(t, repo, "sdk/sub/go.mod", "module example.com/project/sdk/sub\n\ngo 1.26\n")
	writeFixtureFile(t, repo, "sdk/sub/client.go", src)
	writeFixtureFile(t, repo, "sdk/sub/client_test.go", src)
	writeFixtureFile(t, repo, "sdk/v2mod/go.mod", "module example.com/project/sdk/v2mod/v2\n\ngo 1.26\n")
	writeFixtureFile(t, repo, "sdk/v2mod/client.go", src)

	// Non-first-party nested modules, stray clones, cached copies, and invalid major suffixes are skipped.
	writeFixtureFile(t, repo, "tools/demo-metrics/go.mod", "module example.com/other/demo-metrics\n\ngo 1.26\n")
	writeFixtureFile(t, repo, "tools/demo-metrics/main.go", src)
	writeFixtureFile(t, repo, "backup/go.mod", "module example.com/project\n\ngo 1.26\n")
	writeFixtureFile(t, repo, "backup/copy.go", src)
	writeFixtureFile(t, repo, "modcache/example.com/project@v1.0.0/sdk/sub/go.mod", "module example.com/project/sdk/sub\n\ngo 1.26\n")
	writeFixtureFile(t, repo, "modcache/example.com/project@v1.0.0/sdk/sub/cached.go", src)
	writeFixtureFile(t, repo, "sdk/badv1/go.mod", "module example.com/project/sdk/badv1/v1\n\ngo 1.26\n")
	writeFixtureFile(t, repo, "sdk/badv1/bad.go", src)
	writeFixtureFile(t, repo, "sdk/badv02/go.mod", "module example.com/project/sdk/badv02/v02\n\ngo 1.26\n")
	writeFixtureFile(t, repo, "sdk/badv02/bad.go", src)

	// Go toolchain roots: full binary dist, stripped binary dist (go.env / bin/go / VERSION), unbuilt source tree.
	writeFixtureFile(t, repo, "go/VERSION", "go1.27.3\ntime 2026-10-19T22:20:36Z\n")
	writeFixtureFile(t, repo, "go/go.env", "GO111MODULE=\n")
	writeFixtureFile(t, repo, "go/bin/go", "#!/bin/sh\n")
	writeFixtureFile(t, repo, "go/pkg/tool/linux_amd64/compile", "")
	writeFixtureFile(t, repo, "go/src/go.mod", "module std\n\ngo 1.27\n")
	writeFixtureFile(t, repo, "go/src/runtime/tracebuf.go", src)
	writeFixtureFile(t, repo, "go/test/bad.go", src)

	writeFixtureFile(t, repo, "tools/stripped-go/pkg/tool/linux_amd64/compile", "")
	writeFixtureFile(t, repo, "tools/stripped-go/VERSION", "devel go1.28-abc\n")
	writeFixtureFile(t, repo, "tools/stripped-go/test/bad.go", src)

	writeFixtureFile(t, repo, "tools/win-go/pkg/tool/windows_amd64/compile.exe", "")
	writeFixtureFile(t, repo, "tools/win-go/bin/go.exe", "")
	writeFixtureFile(t, repo, "tools/win-go/test/bad.go", src)

	writeFixtureFile(t, repo, "go-src/src/go.mod", "// stdlib\nmodule std\n")
	writeFixtureFile(t, repo, "go-src/test/bad.go", src)

	// Go package-discovery ignores and JS dependencies.
	writeFixtureFile(t, repo, ".go/bad.go", src)
	writeFixtureFile(t, repo, ".cache/bad.go", src)
	writeFixtureFile(t, repo, "_scratch/bad.go", src)
	writeFixtureFile(t, repo, "testdata/bad.go", src)
	writeFixtureFile(t, repo, "vendor/example.com/lib/lib.go", src)
	writeFixtureFile(t, repo, "node_modules/pkg/bad.go", src)

	// Active Go env dirs inside worktree without go.mod.
	writeFixtureFile(t, repo, "sandbox-gopath/src/legacy/bad.go", src)
	writeFixtureFile(t, repo, "pkg/mod/legacy/bad.go", src)

	// Non-Go files are always ignored.
	writeFixtureFile(t, repo, "README.md", "hello\n")

	envSkip := []string{
		parent, // ancestor of repo must never skip repo
		repo,   // repo itself must never be skipped
		filepath.Join(repo, "sandbox-gopath"),
		filepath.Join(repo, "pkg", "mod"),
	}

	t.Run("default non-test production files include nested first-party submodules", func(t *testing.T) {
		got := collectRels(t, repo, Options{EnvSkipDirs: envSkip})
		want := []string{
			"internal/proxy/forward.go",
			"pkg/newfeature/feature.go",
			"pkg/tool/helper.go",
			"scripts/fixture.go",
			"sdk/sub/client.go",
			"sdk/v2mod/client.go",
			"sub/other/keep.go",
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("MainModuleOnly excludes nested first-party submodules", func(t *testing.T) {
		got := collectRels(t, repo, Options{MainModuleOnly: true, EnvSkipDirs: envSkip})
		want := []string{
			"internal/proxy/forward.go",
			"pkg/newfeature/feature.go",
			"pkg/tool/helper.go",
			"scripts/fixture.go",
			"sub/other/keep.go",
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("IncludeTests visits production and test files", func(t *testing.T) {
		got := collectRels(t, repo, Options{IncludeTests: true, EnvSkipDirs: envSkip})
		want := []string{
			"internal/proxy/forward.go",
			"internal/proxy/forward_test.go",
			"pkg/newfeature/feature.go",
			"pkg/tool/helper.go",
			"scripts/fixture.go",
			"sdk/sub/client.go",
			"sdk/sub/client_test.go",
			"sdk/v2mod/client.go",
			"sub/other/keep.go",
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("OnlyTests and SkipDir", func(t *testing.T) {
		got := collectRels(t, repo, Options{
			OnlyTests:   true,
			SkipDir:     func(rel string) bool { return rel == "internal/proxy" },
			EnvSkipDirs: envSkip,
		})
		want := []string{"sdk/sub/client_test.go"}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
}

func TestWalkGoFilesRelativeRootAndEnvVars(t *testing.T) {
	repo := t.TempDir()
	writeFixtureFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")
	writeFixtureFile(t, repo, "internal/proxy/forward.go", "package proxy\n")
	writeFixtureFile(t, repo, "env-goroot/test/bad.go", "package bad\n")
	writeFixtureFile(t, repo, "env-gopath/src/bad.go", "package bad\n")
	writeFixtureFile(t, repo, "env-modcache/bad.go", "package bad\n")
	writeFixtureFile(t, repo, "env-gocache/bad.go", "package bad\n")

	t.Setenv("GOROOT", filepath.Join(repo, "env-goroot"))
	t.Setenv("GOPATH", strings.Join([]string{
		"",
		filepath.Join(repo, "env-gopath"),
		filepath.Join(repo, "nonexistent-gopath"),
	}, string(os.PathListSeparator)))
	t.Setenv("GOMODCACHE", filepath.Join(repo, "env-modcache"))
	t.Setenv("GOCACHE", filepath.Join(repo, "env-gocache"))
	t.Setenv("GOTOOLDIR", "")

	sub := filepath.Join(repo, "sdk", "conformance")
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Chdir(sub)

	got := collectRels(t, "../..", Options{})
	want := []string{"internal/proxy/forward.go"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestWalkGoFilesUnreadableModulePathFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod 0 does not deny file reads on Windows or as root")
	}
	const broken = "package p\nfunc broken( {\n"
	writeUnreadable := func(t *testing.T, base, rel, content string) {
		t.Helper()
		writeFixtureFile(t, base, rel, content)
		full := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.Chmod(full, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(full, 0o600) })
	}

	t.Run("nested module path", func(t *testing.T) {
		repo := t.TempDir()
		writeFixtureFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")
		writeFixtureFile(t, repo, "internal/proxy/forward.go", "package proxy\n")
		writeUnreadable(t, repo, "sdk/sub/go.mod", "module example.com/project/sdk/sub\n\ngo 1.26\n")
		writeFixtureFile(t, repo, "sdk/sub/broken.go", broken)

		err := WalkGoFiles(repo, Options{EnvSkipDirs: []string{}}, func(GoFile) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "sdk/sub/go.mod") {
			t.Fatalf("got err %v, want an error naming sdk/sub/go.mod", err)
		}
	})

	t.Run("root module path", func(t *testing.T) {
		repo := t.TempDir()
		writeUnreadable(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")
		writeFixtureFile(t, repo, "sdk/sub/go.mod", "module example.com/project/sdk/sub\n\ngo 1.26\n")
		writeFixtureFile(t, repo, "sdk/sub/broken.go", broken)

		err := WalkGoFiles(repo, Options{EnvSkipDirs: []string{}}, func(GoFile) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "go.mod") {
			t.Fatalf("got err %v, want an error naming go.mod", err)
		}
	})

	t.Run("toolchain src module without another marker", func(t *testing.T) {
		repo := t.TempDir()
		writeFixtureFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")
		writeFixtureFile(t, repo, "internal/proxy/forward.go", "package proxy\n")
		writeUnreadable(t, repo, "go/src/go.mod", "module std\n\ngo 1.27\n")
		writeFixtureFile(t, repo, "go/test/bad.go", broken)

		var seen []string
		err := WalkGoFiles(repo, Options{EnvSkipDirs: []string{}}, func(f GoFile) error {
			seen = append(seen, f.Rel)
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "go/src/go.mod") {
			t.Fatalf("got err %v, seen %v, want an error naming go/src/go.mod", err, seen)
		}
		if slices.Contains(seen, "go/test/bad.go") {
			t.Fatalf("toolchain sibling was scanned: %v", seen)
		}
	})

	t.Run("unreadable src module still skips when another marker matches", func(t *testing.T) {
		repo := t.TempDir()
		writeFixtureFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")
		writeFixtureFile(t, repo, "internal/proxy/forward.go", "package proxy\n")
		writeUnreadable(t, repo, "go/src/go.mod", "module std\n\ngo 1.27\n")
		writeFixtureFile(t, repo, "go/pkg/tool/linux_amd64/compile", "")
		writeFixtureFile(t, repo, "go/bin/go", "#!/bin/sh\n")
		writeFixtureFile(t, repo, "go/test/bad.go", broken)

		got := collectRels(t, repo, Options{EnvSkipDirs: []string{}})
		want := []string{"internal/proxy/forward.go"}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("unreadable VERSION under pkg/tool fails closed without another marker", func(t *testing.T) {
		repo := t.TempDir()
		writeFixtureFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")
		writeFixtureFile(t, repo, "internal/proxy/forward.go", "package proxy\n")
		writeFixtureFile(t, repo, "go/pkg/tool/linux_amd64/compile", "")
		writeUnreadable(t, repo, "go/VERSION", "go1.27.3\n")
		writeFixtureFile(t, repo, "go/test/bad.go", broken)

		err := WalkGoFiles(repo, Options{EnvSkipDirs: []string{}}, func(GoFile) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "go/VERSION") {
			t.Fatalf("got err %v, want error naming go/VERSION", err)
		}

		// Adding bin/go identifies the toolchain so the walk excludes it cleanly.
		writeFixtureFile(t, repo, "go/bin/go", "#!/bin/sh\n")
		got := collectRels(t, repo, Options{EnvSkipDirs: []string{}})
		want := []string{"internal/proxy/forward.go"}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})

	t.Run("unreadable top-level go.mod inside toolchain skips when src/go.mod identifies std", func(t *testing.T) {
		repo := t.TempDir()
		writeFixtureFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")
		writeFixtureFile(t, repo, "internal/proxy/forward.go", "package proxy\n")
		writeUnreadable(t, repo, "go/go.mod", "module stray\n")
		writeFixtureFile(t, repo, "go/src/go.mod", "module std\n\ngo 1.27\n")
		writeFixtureFile(t, repo, "go/test/bad.go", broken)

		got := collectRels(t, repo, Options{EnvSkipDirs: []string{}})
		want := []string{"internal/proxy/forward.go"}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
}

func TestWalkGoFilesErrors(t *testing.T) {
	t.Run("missing root returns error", func(t *testing.T) {
		err := WalkGoFiles(filepath.Join(t.TempDir(), "does-not-exist"), Options{EnvSkipDirs: []string{}}, func(GoFile) error {
			return nil
		})
		if err == nil {
			t.Fatal("expected error for missing root")
		}
	})

	t.Run("callback error propagates", func(t *testing.T) {
		repo := t.TempDir()
		writeFixtureFile(t, repo, "a.go", "package a\n")
		wantErr := errors.New("stop walk")
		err := WalkGoFiles(repo, Options{EnvSkipDirs: []string{}}, func(GoFile) error {
			return wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("got err %v, want %v", err, wantErr)
		}
	})

	t.Run("invalid quoted module escape fails closed", func(t *testing.T) {
		repo := t.TempDir()
		writeFixtureFile(t, repo, "go.mod", "module example.com/project\n")
		writeFixtureFile(t, repo, "sdk/sub/go.mod", `module "example.com/project/sdk/\q"`+"\n")
		err := WalkGoFiles(repo, Options{EnvSkipDirs: []string{}}, func(GoFile) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "sdk/sub/go.mod") {
			t.Fatalf("got %v, want an error naming sdk/sub/go.mod", err)
		}
	})

	t.Run("go.mod without module directive fails closed", func(t *testing.T) {
		repo := t.TempDir()
		writeFixtureFile(t, repo, "go.mod", "module example.com/project\n\ngo 1.26\n")
		writeFixtureFile(t, repo, "sdk/nonmod/go.mod", "// no module directive\ngo 1.26\n")
		writeFixtureFile(t, repo, "sdk/nonmod/a.go", "package a\n")

		err := WalkGoFiles(repo, Options{EnvSkipDirs: []string{}}, func(GoFile) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "missing module directive in sdk/nonmod/go.mod") {
			t.Fatalf("got err %v, want missing module directive error", err)
		}
	})
}

func TestWalkGoFilesGoModDirectiveForms(t *testing.T) {
	const src = "package p\n"
	repo := t.TempDir()
	// Root go.mod places go and require block before module directive.
	writeFixtureFile(t, repo, "go.mod", "go 1.26\n\nrequire (\n\texample.com/dep v1.0.0\n)\n\nmodule (\n\t// comment\n\texample.com/project\n)\n")
	writeFixtureFile(t, repo, "internal/a/a.go", src)
	// Nested first-party sub-module with go directive before module.
	writeFixtureFile(t, repo, "sdk/reordered/go.mod", "go 1.26\nmodule example.com/project/sdk/reordered\n")
	writeFixtureFile(t, repo, "sdk/reordered/r.go", src)
	// Nested first-party sub-module using single-line block form and backticks.
	writeFixtureFile(t, repo, "sdk/block/go.mod", "module (`example.com/project/sdk/block`)\n")
	writeFixtureFile(t, repo, "sdk/block/b.go", src)
	// Nested first-party sub-module with Go double-quoted escape sequence.
	writeFixtureFile(t, repo, "sdk/escaped/go.mod", `module "example.com/project/sdk/\x65scaped"`+"\n")
	writeFixtureFile(t, repo, "sdk/escaped/e.go", src)
	// Go toolchain with go directive before module std.
	writeFixtureFile(t, repo, "go/src/go.mod", "go 1.27\nmodule ( std )\n")
	writeFixtureFile(t, repo, "go/test/bad.go", src)

	got := collectRels(t, repo, Options{EnvSkipDirs: []string{}})
	want := []string{
		"internal/a/a.go",
		"sdk/block/b.go",
		"sdk/escaped/e.go",
		"sdk/reordered/r.go",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestWalkGoFilesSymlinkedRootAndEscapingGoMod(t *testing.T) {
	t.Run("symlinked repository root walks all files", func(t *testing.T) {
		base := t.TempDir()
		realRepo := filepath.Join(base, "real")
		linkRepo := filepath.Join(base, "link")
		writeFixtureFile(t, realRepo, "go.mod", "module example.com/project\n\ngo 1.26\n")
		writeFixtureFile(t, realRepo, "internal/a/a.go", "package a\n")
		if err := os.Symlink(realRepo, linkRepo); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}

		var gotPaths []string
		err := WalkGoFiles(linkRepo, Options{EnvSkipDirs: []string{}}, func(f GoFile) error {
			if _, err := f.Read(); err != nil {
				return err
			}
			gotPaths = append(gotPaths, f.Path)
			return nil
		})
		if err != nil {
			t.Fatalf("WalkGoFiles(symlink root): %v", err)
		}
		want := []string{filepath.Join(linkRepo, "internal", "a", "a.go")}
		if !slices.Equal(gotPaths, want) {
			t.Fatalf("got paths %v, want %v", gotPaths, want)
		}
	})

	t.Run("escaping root go.mod symlink fails closed", func(t *testing.T) {
		outside := t.TempDir()
		writeFixtureFile(t, outside, "go.mod", "module example.com/outside\n\ngo 1.26\n")
		repo := t.TempDir()
		writeFixtureFile(t, repo, "internal/a/a.go", "package a\n")
		if err := os.Symlink(filepath.Join(outside, "go.mod"), filepath.Join(repo, "go.mod")); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}

		err := WalkGoFiles(repo, Options{EnvSkipDirs: []string{}}, func(GoFile) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "inspect go.mod") {
			t.Fatalf("got err %v, want inspect go.mod error", err)
		}
	})
}
