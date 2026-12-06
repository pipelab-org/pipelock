// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

// Package testwalk walks first-party Go source files under a repository root
// while staying inside the project boundary.
//
// It skips directories ignored by Go package discovery (dot- and
// underscore-prefixed directories, testdata, and vendor), JavaScript
// dependencies (node_modules), Go toolchain trees placed inside the worktree
// (src/go.mod declaring module std, or cmd/go's pkg/tool layout paired with a
// Go toolchain marker), active Go environment directories (GOROOT, GOPATH,
// GOMODCACHE, GOCACHE, GOTOOLDIR), and unrelated nested Go modules.
//
// By default, nested subdirectories with a go.mod are skipped unless their
// module path is a nested first-party sub-module of the root module at the
// matching relative path (<rootModule>/<rel> or <rootModule>/<rel>/vN with
// N >= 2). That preserves coverage for first-party sub-modules that can share
// internal/ visibility with the root module while skipping module caches,
// stray repository clones, Go stdlib trees, and standalone helper modules.
// A module file or toolchain VERSION that exists but cannot be read fails
// the walk. It is not treated as absent, and it is not a reason to skip
// the directory, unless another toolchain marker already identifies it.
package testwalk

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// GoFile describes one discovered Go source file inside the repository root.
type GoFile struct {
	// Path is the filepath-joined path rooted at the caller's cleaned root.
	Path string
	// Rel is the slash-separated path relative to the repository root.
	Rel string
	// Root provides root-confined access for reading files under root.
	Root *os.Root
}

// Read returns the file contents through the root-confined os.Root.
func (f GoFile) Read() ([]byte, error) {
	return f.Root.ReadFile(filepath.FromSlash(f.Rel))
}

// Options configures which directories and Go source files WalkGoFiles visits.
type Options struct {
	// IncludeTests visits *_test.go files in addition to non-test .go files.
	IncludeTests bool
	// OnlyTests visits only *_test.go files (takes precedence over IncludeTests).
	OnlyTests bool
	// MainModuleOnly skips every nested go.mod directory, including nested
	// first-party sub-modules matching <rootModule>/<rel>.
	MainModuleOnly bool
	// SkipDir optionally skips additional caller-selected directories; it
	// receives the slash-separated path relative to root.
	SkipDir func(rel string) bool
	// EnvSkipDirs overrides the active Go environment directories to skip.
	// When nil, GoEnvSkipDirs() is used. Pass a non-nil empty slice to disable
	// environment-derived skips.
	EnvSkipDirs []string
}

// WalkGoFiles walks Go source files under root according to opts.
func WalkGoFiles(root string, opts Options, fn func(GoFile) error) error {
	cleanRoot := filepath.Clean(root)
	resolvedRoot, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		return fmt.Errorf("resolve repository root %s: %w", cleanRoot, err)
	}
	walkRoot, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return fmt.Errorf("open repository root %s: %w", cleanRoot, err)
	}
	defer func() { _ = walkRoot.Close() }()

	envDirs := opts.EnvSkipDirs
	if envDirs == nil {
		envDirs = GoEnvSkipDirs()
	}
	skipInfos := statExistingDirs(envDirs)
	rootModule, err := readModulePath(walkRoot, "go.mod")
	if err != nil {
		return err
	}

	return filepath.WalkDir(resolvedRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relOS, err := filepath.Rel(resolvedRoot, path)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relOS)
		if entry.IsDir() {
			if rel == "." {
				return nil
			}
			skip, err := shouldSkipDir(walkRoot, relOS, rel, entry, rootModule, opts, skipInfos)
			if err != nil {
				return err
			}
			if skip {
				return filepath.SkipDir
			}
			return nil
		}
		if !matchesGoFile(path, opts) {
			return nil
		}
		return fn(GoFile{
			Path: filepath.Join(cleanRoot, relOS),
			Rel:  rel,
			Root: walkRoot,
		})
	})
}

// GoEnvSkipDirs returns cleaned paths from active Go toolchain and cache
// environment variables so worktree-local Go environments are not scanned as
// repository source.
func GoEnvSkipDirs() []string {
	var dirs []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		dirs = append(dirs, filepath.Clean(raw))
	}
	for _, key := range []string{"GOROOT", "GOMODCACHE", "GOCACHE", "GOTOOLDIR"} {
		add(os.Getenv(key))
	}
	for _, entry := range filepath.SplitList(os.Getenv("GOPATH")) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		add(entry)
		add(filepath.Join(entry, "pkg", "mod"))
	}
	return dirs
}

func matchesGoFile(path string, opts Options) bool {
	if filepath.Ext(path) != ".go" {
		return false
	}
	isTest := strings.HasSuffix(path, "_test.go")
	if opts.OnlyTests {
		return isTest
	}
	if opts.IncludeTests {
		return true
	}
	return !isTest
}

func shouldSkipDir(
	walkRoot *os.Root,
	relOS, rel string,
	entry fs.DirEntry,
	rootModule string,
	opts Options,
	skipInfos []os.FileInfo,
) (bool, error) {
	name := entry.Name()
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") ||
		name == "testdata" || name == "vendor" || name == "node_modules" {
		return true, nil
	}
	if opts.SkipDir != nil && opts.SkipDir(rel) {
		return true, nil
	}
	if len(skipInfos) > 0 {
		if info, err := entry.Info(); err == nil {
			if slices.ContainsFunc(skipInfos, func(skip os.FileInfo) bool {
				return os.SameFile(info, skip)
			}) {
				return true, nil
			}
		}
	}
	goModPath := filepath.Join(relOS, "go.mod")
	hasGoMod, modStatErr := statRegularFileInRoot(walkRoot, goModPath)
	if modStatErr != nil {
		if tc, tcErr := isGoToolchainRoot(walkRoot, relOS); tcErr == nil && tc {
			return true, nil
		}
		return false, modStatErr
	}
	if hasGoMod {
		if opts.MainModuleOnly {
			return true, nil
		}
		subModule, err := readModulePath(walkRoot, goModPath)
		if err != nil {
			if tc, tcErr := isGoToolchainRoot(walkRoot, relOS); tcErr == nil && tc {
				return true, nil
			}
			return false, err
		}
		if !isNestedFirstPartySubmodule(rootModule, rel, subModule) {
			return true, nil
		}
	}
	return isGoToolchainRoot(walkRoot, relOS)
}

func isGoToolchainRoot(walkRoot *os.Root, relOS string) (bool, error) {
	module, err := readModulePath(walkRoot, filepath.Join(relOS, "src", "go.mod"))
	if err == nil && module == "std" {
		return true, nil
	}
	marked, markErr := toolchainFileMarkers(walkRoot, relOS)
	if marked {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if markErr != nil {
		return false, markErr
	}
	return false, nil
}

// toolchainFileMarkers reports whether relOS has the cmd/go pkg/tool layout
// paired with a toolchain marker. A VERSION file that exists but cannot be
// read is an error only when no other marker identifies the tree.
func toolchainFileMarkers(walkRoot *os.Root, relOS string) (bool, error) {
	if !isDirInRoot(walkRoot, filepath.Join(relOS, "pkg", "tool")) {
		return false, nil
	}
	version, err := isGoVersionFile(walkRoot, filepath.Join(relOS, "VERSION"))
	if version {
		return true, nil
	}
	if isRegularFileInRoot(walkRoot, filepath.Join(relOS, "go.env")) ||
		isRegularFileInRoot(walkRoot, filepath.Join(relOS, "bin", "go")) ||
		isRegularFileInRoot(walkRoot, filepath.Join(relOS, "bin", "go.exe")) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

func readModulePath(walkRoot *os.Root, relOS string) (string, error) {
	ok, err := statRegularFileInRoot(walkRoot, relOS)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", nil
	}
	raw, err := walkRoot.ReadFile(relOS)
	if err != nil {
		return "", fmt.Errorf("read module path %s: %w", filepath.ToSlash(relOS), err)
	}
	mod, found := parseModulePath(raw)
	if !found {
		return "", fmt.Errorf("missing module directive in %s", filepath.ToSlash(relOS))
	}
	return mod, nil
}

func parseModulePath(raw []byte) (string, bool) {
	inModuleBlock := false
	inOtherBlock := false
	for line := range strings.SplitSeq(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "//")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if inOtherBlock {
			if strings.Contains(line, ")") {
				inOtherBlock = false
			}
			continue
		}
		if inModuleBlock {
			if line == ")" {
				inModuleBlock = false
				continue
			}
			token := strings.TrimSpace(strings.TrimSuffix(line, ")"))
			fields := strings.Fields(token)
			if len(fields) == 1 {
				if mod := unquoteGoModToken(fields[0]); mod != "" {
					return mod, true
				}
			}
			if strings.Contains(line, ")") {
				inModuleBlock = false
			}
			continue
		}
		fields := strings.Fields(line)
		if fields[0] != "module" {
			if strings.Contains(line, "(") && !strings.Contains(line, ")") {
				inOtherBlock = true
			}
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "module"))
		if afterOpen, ok := strings.CutPrefix(rest, "("); ok {
			if beforeClose, closed := strings.CutSuffix(strings.TrimSpace(afterOpen), ")"); closed {
				inner := strings.Fields(strings.TrimSpace(beforeClose))
				if len(inner) == 1 {
					if mod := unquoteGoModToken(inner[0]); mod != "" {
						return mod, true
					}
				}
				continue
			}
			inModuleBlock = true
			inner := strings.Fields(strings.TrimSpace(afterOpen))
			if len(inner) == 1 {
				if mod := unquoteGoModToken(inner[0]); mod != "" {
					return mod, true
				}
			}
			continue
		}
		if len(fields) == 2 {
			if mod := unquoteGoModToken(fields[1]); mod != "" {
				return mod, true
			}
		}
	}
	return "", false
}

func unquoteGoModToken(tok string) string {
	if len(tok) >= 2 && tok[0] == '`' && tok[len(tok)-1] == '`' {
		return tok[1 : len(tok)-1]
	}
	if len(tok) >= 2 && tok[0] == '"' && tok[len(tok)-1] == '"' {
		mod, err := strconv.Unquote(tok)
		if err != nil {
			return ""
		}
		return mod
	}
	return tok
}

func isNestedFirstPartySubmodule(rootModule, rel, subModule string) bool {
	if rootModule == "" || subModule == "" {
		return false
	}
	expected := rootModule + "/" + rel
	if subModule == expected {
		return true
	}
	rest, ok := strings.CutPrefix(subModule, expected+"/v")
	return ok && isMajorVersionNumber(rest)
}

func isMajorVersionNumber(s string) bool {
	if len(s) == 0 || s[0] == '0' {
		return false
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 2
}

func isGoVersionFile(walkRoot *os.Root, relOS string) (bool, error) {
	ok, err := statRegularFileInRoot(walkRoot, relOS)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	raw, err := walkRoot.ReadFile(relOS)
	if err != nil {
		return false, fmt.Errorf("read toolchain version %s: %w", filepath.ToSlash(relOS), err)
	}
	firstLine, _, _ := strings.Cut(string(raw), "\n")
	firstLine = strings.TrimSpace(firstLine)
	return strings.HasPrefix(firstLine, "go1.") || strings.HasPrefix(firstLine, "devel "), nil
}

func statRegularFileInRoot(walkRoot *os.Root, relOS string) (bool, error) {
	info, err := walkRoot.Stat(relOS)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return false, nil
		}
		return false, fmt.Errorf("inspect %s: %w", filepath.ToSlash(relOS), err)
	}
	return info.Mode().IsRegular(), nil
}

func isRegularFileInRoot(walkRoot *os.Root, relOS string) bool {
	info, err := walkRoot.Stat(relOS)
	return err == nil && info.Mode().IsRegular()
}

func isDirInRoot(walkRoot *os.Root, relOS string) bool {
	info, err := walkRoot.Stat(relOS)
	return err == nil && info.IsDir()
}

func statExistingDirs(dirs []string) []os.FileInfo {
	var infos []os.FileInfo
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		info, err := os.Stat(dir)
		if err == nil && info.IsDir() {
			infos = append(infos, info)
		}
	}
	return infos
}
