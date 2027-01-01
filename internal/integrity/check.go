// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package integrity

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// ViolationType describes what integrity violation was found.
type ViolationType string

// Violation types reported by Check.
const (
	ViolationModified    ViolationType = "modified"
	ViolationAdded       ViolationType = "added"
	ViolationRemoved     ViolationType = "removed"
	ViolationPermissions ViolationType = "permissions"
)

// Violation represents a single file integrity violation.
type Violation struct {
	Path     string        `json:"path"`
	Type     ViolationType `json:"type"`
	Expected string        `json:"expected,omitempty"`
	Actual   string        `json:"actual,omitempty"`
	// ExpectedSymlink and ActualSymlink hold link targets when either side of
	// a modified entry is a symbolic link and the target is representable.
	ExpectedSymlink string `json:"expected_symlink,omitempty"`
	ActualSymlink   string `json:"actual_symlink,omitempty"`
}

// Actual values that explain a violation instead of giving a hash.
const (
	// unrepresentableActual marks an entry whose name or target the manifest
	// cannot store.
	unrepresentableActual = "unrepresentable (not valid UTF-8)"
	// unsupportedTypeActual marks a named pipe, socket or device. It is never
	// opened, because opening one can block or have an effect.
	unsupportedTypeActual = "unsupported file type (not a file, directory or link)"
	// unlistedGitDirActual marks a Git directory the manifest does not name.
	unlistedGitDirActual = "Git directory not in manifest"
)

// Unrepresentable reports whether the entry prevents saving a new baseline.
func (v Violation) Unrepresentable() bool {
	return v.Actual == unrepresentableActual || v.Actual == unsupportedTypeActual
}

var (
	// errUnrepresentable marks a path or link target the manifest cannot store.
	errUnrepresentable = errors.New("not valid UTF-8")
	// errNotRegular marks an entry that is not a regular file when opened.
	errNotRegular = errors.New("not a regular file")
)

// Reasons an Unchecked entry was left out of a check.
const (
	// UncheckedGitData is data Git rewrites during ordinary use, inside a Git
	// directory the manifest names.
	UncheckedGitData = "git_changing_data"
	// UncheckedExclude is an operator's exclude pattern.
	UncheckedExclude = "exclude"
	// UncheckedExternalGitDir is a ".git" file or link that leads to a Git
	// directory outside the workspace, or to one that cannot be found.
	UncheckedExternalGitDir = "external_git_dir"
)

// Unchecked names part of the workspace a check did not cover, and why.
type Unchecked struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Result is the outcome of comparing a workspace with a manifest.
type Result struct {
	Violations []Violation
	NotChecked []Unchecked
	// PredatesCoverage reports that some violations are in places the version
	// that wrote the manifest skipped, so they may not be new.
	PredatesCoverage bool
}

// walk is one pass over a workspace.
type walk struct {
	manifest *Manifest
	// unrecordable holds entries the manifest cannot store, by original path,
	// with the reason. When strict, such an entry fails the walk instead.
	unrecordable map[string]string
	strict       bool
	// externalGit lists ".git" files and links that lead outside the workspace.
	externalGit []string
}

// Generate walks a directory tree and produces a new manifest. manifestFiles
// are exact relative paths to omit from this walk only; a directory at one of
// them is not omitted. An entry the manifest cannot store is an error.
//
// Every other entry is recorded, except data Git rewrites during ordinary use
// inside the Git directories the manifest names in GitDirs.
func Generate(dir string, excludes []string, manifestFiles ...string) (*Manifest, error) {
	w, err := walkWorkspace(dir, excludes, true, manifestFiles)
	if err != nil {
		return nil, err
	}
	return w.manifest, nil
}

func walkWorkspace(dir string, excludes []string, strict bool, manifestFiles []string) (*walk, error) {
	if err := validateExcludes(excludes); err != nil {
		return nil, err
	}
	// The operator names the root; a symlinked root, such as a working
	// directory reached through a link, is resolved so its contents are
	// walked instead of the walk stopping at the link.
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("resolving workspace root: %w", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	m := &Manifest{
		Version:  ManifestVersion,
		Created:  now,
		Updated:  now,
		Files:    make(map[string]FileEntry),
		Excludes: excludes,
	}
	w := &walk{manifest: m, unrecordable: make(map[string]string), strict: strict}
	gitDirs := make(map[string]struct{})

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		relPath, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relPath = filepath.ToSlash(relPath)

		if relPath == "." {
			if !d.IsDir() {
				return fmt.Errorf("workspace root %q must be a directory", dir)
			}
			return nil
		}

		if isExcluded(relPath, excludes) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		gitDir := enclosingGitDir(relPath, gitDirs)
		if gitDir != "" && changingGitData(path, strings.TrimPrefix(relPath, gitDir+"/"), d.Type()) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			// A Git directory whose name the manifest cannot store is walked as
			// an ordinary one, so its files are reported.
			if utf8.ValidString(relPath) && isGitDirectory(path, relPath, gitDir) {
				gitDirs[relPath] = struct{}{}
				m.GitDirs = append(m.GitDirs, relPath)
			}
			return nil
		}
		if slices.Contains(manifestFiles, relPath) {
			return nil
		}

		// JSON would replace invalid bytes and could merge distinct keys.
		if !utf8.ValidString(relPath) {
			return w.cannotRecord(relPath, errUnrepresentable)
		}

		entry, err := hashEntry(path, d.Type())
		if err != nil {
			return w.cannotRecord(relPath, err)
		}
		m.Files[relPath] = entry
		if filepath.Base(path) == gitDirName && leadsOutside(root, path, d.Type()) {
			w.externalGit = append(w.externalGit, relPath)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking directory: %w", err)
	}
	slices.Sort(m.GitDirs)
	return w, nil
}

func hashEntry(path string, mode fs.FileMode) (FileEntry, error) {
	switch {
	case mode&fs.ModeSymlink != 0:
		return HashSymlink(path)
	case !mode.IsRegular():
		return FileEntry{}, errNotRegular
	default:
		return HashFile(path)
	}
}

// cannotRecord handles an entry that failed to hash. A strict walk, and any
// failure other than an entry the manifest cannot store, stops with an error.
func (w *walk) cannotRecord(relPath string, err error) error {
	if !w.strict {
		switch {
		case errors.Is(err, errUnrepresentable):
			w.unrecordable[relPath] = unrepresentableActual
			return nil
		case errors.Is(err, errNotRegular):
			w.unrecordable[relPath] = unsupportedTypeActual
			return nil
		}
	}
	return fmt.Errorf("recording %q: %w", relPath, err)
}

// Check compares the current state of a directory against a stored manifest
// and returns the violations. Inspect also reports what was not checked.
func Check(dir string, manifest *Manifest, manifestFiles ...string) ([]Violation, error) {
	result, err := Inspect(dir, manifest, manifestFiles...)
	if err != nil {
		return nil, err
	}
	return result.Violations, nil
}

// Inspect compares the current state of a directory against a stored manifest.
// It omits the same exact manifest paths as Generate.
//
// An entry the manifest cannot store is reported as a violation (by quoted path
// if the path is not valid UTF-8) rather than failing the check, so other
// violations still appear.
func Inspect(dir string, manifest *Manifest, manifestFiles ...string) (*Result, error) {
	w, err := walkWorkspace(dir, manifest.Excludes, false, manifestFiles)
	if err != nil {
		return nil, err
	}
	violations := compare(w, manifest)
	result := &Result{Violations: violations, NotChecked: w.notChecked()}
	if manifest.Version < ManifestVersion {
		result.PredatesCoverage = slices.ContainsFunc(violations, func(v Violation) bool {
			return onceSkipped(v.Path)
		})
	}
	return result, nil
}

// notChecked lists what the walk left out.
func (w *walk) notChecked() []Unchecked {
	unchecked := []Unchecked{}
	for _, dir := range w.manifest.GitDirs {
		unchecked = append(unchecked, Unchecked{Path: dir, Reason: UncheckedGitData})
	}
	for _, path := range w.externalGit {
		unchecked = append(unchecked, Unchecked{Path: path, Reason: UncheckedExternalGitDir})
	}
	for _, pattern := range w.manifest.Excludes {
		unchecked = append(unchecked, Unchecked{Path: pattern, Reason: UncheckedExclude})
	}
	return unchecked
}

// onceSkipped reports whether manifests before version 3 left out relPath. They
// skipped these names at any depth, with everything below them.
func onceSkipped(relPath string) bool {
	return slices.ContainsFunc(strings.Split(relPath, "/"), func(name string) bool {
		return name == gitDirName || name == DefaultManifestFile || name == DefaultManifestFile+".sig"
	})
}

func compare(w *walk, manifest *Manifest) []Violation {
	current := w.manifest
	var violations []Violation
	// A Git directory the manifest does not name is a violation by itself. Its
	// changing data is not hashed, and this keeps that from passing as clean.
	for _, dir := range current.GitDirs {
		if !slices.Contains(manifest.GitDirs, dir) {
			violations = append(violations, Violation{Path: dir, Type: ViolationAdded, Actual: unlistedGitDirActual})
		}
	}
	for _, dir := range manifest.GitDirs {
		if !slices.Contains(current.GitDirs, dir) {
			violations = append(violations, Violation{Path: dir, Type: ViolationRemoved})
		}
	}
	for path, reason := range w.unrecordable {
		v := Violation{Path: path, Type: ViolationAdded, Actual: reason}
		// Quote for display only. The quoted spelling can itself be a file.
		if !utf8.ValidString(path) {
			v.Path = strconv.Quote(path)
		} else if expected, tracked := manifest.Files[path]; tracked {
			v.Type = ViolationModified
			v.Expected = expected.SHA256
			v.ExpectedSymlink = expected.Symlink
		}
		violations = append(violations, v)
	}

	// Check for modified and removed files.
	for path, expected := range manifest.Files {
		if _, reported := w.unrecordable[path]; reported {
			continue
		}
		actual, exists := current.Files[path]
		if !exists {
			violations = append(violations, Violation{
				Path:     path,
				Type:     ViolationRemoved,
				Expected: expected.SHA256,
			})
			continue
		}

		// A file replaced by a link, or a link by a file, is modified even in
		// the case where the file contains the exact prefixed target bytes.
		if actual.SHA256 != expected.SHA256 || actual.isSymlink() != expected.isSymlink() || actual.Symlink != expected.Symlink {
			violations = append(violations, Violation{
				Path:            path,
				Type:            ViolationModified,
				Expected:        expected.SHA256,
				Actual:          actual.SHA256,
				ExpectedSymlink: expected.Symlink,
				ActualSymlink:   actual.Symlink,
			})
		}

		// Check permissions if the manifest has mode data (backward compat:
		// older manifests may have empty Mode, skip comparison in that case).
		if expected.Mode != "" && actual.Mode != "" && actual.Mode != expected.Mode {
			violations = append(violations, Violation{
				Path:     path,
				Type:     ViolationPermissions,
				Expected: expected.Mode,
				Actual:   actual.Mode,
			})
		}
	}

	// Check for added files (in current but not in manifest).
	for path, actual := range current.Files {
		if _, exists := manifest.Files[path]; !exists {
			violations = append(violations, Violation{
				Path:   path,
				Type:   ViolationAdded,
				Actual: actual.SHA256,
			})
		}
	}

	return violations
}

// isExcluded checks if a relative path (file or directory) matches an
// operator's exclude pattern.
func isExcluded(relPath string, excludes []string) bool {
	for _, pattern := range excludes {
		if matchExclude(pattern, relPath) {
			return true
		}
	}

	return false
}

// matchExclude checks a single exclude pattern against a relative path.
// Supports:
//   - Simple globs: "*.log" matches against the basename
//   - Path globs: "dir/*.txt" matches against the full relative path
//   - Recursive: "dir/**" matches everything under dir
//   - Recursive prefix: "**/name" matches name at any depth
func matchExclude(pattern, relPath string) bool {
	// Handle "**" recursive patterns.
	if strings.Contains(pattern, "**") {
		return matchDoublestar(pattern, relPath)
	}

	// If pattern contains a slash, match against full relative path.
	if strings.Contains(pattern, "/") {
		matched, _ := filepath.Match(pattern, relPath)
		return matched
	}

	// Simple pattern: match against basename.
	matched, _ := filepath.Match(pattern, filepath.Base(relPath))
	return matched
}

// ValidateNewExcludes checks patterns an operator is adding. Unlike the check
// applied to a stored manifest, it refuses a pattern that can never match.
func ValidateNewExcludes(excludes []string) error {
	for _, pattern := range excludes {
		if strings.Count(pattern, "**") > 1 {
			return fmt.Errorf("exclude pattern %q would match nothing: use at most one \"**\" (a plain name matches at any depth)", pattern)
		}
	}
	return validateExcludes(excludes)
}

// validateExcludes checks that all exclude patterns are valid globs.
func validateExcludes(excludes []string) error {
	for _, pattern := range excludes {
		// Strip ** segments - filepath.Match doesn't handle them,
		// but the remaining glob portions must be valid.
		clean := pattern
		clean = strings.ReplaceAll(clean, "**/", "")
		clean = strings.ReplaceAll(clean, "/**", "")
		clean = strings.ReplaceAll(clean, "**", "")
		if clean == "" {
			continue
		}
		if _, err := filepath.Match(clean, "test"); err != nil {
			return fmt.Errorf("invalid exclude pattern %q: %w", pattern, err)
		}
	}
	return nil
}

// matchDoublestar handles "**" glob patterns. Only a single "**" segment is
// supported (e.g. "dir/**", "**/name"). Patterns with multiple "**" segments
// (e.g. "a/**/b/**/c") return false.
func matchDoublestar(pattern, relPath string) bool {
	if strings.Count(pattern, "**") > 1 {
		return false
	}

	parts := strings.SplitN(pattern, "**", 2)
	if len(parts) != 2 {
		return false
	}

	prefix := parts[0]
	suffix := strings.TrimPrefix(parts[1], "/")

	// Check prefix match.
	if prefix != "" {
		prefix = strings.TrimSuffix(prefix, "/")
		if !strings.HasPrefix(relPath, prefix+"/") && relPath != prefix {
			return false
		}
	}

	// "dir/**" with no suffix matches everything under dir.
	if suffix == "" {
		return true
	}

	// "**/pattern": check if any path segment or tail matches suffix.
	remaining := relPath
	if prefix != "" {
		remaining = strings.TrimPrefix(relPath, prefix+"/")
	}

	segments := strings.Split(remaining, "/")
	for i := range segments {
		subpath := strings.Join(segments[i:], "/")
		if matched, _ := filepath.Match(suffix, subpath); matched {
			return true
		}
		if matched, _ := filepath.Match(suffix, segments[i]); matched {
			return true
		}
	}

	return false
}
