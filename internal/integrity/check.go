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

	"github.com/luckyPipewrench/pipelock/internal/signing"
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

// alwaysExcluded are basenames that are always skipped during directory walks.
var alwaysExcluded = []string{".git", DefaultManifestFile, DefaultManifestFile + ".sig", DefaultManifestFile + ".sig" + signing.PartnerSigExtension}

// unrepresentableActual is the Actual value of a violation for an entry the
// manifest cannot store.
const unrepresentableActual = "unrepresentable (not valid UTF-8)"

// Unrepresentable reports whether the entry prevents saving a new baseline.
func (v Violation) Unrepresentable() bool { return v.Actual == unrepresentableActual }

// errUnrepresentable marks a path or link target the manifest cannot store.
var errUnrepresentable = errors.New("not valid UTF-8")

// Generate walks a directory tree and produces a new manifest. manifestFiles
// are exact relative paths to omit from this walk only. A path or link
// target that is not valid UTF-8 is an error, because JSON could not store it.
func Generate(dir string, excludes []string, manifestFiles ...string) (*Manifest, error) {
	return generate(dir, excludes, nil, manifestFiles)
}

// generate walks dir. When unrepresentable is non-nil, entries the manifest
// cannot store are collected by their original path instead of failing the walk.
func generate(dir string, excludes []string, unrepresentable map[string]struct{}, manifestFiles []string) (*Manifest, error) {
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
		if d.IsDir() || slices.Contains(manifestFiles, relPath) {
			return nil
		}

		// JSON would replace invalid bytes and could merge distinct keys.
		if !utf8.ValidString(relPath) {
			if unrepresentable != nil {
				unrepresentable[relPath] = struct{}{}
				return nil
			}
			return fmt.Errorf("workspace path %q is %w", relPath, errUnrepresentable)
		}
		if d.Type()&fs.ModeSymlink != 0 {
			entry, err := HashSymlink(path)
			if err != nil {
				if unrepresentable != nil && errors.Is(err, errUnrepresentable) {
					unrepresentable[relPath] = struct{}{}
					return nil
				}
				return fmt.Errorf("reading %s: %w", relPath, err)
			}
			m.Files[relPath] = entry
			return nil
		}

		entry, err := HashFile(path)
		if err != nil {
			return fmt.Errorf("hashing %s: %w", relPath, err)
		}

		m.Files[relPath] = entry
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking directory: %w", err)
	}

	m.Version = m.requiredVersion()
	return m, nil
}

// Check compares the current state of a directory against a stored manifest.
// It omits the same exact manifest paths as Generate.
//
// A path or link target the manifest cannot store is reported as a violation
// (by quoted path) rather than failing the check, so other violations still
// appear.
func Check(dir string, manifest *Manifest, manifestFiles ...string) ([]Violation, error) {
	unrepresentable := make(map[string]struct{})
	current, err := generate(dir, manifest.Excludes, unrepresentable, manifestFiles)
	if err != nil {
		return nil, err
	}

	var violations []Violation
	for path := range unrepresentable {
		v := Violation{Path: path, Type: ViolationAdded, Actual: unrepresentableActual}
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
		if _, reported := unrepresentable[path]; reported {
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

	return violations, nil
}

// isExcluded checks if a relative path (file or directory) should be skipped.
func isExcluded(relPath string, excludes []string) bool {
	base := filepath.Base(relPath)

	// Always-excluded entries (matched against basename).
	for _, name := range alwaysExcluded {
		if base == name {
			return true
		}
	}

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
