// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package integrity provides file integrity monitoring for agent workspaces.
//
// It generates SHA256 manifests of directory contents and detects unauthorized
// modifications, additions, and deletions - the foundation for securing
// inter-agent communication channels.
package integrity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// ManifestVersion is the schema version this release writes. Version 3 records
// GitDirs and every entry the operator did not exclude. Versions 1 and 2 left
// out anything named ".git" or like the default manifest, at any depth, so a
// check against one reports those entries until the manifest is updated.
// Older releases refuse to load version 3.
const ManifestVersion = 3

// ManifestVersionSymlinks is the lowest schema version that can record symlink
// entries.
const ManifestVersionSymlinks = 2

// requiredVersion returns the lowest schema version that can carry m's entries.
func (m *Manifest) requiredVersion() int {
	if m.GitDirs != nil {
		return ManifestVersion
	}
	for _, e := range m.Files {
		if e.isSymlink() {
			return ManifestVersionSymlinks
		}
	}
	return 1
}

const maxManifestBytes = 32 << 20

// DefaultManifestFile is the default manifest filename within a workspace.
const DefaultManifestFile = ".integrity-manifest.json"

// Manifest records the integrity state of a workspace directory.
type Manifest struct {
	Version  int                  `json:"version"`
	Created  time.Time            `json:"created"`
	Updated  time.Time            `json:"updated"`
	Files    map[string]FileEntry `json:"files"`
	Excludes []string             `json:"excludes"`
	// GitDirs lists the Git directories found when the manifest was made, sorted
	// and relative to the workspace. Only these may hold unrecorded changing
	// data; a Git directory that is not listed is reported.
	GitDirs []string `json:"git_dirs,omitempty"`
}

// FileEntry records integrity data for a single file or symbolic link.
//
// For a symbolic link, Symlink holds the link target exactly as stored, SHA256
// hashes a prefix and the target, Size is the target length and Mode is empty.
// The target field distinguishes links even if a file hashes to the same value.
// The link is recorded, never followed.
type FileEntry struct {
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	Symlink string `json:"symlink,omitempty"`
}

// symlinkHashPrefix separates a link target's hash from file content hashes.
const symlinkHashPrefix = "pipelock-integrity-symlink-v1\x00"

// isSymlink reports whether the entry records a symbolic link.
func (e FileEntry) isSymlink() bool { return e.Symlink != "" }

// HashSymlink records a symbolic link by its target without following it.
func HashSymlink(path string) (FileEntry, error) {
	target, err := os.Readlink(filepath.Clean(path))
	if err != nil {
		return FileEntry{}, fmt.Errorf("reading symlink: %w", err)
	}
	if target == "" {
		return FileEntry{}, fmt.Errorf("reading symlink: empty target")
	}
	if !utf8.ValidString(target) {
		return FileEntry{}, fmt.Errorf("reading symlink: target is %w", errUnrepresentable)
	}
	h := sha256.New()
	_, _ = io.WriteString(h, symlinkHashPrefix)
	_, _ = io.WriteString(h, target)
	return FileEntry{
		SHA256:  fmt.Sprintf("%x", h.Sum(nil)),
		Size:    int64(len(target)),
		Symlink: target,
	}, nil
}

// Load reads and parses a manifest from disk.
func Load(path string) (*Manifest, error) {
	data, err := securefile.Read(path, securefile.Options{MaxBytes: maxManifestBytes, DisallowedPerms: securefile.DisallowGroupOrWorldWrite})
	if err != nil {
		return nil, fmt.Errorf("reading manifest: %w", err)
	}
	return parseManifest(data)
}

// LoadVerified parses the exact manifest bytes authenticated by its detached signature.
func LoadVerified(path string, key signing.VerifyKey) (*Manifest, error) {
	data, err := securefile.Read(path, securefile.Options{MaxBytes: maxManifestBytes, DisallowedPerms: securefile.DisallowGroupOrWorldWrite})
	if err != nil {
		return nil, fmt.Errorf("reading manifest: %w", err)
	}
	// Read like the manifest: a named pipe or a huge file in the signature's
	// place is an error, not a hang.
	sigData, err := securefile.Read(path+signing.SigExtension, securefile.Options{MaxBytes: signing.MaxSignatureFileBytes})
	if err != nil {
		return nil, fmt.Errorf("reading signature: %w", err)
	}
	sig, err := signing.DecodeSignature(sigData)
	if err != nil {
		return nil, err
	}
	if len(key.Ed25519) != ed25519.PublicKeySize || !ed25519.Verify(key.Ed25519, data, sig) {
		return nil, fmt.Errorf("signature verification failed")
	}
	if err := key.VerifyPartner(data, path+signing.SigExtension); err != nil {
		return nil, err
	}
	return parseManifest(data)
}

func parseManifest(data []byte) (*Manifest, error) {
	var m Manifest
	if err := jsonscan.RejectNonCanonicalFields(data, new(Manifest)); err != nil {
		return nil, fmt.Errorf("parsing manifest: %w", err)
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parsing manifest: %w", err)
	}

	if m.Version < 1 || m.Version > ManifestVersion {
		return nil, fmt.Errorf("unsupported manifest version %d (expected 1 to %d)", m.Version, ManifestVersion)
	}
	if m.Files == nil {
		return nil, fmt.Errorf("parsing manifest: missing or null 'files' field")
	}
	if m.Version < m.requiredVersion() {
		return nil, fmt.Errorf("parsing manifest: version %d cannot carry its symlink entries or git_dirs", m.Version)
	}
	for i, dir := range m.GitDirs {
		if dir == "." || path.Clean(dir) != dir || !filepath.IsLocal(filepath.FromSlash(dir)) {
			return nil, fmt.Errorf("parsing manifest: git_dirs entry %q is not a path inside the workspace", dir)
		}
		if i > 0 && dir <= m.GitDirs[i-1] {
			return nil, fmt.Errorf("parsing manifest: git_dirs is not sorted and unique at %q", dir)
		}
	}

	return &m, nil
}

// Save atomically writes the manifest to disk with restrictive permissions.
// It writes to a temporary file and renames to prevent corruption on crash.
func (m *Manifest) Save(path string) error {
	if v := m.requiredVersion(); m.Version < v {
		m.Version = v
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling manifest: %w", err)
	}

	data = append(data, '\n')

	// An update that starts recording links can exceed the reader's limit.
	// Preserve the previous baseline instead of writing an unreadable one.
	if len(data) > maxManifestBytes {
		return fmt.Errorf("manifest exceeds %d bytes", maxManifestBytes)
	}
	return atomicfile.Write(path, data, 0o600)
}

// HashFile computes the SHA256 hash and stats a single regular file. It does
// not follow a link or wait on a named pipe that took the file's place.
func HashFile(path string) (FileEntry, error) {
	f, info, err := openVerifiedRegular(path)
	if err != nil {
		return FileEntry{}, err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return FileEntry{}, fmt.Errorf("hashing file: %w", err)
	}

	return FileEntry{
		SHA256: fmt.Sprintf("%x", h.Sum(nil)),
		Size:   info.Size(),
		Mode:   fmt.Sprintf("%04o", info.Mode().Perm()),
	}, nil
}
