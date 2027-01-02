// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package sandbox implements unprivileged process containment using Linux
// kernel primitives: Landlock (filesystem), network namespaces (network
// isolation), and seccomp (syscall restriction). The sandbox is applied to
// child processes via a re-exec launcher pattern, ensuring pipelock itself
// remains unrestricted while the agent subprocess is fully contained.
package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/guard"
)

// ErrUnavailable indicates that a sandbox layer is not supported on the
// current platform or kernel.
var ErrUnavailable = errors.New("sandbox layer unavailable")

// LayerName identifies a containment layer.
type LayerName string

const osLinux = "linux"

const (
	LayerLandlock LayerName = "filesystem"
	LayerNetNS    LayerName = "network"
	LayerSeccomp  LayerName = "syscall"
)

// LayerStatus reports whether a single containment layer is active.
type LayerStatus struct {
	Name    LayerName `json:"name"`
	Active  bool      `json:"active"`
	Reason  string    `json:"reason,omitempty"`  // why unavailable
	Version int       `json:"version,omitempty"` // e.g. Landlock ABI version
}

// Result captures the outcome of applying sandbox containment.
type Result struct {
	Layers []LayerStatus `json:"layers"`
}

// ActiveCount returns how many layers are active.
func (r Result) ActiveCount() int {
	n := 0
	for _, l := range r.Layers {
		if l.Active {
			n++
		}
	}
	return n
}

// TotalCount returns the total number of layers attempted.
func (r Result) TotalCount() int {
	return len(r.Layers)
}

// IsFullyContained returns true if all layers are active.
func (r Result) IsFullyContained() bool {
	return r.ActiveCount() == r.TotalCount()
}

// Policy defines the sandbox containment rules applied to a child process.
type Policy struct {
	// Workspace is the agent's working directory (resolved to absolute).
	// The child's CWD is set to this path. Must not be HOME, /, or other
	// dangerous broad paths.
	Workspace string `json:"workspace"`

	// Filesystem rules (Landlock).
	//
	// Landlock is an allowlist model: anything NOT in an allow rule is denied.
	// Execute access is bundled with read access (RODirs grants execute).
	// RWDirs grants full access including execute, so writable dirs like
	// workspace and /tmp are executable by default.
	//
	// DenyReadDirs is a validation-only field: we verify no AllowRead entry
	// overlaps with a denied path. The kernel enforcement comes from
	// exclusion (denied paths are simply not added to the Landlock ruleset).
	AllowReadDirs  []string `json:"allow_read_dirs,omitempty"`
	AllowReadFiles []string `json:"allow_read_files,omitempty"`
	AllowRWDirs    []string `json:"allow_rw_dirs,omitempty"`
	AllowRWFiles   []string `json:"allow_rw_files,omitempty"`
	DenyReadDirs   []string `json:"deny_read_dirs,omitempty"`
}

// dangerousRoots are paths that must never be used as the workspace root.
// These are checked after symlink resolution.
var dangerousRoots = []string{
	"/", "/tmp", "/home", "/etc", "/usr", "/var",
	// macOS: /tmp → /private/tmp, /var → /private/var, /etc → /private/etc.
	// /home → /System/Volumes/Data/home via synthetic firmlink.
	"/private/tmp", "/private/var", "/private/etc",
	"/System/Volumes/Data/home",
}

// ValidateWorkspace checks that the workspace path is safe for use as a
// sandbox root. It rejects dangerous broad paths, symlinks that escape
// allowed directories, and nonexistent paths.
func ValidateWorkspace(workspace string) error {
	if workspace == "" {
		return fmt.Errorf("sandbox workspace must not be empty")
	}

	// Resolve symlinks to catch escape attempts.
	resolved, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("sandbox workspace does not exist: %s", workspace)
		}
		return fmt.Errorf("resolving sandbox workspace: %w", err)
	}

	// Check against dangerous roots.
	home := os.Getenv("HOME")
	if home != "" {
		resolvedHome, herr := filepath.EvalSymlinks(home)
		if herr == nil {
			home = resolvedHome
		}
	}

	if home != "" && resolved == home {
		return fmt.Errorf("sandbox workspace must not be your home directory (%s)", home)
	}

	for _, root := range dangerousRoots {
		if resolved == root {
			return fmt.Errorf("sandbox workspace must not be %s", root)
		}
	}

	// Reject if workspace is an ancestor of sensitive directories.
	sensitiveChildren := []string{"/home", "/etc", "/usr", "/var", "/lib", "/lib64"}
	for _, child := range sensitiveChildren {
		if strings.HasPrefix(child, resolved+"/") {
			return fmt.Errorf("sandbox workspace %s is too broad (contains %s)", resolved, child)
		}
	}

	// Verify it's a directory.
	fi, err := os.Stat(resolved)
	if err != nil {
		return fmt.Errorf("stat sandbox workspace: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("sandbox workspace is not a directory: %s", resolved)
	}

	return nil
}

// DefaultPolicy returns a sandbox policy with sensible defaults for Python,
// Node.js, and Go agents. The workspace parameter must be an absolute path
// that passes ValidateWorkspace.
func DefaultPolicy(workspace string) Policy {
	return Policy{
		Workspace: workspace,
		AllowReadDirs: existingPaths([]string{
			"/usr/",
			"/lib/",
			"/lib64/",
			"/bin/",  // real dir on non-Fedora distros (symlink on Fedora → /usr/bin)
			"/sbin/", // real dir on non-Fedora distros (symlink on Fedora → /usr/sbin)
			"/etc/ssl/",
			"/etc/pki/",
			"/proc/self/",
		}),
		// CA bundles and openssl.cnf are granted as exact files too. On distros where they
		// are symlinks into a directory outside /etc/ssl/ and /etc/pki/ (Arch
		// links into /etc/ca-certificates/), the directory grants above do not
		// reach the target, and ResolvePolicyPaths grants only the resolved file.
		AllowReadFiles: append(existingPaths([]string{
			"/etc/resolv.conf",
			"/etc/hosts",
			"/etc/nsswitch.conf",
			"/etc/ld.so.cache",
			"/etc/ld.so.conf",
			"/etc/passwd",
			"/etc/group",
			"/usr/bin/env",
		}), guard.ExecutionReadFiles()...),
		AllowRWDirs: existingPaths([]string{
			workspace,
			// NOTE: /tmp/ is NOT included. The child dynamically adds its
			// per-sandbox temp dir (e.g., /tmp/pipelock-sandbox-<pid>/) before
			// applying Landlock. This prevents cross-sandbox data leakage and
			// access to other users' temp files.
			//
			// /dev/shm/ is allowed for Python multiprocessing and Chromium.
			// This is a known limitation - sandboxed processes can access
			// same-user shared memory segments. Future: private tmpfs mount.
			"/dev/shm/",
		}),
		AllowRWFiles: existingPaths([]string{
			"/dev/null",
			"/dev/zero",
			"/dev/urandom",
		}),
		// Note: execute access follows from RODirs (grants execute on /usr/*)
		// and RWDirs (grants execute on workspace, /tmp/). No separate exec
		// field needed - Landlock bundles execute with read.
		DenyReadDirs: secretDirs(),
	}
}

func existingPaths(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// secretDirs returns paths that should never be readable inside the sandbox.
// Only includes directories that actually exist - in containers, most of
// these won't be present and shouldn't block policy validation.
func secretDirs() []string {
	home := os.Getenv("HOME")
	if home == "" {
		return nil
	}
	candidates := []string{
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".config", "pipelock"),
		filepath.Join(home, ".gnupg"),
		filepath.Join(home, ".kube"),
		filepath.Join(home, ".docker"),
	}
	var dirs []string
	for _, d := range candidates {
		if _, err := os.Stat(d); err == nil {
			dirs = append(dirs, d)
		}
	}
	return dirs
}

// ValidatePolicy checks that a sandbox policy does not accidentally
// re-authorize access to secret directories. Returns an error if any
// AllowReadDirs or AllowRWDirs entry would grant access to a secret path.
//
// All allow paths are resolved through EvalSymlinks before comparison,
// because Landlock resolves symlinks when rules are added. Without this,
// a symlink like /tmp/link → $HOME would pass string-prefix validation
// but grant access to the real home directory.
func ValidatePolicy(p Policy) error {
	resolved, err := ResolvePolicyPaths(p)
	if err != nil {
		return err
	}
	p = resolved

	secrets := secretDirs()
	if len(secrets) == 0 {
		return nil
	}

	// Resolve secret paths too - symlinks in HOME could affect comparison.
	resolvedSecrets := make([]string, 0, len(secrets))
	for _, s := range secrets {
		resolved, err := filepath.EvalSymlinks(s)
		if err != nil {
			resolved = filepath.Clean(s)
		}
		resolvedSecrets = append(resolvedSecrets, resolved)
	}

	checkDirs := func(paths []string, label string) error {
		for _, allowed := range paths {
			for _, denied := range resolvedSecrets {
				if pathCovers(allowed, denied) {
					return fmt.Errorf("sandbox %s %q covers protected directory %q — remove it or use a narrower path", label, allowed, denied)
				}
			}
		}
		return nil
	}

	// Check file allowlists: reject if a file is inside a protected dir.
	checkFiles := func(paths []string, label string) error {
		for _, allowed := range paths {
			for _, denied := range resolvedSecrets {
				if pathCovers(denied, allowed) {
					return fmt.Errorf("sandbox %s %q is inside protected directory %q", label, allowed, denied)
				}
			}
		}
		return nil
	}

	if err := checkDirs(p.AllowReadDirs, "allow_read"); err != nil {
		return err
	}
	if err := checkDirs(p.AllowRWDirs, "allow_write"); err != nil {
		return err
	}
	if err := checkFiles(p.AllowReadFiles, "allow_read_file"); err != nil {
		return err
	}
	return checkFiles(p.AllowRWFiles, "allow_write_file")
}

// ResolvePolicyPaths canonicalizes all filesystem allow rules before launch.
// Missing allow paths are rejected because Landlock resolves paths when rules
// are added; accepting a missing string lets a later symlink redirect the grant.
func ResolvePolicyPaths(p Policy) (Policy, error) {
	var err error
	if p.Workspace != "" {
		p.Workspace, err = resolveExistingPath(p.Workspace, "workspace", true)
		if err != nil {
			return Policy{}, err
		}
	}
	if p.AllowReadDirs, err = resolveExistingPaths(p.AllowReadDirs, "allow_read", true); err != nil {
		return Policy{}, err
	}
	if p.AllowRWDirs, err = resolveExistingPaths(p.AllowRWDirs, "allow_write", true); err != nil {
		return Policy{}, err
	}
	if p.AllowReadFiles, err = resolveExistingPaths(p.AllowReadFiles, "allow_read_file", false); err != nil {
		return Policy{}, err
	}
	if p.AllowRWFiles, err = resolveExistingPaths(p.AllowRWFiles, "allow_write_file", false); err != nil {
		return Policy{}, err
	}
	p.DenyReadDirs = resolveExistingPathsBestEffort(p.DenyReadDirs)
	return p, nil
}

// ValidatePrivateAuditPath keeps the standalone proxy's audit file outside
// the directories and exact files readable by the sandboxed process.
func (p Policy) ValidatePrivateAuditPath(path string) error {
	resolved, err := ResolvePolicyPaths(p)
	if err != nil {
		return err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve logging.file: %w", err)
	}
	// The log need not exist yet. Require a canonical parent so both
	// the opened sink and a subsequent event lookup use the same path.
	parent := filepath.Dir(path)
	canonicalParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("resolve logging.file parent: %w", err)
	}
	if parent != canonicalParent {
		return fmt.Errorf("set logging.file to a canonical path outside sandbox filesystem grants")
	}
	// Grants may stay relative after resolution; the kernel resolves them
	// against the working directory, so compare them the same way.
	covers := func(grant string) bool {
		if grant == "" {
			return false
		}
		abs, absErr := filepath.Abs(grant)
		if absErr != nil {
			return true // cannot place the grant: refuse rather than guess
		}
		return pathCovers(abs, path)
	}
	sameFile := func(grant string) bool {
		if grant == "" {
			return false
		}
		abs, absErr := filepath.Abs(grant)
		return absErr != nil || filepath.Clean(abs) == path
	}
	if covers(resolved.Workspace) ||
		slices.ContainsFunc(resolved.AllowReadDirs, covers) ||
		slices.ContainsFunc(resolved.AllowRWDirs, covers) ||
		slices.ContainsFunc(resolved.AllowReadFiles, sameFile) || slices.ContainsFunc(resolved.AllowRWFiles, sameFile) {
		return fmt.Errorf("set logging.file to a private regular file outside sandbox filesystem grants")
	}
	return nil
}

// EnsurePrivateAuditReach repeats the private-path check for the policy the
// child is about to enforce and rejects a symlink or a second directory entry.
// An empty auditFile means this launch is not recording one.
func (p Policy) EnsurePrivateAuditReach(auditFile string) error {
	if auditFile == "" {
		return nil
	}
	if err := p.ValidatePrivateAuditPath(auditFile); err != nil {
		return err
	}
	return auditReachLinks(auditFile)
}

// applyLateFilesystemGrants adds the directories the child grants after the
// parent has already checked logging.file: the private temp directory and the
// bridge socket directory. Both can be created, or replaced by a symlink,
// after that earlier check.
func applyLateFilesystemGrants(policy Policy, sandboxDir, socketPath, auditFile string) (Policy, error) {
	if sandboxDir != "" {
		policy.AllowRWDirs = append(policy.AllowRWDirs, sandboxDir)
	}
	if socketPath != "" {
		if dir := filepath.Dir(socketPath); dir != "" && dir != "." {
			policy.AllowRWDirs = append(policy.AllowRWDirs, dir)
		}
	}
	resolved, err := ResolvePolicyPaths(policy)
	if err != nil {
		return Policy{}, fmt.Errorf("resolve policy: %w", err)
	}
	if err := ValidatePolicy(resolved); err != nil {
		return Policy{}, fmt.Errorf("validate policy: %w", err)
	}
	if err := resolved.EnsurePrivateAuditReach(auditFile); err != nil {
		return Policy{}, err
	}
	return resolved, nil
}

func resolveExistingPaths(paths []string, label string, wantDir bool) ([]string, error) {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		resolved, err := resolveExistingPath(p, label, wantDir)
		if err != nil {
			return nil, err
		}
		out = append(out, resolved)
	}
	return out, nil
}

func resolveExistingPath(p, label string, wantDir bool) (string, error) {
	clean := filepath.Clean(p)
	if clean == "/proc/self" && wantDir {
		return clean, nil
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("sandbox %s path does not exist: %s", label, p)
		}
		return "", fmt.Errorf("resolve sandbox %s path %q: %w", label, p, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat sandbox %s path %q: %w", label, resolved, err)
	}
	if wantDir && !info.IsDir() {
		return "", fmt.Errorf("sandbox %s path is not a directory: %s", label, p)
	}
	if !wantDir && info.IsDir() {
		return "", fmt.Errorf("sandbox %s path is not a file: %s", label, p)
	}
	return filepath.Clean(resolved), nil
}

func resolveExistingPathsBestEffort(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			out = append(out, filepath.Clean(p))
			continue
		}
		out = append(out, filepath.Clean(resolved))
	}
	return out
}

// pathCovers returns true if the allowed path would grant access to the
// protected path. This is true when the protected path is equal to or a
// child of the allowed directory.
func pathCovers(allowed, protected string) bool {
	// Clean both paths for consistent comparison.
	allowed = filepath.Clean(allowed)
	protected = filepath.Clean(protected)

	if allowed == protected {
		return true
	}
	// Check if protected is under allowed (allowed is a parent directory).
	prefix := allowed
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	return strings.HasPrefix(protected, prefix)
}
