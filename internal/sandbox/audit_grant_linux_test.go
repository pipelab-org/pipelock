// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A path whose own string sits outside the workspace can still name a file
// inside it when a parent directory is a symlink. The lexical grant check does
// not see that; the canonical-parent check has to.
func TestPrivateAuditPathRejectsSymlinkIntoWorkspace(t *testing.T) {
	realWorkspace := t.TempDir()
	link := filepath.Join(t.TempDir(), "workspace")
	if err := os.Symlink(realWorkspace, link); err != nil {
		t.Fatal(err)
	}
	policy := DefaultPolicy(realWorkspace)
	auditPath := filepath.Join(link, "audit.jsonl")
	err := policy.ValidatePrivateAuditPath(auditPath)
	if err == nil || !strings.Contains(err.Error(), "canonical") {
		t.Fatalf("symlink into the workspace was accepted: %v", err)
	}
}

// The parent accepts an audit file outside the workspace. The child then adds
// its private temp directory. A symlink at that path must not make the file
// writable, and an extra hard link must not appear before the child is confined.
func TestLateGrantRejectsAuditFileAliasedByTempDir(t *testing.T) {
	workspace := t.TempDir()
	auditDir := t.TempDir()
	auditPath := filepath.Join(auditDir, "audit.jsonl")
	if err := os.WriteFile(auditPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	policy := DefaultPolicy(workspace)
	if err := policy.ValidatePrivateAuditPath(auditPath); err != nil {
		t.Fatalf("parent check rejected a private audit file: %v", err)
	}

	tempDir := filepath.Join(t.TempDir(), "pipelock-sandbox-child")
	if err := os.Symlink(auditDir, tempDir); err != nil {
		t.Fatal(err)
	}
	_, err := applyLateFilesystemGrants(policy, tempDir, "", auditPath)
	if err == nil || !strings.Contains(err.Error(), "outside sandbox filesystem grants") {
		t.Fatalf("late temp-dir grant aliased the audit file: %v", err)
	}
}

func TestLateGrantAcceptsAuditFileOutsideTempDir(t *testing.T) {
	workspace := t.TempDir()
	auditDir := t.TempDir()
	auditPath := filepath.Join(auditDir, "audit.jsonl")
	if err := os.WriteFile(auditPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tempDir := t.TempDir()
	socketDir := t.TempDir()
	policy := DefaultPolicy(workspace)
	if _, err := applyLateFilesystemGrants(policy, tempDir, filepath.Join(socketDir, "proxy.sock"), auditPath); err != nil {
		t.Fatalf("private audit file rejected: %v", err)
	}
}

func TestLateGrantRejectsExtraAuditLink(t *testing.T) {
	workspace := t.TempDir()
	auditDir := t.TempDir()
	auditPath := filepath.Join(auditDir, "audit.jsonl")
	if err := os.WriteFile(auditPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(auditPath, filepath.Join(auditDir, "audit-copy.jsonl")); err != nil {
		t.Fatal(err)
	}
	policy := DefaultPolicy(workspace)
	_, err := applyLateFilesystemGrants(policy, t.TempDir(), "", auditPath)
	if err == nil || !strings.Contains(err.Error(), "without hard links") {
		t.Fatalf("audit file with a second name: %v", err)
	}
}

// A grant written relative to the working directory covers the same files as
// its absolute form, because the kernel resolves it against that directory.
// The audit-path check must refuse both, for directory and file grants.
func TestPrivateAuditPathRejectsRelativeGrants(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	if err := os.Mkdir(filepath.Join(root, "logs"), 0o750); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(root, "logs", "audit.jsonl")
	if err := os.WriteFile(auditPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	for _, tc := range []struct {
		name  string
		apply func(*Policy)
	}{
		{name: "relative rw dir", apply: func(p *Policy) { p.AllowRWDirs = append(p.AllowRWDirs, "logs") }},
		{name: "absolute rw dir", apply: func(p *Policy) { p.AllowRWDirs = append(p.AllowRWDirs, filepath.Join(root, "logs")) }},
		{name: "relative read dir", apply: func(p *Policy) { p.AllowReadDirs = append(p.AllowReadDirs, "logs") }},
		{name: "relative rw file", apply: func(p *Policy) { p.AllowRWFiles = append(p.AllowRWFiles, "logs/audit.jsonl") }},
		{name: "relative read file", apply: func(p *Policy) { p.AllowReadFiles = append(p.AllowReadFiles, "logs/audit.jsonl") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := DefaultPolicy(workspace)
			tc.apply(&policy)
			if err := policy.ValidatePrivateAuditPath(auditPath); err == nil {
				t.Fatal("audit file covered by a grant was accepted")
			}
		})
	}
	if err := DefaultPolicy(workspace).ValidatePrivateAuditPath(auditPath); err != nil {
		t.Fatalf("ungranted audit file was refused: %v", err)
	}
}

// auditReachLinks accepts only a regular file with one directory entry. A leaf
// symlink must be refused even when it points at such a file, which an Lstat
// check catches and a Stat check would not.
func TestAuditReachLinksRejectsNonRegularLeaves(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := auditReachLinks(regular); err != nil {
		t.Fatalf("single-link regular file refused: %v", err)
	}
	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	subdir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subdir, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing":      filepath.Join(dir, "missing.jsonl"),
		"leaf symlink": link,
		"directory":    subdir,
	} {
		if err := auditReachLinks(path); err == nil {
			t.Errorf("%s accepted as a private audit file", name)
		}
	}
}
