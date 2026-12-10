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
