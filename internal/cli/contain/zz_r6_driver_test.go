// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvidenceRollbackPreservesPrivateHistoricalChild(t *testing.T) {
	const first, second = "60121", "60122"
	env := evidenceCleanupFixture(t)
	root := filepath.Join(env.dataDir, "older-evidence")
	if err := os.MkdirAll(root, modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(root, "private.jsonl")
	if err := os.WriteFile(child, []byte("private\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	grantEverything(t, env, first)
	logFixtureACL(t, root, "setfacl", "-m", "u:"+first+":r-x")
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: first, UID: first, Dirs: []string{root, env.recorderDir()}}); err != nil {
		t.Fatal(err)
	}
	env.operatorUser = second
	s := stepGrantEvidenceACLs()
	if _, err := s.apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if err := s.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if hasEvidenceEntry(t, child, first) {
		t.Fatalf("rollback granted private child: %s", currentLogACL(t, child))
	}
}

func TestEvidenceRemovalPreservesUnrelatedReaderMask(t *testing.T) {
	const selected, unrelated = "60121", "60122"
	env := evidenceCleanupFixture(t)
	grantEverything(t, env, selected)
	child := filepath.Join(env.recorderDir(), "private.jsonl")
	if err := os.WriteFile(child, []byte("private\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logFixtureACL(t, child, "setfacl", "-n", "-m", "u:"+selected+":r--,u:"+unrelated+":r--,m::---")
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: selected, UID: selected, Dirs: []string{env.recorderDir()}}); err != nil {
		t.Fatal(err)
	}
	before := currentLogACL(t, child)
	if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
		t.Fatal(err)
	}
	after := currentLogACL(t, child)
	if !strings.Contains(after, "mask::---") {
		t.Fatalf("removal unmasked unrelated reader: before=%s after=%s", before, after)
	}
}

func TestEvidenceSnapshotRefusesUnsafeOrUnreadablePaths(t *testing.T) {
	for _, kind := range []string{"missing", "symlink", "hardlink", "read failure", "tree symlink"} {
		t.Run(kind, func(t *testing.T) {
			env := evidenceCleanupFixture(t)
			path := filepath.Join(env.logsDir(), "snapshot-target")
			switch kind {
			case "symlink", "tree symlink":
				if err := os.Symlink(env.serviceAuditLog, path); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(env.serviceAuditLog, path); err != nil {
					t.Fatal(err)
				}
			case "read failure":
				path = env.serviceAuditLog
				env.runViewerACL = func(context.Context, *os.File, string, ...string) (string, int, error) {
					return "", 1, errors.New("ACL reader failed")
				}
			}
			var snapshots logACLChanges
			var err error
			if kind == "tree symlink" {
				err = snapshots.snapshotTree(t.Context(), env, path)
			} else {
				err = snapshots.snapshotPath(t.Context(), env, path)
			}
			if err == nil || len(snapshots) != 0 {
				t.Fatalf("unsafe snapshot accepted: err=%v snapshots=%d", err, len(snapshots))
			}
		})
	}
}
