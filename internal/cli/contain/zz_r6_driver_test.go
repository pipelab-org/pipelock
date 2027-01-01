// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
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

func TestEvidenceSnapshotChildReadFailurePreservesPriorState(t *testing.T) {
	const first, second = "60121", "60122"
	env := evidenceCleanupFixture(t)
	grantEverything(t, env, first)
	child := filepath.Join(env.recorderDir(), "receipts.jsonl")
	if err := os.WriteFile(child, []byte("receipt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logFixtureACL(t, child, "setfacl", "-m", "u:"+first+":r--")
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{
		Operator: first,
		UID:      first,
		Dirs:     env.evidenceACLDirs(),
	}); err != nil {
		t.Fatal(err)
	}

	childErr := errors.New("injected child getfacl failure")
	origViewerACL := env.runViewerACL
	var sawRecorderRoot bool
	env.runViewerACL = func(ctx context.Context, file *os.File, name string, args ...string) (string, int, error) {
		if name == "getfacl" && file.Name() == env.recorderDir() {
			sawRecorderRoot = true
		}
		if name == "getfacl" && file.Name() == child {
			return "", 1, childErr
		}
		return origViewerACL(ctx, file, name, args...)
	}

	env.operatorUser = second
	applied, err := stepGrantEvidenceACLs().apply(t.Context(), env)
	if applied || !errors.Is(err, childErr) {
		t.Fatalf("apply = (%t, %v), want (false, %v)", applied, err, childErr)
	}
	if !sawRecorderRoot {
		t.Fatal("precondition: expected recorder root snapshot to run before child failure")
	}
	assertNoEvidenceAccess(t, env, second)
	if hasEvidenceEntry(t, child, second) {
		t.Errorf("failed snapshot still granted child access to %s:\n%s", second, currentLogACL(t, child))
	}
	inv, loadErr := loadEvidenceACLInventory(env)
	if loadErr != nil {
		t.Fatalf("load inventory: %v", loadErr)
	}
	if inv.Operator != first || inv.UID != first || !slices.Contains(inv.Dirs, env.logsDir()) || !slices.Contains(inv.Dirs, env.recorderDir()) {
		t.Fatalf("prior inventory was discarded or corrupted: %+v", inv)
	}
	if !slices.Contains(inv.Cleanup, second) {
		t.Fatalf("write-ahead cleanup obligation for %s missing from inventory: %+v", second, inv)
	}
	for _, path := range []string{env.dataDir, env.recorderDir(), child, env.logsDir(), env.serviceAuditLog} {
		if !hasEvidenceEntry(t, path, first) {
			t.Errorf("prior confirmed access lost on %s:\n%s", path, currentLogACL(t, path))
		}
	}
}
