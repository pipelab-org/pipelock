// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"os"
	"path/filepath"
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
