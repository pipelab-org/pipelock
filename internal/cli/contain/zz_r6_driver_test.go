// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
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
