// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Verifying a file from the directory that holds it is the usual way to run
// these commands, so it must reach the same verdict as the full path.
func TestCommandsAcceptPathsInTheWorkingDirectory(t *testing.T) {
	fix := newFixture(t, 3)
	dir := t.TempDir()
	fix.writePacketDir(t, dir, nil)
	evidence := "evidence.jsonl"
	if _, err := os.Stat(filepath.Join(dir, evidence)); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	for _, tc := range []struct {
		name, path string
		args       []string
	}{
		{"audit-packet directory", ".", []string{"audit-packet", "--key", fix.keyHex}},
		{"audit-packet file", "packet.json", []string{"audit-packet", "--key", fix.keyHex}},
		{"chain", evidence, []string{"chain", "--key", fix.keyHex}},
		{"chain dot slash", "./" + evidence, []string{"chain", "--key", fix.keyHex}},
		{"completeness", evidence, []string{"completeness", "--key", fix.keyHex}},
		{"independent", ".", []string{"independent"}},
		{"receipt", evidence, []string{"receipt", "--key", fix.keyHex}},
		{"replay", evidence, []string{"replay"}},
		{"v3", evidence, []string{"v3", "--allow-unpinned"}},
		{"verify-run", ".", []string{"verify-run"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			absOut, absErr, absCode := runRoot(t, append(tc.args, filepath.Join(dir, tc.path))...)
			out, stderr, code := runRoot(t, append(tc.args, tc.path)...)
			if strings.Contains(out+stderr, "missing its root") {
				t.Fatalf("path %q was refused: %s", tc.path, stderr)
			}
			if code != absCode || out != absOut || stderr != absErr {
				t.Fatalf("path %q: exit %d, want %d\nstdout %s\nwant   %s\nstderr %s\nwant   %s", tc.path, code, absCode, out, absOut, stderr, absErr)
			}
		})
	}
}

// "link/../evidence.jsonl" names a file beside the link's target. The command
// must never verify the file of the same name in the working directory instead.
func TestParentPathThroughLinkIsNotReplacedByTheWorkingDirectory(t *testing.T) {
	fix := newFixture(t, 3)
	cwd, elsewhere := t.TempDir(), t.TempDir()
	fix.writePacketDir(t, cwd, nil)
	target := filepath.Join(elsewhere, "target")
	if err := os.Mkdir(target, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(elsewhere, "evidence.jsonl"), []byte("not evidence\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(cwd)
	if err := os.Symlink(target, "link"); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	stdout, stderr, code := runRoot(t, "chain", "--allow-prefix", "--key", fix.keyHex, "link/../evidence.jsonl")
	if code == 0 {
		t.Fatalf("verified the working directory's file: %s%s", stdout, stderr)
	}
}
