// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/spf13/cobra"
)

func TestWithOperatorPaths(t *testing.T) {
	t.Chdir(t.TempDir())
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	physical, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join("sub", "evidence.jsonl")
	absolute := filepath.Join(cwd, "other", "evidence.jsonl")
	in := []string{".", "./", "evidence.jsonl", "./evidence.jsonl", nested, absolute, "..", "link/..", "link/../evidence.jsonl", "", "-"}
	want := []string{physical, physical, filepath.Join(physical, "evidence.jsonl"), filepath.Join(physical, "evidence.jsonl"), nested, absolute, "..", "link/..", "link/../evidence.jsonl", "", "-"}
	original := slices.Clone(in)
	var got []string
	run := WithOperatorPaths(func(_ *cobra.Command, args []string) error {
		got = args
		return nil
	})
	if err := run(&cobra.Command{}, in); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("paths = %q\nwant    %q", got, want)
	}
	if !slices.Equal(in, original) {
		t.Fatalf("the caller's arguments changed to %q", in)
	}
}

func TestWithOperatorPathsUsesThePhysicalWorkingDirectory(t *testing.T) {
	physical := t.TempDir()
	parent := t.TempDir()
	link := filepath.Join(parent, "link")
	if err := os.Symlink(physical, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	targetDir := t.TempDir()
	target := filepath.Join(targetDir, "target.jsonl")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(physical, "linked.jsonl")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(link)
	var got []string
	run := WithOperatorPaths(func(_ *cobra.Command, args []string) error {
		got = args
		return nil
	})
	if err := run(&cobra.Command{}, []string{".", "linked.jsonl"}); err != nil {
		t.Fatal(err)
	}
	here, err := filepath.EvalSymlinks(physical)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{here, filepath.Join(here, "linked.jsonl")}
	if !slices.Equal(got, want) {
		t.Fatalf("paths = %q\nwant    %q", got, want)
	}
	resolved, err := filepath.EvalSymlinks(got[1])
	if err != nil {
		t.Fatal(err)
	}
	if resolved == got[1] {
		t.Fatal("the symlink file was replaced by its target before the command ran")
	}
}

func TestOperatorPathKeepsTheTypedPathWhenTheDirectoryIsGone(t *testing.T) {
	gone := filepath.Join(t.TempDir(), "gone")
	if err := os.Mkdir(gone, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Chdir(gone)
	if err := os.Remove(gone); err != nil {
		t.Skipf("can't remove the working directory: %v", err)
	}
	for _, path := range []string{".", "evidence.jsonl"} {
		if got := OperatorPath(path); got != path {
			t.Fatalf("OperatorPath(%q) = %q, want it unchanged", path, got)
		}
	}
}
