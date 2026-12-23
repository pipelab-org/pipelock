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
	nested := filepath.Join("sub", "evidence.jsonl")
	absolute := filepath.Join(cwd, "other", "evidence.jsonl")
	in := []string{".", "./", "evidence.jsonl", "./evidence.jsonl", nested, absolute, "..", "link/..", "link/../evidence.jsonl", "", "-"}
	want := []string{cwd, cwd, filepath.Join(cwd, "evidence.jsonl"), filepath.Join(cwd, "evidence.jsonl"), nested, absolute, "..", "link/..", "link/../evidence.jsonl", "", "-"}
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
