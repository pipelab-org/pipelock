// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

// WithOperatorPaths applies OperatorPath to every argument of a command whose
// arguments are all file or directory paths.
func WithOperatorPaths(run func(*cobra.Command, []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		resolved := make([]string, len(args))
		for i, arg := range args {
			resolved[i] = OperatorPath(arg)
		}
		return run(cmd, resolved)
	}
}

// OperatorPath prepares a path typed on the command line for the evidence
// readers. They refuse the working directory as a root, so that a path a caller
// forgot to set can't read whatever happens to be there. A typed path is
// deliberate, so one that names the working directory or a file directly in it
// is resolved from the physical directory. Other paths, any path containing
// "..", the empty string and "-" are returned unchanged, and so is every path
// when the working directory can't be resolved.
func OperatorPath(path string) string {
	if path == "" || path == "-" {
		return path
	}
	// Cleaning "link/../file" drops the link and can name a different file than
	// the one the system opens, so a path with ".." is left for the reader.
	if slices.Contains(strings.Split(filepath.ToSlash(path), "/"), "..") {
		return path
	}
	clean := filepath.Clean(path)
	if clean != "." && filepath.Dir(clean) != "." {
		return path
	}
	// The shell may have entered this directory through a symlink, which
	// evidence discovery refuses. The kernel resolves a relative name from the
	// physical directory, so use that. The final component is not resolved: a
	// symlink file must stay the name the operator typed.
	wd, err := os.Getwd()
	if err != nil {
		return path
	}
	if wd, err = filepath.EvalSymlinks(wd); err != nil {
		return path
	}
	return filepath.Join(wd, clean)
}
