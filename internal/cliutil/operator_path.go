// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

// WithOperatorPaths wraps a command whose arguments are all file or directory
// paths. Evidence readers refuse the working directory as a root, so that a
// path a caller forgot to set can't read whatever happens to be there. A path
// typed on the command line is deliberate, so one that names the working
// directory or a file directly in it is resolved from the physical directory
// before the command runs. Other paths, any path containing "..", the empty
// string and "-" are passed through unchanged.
func WithOperatorPaths(run func(*cobra.Command, []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		resolved := make([]string, len(args))
		for i, arg := range args {
			path, err := operatorPath(arg)
			if err != nil {
				return ExitCodeError(ExitConfig, err)
			}
			resolved[i] = path
		}
		return run(cmd, resolved)
	}
}

func operatorPath(path string) (string, error) {
	if path == "" || path == "-" {
		return path, nil
	}
	// Cleaning "link/../file" drops the link and can name a different file than
	// the one the system opens, so a path with ".." is left for the reader.
	if slices.Contains(strings.Split(filepath.ToSlash(path), "/"), "..") {
		return path, nil
	}
	clean := filepath.Clean(path)
	if clean != "." && filepath.Dir(clean) != "." {
		return path, nil
	}
	// filepath.Abs keeps the path the shell used to enter this directory.
	// When that path contains a symlink, evidence discovery refuses it, while
	// the same command with the physical directory succeeds. The kernel
	// resolves a relative name from the physical directory, so "." and a file
	// directly in it use that directory. The final component is not resolved:
	// a symlink file must stay the name the operator typed.
	wd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", path, err)
	}
	wd, err = filepath.EvalSymlinks(wd)
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", path, err)
	}
	return filepath.Join(wd, clean), nil
}
