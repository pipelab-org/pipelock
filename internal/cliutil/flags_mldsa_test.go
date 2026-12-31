// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"testing"

	"github.com/spf13/cobra"
)

func TestRefuseEmptyMLDSAFlags(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		ok   bool
	}{
		{"not given", nil, true},
		{"given", []string{"--mldsa-key", "k", "--mldsa-signing-key", "a=1", "--mldsa-signing-key", "b=2"}, true},
		{"empty", []string{"--mldsa-key", ""}, false},
		{"blank", []string{"--mldsa-key", " "}, false},
		{"one empty in a list", []string{"--mldsa-signing-key", "a=1", "--mldsa-signing-key", ""}, false},
		{"another flag may be empty", []string{"--out", ""}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := &cobra.Command{Use: "root", PersistentPreRunE: func(cmd *cobra.Command, _ []string) error { return RefuseEmptyMLDSAFlags(cmd) }}
			ran := false
			child := &cobra.Command{Use: "child", Run: func(*cobra.Command, []string) { ran = true }}
			child.Flags().String("mldsa-key", "", "")
			child.Flags().String("out", "", "")
			child.Flags().StringArray("mldsa-signing-key", nil, "")
			root.AddCommand(child)
			root.SilenceUsage, root.SilenceErrors = true, true
			root.SetArgs(append([]string{"child"}, tc.args...))
			if err := root.Execute(); (err == nil) != tc.ok || ran != tc.ok {
				t.Fatalf("ran %v, error %v, want accepted %v", ran, err, tc.ok)
			}
		})
	}
}
