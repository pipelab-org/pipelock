// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
)

func TestReceiptCommandsAcceptPathsInTheWorkingDirectory(t *testing.T) {
	source := filepath.Join("..", "..", "..", "sdk", "conformance", "testdata", "end-proof")
	data, err := os.ReadFile(filepath.Clean(filepath.Join(source, "expect.json")))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct{ Key string }
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	evidence, err := os.ReadFile(filepath.Clean(filepath.Join(source, "closed.jsonl")))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	file := "evidence-proxy.run.4afd8cc0467e39b006176090dceca2cb-0.jsonl"
	if err := os.WriteFile(filepath.Join(dir, file), evidence, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	for _, tc := range []struct {
		name   string
		newCmd func() *cobra.Command
		flags  []string
		path   string
	}{
		{"verify-receipt file", VerifyReceiptCmd, nil, file},
		{"verify-receipt directory", VerifyReceiptCmd, []string{"--chain"}, "."},
		{"transcript-root file", TranscriptRootCmd, nil, file},
		{"transcript-root directory", TranscriptRootCmd, []string{"--chain"}, "."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(path string) (string, error) {
				cmd := tc.newCmd()
				var out bytes.Buffer
				cmd.SetOut(&out)
				cmd.SetErr(&out)
				cmd.SetArgs(append(append([]string{"--key", fixture.Key}, tc.flags...), path))
				err := cmd.Execute()
				return out.String(), err
			}
			want, err := run(filepath.Join(dir, tc.path))
			if err != nil {
				t.Fatalf("full path: %v\n%s", err, want)
			}
			got, err := run(tc.path)
			if err != nil || got != want {
				t.Fatalf("relative path: %v\ngot  %s\nwant %s", err, got, want)
			}
		})
	}
}
