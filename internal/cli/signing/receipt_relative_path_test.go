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
	if err := os.WriteFile(filepath.Join(dir, "evidence.jsonl"), evidence, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	for name, newCmd := range map[string]func() *cobra.Command{"verify-receipt": VerifyReceiptCmd, "transcript-root": TranscriptRootCmd} {
		t.Run(name, func(t *testing.T) {
			run := func(path string) (string, error) {
				cmd := newCmd()
				var out bytes.Buffer
				cmd.SetOut(&out)
				cmd.SetErr(&out)
				cmd.SetArgs([]string{path, "--key", fixture.Key})
				err := cmd.Execute()
				return out.String(), err
			}
			want, err := run(filepath.Join(dir, "evidence.jsonl"))
			if err != nil {
				t.Fatalf("full path: %v\n%s", err, want)
			}
			got, err := run("evidence.jsonl")
			if err != nil || got != want {
				t.Fatalf("relative path: %v\ngot  %s\nwant %s", err, got, want)
			}
		})
	}
}
