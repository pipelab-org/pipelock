// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/escrow"
)

func TestGenerateEscrowKeyWritesPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "escrow.key")
	run := func(out *bytes.Buffer) error {
		cmd := keyGenerateGroupCmd()
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetOut(out)
		cmd.SetArgs([]string{"generate-escrow", "--out", path})
		return cmd.Execute()
	}
	var out bytes.Buffer
	if err := run(&out); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("private key permissions = %o", info.Mode().Perm())
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	private := strings.TrimSpace(string(raw))
	if strings.Contains(out.String(), private) {
		t.Fatal("private key printed")
	}
	keys, err := escrow.ParseKeys(private)
	if err != nil {
		t.Fatal(err)
	}
	public, err := escrow.ParsePublicKey(strings.TrimSpace(out.String()))
	if err != nil {
		t.Fatal(err)
	}
	binding := escrow.Binding{Kind: escrow.RecorderRaw, Ref: "record.raw.enc"}
	sealed, err := public.Seal(binding, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Open(binding, sealed); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(&out); !errors.Is(err, os.ErrExist) || out.Len() != 0 {
		t.Fatalf("key overwrite error = %v, output bytes = %d", err, out.Len())
	}
}
