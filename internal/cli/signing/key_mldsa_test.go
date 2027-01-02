// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestKeyGenerateMLDSA(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	run := func(args ...string) (string, error) {
		cmd := keyGenerateGroupCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(append([]string{"generate-mldsa"}, args...))
		err := cmd.Execute()
		return strings.TrimSpace(out.String()), err
	}
	public, err := run("--purpose", "policy-bundle-signing", "--out", path)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pqsig.LoadKeyFile(path, "policy-bundle-signing")
	if err != nil || pqsig.EncodePublicKey(key.PublicKey()) != public {
		t.Fatalf("saved key doesn't match the printed one: %v", err)
	}
	if _, err := pqsig.LoadKeyFile(path, "remote-kill-signing"); err == nil {
		t.Fatal("a key worked for another purpose")
	}
	for name, args := range map[string][]string{
		"existing file": {"--purpose", "policy-bundle-signing", "--out", path},
		"no purpose":    {"--out", path + "2"},
		"no output":     {"--purpose", "policy-bundle-signing"},
		"bad purpose":   {"--purpose", "anything", "--out", path + "2"},
	} {
		if _, err := run(args...); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
