// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cli/evidence"
	"github.com/luckyPipewrench/pipelock/internal/cli/signing"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/receipt/witness"
)

func TestDetachedWitnessCLI(t *testing.T) {
	dir := t.TempDir()
	seed := sha256.Sum256([]byte("witness CLI synthetic receipt key"))
	key := ed25519.NewKeyFromSeed(seed[:])
	keyHex := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	w, err := v3.OpenStreamWriter(t.Context(), v3.StreamWriterOptions{
		Dir: dir, SigningKey: key,
		Coverage: v3.Coverage{
			ReceiptsRequired: true,
			Surfaces:         []string{"fetch"},
			RedactionRuleset: v3.Ruleset{Hash: v3.Digest([]byte("example rules")), ID: "example", Version: "1"},
		},
		Identity:   v3.Writer{Instance: "example", Product: "example", Version: "1"},
		PolicyHash: v3.Digest([]byte("example policy")),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteHeartbeat(t.Context()); err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.receipt-v3.jsonl"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("writer paths: %v, %v", paths, err)
	}
	var out, stderr bytes.Buffer
	product := func(args ...string) int {
		out.Reset()
		stderr.Reset()
		root := &cobra.Command{Use: "pipelock", SilenceErrors: true, SilenceUsage: true}
		root.AddCommand(evidence.Cmd(), signing.SigningSubtreeCmd())
		root.SetOut(&out)
		root.SetErr(&stderr)
		root.SetArgs(args)
		if err := root.ExecuteContext(t.Context()); err != nil {
			return cliutil.ExitCodeOf(err)
		}
		return 0
	}
	standalone := func(args ...string) int {
		out.Reset()
		stderr.Reset()
		return execute(args, &out, &stderr)
	}
	private, public := filepath.Join(dir, "witness-key.json"), filepath.Join(dir, "witness.pub")
	packet := filepath.Join(dir, "witness.json")
	if code := product("signing", "key", "generate-witness", "--out", private); code != 0 {
		t.Fatalf("generate-witness exit %d: %s", code, &stderr)
	}
	if pin, err := hex.DecodeString(strings.TrimSpace(out.String())); err != nil || len(pin) != 2592 {
		t.Fatal("key generation should print only an ML-DSA-87 public pin")
	}
	if err := os.WriteFile(public, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	signArgs := []string{"evidence", "witness", "sign", "--json", "--key", keyHex, "--signing-key", private, "--out", packet, paths[0]}
	if code := product(signArgs...); code != 3 {
		t.Fatalf("sign open stream exit %d: %s %s", code, &out, &stderr)
	}
	if err := w.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	plain := []string{"v3", "--key", keyHex, paths[0]}
	if code := standalone(plain...); code != 0 {
		t.Fatalf("v3 exit %d: %s %s", code, &out, &stderr)
	}
	before := bytes.Clone(out.Bytes())
	if code := product(signArgs...); code != 0 {
		t.Fatalf("sign exit %d: %s %s", code, &out, &stderr)
	}
	check := []string{"witness", "verify", "--json", "--key", keyHex, "--witness-key", public, "--witness", packet, paths[0]}
	for _, tc := range []struct {
		name string
		run  func(...string) int
		args []string
	}{
		{"product", product, append([]string{"evidence"}, check...)},
		{"standalone", standalone, check},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if code := tc.run(tc.args...); code != 0 {
				t.Fatalf("verify exit %d: %s %s", code, &out, &stderr)
			}
			var report witness.Report
			if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Receipt != "VALID" || report.Witness != "verified" {
				t.Fatalf("verify result: %v, %s", err, &out)
			}
		})
	}
	if code := standalone(plain...); code != 0 || !bytes.Equal(before, out.Bytes()) {
		t.Fatalf("plain v3 result changed: %d, %s", code, &out)
	}
	textCheck := append([]string{"witness", "verify"}, check[3:]...)
	if code := standalone(textCheck...); code != 0 || out.String() != "Receipt: VALID\nWitness: verified\n" {
		t.Fatalf("text result exit %d: %s %s", code, &out, &stderr)
	}
	for _, args := range [][]string{
		{"witness", "verify", "--unknown"},
		{"witness", "verify", "--key", keyHex, "--witness-key", public, "--witness", packet},
		{"witness", "verify", "--key", "wrong-receipt-pin", "--witness-key", public, "--witness", packet, paths[0]},
	} {
		if code := standalone(args...); code != 2 || stderr.Len() == 0 {
			t.Fatalf("usage error exit %d: %s %s", code, &out, &stderr)
		}
	}
	if err := os.Remove(packet); err != nil {
		t.Fatal(err)
	}
	if code := standalone(check...); code != 2 {
		t.Fatalf("missing witness exit %d: %s %s", code, &out, &stderr)
	}
	var report witness.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Receipt != "VALID" || report.Witness != "failed" {
		t.Fatalf("missing witness result: %v, %s", err, &out)
	}
	if code := standalone(textCheck...); code != 2 || !strings.Contains(out.String(), "Receipt: VALID\nWitness: failed\n") {
		t.Fatalf("failed text result exit %d: %s %s", code, &out, &stderr)
	}
	if code := standalone("witness", "verify", "--key", keyHex, paths[0]); code != 2 {
		t.Fatalf("missing flags exit %d: %s %s", code, &out, &stderr)
	}
}
