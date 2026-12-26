// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package command

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
)

func TestCallerSummaryOutputError(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "sdk", "conformance", "testdata", "v3", "g01-valid-line", receiptName)
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetErr(refusingWriter{})
	if _, err := VerifyForDisplay(cmd, []string{path}, v3.Options{}, true); !errors.Is(err, iotest.ErrTimeout) {
		t.Fatalf("summary write failure lost: %v", err)
	}
	var out bytes.Buffer
	cmd.SetErr(&out)
	if _, err := VerifyForDisplay(cmd, nil, v3.Options{ExplicitV3: true}, true); err == nil || out.Len() != 0 {
		t.Fatalf("unexpected summary for invalid input: %s, %v", out.String(), err)
	}
}

// The same policy actor appears with two different authentication bases.
// Only the assertion counts may appear in this opt-in operator summary.
func TestCallerSummary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("writer fixtures use Linux directory locking")
	}
	dir := t.TempDir()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hash := v3.Digest([]byte("policy"))
	writer, err := v3.OpenStreamWriter(t.Context(), v3.StreamWriterOptions{
		Dir: dir, SigningKey: key, PolicyHash: hash,
		Identity: v3.Writer{Product: "example", Version: "1", Instance: "test"},
		Coverage: v3.Coverage{Surfaces: []string{"mcp_http_listener"}, ReceiptsRequired: true, RedactionRuleset: v3.Ruleset{Hash: v3.Digest([]byte("rules")), ID: "example", Version: "1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, caller := range []v3.Caller{
		{Authn: "none"},
		{Authn: "mcp_door_verified", ClientID: "client-example", Subject: "synthetic-subject", Resource: "https://mcp.vendor.example", Issuer: "https://issuer.vendor.example"},
	} {
		action := v3.Action{
			ActionID: []string{"first", "second"}[i], Phase: "decision", Verdict: "block", Actor: "worker-label", Principal: "local", Caller: caller,
			EffectBoundary: "upstream_send", EffectRelation: "not_attempted", Transport: "mcp_http_listener", Target: "tools/call", Method: "tools/call", ActionType: "read", Data: v3.Data{SideEffectClass: "none", Reversibility: "not_applicable"},
		}
		if err := writer.WriteAction(t.Context(), action, v3.CapturePolicy(hash)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	run := func(summary bool, in Input) (string, string, error) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		cmd := &cobra.Command{}
		var flags Flags
		flags.Bind(cmd)
		if summary {
			if err := cmd.Flags().Set("caller-summary", "true"); err != nil {
				t.Fatal(err)
			}
		}
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetContext(t.Context())
		err := flags.Run(cmd, in)
		return stdout.String(), stderr.String(), err
	}
	pinned := Input{Directory: dir, Keys: []string{hex.EncodeToString(pub)}}
	plain, quiet, err := run(false, pinned)
	if err != nil || quiet != "" || !strings.Contains(plain, `"verdict":"VALID"`) {
		t.Fatalf("control: %s %s %v", plain, quiet, err)
	}
	got, summary, err := run(true, pinned)
	if err != nil || got != plain || !strings.Contains(summary, "mcp_door_verified=1") || !strings.Contains(summary, "none=1") || !strings.Contains(summary, "action records") {
		t.Fatalf("result changed or missing separate summary: %s %s %v", got, summary, err)
	}
	for _, private := range []string{"worker-label", "client-example", "synthetic-subject", "vendor.example", "tools/call"} {
		if strings.Contains(summary, private) {
			t.Errorf("summary exposed %q", private)
		}
	}
	_, note, err := run(true, Input{Directory: dir, AllowUnpinned: true})
	if err != nil || !strings.Contains(note, "unavailable") || strings.Contains(note, "mcp_door_verified=") {
		t.Fatalf("unpinned summary %q, %v", note, err)
	}
	wrong, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, note, err = run(true, Input{Directory: dir, Keys: []string{hex.EncodeToString(wrong)}})
	if err == nil || strings.Contains(note, "mcp_door_verified=") {
		t.Fatalf("wrong signer summary %q, %v", note, err)
	}
}
