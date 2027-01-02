// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package command

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/receipt/witness"
)

func execCmd(args ...string) (string, error) {
	var out bytes.Buffer
	cmd := Group()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestWitnessCommandSignVerifyAndErrors(t *testing.T) {
	fixtureDir := filepath.Join("..", "..", "..", "..", "sdk", "conformance", "testdata", "witness-v1")
	reqBytes, err := os.ReadFile("../../../../sdk/conformance/testdata/witness-v1/request.json")
	if err != nil {
		t.Fatalf("read fixture request.json: %v", err)
	}
	var req struct {
		ReceiptKey string   `json:"receipt_key"`
		Inputs     []string `json:"inputs"`
	}
	if err := json.Unmarshal(reqBytes, &req); err != nil {
		t.Fatalf("unmarshal fixture request.json: %v", err)
	}
	var inputs []string
	for _, rel := range req.Inputs {
		inputs = append(inputs, filepath.Join(fixtureDir, rel))
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "witness.key")
	pin, err := witness.GenerateKey(keyPath)
	if err != nil {
		t.Fatalf("generate witness key: %v", err)
	}
	pinPath := filepath.Join(dir, "witness.pub")
	if err := os.WriteFile(pinPath, []byte(pin), 0o600); err != nil {
		t.Fatal(err)
	}
	packetPath := filepath.Join(dir, "witness.json")

	// Sign happy path (human output).
	out, err := execCmd(append([]string{"sign", "--key", req.ReceiptKey, "--signing-key", keyPath, "--out", packetPath}, inputs...)...)
	if err != nil {
		t.Fatalf("witness sign failed: %v (%s)", err, out)
	}
	if !strings.Contains(out, "Receipt: VALID") || !strings.Contains(out, "Witness: signed") {
		t.Fatalf("unexpected sign output: %s", out)
	}

	// Verify detached happy path (--json).
	jsonOut, err := execCmd(append([]string{"verify", "--key", req.ReceiptKey, "--witness-key", pinPath, "--witness", packetPath, "--json"}, inputs...)...)
	if err != nil {
		t.Fatalf("witness verify --json failed: %v (%s)", err, jsonOut)
	}
	var rep witness.Report
	if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
		t.Fatalf("decode json report: %v (%s)", err, jsonOut)
	}
	if rep.Receipt != "VALID" || rep.Witness != "verified" || rep.ExitCode != 0 {
		t.Fatalf("unexpected json report: %+v", rep)
	}

	// Directory mode verification (empty temp dir returns non-zero cleanly).
	emptyDir := t.TempDir()
	if _, err := execCmd("verify", "--key", req.ReceiptKey, "--witness-key", pinPath, "--directory", emptyDir); err == nil {
		t.Fatal("expected error for empty evidence directory")
	}

	// Configuration / flag error paths.
	for _, tc := range []struct {
		name    string
		args    []string
		wantOut string
	}{
		{"missing args", []string{"verify", "--key", req.ReceiptKey, "--witness-key", pinPath, "--witness", packetPath}, "expected at least one receipt file"},
		{"uppercase key rejected", append([]string{"verify", "--key", strings.ToUpper(req.ReceiptKey), "--witness-key", pinPath, "--witness", packetPath}, inputs...), "lowercase hexadecimal"},
		{"invalid hex key", append([]string{"verify", "--key", "not-hex", "--witness-key", pinPath, "--witness", packetPath}, inputs...), "lowercase hexadecimal"},
		{"missing required flag", []string{"verify", inputs[0]}, "required flag"},
		{"unknown flag", []string{"verify", "--no-such-flag"}, "unknown flag"},
		{"directory with witness rejected", []string{"verify", "--key", req.ReceiptKey, "--witness-key", pinPath, "--directory", "--witness", packetPath, emptyDir}, "--directory requires one directory path and no --witness"},
		{"directory with bad prior key", []string{"verify", "--key", req.ReceiptKey, "--witness-key", pinPath, "--directory", "--prior-key", "bad", emptyDir}, "decode"},
		{"detached without witness flag", append([]string{"verify", "--key", req.ReceiptKey, "--witness-key", pinPath}, inputs...), "pass --witness"},
		{"detached with prior key rejected", append([]string{"verify", "--key", req.ReceiptKey, "--witness-key", pinPath, "--witness", packetPath, "--prior-key", hex.EncodeToString(make([]byte, 32))}, inputs...), "pass --witness"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotOut, err := execCmd(tc.args...)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			combined := gotOut + " " + err.Error()
			if !strings.Contains(strings.ToLower(combined), strings.ToLower(tc.wantOut)) {
				t.Fatalf("%s: output/err %q missing %q", tc.name, combined, tc.wantOut)
			}
		})
	}
}

func TestRenderCoverageFormats(t *testing.T) {
	seq5 := uint64(5)
	seq7 := uint64(7)
	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)
	rep := witness.Report{
		Receipt: "VALID",
		Witness: "verified",
		Coverage: []witness.Coverage{
			{Format: evidencewitness.Group, Location: "group.json", Chain: "g1", Through: &seq5, State: "closed", Members: 3},
			{Format: evidencewitness.V3, Location: "s.jsonl", Chain: "c1", Through: &seq5, PresentedThrough: &seq7, State: "prefix", TornTail: true, Error: "gap"},
		},
	}
	if err := RenderCoverage(cmd, rep); err != nil {
		t.Fatalf("RenderCoverage failed: %v", err)
	}
	got := buf.String()
	for _, want := range []string{"witnessed closed manifest for 3 members", "0–5 (prefix)", "presented through 7", "Torn legacy tail", "gap"} {
		if !strings.Contains(got, want) {
			t.Fatalf("RenderCoverage output missing %q:\n%s", want, got)
		}
	}
}
