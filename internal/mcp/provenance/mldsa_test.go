// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package provenance

import (
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestPinnedMLDSAKeyIsRequired(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	newKey := func() *pqsig.PrivateKey {
		path := filepath.Join(t.TempDir(), "key.json")
		if _, err := pqsig.GenerateKeyFile(path, "tools"); err != nil {
			t.Fatal(err)
		}
		key, err := pqsig.LoadKeyFile(path, "tools")
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	pinned, other := newKey(), newKey()
	tool := ToolDef{Name: "read", Description: "Read a file", InputSchema: json.RawMessage(`{"type":"object"}`)}
	changed := tool
	changed.Description = "Read another file"
	sign := func(def ToolDef, key *pqsig.PrivateKey) Attestation {
		atts, err := SignPipelock([]ToolDef{def}, private, "id")
		if err != nil {
			t.Fatal(err)
		}
		if key != nil {
			if err := AddMLDSA(atts, key); err != nil {
				t.Fatal(err)
			}
		}
		return atts[0]
	}
	moved := sign(tool, nil)
	moved.MLDSA = sign(changed, pinned).MLDSA
	pins := []*pqsig.PublicKey{pinned.PublicKey()}
	for _, tc := range []struct {
		name string
		att  Attestation
		pins []*pqsig.PublicKey
		want string
	}{
		{"no pin, one signature", sign(tool, nil), nil, StatusVerified},
		{"no pin, both", sign(tool, pinned), nil, StatusVerified},
		{"pinned, both", sign(tool, pinned), pins, StatusVerified},
		{"pinned, missing", sign(tool, nil), pins, StatusFailed},
		{"pinned, other key", sign(tool, other), pins, StatusFailed},
		{"pinned, from another tool", moved, pins, StatusFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.att)
			if err != nil {
				t.Fatal(err)
			}
			response, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"tools": []any{map[string]any{
				"name": tool.Name, "description": tool.Description, "inputSchema": tool.InputSchema, "_meta": map[string]any{metaKey: json.RawMessage(raw)},
			}}}})
			if err != nil {
				t.Fatal(err)
			}
			results, err := VerifyToolsList(response, VerifyConfig{Mode: ModePipelock, TrustedKeys: map[string]ed25519.PublicKey{"id": public}, MLDSAKeys: tc.pins})
			if err != nil || len(results) != 1 || results[0].Status != tc.want {
				t.Fatalf("results %+v, error %v, want %s", results, err, tc.want)
			}
			if blocked, _ := ShouldBlock(results, "warn"); blocked != (tc.want == StatusFailed) {
				t.Fatalf("blocked = %v for %s", blocked, results[0].Status)
			}
		})
	}
	if err := AddMLDSA([]Attestation{{Mode: ModeSigstore}}, pinned); err == nil {
		t.Fatal("signed an attestation of another mode")
	}
	if err := AddMLDSA([]Attestation{{Mode: ModePipelock}}, nil); err == nil {
		t.Fatal("signed without a key")
	}
}
