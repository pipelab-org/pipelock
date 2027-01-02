// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestProvenanceMLDSAMappingBlocksWarnMode(t *testing.T) {
	pin, err := pqsig.GenerateKeyFile(filepath.Join(t.TempDir(), "key.json"), "agent-file-signing")
	if err != nil {
		t.Fatal(err)
	}
	valid := &config.MCPToolProvenance{
		Enabled:          true,
		Action:           config.ActionWarn,
		Mode:             config.ProvenanceModePipelock,
		TrustedMLDSAKeys: []string{pin},
	}
	mapped, err := mapProvenanceConfig(valid)
	if err != nil || len(mapped.MLDSAKeys) != 1 {
		t.Fatalf("valid pin mapped to %#v, %v", mapped.MLDSAKeys, err)
	}
	for _, tc := range []struct {
		name string
		keys []string
	}{
		{name: "malformed", keys: []string{"zz"}},
		{name: "duplicate", keys: []string{pin, pin}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := *valid
			cfg.TrustedMLDSAKeys = tc.keys
			verdict := VerifyToolsListProvenance([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`), &cfg)
			if !verdict.Block || verdict.Action != config.ActionWarn || verdict.Error == "" {
				t.Fatalf("warn-mode mapping error was not blocking: %+v", verdict)
			}
		})
	}
}
