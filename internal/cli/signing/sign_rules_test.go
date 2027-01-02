// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/rules"
	domsigning "github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestSignRulesMLDSA(t *testing.T) {
	dir := t.TempDir()
	const agent = "publisher"
	pub, err := domsigning.NewKeystore(dir).GenerateAgent(agent)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "bundle.yaml")
	data := []byte("format_version: 1\nname: test-rules\nversion: 2026.01.0\nauthor: test\ndescription: test\nrules: []\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, purpose, wantErr string
	}{
		{name: "wrong key purpose", purpose: "receipt-witness-signing", wantErr: "key was made for"},
		{name: "first signature", purpose: domsigning.PurposeRulesOfficialSigning.String()},
		{name: "rotation signature", purpose: domsigning.PurposeRulesOfficialSigning.String()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyPath := filepath.Join(t.TempDir(), "key")
			pin, err := pqsig.GenerateKeyFile(keyPath, tc.purpose)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			cmd := SignCmd()
			cmd.SetOut(&output)
			cmd.SetArgs([]string{path, "--keystore", dir, "--agent", agent, "--rules-mldsa-key", keyPath})
			err = cmd.Execute()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("sign error %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || !strings.Contains(output.String(), rules.MLDSASignatureFilename) {
				t.Fatalf("sign: %s, %v", &output, err)
			}
			result, err := rules.VerifyBundleSignatureWithPolicy(dir, rules.TrustPolicy{
				TrustedKeys: []config.TrustedKey{{Name: agent, PublicKey: hex.EncodeToString(pub), MLDSAPublicKey: pin}},
			})
			if err != nil || result.MLDSASignerID == "" {
				t.Fatalf("verify result %+v, error %v", result, err)
			}
		})
	}
	packets, err := rules.ReadMLDSASignature(path + rules.MLDSASignatureSuffix)
	if err != nil || len(bytes.Split(bytes.TrimSpace(packets), []byte("\n"))) != 2 {
		t.Fatalf("expected both signatures after rotation, read error %v", err)
	}
}

// Both signatures live in the same file, so each check must still find its own.
func TestSignRulesWithAnAgentThatHasItsOwnMLDSAKey(t *testing.T) {
	dir := t.TempDir()
	const agent = "publisher"
	ks := domsigning.NewKeystore(dir)
	pub, err := ks.GenerateAgent(agent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.AddPartner(agent); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "bundle.yaml")
	if err := os.WriteFile(path, []byte("format_version: 1\nname: test-rules\nversion: 2026.01.0\nauthor: test\ndescription: test\nrules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "key")
	pin, err := pqsig.GenerateKeyFile(keyPath, domsigning.PurposeRulesOfficialSigning.String())
	if err != nil {
		t.Fatal(err)
	}
	cmd := SignCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{path, "--keystore", dir, "--agent", agent, "--rules-mldsa-key", keyPath})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := rules.VerifyBundleSignatureWithPolicy(dir, rules.TrustPolicy{
		TrustedKeys: []config.TrustedKey{{Name: agent, PublicKey: hex.EncodeToString(pub), MLDSAPublicKey: pin}},
	}); err != nil {
		t.Errorf("rules check: %v", err)
	}
	key, err := ks.ResolveVerifyKey(agent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.LoadAndVerifyFile(path, ""); err != nil {
		t.Errorf("agent check: %v", err)
	}
	if _, err := signRulesBundle(path, keyPath, domsigning.SigningKey{}); err == nil {
		t.Fatal("empty Ed25519 key accepted by signRulesBundle")
	}
}
