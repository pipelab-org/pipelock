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

func TestSignRulesMLDSAErrorPaths(t *testing.T) {
	const agent = "publisher"
	validBundle := []byte("format_version: 1\nname: test-rules\nversion: 2026.01.0\nauthor: test\ndescription: test\nrules: []\n")

	setup := func(t *testing.T) (ksDir, keyPath, bundlePath string) {
		t.Helper()
		ksDir = t.TempDir()
		if _, err := domsigning.NewKeystore(ksDir).GenerateAgent(agent); err != nil {
			t.Fatal(err)
		}
		keyPath = filepath.Join(t.TempDir(), "rules-mldsa.key")
		if _, err := pqsig.GenerateKeyFile(keyPath, domsigning.PurposeRulesOfficialSigning.String()); err != nil {
			t.Fatal(err)
		}
		bundlePath = filepath.Join(t.TempDir(), "bundle.yaml")
		return ksDir, keyPath, bundlePath
	}

	runSign := func(ksDir, keyPath, bundlePath string) (string, error) {
		var out bytes.Buffer
		cmd := SignCmd()
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		cmd.SetOut(&out)
		cmd.SetArgs([]string{bundlePath, "--keystore", ksDir, "--agent", agent, "--rules-mldsa-key", keyPath})
		err := cmd.Execute()
		return out.String(), err
	}

	t.Run("invalid manifest data", func(t *testing.T) {
		ksDir, keyPath, bundlePath := setup(t)
		if err := os.WriteFile(bundlePath, []byte("not: [valid: yaml"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := runSign(ksDir, keyPath, bundlePath)
		if err == nil || !strings.Contains(err.Error(), "parse rule bundle") {
			t.Fatalf("got err=%v, want parse rule bundle error", err)
		}
		if out != "" {
			t.Fatalf("unexpected success output %q", out)
		}
		for _, p := range []string{bundlePath + rules.MLDSASignatureSuffix, bundlePath + domsigning.SigExtension} {
			if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
				t.Fatalf("expected %s not to exist, stat err=%v", p, statErr)
			}
		}
	})

	t.Run("malformed existing companion", func(t *testing.T) {
		ksDir, keyPath, bundlePath := setup(t)
		if err := os.WriteFile(bundlePath, validBundle, 0o600); err != nil {
			t.Fatal(err)
		}
		compPath := bundlePath + rules.MLDSASignatureSuffix
		bad := []byte("not-a-valid-packet\n")
		if err := os.WriteFile(compPath, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := runSign(ksDir, keyPath, bundlePath)
		if err == nil || !strings.Contains(err.Error(), "assemble companion signature") {
			t.Fatalf("got err=%v, want assemble companion signature error", err)
		}
		if out != "" {
			t.Fatalf("unexpected success output %q", out)
		}
		got, readErr := rules.ReadMLDSASignature(compPath)
		if readErr != nil || !bytes.Equal(got, bad) {
			t.Fatalf("companion changed after error: got=%q err=%v", got, readErr)
		}
		if _, statErr := os.Stat(bundlePath + domsigning.SigExtension); !os.IsNotExist(statErr) {
			t.Fatalf("expected no .sig file, stat err=%v", statErr)
		}
	})

	t.Run("companion path is directory", func(t *testing.T) {
		ksDir, keyPath, bundlePath := setup(t)
		if err := os.WriteFile(bundlePath, validBundle, 0o600); err != nil {
			t.Fatal(err)
		}
		compPath := bundlePath + rules.MLDSASignatureSuffix
		if err := os.Mkdir(compPath, 0o750); err != nil {
			t.Fatal(err)
		}
		out, err := runSign(ksDir, keyPath, bundlePath)
		if err == nil || !strings.Contains(err.Error(), "read companion signature") {
			t.Fatalf("got err=%v, want read companion signature error", err)
		}
		if out != "" {
			t.Fatalf("unexpected success output %q", out)
		}
		if _, statErr := os.Stat(bundlePath + domsigning.SigExtension); !os.IsNotExist(statErr) {
			t.Fatalf("expected no .sig file, stat err=%v", statErr)
		}
	})

	t.Run("ed25519 output write failure leaves companion written", func(t *testing.T) {
		ksDir, keyPath, bundlePath := setup(t)
		if err := os.WriteFile(bundlePath, validBundle, 0o600); err != nil {
			t.Fatal(err)
		}
		// Pre-create .sig path as a directory so SaveSignature fails after companion write.
		sigPath := bundlePath + domsigning.SigExtension
		if err := os.Mkdir(sigPath, 0o750); err != nil {
			t.Fatal(err)
		}
		out, err := runSign(ksDir, keyPath, bundlePath)
		if err == nil || !strings.Contains(err.Error(), "write Ed25519 signature") {
			t.Fatalf("got err=%v, want write Ed25519 signature error", err)
		}
		if out != "" {
			t.Fatalf("unexpected success output %q", out)
		}
		compData, readErr := rules.ReadMLDSASignature(bundlePath + rules.MLDSASignatureSuffix)
		if readErr != nil || len(bytes.TrimSpace(compData)) == 0 {
			t.Fatalf("expected companion to remain written after Ed25519 write failure: len=%d err=%v", len(compData), readErr)
		}
	})
}
