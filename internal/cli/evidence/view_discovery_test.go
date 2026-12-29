// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestViewCmd_ConfigDiscoveryAndDefaultTrustedSigner(t *testing.T) {
	pub, priv := genKey(t)
	dir := t.TempDir()
	emitSingleSession(t, dir, priv, 2)

	keyPath := filepath.Join(t.TempDir(), "signing.json")
	if err := os.WriteFile(keyPath+".pub", []byte(hex.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatalf("write pub key: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	cfgYAML := "mode: balanced\nflight_recorder:\n  enabled: true\n  dir: " + dir + "\n  signing_key_path: " + keyPath + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	origResolve := resolveInspectionConfig
	t.Cleanup(func() { resolveInspectionConfig = origResolve })

	t.Run("zero flags uses saved config and configured public key", func(t *testing.T) {
		resolveInspectionConfig = func(explicit string) (string, error) {
			if explicit != "" {
				return explicit, nil
			}
			return cfgPath, nil
		}
		var stdout, stderr bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"view"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute: %v\nstderr=%s", err, stderr.String())
		}
		html := stdout.String()
		if !strings.Contains(html, "configured-recorder-key") {
			t.Errorf("expected configured-recorder-key signer source in HTML")
		}
		if strings.Contains(html, ">Unverified<") {
			t.Errorf("expected verified signature chip with auto-discovered key, got Unverified")
		}
	})

	t.Run("explicit --config without saved config", func(t *testing.T) {
		resolveInspectionConfig = func(explicit string) (string, error) {
			return explicit, nil
		}
		var stdout, stderr bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"view", "--config", cfgPath})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if !strings.Contains(stdout.String(), "configured-recorder-key") {
			t.Errorf("expected configured-recorder-key in HTML")
		}
	})

	t.Run("missing pub key still renders honestly as unverified with stderr note", func(t *testing.T) {
		noPubKey := filepath.Join(t.TempDir(), "missing.json")
		noPubCfg := filepath.Join(t.TempDir(), "no-pub.yaml")
		if err := os.WriteFile(noPubCfg, []byte("mode: balanced\nflight_recorder:\n  enabled: true\n  dir: "+dir+"\n  signing_key_path: "+noPubKey+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		resolveInspectionConfig = func(explicit string) (string, error) { return explicit, nil }
		var stdout, stderr bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"view", "--config", noPubCfg})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if !strings.Contains(stdout.String(), "Unverified") {
			t.Errorf("expected Unverified scorecard when .pub is missing")
		}
		if !strings.Contains(stderr.String(), "could not be loaded") {
			t.Errorf("expected stderr note about missing .pub, got: %s", stderr.String())
		}
	})

	t.Run("explicit --trusted-signer overrides auto-discovered key", func(t *testing.T) {
		otherPub, _ := genKey(t)
		otherHex := hex.EncodeToString(otherPub)
		resolveInspectionConfig = func(explicit string) (string, error) { return explicit, nil }
		var stdout, stderr bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"view", "--config", cfgPath, "--trusted-signer", "inline=" + otherHex + ",source=explicit-other"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		html := stdout.String()
		if strings.Contains(html, "configured-recorder-key") {
			t.Errorf("auto-discovered key should not be merged when --trusted-signer is explicit")
		}
		if !strings.Contains(html, "Unverified") {
			t.Errorf("expected Unverified when explicit signer does not match receipt signer")
		}
	})

	t.Run("explicit --receipt-dir without --config ignores saved config", func(t *testing.T) {
		resolveInspectionConfig = func(string) (string, error) {
			t.Fatal("should not consult saved config when --receipt-dir is explicit and --config is omitted")
			return "", nil
		}
		var stdout, stderr bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"view", "--receipt-dir", dir})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if !strings.Contains(stdout.String(), "Unverified") {
			t.Errorf("expected Unverified when --receipt-dir passed without --trusted-signer")
		}
	})

	t.Run("blank --receipt-dir is refused, not replaced by the saved config", func(t *testing.T) {
		resolveInspectionConfig = func(string) (string, error) { return cfgPath, nil }
		for _, args := range [][]string{
			{"view", "--receipt-dir", ""},
			{"view", "--receipt-dir", " "},
			{"view", "--receipt-dir", "", "--config", cfgPath},
		} {
			var stdout bytes.Buffer
			cmd := Cmd()
			cmd.SetOut(&stdout)
			cmd.SetErr(&stdout)
			cmd.SetArgs(args)
			if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--receipt-dir is empty") {
				t.Errorf("%q: want an empty --receipt-dir error, got %v", args, err)
			}
		}
	})

	t.Run("no receipt-dir and no saved config returns actionable error", func(t *testing.T) {
		resolveInspectionConfig = func(string) (string, error) { return "", nil }
		cmd := Cmd()
		cmd.SetArgs([]string{"view"})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "--receipt-dir") || !strings.Contains(err.Error(), "--config") {
			t.Fatalf("expected error naming --receipt-dir and --config, got: %v", err)
		}
	})

	t.Run("config without flight_recorder.dir returns actionable error", func(t *testing.T) {
		emptyFR := filepath.Join(t.TempDir(), "empty-fr.yaml")
		if err := os.WriteFile(emptyFR, []byte("mode: balanced\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		resolveInspectionConfig = func(explicit string) (string, error) { return explicit, nil }
		cmd := Cmd()
		cmd.SetArgs([]string{"view", "--config", emptyFR})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "flight_recorder.dir") {
			t.Fatalf("expected flight_recorder.dir error, got: %v", err)
		}
	})

	t.Run("nonblank receipt-dir preserves trailing whitespace", func(t *testing.T) {
		spaceDir := filepath.Join(t.TempDir(), "receipts ")
		if err := os.MkdirAll(spaceDir, 0o750); err != nil {
			t.Fatal(err)
		}
		emitSingleSession(t, spaceDir, priv, 1)
		resolveInspectionConfig = func(string) (string, error) {
			t.Fatal("should not consult saved config when --receipt-dir is explicit")
			return "", nil
		}
		var stdout, stderr bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"view", "--receipt-dir", spaceDir})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute: %v\nstderr=%s", err, stderr.String())
		}
		if !strings.Contains(stdout.String(), "Pipelock Evidence Report") {
			t.Errorf("expected rendered report for directory with trailing space")
		}
	})

	t.Run("offline inspection succeeds when unrelated mediation key is missing", func(t *testing.T) {
		missingMediationKey := filepath.Join(t.TempDir(), "absent-mediation.key")
		medCfg := filepath.Join(t.TempDir(), "mediation.yaml")
		medYAML := "mode: balanced\nmediation_envelope:\n  enabled: true\n  sign: true\n  signing_key_path: " + missingMediationKey + "\nflight_recorder:\n  enabled: true\n  dir: " + dir + "\n  signing_key_path: " + keyPath + "\n"
		if err := os.WriteFile(medCfg, []byte(medYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		resolveInspectionConfig = func(explicit string) (string, error) { return explicit, nil }
		var stdout, stderr bytes.Buffer
		cmd := Cmd()
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"view", "--config", medCfg})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute: %v\nstderr=%s", err, stderr.String())
		}
		if !strings.Contains(stdout.String(), "configured-recorder-key") {
			t.Errorf("expected configured-recorder-key in HTML")
		}
	})

	t.Run("discovery and config-load errors fail without rendering HTML", func(t *testing.T) {
		t.Run("discovery error", func(t *testing.T) {
			resolveInspectionConfig = func(string) (string, error) { return "", errors.New("boom discovery") }
			var stdout, stderr bytes.Buffer
			cmd := Cmd()
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			cmd.SetArgs([]string{"view"})
			if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "boom discovery") {
				t.Fatalf("expected discovery error, got %v", err)
			}
			if strings.Contains(stdout.String(), "<html") {
				t.Errorf("expected no HTML output on discovery error, got %q", stdout.String())
			}
		})

		t.Run("missing config file", func(t *testing.T) {
			missingCfg := filepath.Join(t.TempDir(), "does-not-exist.yaml")
			resolveInspectionConfig = func(explicit string) (string, error) { return explicit, nil }
			var stdout, stderr bytes.Buffer
			cmd := Cmd()
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			cmd.SetArgs([]string{"view", "--config", missingCfg})
			if err := cmd.Execute(); err == nil {
				t.Fatal("expected error for missing config file")
			}
			if strings.Contains(stdout.String(), "<html") {
				t.Errorf("expected no HTML output on missing config, got %q", stdout.String())
			}
		})

		t.Run("malformed YAML config", func(t *testing.T) {
			badCfg := filepath.Join(t.TempDir(), "bad.yaml")
			if err := os.WriteFile(badCfg, []byte("mode: [unclosed\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			resolveInspectionConfig = func(explicit string) (string, error) { return explicit, nil }
			var stdout, stderr bytes.Buffer
			cmd := Cmd()
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			cmd.SetArgs([]string{"view", "--config", badCfg})
			if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "config load error") {
				t.Fatalf("expected config load error for malformed YAML, got %v", err)
			}
			if strings.Contains(stdout.String(), "<html") {
				t.Errorf("expected no HTML output on malformed YAML, got %q", stdout.String())
			}
		})
	})
}
