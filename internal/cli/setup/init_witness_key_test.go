// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func initWitnessPath(configPath string) string {
	_, signingKey := flightRecorderInitPaths(configPath)
	return witnessInitKeyPath(signingKey)
}

func plantWitnessKey(t *testing.T, configPath string) (string, []byte) {
	t.Helper()
	path := initWitnessPath(configPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := pqsig.GenerateKeyFile(path, evidencewitness.KeyPurpose); err != nil {
		t.Fatal(err)
	}
	return path, readFileT(t, path)
}

func TestInitGivesNewInstallsAWitnessKey(t *testing.T) {
	useInitUserConfig(t)
	configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	if stderr, err := runInitAt(t, configPath); err != nil {
		t.Fatalf("init: %v\n%s", err, stderr)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	path := initWitnessPath(configPath)
	if cfg.FlightRecorder.WitnessKeyPath != path {
		t.Fatalf("witness_key_path = %q, want %q", cfg.FlightRecorder.WitnessKeyPath, path)
	}
	warnings, err := cfg.ValidateWithWarnings()
	if err != nil {
		t.Fatal(err)
	}
	for _, warning := range warnings {
		if strings.Contains(warning.Field, "witness") || strings.Contains(warning.Message, "witness") {
			t.Errorf("a new install warns about its witness: %+v", warning)
		}
	}
	key, err := pqsig.LoadKeyFile(path, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(string(readFileT(t, path+".pub"))), pqsig.EncodePublicKey(key.PublicKey()); got != want {
		t.Error("the public key file doesn't match the private key")
	}

	// Rerunning keeps the key, because older witnesses were made with it.
	before := readFileT(t, path)
	if err := os.Remove(path + ".pub"); err != nil {
		t.Fatal(err)
	}
	if stderr, err := runInitAt(t, configPath, "--force"); err != nil {
		t.Fatalf("rerun: %v\n%s", err, stderr)
	}
	if !bytes.Equal(before, readFileT(t, path)) {
		t.Error("init --force replaced the witness key")
	}
	readFileT(t, path+".pub")
}

func TestInitDryRunAndRetainedConfigMakeNoWitnessKey(t *testing.T) {
	useInitUserConfig(t)
	configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	if stderr, err := runInitAt(t, configPath, "--dry-run"); err != nil {
		t.Fatalf("dry run: %v\n%s", err, stderr)
	}
	if err := os.WriteFile(configPath, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if stderr, err := runInitAt(t, configPath); err != nil {
		t.Fatalf("retained config: %v\n%s", err, stderr)
	}
	if _, err := os.Lstat(initWitnessPath(configPath)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a witness key appeared: %v", err)
	}
	if got := string(readFileT(t, configPath)); got != "mode: balanced\n" {
		t.Errorf("the existing config changed:\n%s", got)
	}
}

func TestInitRefusesAWitnessKeyItDidNotCreate(t *testing.T) {
	useInitUserConfig(t)
	configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	path, planted := plantWitnessKey(t, configPath)

	_, err := runInitAt(t, configPath)
	if err == nil || !strings.Contains(err.Error(), "no record of creating") || !strings.Contains(err.Error(), "--"+reuseSigningKeyFlag) {
		t.Fatalf("init accepted a planted witness key: %v", err)
	}
	_, signingKey := flightRecorderInitPaths(configPath)
	for _, untouched := range []string{configPath, signingKey, path + ".pub"} {
		if _, statErr := os.Lstat(untouched); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("the refused init still wrote %s", untouched)
		}
	}

	if stderr, err := runInitAt(t, configPath, "--"+reuseSigningKeyFlag); err != nil {
		t.Fatalf("reuse: %v\n%s", err, stderr)
	}
	// Accepting it once records it, so the next run needs no flag.
	if stderr, err := runInitAt(t, configPath, "--force"); err != nil {
		t.Fatalf("rerun: %v\n%s", err, stderr)
	}
	if !bytes.Equal(planted, readFileT(t, path)) {
		t.Error("init replaced the accepted key")
	}
}

func TestInitWitnessKeyInTheUsersOwnConfigNeedsNoRecord(t *testing.T) {
	configPath := filepath.Join(useInitUserConfig(t), defaultConfigSubdir, "pipelock.yaml")
	path, planted := plantWitnessKey(t, configPath)
	if stderr, err := runInitAt(t, configPath); err != nil {
		t.Fatalf("init: %v\n%s", err, stderr)
	}
	if !bytes.Equal(planted, readFileT(t, path)) {
		t.Error("init replaced the key in the user's own config folder")
	}
}

func TestInitNeverReplacesAnUnusableWitnessKey(t *testing.T) {
	for name, content := range map[string]string{
		"damaged":     "{}\n",
		"another use": "",
	} {
		t.Run(name, func(t *testing.T) {
			configPath := filepath.Join(useInitUserConfig(t), defaultConfigSubdir, "pipelock.yaml")
			path := initWitnessPath(configPath)
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if content == "" {
				if _, err := pqsig.GenerateKeyFile(path, "coverage-cert-signing"); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			before := readFileT(t, path)
			_, err := runInitAt(t, configPath)
			if err == nil || !strings.Contains(err.Error(), "move it aside") {
				t.Fatalf("error = %v", err)
			}
			if !bytes.Equal(before, readFileT(t, path)) {
				t.Error("init changed the unusable key")
			}
			if _, err := os.Lstat(configPath); !errors.Is(err, os.ErrNotExist) {
				t.Error("init wrote a config it can't back with a key")
			}
		})
	}
}

func TestEnsureInitWitnessKeyReportsWriteFailures(t *testing.T) {
	useInitUserConfig(t)
	var stderr bytes.Buffer
	missing := filepath.Join(t.TempDir(), "missing", initWitnessKeyName)
	if _, err := ensureInitWitnessKey(missing, nil, false, &stderr); err == nil {
		t.Error("a missing key folder was accepted")
	}

	path := filepath.Join(t.TempDir(), initWitnessKeyName)
	if err := os.MkdirAll(filepath.Join(path+".pub", "in-the-way"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureInitWitnessKey(path, nil, false, &stderr); err == nil {
		t.Error("a public key that can't be written was accepted")
	}

	stub(t, &initUserConfigDir, func() (string, error) { return "", errors.New("no config folder") })
	unrecorded, err := ensureInitWitnessKey(filepath.Join(t.TempDir(), initWitnessKeyName), nil, false, &stderr)
	if err != nil || !unrecorded || !strings.Contains(stderr.String(), reuseSigningKeyFlag) {
		t.Errorf("unrecorded = %v, err = %v, stderr = %q", unrecorded, err, stderr.String())
	}
}

func TestInitWitnessKeyWhenOnlyOneKeyExistsAndInspectHTTPSForce(t *testing.T) {
	t.Run("only signing key exists in user config", func(t *testing.T) {
		configPath := filepath.Join(useInitUserConfig(t), defaultConfigSubdir, "pipelock.yaml")
		signingKey, planted := plantSigningKey(t, configPath)
		if stderr, err := runInitAt(t, configPath); err != nil {
			t.Fatalf("init: %v\n%s", err, stderr)
		}
		if !bytes.Equal(planted, readFileT(t, signingKey)) {
			t.Error("existing Ed25519 key was replaced")
		}
		if _, err := pqsig.LoadKeyFile(initWitnessPath(configPath), evidencewitness.KeyPurpose); err != nil {
			t.Fatalf("witness key was not created: %v", err)
		}
	})

	t.Run("only witness key exists in user config", func(t *testing.T) {
		configPath := filepath.Join(useInitUserConfig(t), defaultConfigSubdir, "pipelock.yaml")
		witnessKey, planted := plantWitnessKey(t, configPath)
		if stderr, err := runInitAt(t, configPath); err != nil {
			t.Fatalf("init: %v\n%s", err, stderr)
		}
		if !bytes.Equal(planted, readFileT(t, witnessKey)) {
			t.Error("existing witness key was replaced")
		}
		_, signingKey := flightRecorderInitPaths(configPath)
		if _, err := os.Stat(signingKey); err != nil {
			t.Fatalf("signing key was not created: %v", err)
		}
	})

	t.Run("suggested inspect-https --force keeps both keys", func(t *testing.T) {
		useInitUserConfig(t)
		configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
		stdout, stderr, err := runInitAtOutput(t, configPath)
		if err != nil {
			t.Fatalf("first init: %v\n%s", err, stderr)
		}
		if !strings.Contains(stdout, "pipelock init --inspect-https --force") {
			t.Fatalf("missing inspect-https hint in stdout:\n%s", stdout)
		}
		_, signingKey := flightRecorderInitPaths(configPath)
		witnessKey := initWitnessPath(configPath)
		beforeSign := readFileT(t, signingKey)
		beforeWitness := readFileT(t, witnessKey)

		if stderr, err := runInitAt(t, configPath, "--inspect-https", "--force"); err != nil {
			t.Fatalf("inspect-https --force: %v\n%s", err, stderr)
		}
		if !bytes.Equal(beforeSign, readFileT(t, signingKey)) {
			t.Error("inspect-https --force replaced signing key")
		}
		if !bytes.Equal(beforeWitness, readFileT(t, witnessKey)) {
			t.Error("inspect-https --force replaced witness key")
		}
		cfg, err := config.Load(configPath)
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.TLSInterception.Enabled || cfg.FlightRecorder.WitnessKeyPath != witnessKey {
			t.Fatalf("tls=%v witness=%q", cfg.TLSInterception.Enabled, cfg.FlightRecorder.WitnessKeyPath)
		}
	})
}
