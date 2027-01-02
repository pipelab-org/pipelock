// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// runInitAt runs init with its default checks against configPath and returns
// stderr.
func runInitAt(t *testing.T, configPath string, args ...string) (string, error) {
	t.Helper()
	_, stderr, err := runInitAtOutput(t, configPath, args...)
	return stderr, err
}

func runInitAtOutput(t *testing.T, configPath string, args ...string) (string, string, error) {
	t.Helper()
	cmd := InitCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(append([]string{"--output", configPath, "--scan-home", t.TempDir(), "--no-auditor"}, args...))
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func useInitUserConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	stub(t, &initUserConfigDir, func() (string, error) { return dir, nil })
	return dir
}

func plantSigningKey(t *testing.T, configPath string) (string, []byte) {
	t.Helper()
	_, keyPath := flightRecorderInitPaths(configPath)
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		t.Fatal(err)
	}
	_, key, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := signing.SavePrivateKey(key, keyPath); err != nil {
		t.Fatal(err)
	}
	return keyPath, readFileT(t, keyPath)
}

func readFileT(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestInitRefusesSigningKeyItDidNotCreate(t *testing.T) {
	for _, args := range [][]string{nil, {"--force"}, {"--inspect-https"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			useInitUserConfig(t)
			project := t.TempDir()
			configPath := filepath.Join(project, "pipelock.yaml")
			keyPath, planted := plantSigningKey(t, configPath)

			_, err := runInitAt(t, configPath, args...)
			if err == nil || !strings.Contains(err.Error(), "--"+reuseSigningKeyFlag) || !strings.Contains(err.Error(), keyPath) {
				t.Fatalf("error = %v, want a refusal naming the key and --%s", err, reuseSigningKeyFlag)
			}
			// The refusal changes nothing: no config, no recorder, same key.
			entries, readErr := os.ReadDir(project)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if len(entries) != 1 || entries[0].Name() != "keys" {
				t.Fatalf("refused init left %v in the project", entries)
			}
			if !bytes.Equal(readFileT(t, keyPath), planted) {
				t.Fatal("refused init changed the key")
			}

			// The named remedy works, and later reruns need no flag.
			if _, err := runInitAt(t, configPath, append(args, "--"+reuseSigningKeyFlag)...); err != nil {
				t.Fatalf("explicit reuse: %v", err)
			}
			if _, err := runInitAt(t, configPath, "--force"); err != nil {
				t.Fatalf("rerun after explicit reuse: %v", err)
			}
			if !bytes.Equal(readFileT(t, keyPath), planted) {
				t.Fatal("explicit reuse replaced the key")
			}
		})
	}
}

func TestInitRerunKeepsItsOwnSigningKey(t *testing.T) {
	useInitUserConfig(t)
	project := filepath.Join(t.TempDir(), "before")
	configPath := filepath.Join(project, "pipelock.yaml")
	if stderr, err := runInitAt(t, configPath); err != nil || stderr != "" {
		t.Fatalf("first init: %v, stderr %q", err, stderr)
	}
	_, keyPath := flightRecorderInitPaths(configPath)
	first := readFileT(t, keyPath)
	if _, err := runInitAt(t, configPath, "--force"); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if !bytes.Equal(readFileT(t, keyPath), first) {
		t.Fatal("rerun replaced the key")
	}

	moved := filepath.Join(filepath.Dir(project), "after")
	if err := os.Rename(project, moved); err != nil {
		t.Fatal(err)
	}
	if _, err := runInitAt(t, filepath.Join(moved, "pipelock.yaml"), "--force"); err != nil {
		t.Fatalf("rerun in the moved folder: %v", err)
	}

	// A different key swapped in later is not covered by the first one's record.
	plantSigningKey(t, filepath.Join(moved, "pipelock.yaml"))
	if _, err := runInitAt(t, filepath.Join(moved, "pipelock.yaml"), "--force"); err == nil {
		t.Fatal("init reused a key swapped in after the first run")
	}
}

func TestInitRetryAfterPublicKeyWriteFailure(t *testing.T) {
	useInitUserConfig(t)
	configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	_, keyPath := flightRecorderInitPaths(configPath)
	publicPath := keyPath + ".pub"
	if err := os.MkdirAll(publicPath, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := runInitAt(t, configPath); err == nil || !strings.Contains(err.Error(), "writing public signing key") {
		t.Fatalf("first init error = %v, want the public key write failure", err)
	}
	first := readFileT(t, keyPath)
	if _, err := os.Stat(configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("first init should not have written the config: %v", err)
	}
	if err := os.Remove(publicPath); err != nil {
		t.Fatal(err)
	}
	if _, err := runInitAt(t, configPath); err != nil {
		t.Fatalf("retry after clearing the public key path: %v", err)
	}
	if !bytes.Equal(readFileT(t, keyPath), first) {
		t.Fatal("retry replaced the signing key from the first attempt")
	}
	assertFlightRecorderPublicKeySidecar(t, keyPath)
}

// A key in the user's own config directory may predate the records.
func TestInitDefaultLocationReusesUnrecordedKey(t *testing.T) {
	userConfig := useInitUserConfig(t)
	configPath := filepath.Join(userConfig, defaultConfigSubdir, "pipelock.yaml")
	keyPath, existing := plantSigningKey(t, configPath)
	if _, err := runInitAt(t, configPath, "--force"); err != nil {
		t.Fatalf("init in the default location: %v", err)
	}
	if !bytes.Equal(readFileT(t, keyPath), existing) {
		t.Fatal("init replaced the existing key")
	}
	key, err := signing.LoadPrivateKeyFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	record, err := initSigningKeyRecord(rawPublicKey(key))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("implicit default-location reuse should leave no provenance record: %v", err)
	}
}

func TestInitDefaultLocationThroughSymlink(t *testing.T) {
	base := t.TempDir()
	realConfig := filepath.Join(base, "real-config")
	if err := os.MkdirAll(realConfig, 0o750); err != nil {
		t.Fatal(err)
	}
	linkConfig := filepath.Join(base, "link-config")
	if err := os.Symlink(realConfig, linkConfig); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	stub(t, &initUserConfigDir, func() (string, error) { return linkConfig, nil })

	// Reach the same default folder through the real target path instead of the symlink spelling.
	configPath := filepath.Join(realConfig, defaultConfigSubdir, "pipelock.yaml")
	keyPath, existing := plantSigningKey(t, configPath)
	if _, err := runInitAt(t, configPath, "--force"); err != nil {
		t.Fatalf("init in symlinked default location: %v", err)
	}
	if !bytes.Equal(readFileT(t, keyPath), existing) {
		t.Fatal("init replaced the existing key")
	}
}

func TestInitReuseSigningKeyRefusedOnRetainedConfig(t *testing.T) {
	userConfig := useInitUserConfig(t)
	project := t.TempDir()
	configPath := filepath.Join(project, "pipelock.yaml")
	if err := os.WriteFile(configPath, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plantSigningKey(t, configPath)

	_, err := runInitAt(t, configPath, "--"+reuseSigningKeyFlag)
	if err == nil || !strings.Contains(err.Error(), "--"+reuseSigningKeyFlag) || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("error = %v, want refusal naming --%s and --force", err, reuseSigningKeyFlag)
	}
	if _, err := os.Stat(filepath.Join(userConfig, defaultConfigSubdir, initSigningKeysDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused retained-config run should not record key approval: %v", err)
	}
}

func TestInitWithoutUserConfigDir(t *testing.T) {
	stub(t, &initUserConfigDir, func() (string, error) { return "", errors.New("no home") })
	configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	stdout, stderr, err := runInitAtOutput(t, configPath)
	if err != nil {
		t.Fatalf("init must still work without a user config directory: %v", err)
	}
	if !strings.Contains(stderr, "--"+reuseSigningKeyFlag) {
		t.Fatalf("stderr = %q, want a warning that a rerun needs --%s", stderr, reuseSigningKeyFlag)
	}
	wantHint := "pipelock init --inspect-https --force --" + reuseSigningKeyFlag
	if !strings.Contains(stdout, wantHint) {
		t.Fatalf("stdout = %q, want suggested inspect command %q", stdout, wantHint)
	}
	if _, err := runInitAt(t, configPath, "--force"); err == nil || !strings.Contains(err.Error(), "no home") {
		t.Fatalf("rerun error = %v, want a refusal naming the cause", err)
	}
	if _, err := runInitAt(t, configPath, "--inspect-https", "--force", "--"+reuseSigningKeyFlag); err != nil {
		t.Fatalf("suggested inspect rerun with the named flag: %v", err)
	}
}

func TestInitSigningKeyRecordStatError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows reports ERROR_PATH_NOT_FOUND (ErrNotExist) when traversing a regular file")
	}
	userConfig := useInitUserConfig(t)
	cfgDir := filepath.Join(userConfig, defaultConfigSubdir)
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	// Make init-signing-keys a regular file so os.Stat(record) returns ENOTDIR.
	if err := os.WriteFile(filepath.Join(cfgDir, initSigningKeysDir), []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}

	project := t.TempDir()
	configPath := filepath.Join(project, "pipelock.yaml")
	keyPath, planted := plantSigningKey(t, configPath)

	_, err := runInitAt(t, configPath)
	if err == nil || !strings.Contains(err.Error(), "reading the record") {
		t.Fatalf("error = %v, want a refusal containing 'reading the record'", err)
	}
	entries, readErr := os.ReadDir(project)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 1 || entries[0].Name() != "keys" {
		t.Fatalf("failed init left %v in the project", entries)
	}
	if !bytes.Equal(readFileT(t, keyPath), planted) {
		t.Fatal("failed init changed the signing key")
	}
}

func TestInitSigningKeyRecordWriteFailure(t *testing.T) {
	userConfig := useInitUserConfig(t)
	cfgDir := filepath.Join(userConfig, defaultConfigSubdir)
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(cfgDir, initSigningKeysDir)
	if err := os.WriteFile(blocker, []byte("blocker"), 0o600); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	stderr, err := runInitAt(t, configPath)
	if err != nil {
		t.Fatalf("init with blocked record dir: %v", err)
	}
	if !strings.Contains(stderr, "--"+reuseSigningKeyFlag) {
		t.Fatalf("stderr = %q, want warning naming --%s", stderr, reuseSigningKeyFlag)
	}

	// Remove the blocker, explicitly reuse once, and verify a subsequent --force needs no flag.
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if _, err := runInitAt(t, configPath, "--force", "--"+reuseSigningKeyFlag); err != nil {
		t.Fatalf("explicit reuse after clearing blocker: %v", err)
	}
	if _, err := runInitAt(t, configPath, "--force"); err != nil {
		t.Fatalf("later --force without reuse flag: %v", err)
	}
}

func TestInitSigningKeyDanglingSymlink(t *testing.T) {
	useInitUserConfig(t)
	project := t.TempDir()
	configPath := filepath.Join(project, "pipelock.yaml")
	_, keyPath := flightRecorderInitPaths(configPath)
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(project, "missing.key"), keyPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	_, err := runInitAt(t, configPath)
	if err == nil || !strings.Contains(err.Error(), "reading existing signing key") {
		t.Fatalf("error = %v, want 'reading existing signing key'", err)
	}
	if strings.Contains(err.Error(), "--"+reuseSigningKeyFlag) {
		t.Fatalf("error = %v, should not report origin refusal for dangling symlink", err)
	}
	info, lstatErr := os.Lstat(keyPath)
	if lstatErr != nil {
		t.Fatalf("dangling symlink missing after refusal: %v", lstatErr)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected symlink at %s to be preserved, mode = %v", keyPath, info.Mode())
	}
	if _, statErr := os.Stat(configPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("refused init should not have written config: %v", statErr)
	}
}

func TestInitHelpStatesDefaultFolderException(t *testing.T) {
	long := strings.Join(strings.Fields(InitCmd().Long), " ")
	for _, phrase := range []string{
		"Outside the default config folder",
		"no record of creating or accepting",
		"--" + reuseSigningKeyFlag,
		"when that record was saved",
		"default config folder is reused",
	} {
		if !strings.Contains(long, phrase) {
			t.Fatalf("init help = %q, missing %q", long, phrase)
		}
	}
}
