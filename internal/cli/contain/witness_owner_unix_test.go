// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package contain

import (
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

type fakeOwnedFileInfo struct {
	fs.FileInfo
	uid uint32
}

func (f fakeOwnedFileInfo) Sys() any {
	return &syscall.Stat_t{Uid: f.uid}
}

func TestMigratePipelockConfigForContain_SkipsDisabledRetainedKeys(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	missing := filepath.Join(t.TempDir(), "removed.key")
	data := []byte(
		"mediation_envelope:\n  sign: false\n  signing_key_path: " + missing + "\n" +
			"flight_recorder:\n  enabled: false\n  signing_key_path: " + missing + "\n  witness_key_path: " + missing + "\n",
	)
	if _, _, err := migratePipelockConfigForContain(env, filepath.Join(t.TempDir(), "pipelock.yaml"), data); err != nil {
		t.Fatalf("disabled features with missing retained keys failed migration: %v", err)
	}
}

func TestMigratePipelockConfigForContain_RefusesRootOwnedRetainedWitnessKey(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	signingKey := filepath.Join(home, ".config", "pipelock", "keys", "flight-recorder-signing.key")
	mustWriteSigningKey(t, signingKey)
	kept := filepath.Join(t.TempDir(), "receipt-$witness.key")
	if _, err := pqsig.GenerateKeyFile(kept, evidencewitness.KeyPurpose); err != nil {
		t.Fatal(err)
	}
	origLstat := env.lstat
	env.lstat = func(path string) (os.FileInfo, error) {
		info, err := origLstat(path)
		if err != nil {
			return nil, err
		}
		if filepath.Clean(path) == filepath.Clean(kept) {
			return fakeOwnedFileInfo{FileInfo: info, uid: 0}, nil
		}
		return info, nil
	}
	data := []byte("flight_recorder:\n  enabled: true\n  signing_key_path: " + signingKey + "\n  witness_key_path: " + kept + "\n")
	_, _, err := migratePipelockConfigForContain(env, filepath.Join(t.TempDir(), "pipelock.yaml"), data)
	wantHint := fmt.Sprintf("sudo chown pipelock-proxy:pipelock-proxy '%s' && sudo chmod 0600 '%s'", kept, kept)
	if err == nil || !strings.Contains(err.Error(), wantHint) {
		t.Fatalf("root-owned retained witness key = %v, want chown refusal", err)
	}
}

func TestMigrateFlightRecorderEnabledDefaultsAndAliases(t *testing.T) {
	missingKey := filepath.Join(t.TempDir(), "nonexistent-key.json")
	for _, tc := range []struct {
		name    string
		content string
		wantErr bool
	}{
		{
			name:    "witness omitted enabled defaults true",
			content: fmt.Sprintf("flight_recorder:\n  witness_key_path: %q\n", missingKey),
			wantErr: true,
		},
		{
			name:    "witness null enabled defaults true",
			content: fmt.Sprintf("flight_recorder:\n  enabled: null\n  witness_key_path: %q\n", missingKey),
			wantErr: true,
		},
		{
			name:    "witness alias true validates",
			content: fmt.Sprintf("dlp:\n  enabled: &on true\nflight_recorder:\n  enabled: *on\n  witness_key_path: %q\n", missingKey),
			wantErr: true,
		},
		{
			name:    "witness alias false skips",
			content: fmt.Sprintf("dlp:\n  enabled: &off false\nflight_recorder:\n  enabled: *off\n  witness_key_path: %q\n", missingKey),
			wantErr: false,
		},
		{
			name:    "signing_key omitted enabled defaults true",
			content: fmt.Sprintf("flight_recorder:\n  signing_key_path: %q\n", missingKey),
			wantErr: true,
		},
		{
			name:    "signing_key alias false skips",
			content: fmt.Sprintf("dlp:\n  enabled: &off false\nflight_recorder:\n  enabled: *off\n  signing_key_path: %q\n", missingKey),
			wantErr: false,
		},
		{
			name:    "mediation sign alias true validates",
			content: fmt.Sprintf("dlp:\n  enabled: &on true\nmediation_envelope:\n  sign: *on\n  signing_key_path: %q\n", missingKey),
			wantErr: true,
		},
		{
			name:    "mediation sign alias false skips",
			content: fmt.Sprintf("dlp:\n  enabled: &off false\nmediation_envelope:\n  sign: *off\n  signing_key_path: %q\n", missingKey),
			wantErr: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			home := t.TempDir()
			origLookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				if name == containInstallOperatorUser {
					return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
				}
				return origLookup(name)
			}
			_, _, err := migratePipelockConfigForContain(env, filepath.Join(t.TempDir(), "pipelock.yaml"), []byte(tc.content))
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}

func TestCheckRetainedWitnessKeyOwnerAllowsInstallerChownedDirs(t *testing.T) {
	for _, dirKind := range []string{"configDir", "dataDir"} {
		t.Run(dirKind, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			targetDir := env.configDir
			if dirKind == "dataDir" {
				targetDir = env.dataDir
			}
			if err := os.MkdirAll(targetDir, 0o750); err != nil {
				t.Fatal(err)
			}
			keyPath := filepath.Join(targetDir, "witness.key")
			if err := os.WriteFile(keyPath, []byte("placeholder"), 0o600); err != nil {
				t.Fatal(err)
			}
			origLstat := env.lstat
			env.lstat = func(path string) (os.FileInfo, error) {
				info, err := origLstat(path)
				if err != nil {
					return nil, err
				}
				if filepath.Clean(path) == filepath.Clean(keyPath) {
					return fakeOwnedFileInfo{FileInfo: info, uid: 0}, nil
				}
				return info, nil
			}
			if err := checkRetainedWitnessKeyOwner(env, keyPath); err != nil {
				t.Fatalf("expected key inside %s to be allowed for installer chown, got %v", dirKind, err)
			}
		})
	}
}
