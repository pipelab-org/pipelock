// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package contain

import (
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
	kept := filepath.Join(t.TempDir(), "receipt-witness.key")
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
	if err == nil || !strings.Contains(err.Error(), "chown") {
		t.Fatalf("root-owned retained witness key = %v, want chown refusal", err)
	}
}
