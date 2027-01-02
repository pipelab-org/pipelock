// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package contain

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"testing"
)

func TestCheckRetainedWitnessKeyOwnerEdgeCases(t *testing.T) {
	filePath := filepath.Join(t.TempDir(), "witness.key")
	if err := os.WriteFile(filePath, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkRetainedWitnessKeyOwner(nil, filePath); err != nil {
		t.Fatalf("nil env = %v", err)
	}
	if err := checkRetainedWitnessKeyOwner(&installEnv{
		proxyUserName: "pipelock-proxy",
		lookupUser:    func(string) (*user.User, error) { return &user.User{Uid: "988"}, nil },
		lstat:         func(string) (os.FileInfo, error) { return nil, errors.New("lstat boom") },
	}, filePath); err == nil {
		t.Fatal("expected lstat error")
	}
	info, err := os.Lstat(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkRetainedWitnessKeyOwner(&installEnv{
		proxyUserName: "pipelock-proxy",
		lookupUser:    func(string) (*user.User, error) { return nil, errors.New("no user") },
		lstat:         func(string) (os.FileInfo, error) { return info, nil },
	}, filePath); err != nil {
		t.Fatalf("lookupUser error should return nil, got %v", err)
	}
	if err := checkRetainedWitnessKeyOwner(&installEnv{
		proxyUserName: "pipelock-proxy",
		lookupUser:    func(string) (*user.User, error) { return &user.User{Uid: "not-a-uid"}, nil },
		lstat:         func(string) (os.FileInfo, error) { return fakeOwnedFileInfo{FileInfo: info, uid: 9999}, nil },
	}, filePath); err != nil {
		t.Fatalf("invalid uid should return nil, got %v", err)
	}
	if err := checkRetainedWitnessKeyOwner(&installEnv{
		proxyUserName: "pipelock-proxy",
		lookupUser:    func(string) (*user.User, error) { return &user.User{Uid: "988"}, nil },
		lstat:         func(string) (os.FileInfo, error) { return fakeOwnedFileInfo{FileInfo: info, uid: 988}, nil },
	}, filePath); err != nil {
		t.Fatalf("matching proxy uid should return nil, got %v", err)
	}
	if witnessPathWithinDir(t.TempDir(), filePath) {
		t.Fatal("expected unrelated temp dir to report false")
	}
}
