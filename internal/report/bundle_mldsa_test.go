// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestWriteBundlePairedKey(t *testing.T) {
	ks := signing.NewKeystore(t.TempDir())
	if _, err := ks.GenerateAgentWithPartner("bundle"); err != nil {
		t.Fatal(err)
	}
	key, err := ks.LoadSigningKey("bundle")
	if err != nil {
		t.Fatal(err)
	}
	edPub, ok := key.Ed25519.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("signing key public type")
	}
	dir := t.TempDir()
	if err := WriteBundle(dir, makeTestReport(), &key); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(dir, fileManifest)
	if _, err := (signing.VerifyKey{Ed25519: edPub, Partner: key.Partner.PublicKey()}).LoadAndVerifyFile(manifest, ""); err != nil {
		t.Fatal(err)
	}

	blocked := t.TempDir()
	companionName := fileManifest + signing.SigExtension + signing.PartnerSigExtension
	if err := os.Mkdir(filepath.Join(blocked, companionName), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := WriteBundle(blocked, makeTestReport(), &key); err == nil {
		t.Fatal("WriteBundle accepted a directory blocking the companion signature")
	}

	if err := WriteBundle(dir, makeTestReport(), nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{fileManifest + signing.SigExtension, companionName} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("unsigned rewrite left %s: %v", name, err)
		}
	}
}
