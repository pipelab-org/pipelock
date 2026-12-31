// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// A private key file added to the keystore has to be recognized as a secret too.
func TestKeystorePrivateKeysAreSecretPaths(t *testing.T) {
	ks := signing.NewKeystore(t.TempDir())
	classical, err := ks.PrivateKeyPath("signer")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{classical, ks.PartnerPrivateKeyPath("signer")} {
		path = filepath.ToSlash(path)
		if !matchesLegacySecretSubstring(path) {
			t.Errorf("%s isn't recognized", filepath.Base(path))
		}
	}
}
