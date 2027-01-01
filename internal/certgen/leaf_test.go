// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package certgen

import (
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveLeaf(t *testing.T) {
	ca, caKey, _, err := GenerateCA("Test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := GenerateLeaf(ca, caKey, "control.vendor.example", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "new", "cert.pem"), filepath.Join(dir, "new", "key.pem")
	if err := SaveLeaf(certPath, keyPath, leaf); err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		t.Fatalf("saved pair doesn't load: %v", err)
	}
	if err := SaveLeaf(certPath, keyPath, leaf); err == nil {
		t.Fatal("replaced existing files")
	}
	// A key already there must not be left with someone else's certificate.
	other := filepath.Join(dir, "other.pem")
	if err := SaveLeaf(other, keyPath, leaf); err == nil {
		t.Fatal("replaced an existing key")
	}
	if _, err := os.Stat(other); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("left a certificate without its key: %v", err)
	}

	for name, bad := range map[string]*tls.Certificate{
		"none":             nil,
		"no certificate":   {PrivateKey: leaf.PrivateKey},
		"two certificates": {Certificate: [][]byte{leaf.Certificate[0], ca.Raw}, PrivateKey: leaf.PrivateKey},
		"unknown key":      {Certificate: leaf.Certificate, PrivateKey: "key"},
	} {
		path := filepath.Join(dir, "bad.pem")
		if err := SaveLeaf(path, path+".key", bad); err == nil {
			t.Errorf("%s: saved", name)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: left a file behind", name)
		}
	}
}

func TestKeyTypes(t *testing.T) {
	for _, keyType := range []KeyType{"", ECDSAP256} {
		if err := CheckKeyType(keyType); err != nil {
			t.Errorf("%q: %v", keyType, err)
		}
	}
	if err := CheckKeyType("rsa"); err == nil || errors.Is(err, ErrMLDSATLSUnsupported) {
		t.Errorf("unknown key type: %v", err)
	}
	// Whether this Go can make an ML-DSA certificate has to match what the check says.
	checked := CheckKeyType(MLDSA87)
	_, _, _, made := GenerateCAWithKeyType("Test", time.Hour, MLDSA87)
	if (checked == nil) != (made == nil) || (checked != nil && !errors.Is(checked, ErrMLDSATLSUnsupported)) {
		t.Errorf("check = %v, generate = %v", checked, made)
	}
}
