// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package testsignedexport exercises verifier policy shared by signed exports.
package testsignedexport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signedexport"
)

// Key creates and loads a disposable file for the artifact's purpose.
func Key(t *testing.T, kind signedexport.Kind) (path, pin string, key *pqsig.PrivateKey) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "test.key")
	pin, err := pqsig.GenerateKeyFile(path, string(kind))
	if err != nil {
		t.Fatal(err)
	}
	key, err = kind.LoadSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, pin, key
}

// Check verifies a real classical artifact across the companion policy cases.
// verify returns the command or consumer's output and error.
func Check(t *testing.T, kind signedexport.Kind, path string, verify func(pin string) (string, error)) {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	_, pin, key := Key(t, kind)
	_, other, _ := Key(t, kind)
	wrongKind := signedexport.Install
	if wrongKind == kind {
		wrongKind = signedexport.Posture
	}

	for _, tc := range []struct {
		name, pin, checked string
		writeKind          signedexport.Kind
		damage             func(*testing.T)
	}{
		{name: "Ed25519 only", checked: "Ed25519 only"},
		{name: "missing", pin: pin},
		{name: "wrong key", pin: other, writeKind: kind},
		{name: "wrong kind", pin: pin, writeKind: wrongKind},
		{name: "signed and pinned", pin: pin, checked: "Ed25519 and ML-DSA-87", writeKind: kind},
		{name: "companion ignored without pin", checked: "Ed25519 only", writeKind: wrongKind},
		{name: "damaged", pin: pin, writeKind: kind, damage: func(t *testing.T) {
			write(t, path+pqsig.Extension, []byte("damaged\n"))
		}},
		{name: "tampered bytes", pin: pin, writeKind: kind, damage: func(t *testing.T) {
			// An extra newline leaves the parsed, Ed25519-signed data intact.
			write(t, path, append(append([]byte(nil), data...), '\n'))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Remove(path + pqsig.Extension); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			write(t, path, data)
			if tc.writeKind != "" {
				if err := tc.writeKind.Write(path, data, key); err != nil {
					t.Fatal(err)
				}
			}
			if tc.damage != nil {
				tc.damage(t)
			}
			out, err := verify(tc.pin)
			if tc.checked == "" {
				if err == nil || !strings.Contains(err.Error(), "ML-DSA") {
					t.Fatalf("expected ML-DSA rejection, got %v\n%s", err, out)
				}
			} else if err != nil || !strings.Contains(out, tc.checked) {
				t.Fatalf("expected %q, got %v\n%s", tc.checked, err, out)
			}
		})
	}
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
