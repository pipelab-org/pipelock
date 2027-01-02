// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidencewitness_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestHeadPacketRequiresPinnedKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "seed")
	public, err := pqsig.GenerateKeyFile(path, "receipt-witness-signing")
	if err != nil {
		t.Fatal(err)
	}
	pins, err := pqsig.ParseKeys([]string{public})
	if err != nil {
		t.Fatal(err)
	}
	head := evidencewitness.Head{
		Format: evidencewitness.Legacy, Chain: "session",
		Sequence: 2, State: evidencewitness.Prefix,
		Record: digest("record"), Signer: digest("signer"),
	}
	worker := evidencewitness.Start(dir, path, func(err error) { t.Error(err) })
	worker.Submit(head)
	worker.Close()
	packetPath := filepath.Join(dir, head.Filename())
	// #nosec G304 -- writer output in the test temporary directory.
	raw, err := os.ReadFile(packetPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := evidencewitness.Verify(raw, pins)
	if err != nil || got != head {
		t.Fatalf("verify head: %+v, %v", got, err)
	}
	if _, err := evidencewitness.Verify(raw, nil); err == nil {
		t.Fatal("witness verified without a pin")
	}
	altered := bytes.Replace(raw, []byte(head.Record), []byte(digest("different")), 1)
	if _, err := evidencewitness.Verify(altered, pins); err == nil {
		t.Fatal("altered head verified")
	}
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"trailing newline in signature", func(b []byte) []byte {
			i := bytes.LastIndex(b, []byte(`"}`))
			return append(append(bytes.Clone(b[:i]), `\n`...), b[i:]...)
		}},
		{"extra signature line", func(b []byte) []byte {
			i := bytes.LastIndex(b, []byte(`"}`))
			extra := `\nfuture-alg:` + digest("other")[len("sha256:"):] + `:AAAA`
			return append(append(bytes.Clone(b[:i]), extra...), b[i:]...)
		}},
		{"leading whitespace in signature", func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"signature":"`), []byte(`"signature":" `), 1)
		}},
		{"trailing form feed", func(b []byte) []byte {
			i := bytes.LastIndex(b, []byte(`"}`))
			return append(append(bytes.Clone(b[:i]), []byte(`\u000c`)...), b[i:]...)
		}},
		{"trailing nonbreaking space", func(b []byte) []byte {
			i := bytes.LastIndex(b, []byte(`"}`))
			return append(append(bytes.Clone(b[:i]), []byte(`\u00a0`)...), b[i:]...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := evidencewitness.Verify(tc.mutate(raw), pins); err == nil {
				t.Fatalf("accepted non-canonical head witness signature (%s)", tc.name)
			}
		})
	}
}

func digest(value string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(value)))
}

func TestHeadWorkerBadKeysAreBestEffort(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, string)
	}{
		{name: "absent", setup: func(*testing.T, string) {}},
		{name: "invalid seed file", setup: func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "wrong purpose", setup: func(t *testing.T, path string) {
			if _, err := pqsig.GenerateKeyFile(path, "example-purpose"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "group readable", setup: func(t *testing.T, path string) {
			if runtime.GOOS == "windows" {
				t.Skip("Unix file permissions required")
			}
			if _, err := pqsig.GenerateKeyFile(path, evidencewitness.KeyPurpose); err != nil {
				t.Fatal(err)
			}
			// #nosec G302 -- intentionally group-readable synthetic fixture.
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "seed")
			tc.setup(t, path)
			reported := 0
			worker := evidencewitness.Start(dir, path, func(err error) {
				if err == nil {
					t.Error("reported nil witness failure")
				}
				reported++
			})
			head := evidencewitness.Head{Format: evidencewitness.V3, Chain: "stream", State: evidencewitness.Prefix, Record: digest("record"), Signer: digest("signer")}
			worker.Submit(head)
			worker.Close()
			if reported == 0 {
				t.Fatal("no failure reported")
			}
			if _, err := os.Stat(filepath.Join(dir, head.Filename())); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("witness published with invalid seed: %v", err)
			}
		})
	}
}
