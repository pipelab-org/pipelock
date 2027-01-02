// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidencewitness_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func BenchmarkHeadPublication(b *testing.B) {
	for _, size := range []int{1, 128} {
		b.Run(fmt.Sprintf("evidence-%dMiB", size), func(b *testing.B) {
			dir := b.TempDir()
			// #nosec G304 -- fixed synthetic filename in the benchmark temporary directory.
			file, err := os.OpenFile(filepath.Join(dir, "evidence-example-0.jsonl"), os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				b.Fatal(err)
			}
			payload := bytes.Repeat([]byte("synthetic benchmark evidence\n"), (1<<20)/len("synthetic benchmark evidence\n"))
			for range size {
				if _, err := file.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
			if err := file.Close(); err != nil {
				b.Fatal(err)
			}
			seed := filepath.Join(b.TempDir(), "witness.seed")
			if _, err := pqsig.GenerateKeyFile(seed, evidencewitness.KeyPurpose); err != nil {
				b.Fatal(err)
			}
			head := evidencewitness.Head{Format: evidencewitness.Legacy, Chain: "example", Sequence: 1, Record: digest("record"), Signer: digest("signer"), State: evidencewitness.Prefix}
			for b.Loop() {
				worker := evidencewitness.Start(dir, seed, func(err error) { b.Error(err) })
				worker.Submit(head)
				worker.Close()
			}
		})
	}
}
