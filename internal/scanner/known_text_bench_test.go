// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func BenchmarkKnownText(b *testing.B) {
	for _, count := range []int{20, 100, 500} {
		b.Run(fmt.Sprintf("secrets%d", count), func(b *testing.B) {
			var file strings.Builder
			for i := range count {
				sum := sha256.Sum256([]byte(fmt.Sprintf("test fixture %d", i)))
				_, _ = fmt.Fprintf(&file, "%x\n", sum[:16])
			}
			path := filepath.Join(b.TempDir(), "known.txt")
			if err := os.WriteFile(path, []byte(file.String()), 0o600); err != nil {
				b.Fatal(err)
			}
			cfg := config.Defaults()
			cfg.DLP.SecretsFile = path
			s := MustNew(cfg)
			b.Cleanup(s.Close)
			if len(s.fileSecrets) != count {
				b.Fatal("unexpected file fixture count")
			}
			const row = "ordinary shipping request with standard delivery, "
			for _, size := range []int{256, 8192, 65536, 307200} {
				text := strings.Repeat(row, size/len(row)+1)[:size]
				b.Run(fmt.Sprintf("bytes%d", size), func(b *testing.B) {
					b.SetBytes(int64(size))
					for b.Loop() {
						var memo decodingMemo
						if len(s.checkSecretLeaks(text, text, &memo)) != 0 {
							b.Fatal("unexpected fixture match")
						}
					}
				})
			}
		})
	}
}
