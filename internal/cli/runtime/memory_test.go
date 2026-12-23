// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCgroupMemory(t *testing.T) {
	for _, tc := range []struct {
		name, group, file, parent, child string
		want                             int64
	}{
		{"ancestor", "0::/a/b", "memory.max", "256", "512", 256},
		{"child", "0::/a/b", "memory.max", "max", "512", 512},
		{"unlimited", "0::/a/b", "memory.max", "max", "max", 0},
		{"legacy", "4:memory:/a/b", "memory.limit_in_bytes", "512", "9223372036854771712", 512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			base := root
			if tc.name == "legacy" {
				base = filepath.Join(root, "memory")
			}
			if err := os.MkdirAll(filepath.Join(base, "a/b"), 0o750); err != nil {
				t.Fatal(err)
			}
			for dir, value := range map[string]string{"a": tc.parent, "a/b": tc.child} {
				if err := os.WriteFile(filepath.Join(base, dir, tc.file), []byte(value), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := cgroupMemory(tc.group, root); got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
}
