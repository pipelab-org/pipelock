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
			if got := cgroupMemory(tc.group, "", root); got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
}

// A container can mount only its own part of the cgroup tree and still see its
// membership from the top.
func TestCgroupMemoryPartialMount(t *testing.T) {
	for _, tc := range []struct {
		name, group, file, top string
		want                   int64
	}{
		{"below mount", "0::/box/worker", "memory.max", "/box", 256},
		{"at mount", "0::/box", "memory.max", "/box", 512},
		{"legacy", "4:memory:/box/worker", "memory.limit_in_bytes", "/box", 256},
		{"escaped name", `0::/box\x2da/worker`, "memory.max", `/box\134x2da`, 256},
		{"name with space", "0::/box a/worker", "memory.max", `/box\040a`, 256},
		{"name with tab", "0::/box\ta/worker", "memory.max", `/box\011a`, 256},
		{"escaped digits", `0::/box\040a/worker`, "memory.max", `/box\134040a`, 256},
		{"similar name", "0::/boxer/worker", "memory.max", "/box", 512},
		{"whole tree", "0::/worker", "memory.max", "/", 256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			base := root
			if tc.name == "legacy" {
				base = filepath.Join(root, "memory")
			}
			for dir, value := range map[string]string{"": "512", "worker": "256"} {
				if err := os.MkdirAll(filepath.Join(base, dir), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(base, dir, tc.file), []byte(value), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			mounts := "24 1 0:22 / /proc rw - proc proc rw\n30 24 0:26 " + tc.top + " " + base + " ro - cgroup2 cgroup2 rw\n"
			if got := cgroupMemory(tc.group, mounts, root); got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
		})
	}
}

func TestMemoryHeadroom(t *testing.T) {
	const mib = 1 << 20
	for hard, want := range map[int64]int64{128 * mib: 32 * mib, 256 * mib: 64 * mib, 512 * mib: 64 * mib, 2000 * mib: 200 * mib} {
		if got := memoryHeadroom(hard); got != want {
			t.Errorf("%d MiB limit leaves %d MiB, want %d", hard/mib, got/mib, want/mib)
		}
	}
}

func TestMemoryLimitChosen(t *testing.T) {
	for value, want := range map[string]bool{"": false, "off": true, "128MiB": true} {
		t.Setenv("GOMEMLIMIT", value)
		if got := memoryLimitChosen(); got != want {
			t.Errorf("GOMEMLIMIT=%q: got %v, want %v", value, got, want)
		}
	}
}
