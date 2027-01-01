// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package gitlayout

import (
	"io/fs"
	"strings"
	"testing"
)

func TestVolatile(t *testing.T) {
	const file, dir, link = fs.FileMode(0), fs.ModeDir, fs.ModeSymlink
	for _, tc := range []struct {
		path string
		mode fs.FileMode
		want bool
	}{
		{"HEAD", file, true},
		{"HEAD", link, false},
		{"HEAD", dir, false},
		{"refs", dir, true},
		{"refs", file, false},
		{"objects/ab", dir, true},
		{"objects/AB", dir, false},
		{"objects/abc", dir, false},
		{"objects", dir, false},
		{"objects/maintenance.lock", file, true},
		{"sharedindex." + strings.Repeat("a", 40), file, true},
		{"sharedindex." + strings.Repeat("a", 41), file, false},
		{"hooks", dir, false},
		{"hooks/pre-commit", file, false},
		{"config", file, false},
		{"info/attributes", file, false},
		{"objects/info/alternates", file, false},
	} {
		if got := Volatile(tc.path, tc.mode); got != tc.want {
			t.Errorf("Volatile(%q, %v) = %v, want %v", tc.path, tc.mode, got, tc.want)
		}
	}
}
