// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package fileinspect

import "testing"

func TestPrefixKind(t *testing.T) {
	cases := []struct {
		name string
		data string
		want string
	}{
		{"zip", "PK\x03\x04", "ZIP"},
		{"embedded zip", "text PK\x03\x04", ""},
		{"zstd", "\x28\xb5\x2f\xfd", "zstd"},
		{"xz", "\xfd\x37\x7a\x58\x5a\x00", "xz"},
		{"lz4", "\x04\x22\x4d\x18", "LZ4"},
		{"ordinary", "ordinary text", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := PrefixKind([]byte(tc.data)); got != tc.want {
				t.Errorf("PrefixKind() = %q, want %q", got, tc.want)
			}
		})
	}
}
