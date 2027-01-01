// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"encoding/json"
	"testing"
)

// The digests come from Python's json and hashlib modules, following the recipe
// in docs/configuration.md. They do not come from this package's encoder.
func TestMatchesDefinitionDocumentedRecipe(t *testing.T) {
	const raw = "{\"name\":\"echo\",\"description\":\"a < b & c > d \u00e9\u2028\",\"inputSchema\":{\"type\":\"object\"}}"
	var def ToolDef
	if err := json.Unmarshal([]byte(raw), &def); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, digest string
		want         bool
	}{
		{"documented escapes", "8b191b4acf3236af00cf0cc20d1606621e0d4aa19bb10832a7b26363624295c1", true},
		{"plain sorted JSON", "e0b8513c0927be70c09c4b6870893c99e1c7281dd26651833c5331dfcbe0cd98", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := def.MatchesDefinition(tc.digest); got != tc.want {
				t.Fatalf("matched=%t want %t", got, tc.want)
			}
		})
	}
}
