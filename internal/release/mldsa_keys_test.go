// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"strings"
	"testing"
)

func TestCommittedMLDSAKeysAreUsable(t *testing.T) {
	if _, _, err := parseMLDSAKeyFile(mldsaKeysText); err != nil {
		t.Fatal(err)
	}
}

func TestMLDSAKeyringFor(t *testing.T) {
	original := mldsaKeysText
	t.Cleanup(func() { mldsaKeysText, MLDSAKeyringHex = original, "" })
	routine, recovery, preview := newDualSigner(t).pqHex(), newDualSigner(t).pqHex(), newDualSigner(t).pqHex()
	const stableTag, previewTag = "v9.0.0", "9.0.1-preview.202612230100"
	both := "# note\nstable " + routine + "  # routine\n\nstable " + recovery + "\npreview " + preview + "\n"
	for name, tc := range map[string]struct{ text, stable, preview string }{
		"no keys":          {"# none\n\n", "", ""},
		"both channels":    {both, routine + "," + recovery, preview + "," + routine + "," + recovery},
		"only Stable":      {"stable " + routine, invalidMLDSAKeyring, invalidMLDSAKeyring},
		"only Preview":     {"preview " + preview, invalidMLDSAKeyring, invalidMLDSAKeyring},
		"two Preview keys": {both + "preview " + recovery, invalidMLDSAKeyring, invalidMLDSAKeyring},
		"shared key":       {"stable " + routine + "\npreview " + routine, invalidMLDSAKeyring, invalidMLDSAKeyring},
		"unknown channel":  {both + "beta " + recovery, invalidMLDSAKeyring, invalidMLDSAKeyring},
		"no channel":       {routine, invalidMLDSAKeyring, invalidMLDSAKeyring},
		"damaged key":      {strings.Replace(both, routine[:4], "zz", 1), invalidMLDSAKeyring, invalidMLDSAKeyring},
		"byte order mark":  {"\ufeff" + both, invalidMLDSAKeyring, invalidMLDSAKeyring},
		"two in one line":  {"stable " + routine + "\npreview " + preview + "," + recovery, invalidMLDSAKeyring, invalidMLDSAKeyring},
		"repeated stable":  {both + "stable " + routine, invalidMLDSAKeyring, invalidMLDSAKeyring},
		"crlf":             {strings.ReplaceAll(both, "\n", "\r\n"), routine + "," + recovery, preview + "," + routine + "," + recovery},
	} {
		mldsaKeysText = tc.text
		if got := MLDSAKeyringFor(stableTag); got != tc.stable {
			t.Errorf("%s: Stable keyring has %d characters, want %d", name, len(got), len(tc.stable))
		}
		if got := MLDSAKeyringFor(previewTag); got != tc.preview {
			t.Errorf("%s: Preview keyring has %d characters, want %d", name, len(got), len(tc.preview))
		}
	}
	// An unusable file must read as a broken requirement, not as none.
	if n, err := CheckMLDSAKeyring(invalidMLDSAKeyring); err == nil {
		t.Fatalf("accepted an unusable keyring with %d keys", n)
	}
	mldsaKeysText = both
	for _, version := range []string{"v9.0.0-rc.1", "9.0.0-rc.1", "0.0.0-dev.20261230.g0123456789ab", "dev", ""} {
		if got := MLDSAKeyringFor(version); got != routine+","+recovery {
			t.Fatalf("%s trusts %d characters", version, len(got))
		}
	}
	if got := MLDSAKeyringFor("v" + previewTag); got != preview+","+routine+","+recovery {
		t.Fatal("a v-prefixed Preview did not trust the Preview key first")
	}
	MLDSAKeyringHex = recovery
	if got := MLDSAKeyringFor(stableTag); got != recovery {
		t.Fatal("ldflags did not replace the compiled-in keys")
	}
	// Spaces are not an empty override: that would drop keys the file lists.
	for _, blank := range []string{" ", "\t", "\n", "\r\n", " \t\r\n "} {
		MLDSAKeyringHex = blank
		got := MLDSAKeyringFor(stableTag)
		if got == "" || strings.TrimSpace(got) == "" {
			t.Fatalf("ldflags %q read as no ML-DSA requirement", blank)
		}
		if n, err := CheckMLDSAKeyring(got); err == nil {
			t.Fatalf("ldflags %q accepted with %d keys", blank, n)
		}
	}
}
