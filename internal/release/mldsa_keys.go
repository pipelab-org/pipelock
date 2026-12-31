// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package release

import (
	_ "embed"
	"errors"
	"fmt"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

//go:embed mldsa_keys.txt
var mldsaKeysText string

// MLDSAKeyringHex replaces the compiled-in keys when set by ldflags, for custom
// builds and tests. It uses the same order as [MLDSAKeyringFor].
var MLDSAKeyringHex string

// invalidMLDSAKeyring is returned for a key file this code can't use. It isn't
// blank, so every check refuses it instead of treating the build as one that
// doesn't require ML-DSA.
const invalidMLDSAKeyring = "invalid"

// MLDSAKeyringFor returns the comma-separated ML-DSA keyring for a build or a
// release tag. A Preview gets the Preview key and then the Stable keys, in the
// same order as the Ed25519 Preview keyring. Blank means no key is required.
func MLDSAKeyringFor(version string) string {
	// Whitespace is not an empty override. An empty string means "use the file";
	// spaces would otherwise trim away later and read as "ML-DSA is not required".
	if MLDSAKeyringHex != "" {
		if strings.TrimSpace(MLDSAKeyringHex) == "" {
			return invalidMLDSAKeyring
		}
		return MLDSAKeyringHex
	}
	stable, preview, err := parseMLDSAKeyFile(mldsaKeysText)
	switch {
	case err != nil:
		return invalidMLDSAKeyring
	case preview != "" && cliutil.IsPreviewVersion(version):
		return preview + "," + strings.Join(stable, ",")
	default:
		return strings.Join(stable, ",")
	}
}

// parseMLDSAKeyFile accepts exactly one Preview key because the updater treats
// the first key of a Preview keyring as the only one limited to Previews.
func parseMLDSAKeyFile(text string) (stable []string, preview string, err error) {
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			return nil, "", errors.New("expected a channel and a key on each line")
		}
		// The combined keyring is split on commas, so a second key here would
		// slip past the one-Preview-key rule.
		if strings.Contains(fields[1], ",") {
			return nil, "", errors.New("list one key on each line")
		}
		switch {
		case fields[0] == "stable":
			stable = append(stable, fields[1])
		case fields[0] == "preview" && preview == "":
			preview = fields[1]
		default:
			return nil, "", fmt.Errorf("unexpected or repeated channel %q", fields[0])
		}
	}
	if (len(stable) == 0) != (preview == "") {
		return nil, "", errors.New("list keys for both channels or neither")
	}
	if preview != "" {
		if _, err := parseMLDSAKeyring(preview + "," + strings.Join(stable, ",")); err != nil {
			return nil, "", err
		}
	}
	return stable, preview, nil
}
