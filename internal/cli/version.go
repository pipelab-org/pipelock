// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/release"
)

// compiledMLDSAKeys is a variable so tests don't depend on which keys are listed.
var compiledMLDSAKeys = release.MLDSAKeyringFor

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Show version and build information",
		Long: `Display Pipelock version, build date, commit hash, Go version, and
whether the embedded keyring supports release verification.

The build metadata is injected via ldflags when building with "make build".
When building with plain "go build", default values are shown.`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			cmd.Printf("pipelock version %s\n", cliutil.Version)
			if cliutil.IsPreviewVersion(cliutil.Version) {
				cmd.Println("  channel: Preview (a test build, not a Stable release; it may change or break)")
			}
			cmd.Printf("  build date: %s\n", cliutil.BuildDate)
			cmd.Printf("  git commit: %s\n", cliutil.GitCommit)
			cmd.Printf("  go version: %s\n", cliutil.GoVersion)
			// Allow an empty keyring for reporting; updates still require verification.
			keyring, err := release.EmbeddedKeyringPreflight("", true)
			switch {
			case err != nil:
				cmd.Println("  release verification: unavailable (invalid embedded keyring)")
			case keyring.KeyCount == 0:
				cmd.Println("  release verification: unavailable (no embedded keys)")
			default:
				cmd.Println("  release verification: available (embedded keyring)")
			}
			switch count, err := release.CheckMLDSAKeyring(compiledMLDSAKeys(cliutil.Version)); {
			case err != nil:
				cmd.Println("  post-quantum release signature: unavailable (invalid embedded keyring), so updates are refused")
			case count > 0:
				cmd.Println("  post-quantum release signature: required (ML-DSA-87)")
			}
		},
	}
}
