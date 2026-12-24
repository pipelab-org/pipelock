// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

// run keeps using built-in defaults when no config is named. It must say so
// when a saved config exists, because nothing is recorded in that state.
func TestRunCmd_SaysWhenSavedConfigIsNotUsed(t *testing.T) {
	saved := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(saved, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PIPELOCK_CONFIG", saved)
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"no config named", nil, true},
		{"config named", []string{"--config", saved}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			cmd := RunCmd()
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&stderr)
			cmd.SilenceUsage = true
			// An invalid mode stops startup before anything listens.
			cmd.SetArgs(append(tc.args, "--mode", "not-a-mode"))
			if err := cmd.Execute(); err == nil {
				t.Fatal("run started with an invalid mode")
			}
			got := strings.Contains(stderr.String(), "not your saved config") && strings.Contains(stderr.String(), "pipelock run --config "+cliutil.QuoteCommandArg(saved, goruntime.GOOS))
			if got != tc.want {
				t.Fatalf("notice = %t, want %t:\n%s", got, tc.want, stderr.String())
			}
		})
	}
}
