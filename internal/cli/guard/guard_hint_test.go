// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"bytes"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestPrintGuardLookupHint(t *testing.T) {
	auditCfg := config.Defaults()
	auditCfg.Logging.Output = config.OutputFile
	auditCfg.Logging.File = "/tmp/guard-audit.jsonl"
	auditCfg.Logging.IncludeBlocked = true

	noBlockedCfg := config.Defaults()
	noBlockedCfg.Logging.Output = config.OutputFile
	noBlockedCfg.Logging.File = "/tmp/guard-audit.jsonl"
	noBlockedCfg.Logging.IncludeBlocked = false

	tests := []struct {
		name       string
		cfg        *config.Config
		configFile string
		tty        bool
		wantSubstr string
	}{
		{
			name:       "interactive with config file prints --config hint and OS boundary note",
			cfg:        auditCfg,
			configFile: "/etc/pipelock/guard.yaml",
			tty:        true,
			wantSubstr: "pipelock explain event --blocked --last --config " + cliutil.QuoteCommandArg("/etc/pipelock/guard.yaml", runtime.GOOS),
		},
		{
			name:       "interactive without config file prints --log hint",
			cfg:        auditCfg,
			configFile: "",
			tty:        true,
			wantSubstr: "pipelock explain event --blocked --last --log " + cliutil.QuoteCommandArg("/tmp/guard-audit.jsonl", runtime.GOOS),
		},
		{
			name:       "non-interactive stderr stays quiet",
			cfg:        auditCfg,
			configFile: "/etc/pipelock/guard.yaml",
			tty:        false,
			wantSubstr: "",
		},
		{
			name:       "blocked file logging disabled prints nothing",
			cfg:        noBlockedCfg,
			configFile: "/etc/pipelock/guard.yaml",
			tty:        true,
			wantSubstr: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			printGuardLookupHint(&buf, tt.cfg, tt.configFile, func() bool { return tt.tty })
			got := buf.String()
			if tt.wantSubstr == "" {
				if got != "" {
					t.Fatalf("expected no hint, got:\n%s", got)
				}
				return
			}
			if !strings.Contains(got, tt.wantSubstr) {
				t.Errorf("hint missing %q:\n%s", tt.wantSubstr, got)
			}
			if !strings.Contains(got, "Guard isolation") {
				t.Errorf("hint missing OS/filesystem denial distinction:\n%s", got)
			}
		})
	}
}
