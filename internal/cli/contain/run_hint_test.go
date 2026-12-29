// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestRunContainRun_LookupHint(t *testing.T) {
	auditCfg := func(includeBlocked bool) *config.Config {
		cfg := config.Defaults()
		cfg.Logging.Output = config.OutputFile
		cfg.Logging.File = "/var/log/pipelock/audit.jsonl"
		cfg.Logging.IncludeBlocked = includeBlocked
		return cfg
	}

	for _, tt := range []struct {
		name     string
		cfg      *config.Config
		terminal bool
		wantHint bool
	}{
		{"interactive with blocked file log", auditCfg(true), true, true},
		{"non-interactive stderr", auditCfg(true), false, false},
		{"blocked logging disabled", auditCfg(false), true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := allPassEnv(t)
			runEnv := containRunEnv{
				probe:      env,
				loadConfig: func(string) (*config.Config, error) { return tt.cfg, nil },
				launch: func(_ context.Context, _ *probeEnv, _ []string, _ io.Reader, _ io.Writer, _ io.Writer) error {
					return nil
				},
				emitPosture: func(_ *config.Config, _ ed25519.PrivateKey, outputDir string, _ *probeEnv, _ []string) (postureEmission, error) {
					return postureEmission{path: outputDir + "/proof.json"}, nil
				},
				terminal: func() bool { return tt.terminal },
			}
			var stdout, stderr bytes.Buffer
			opts := containRunOptions{
				configFile:    "/etc/pipelock/pipelock.yaml",
				postureOutput: "/var/lib/pipelock/contain/posture",
			}
			if err := runContainRun(context.Background(), strings.NewReader(""), &stdout, &stderr, runEnv, opts, []string{"claude"}); err != nil {
				t.Fatalf("runContainRun: %v", err)
			}
			got := strings.Contains(stderr.String(), "pipelock explain event --blocked --last --config /etc/pipelock/pipelock.yaml")
			if got != tt.wantHint {
				t.Fatalf("hint present = %v, want %v\nstderr:\n%s", got, tt.wantHint, stderr.String())
			}
			if tt.wantHint && !strings.Contains(stderr.String(), "come from containment") {
				t.Errorf("hint missing containment OS-denial distinction:\n%s", stderr.String())
			}
		})
	}
}
