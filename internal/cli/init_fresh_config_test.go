// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestInitFreshConfigV3CheckAndExplain(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	configPath := filepath.Join(home, "pipelock.yaml")

	initCmd := rootCmd()
	initCmd.SetArgs([]string{
		"init",
		"--scan-home", home,
		"--output", configPath,
		"--no-auditor",
		"--skip-canary",
		"--skip-validate",
	})
	var initOut bytes.Buffer
	initCmd.SetOut(&initOut)
	initCmd.SetErr(&initOut)
	if err := initCmd.Execute(); err != nil {
		t.Fatalf("init: %v\n%s", err, initOut.String())
	}

	data, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("output: both")) || !bytes.Contains(data, []byte("file: audit.jsonl")) {
		t.Fatalf("init config missing local audit log:\n%s", data)
	}
	if bytes.Contains(data, []byte("\n  anchor:")) || bytes.Contains(data, []byte("\nanchor:")) {
		t.Fatalf("init wrote an anchor block:\n%s", data)
	}

	v3Path := filepath.Join(home, "v3.yaml")
	v3 := bytes.Replace(data, []byte("flight_recorder:\n"), []byte("flight_recorder:\n    receipt_format: v3\n"), 1)
	if bytes.Equal(v3, data) {
		t.Fatal("flight_recorder block not found")
	}
	if err := os.WriteFile(v3Path, v3, 0o600); err != nil {
		t.Fatal(err)
	}
	check := rootCmd()
	check.SetArgs([]string{"check", "--config", v3Path})
	var checkOut bytes.Buffer
	check.SetOut(&checkOut)
	check.SetErr(&checkOut)
	if err := check.Execute(); err != nil {
		t.Fatalf("check: %v\n%s", err, checkOut.String())
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.FlightRecorder.EvidenceHealthEnabled() {
		t.Fatal("omitted evidence health turned monitoring off")
	}
	sc := scanner.MustNew(cfg)
	t.Cleanup(func() { sc.Close() })
	logger, err := audit.New(cfg.Logging.Format, cfg.Logging.Output, cfg.Logging.File, cfg.Logging.IncludeAllowed, cfg.Logging.IncludeBlocked)
	if err != nil {
		t.Fatal(err)
	}
	p, err := proxy.New(cfg, logger, sc, metrics.New())
	if err != nil {
		logger.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil)
	rr := httptest.NewRecorder()
	p.Handler().ServeHTTP(rr, req)
	logger.Close()

	operator := rr.Header().Get(blockreason.HeaderOperator)
	const prefix = "pipelock explain event "
	if rr.Code == http.StatusOK || !strings.HasPrefix(operator, prefix) {
		t.Fatalf("status=%d operator=%q body=%s", rr.Code, operator, rr.Body.String())
	}
	id := strings.TrimPrefix(operator, prefix)

	explain := rootCmd()
	explain.SetArgs([]string{"explain", "event", id, "--config", configPath})
	var explainOut bytes.Buffer
	explain.SetOut(&explainOut)
	explain.SetErr(&explainOut)
	if err := explain.Execute(); err != nil {
		t.Fatalf("explain event: %v\n%s", err, explainOut.String())
	}
	if !strings.Contains(explainOut.String(), id) {
		t.Fatalf("explain output missing %s:\n%s", id, explainOut.String())
	}
}
