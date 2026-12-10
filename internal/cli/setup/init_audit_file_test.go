// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// The audit log init enables must be a private regular file before the proxy
// appends to it: init creates it 0600, keeps an existing private file, and
// refuses a directory or a file other users can read.
func TestPrepareInitAuditFile(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	applyInitAuditLog(cfg)

	t.Run("creates private file", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := prepareInitAuditFile(cfg, dir); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(filepath.Join(dir, initAuditLogFile))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("mode = %#o, want 0600", got)
		}
	})
	t.Run("keeps existing private file", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		path := filepath.Join(dir, initAuditLogFile)
		if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := prepareInitAuditFile(cfg, dir); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("refuses readable file", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		path := filepath.Join(dir, initAuditLogFile)
		if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil { // #nosec G302 -- fixture must be readable by others to exercise the refusal.
			t.Fatal(err)
		}
		err := prepareInitAuditFile(cfg, dir)
		if err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("err = %v, want refusal naming chmod 600", err)
		}
	})
	t.Run("refuses directory", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, initAuditLogFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := prepareInitAuditFile(cfg, dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("err = %v, want not-a-regular-file refusal", err)
		}
	})
	t.Run("other log files untouched", func(t *testing.T) {
		t.Parallel()
		other := config.Defaults()
		other.Logging.File = "/var/log/elsewhere.jsonl"
		if err := prepareInitAuditFile(other, t.TempDir()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("writeConfig refuses unsafe audit file before writing config", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		auditPath := filepath.Join(dir, initAuditLogFile)
		if err := os.WriteFile(auditPath, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(auditPath, 0o644); err != nil { // #nosec G302 -- fixture must be readable by others to exercise the refusal.
			t.Fatal(err)
		}
		configPath := filepath.Join(dir, "pipelock.yaml")
		if err := writeConfig(cfg, configPath, config.ModeBalanced); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("writeConfig err = %v, want chmod 600 refusal", err)
		}
		if _, err := os.Stat(configPath); !os.IsNotExist(err) {
			t.Fatalf("config file was written before refusing unsafe audit log: stat err = %v", err)
		}
		if err := os.Chmod(auditPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeConfig(cfg, configPath, config.ModeBalanced); err != nil {
			t.Fatalf("rerun writeConfig after chmod 600 failed: %v", err)
		}
	})
}
