// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/secperm"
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
		if got := info.Mode().Perm(); secperm.Enforced && got != 0o600 {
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
	t.Run("checks readable file according to the platform", func(t *testing.T) {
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
		if !secperm.Enforced {
			if err != nil {
				t.Fatalf("audit log refused on a platform without Unix mode checks: %v", err)
			}
			return
		}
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
		if !secperm.Enforced {
			t.Skip("Unix mode permissions are not enforced on this platform")
		}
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

func TestPrepareInitAuditFileErrors(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	applyInitAuditLog(cfg)

	t.Run("inspect", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			t.Skip("creating a symlink may require Windows privileges")
		}
		dir := t.TempDir()
		loop := filepath.Join(dir, "loop")
		if err := os.Symlink(loop, loop); err != nil {
			t.Fatal(err)
		}
		err := prepareInitAuditFile(cfg, loop)
		var pathErr *os.PathError
		if err == nil || !strings.HasPrefix(err.Error(), "checking audit log ") ||
			!errors.As(err, &pathErr) || pathErr.Op != "lstat" {
			t.Fatalf("error = %v, want wrapped lstat error", err)
		}
	})

	t.Run("create", func(t *testing.T) {
		t.Parallel()
		err := prepareInitAuditFile(cfg, filepath.Join(t.TempDir(), "missing"))
		if !errors.Is(err, fs.ErrNotExist) || !strings.HasPrefix(err.Error(), "creating audit log ") {
			t.Fatalf("error = %v, want missing-parent creation error", err)
		}
	})
}

func TestInitCmdAuditPathConflict(t *testing.T) {
	t.Parallel()

	for _, output := range []string{initAuditLogFile, strings.ToUpper(initAuditLogFile)} {
		t.Run(output, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			cmd := InitCmd()
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"--scan-home", dir, "--output", filepath.Join(dir, output), "--skip-canary", "--skip-validate", "--no-auditor"})
			if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "config output and audit log must use different paths") {
				t.Errorf("init error = %v, want a config/audit path conflict", err)
			}
			for _, name := range []string{output, initAuditLogFile} {
				if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("stat %s after refusing the conflicting path = %v, want file absent", name, err)
				}
			}
		})
	}
}

func TestWriteConfigRejectsAuditFileAlias(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	applyInitAuditLog(cfg)
	dir := t.TempDir()
	auditPath := filepath.Join(dir, initAuditLogFile)
	configPath := filepath.Join(dir, "pipelock.yaml")
	const original = "{}\n"
	if err := os.WriteFile(auditPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(auditPath, configPath); err != nil {
		t.Fatal(err)
	}
	if err := writeConfig(cfg, configPath, config.ModeBalanced); err == nil || !strings.Contains(err.Error(), "config output and audit log must use different paths") {
		t.Errorf("writeConfig error = %v, want a config/audit path conflict", err)
	}
	data, err := os.ReadFile(filepath.Clean(auditPath))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != original {
		t.Fatal("audit log contents changed")
	}
}

func TestInitCmdRerunWithAuditFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "pipelock.yaml")
	for _, flags := range [][]string{nil, {"--force"}} {
		cmd := InitCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append([]string{"--scan-home", dir, "--output", configPath, "--skip-canary", "--skip-validate", "--no-auditor"}, flags...))
		if err := cmd.Execute(); err != nil {
			t.Fatalf("init %v with audit log: %v", flags, err)
		}
	}
}
