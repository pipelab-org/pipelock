// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

// runFirstRunInit runs init against an empty scan home, never installing the
// evidence auditor.
func runFirstRunInit(t *testing.T, configPath string, extra ...string) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	cmd := InitCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs(append([]string{"--scan-home", t.TempDir(), "--output", configPath, "--no-auditor"}, extra...))
	err := cmd.Execute()
	return buf.String(), err
}

func readFirstRunFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func assertAbsent(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("%s exists (stat error %v), want it absent", path, err)
		}
	}
}

func filesUnder(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestInitDefaultNextStepsAndCoverage(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	// Discovery finds a different file, so every step must name the config.
	other := filepath.Join(t.TempDir(), "other.yaml")
	if err := os.WriteFile(other, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PIPELOCK_CONFIG", other)

	out, err := runFirstRunInit(t, configPath)
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	for _, want := range []string{
		"Nothing yet.",
		"ONLY THE SITE NAME is checked",
		"received from them is NOT checked.",
		"To check it too: pipelock init --inspect-https --force --output " + initCommandQuote(configPath, runtime.GOOS) + "\n",
		"Programs you start any other way",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q\n%s", want, out)
		}
	}

	pathArg := initCommandQuote(configPath, runtime.GOOS)
	rest := out
	for _, step := range []string{
		"pipelock run --config " + pathArg,
		"pipelock exec --config " + pathArg + " -- YOUR-AGENT",
		"pipelock explain event --config " + pathArg + "\n",
	} {
		at := strings.Index(rest, step)
		if at < 0 {
			t.Fatalf("step %q is missing or out of order\n%s", step, out)
		}
		rest = rest[at+len(step):]
	}
}

func TestInitExplainStepNamesConfigWhenLookupWouldNotFindIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the discovered path is derived from HOME on Unix")
	}
	for _, tc := range []struct {
		name     string
		standard bool
		env      bool
		extra    []string
		wantFlag bool
	}{
		{name: "standard location", standard: true},
		{name: "another location", wantFlag: true},
		// The variable may not be set in the window the user opens next.
		{name: "found only through PIPELOCK_CONFIG", standard: true, env: true, wantFlag: true},
		// A dry run writes nothing, so discovery cannot find the proposed file.
		{name: "dry run", standard: true, extra: []string{"--dry-run"}, wantFlag: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CONFIG_HOME", "")
			t.Setenv("PIPELOCK_CONFIG", "")
			configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
			if tc.standard {
				configPath = filepath.Join(home, ".config", "pipelock", "pipelock.yaml")
			}
			if tc.env {
				t.Setenv("PIPELOCK_CONFIG", configPath)
			}
			out, err := runFirstRunInit(t, configPath, tc.extra...)
			if err != nil {
				t.Fatalf("init: %v\n%s", err, out)
			}
			want := "pipelock explain event\n"
			if tc.wantFlag {
				want = "pipelock explain event --config " + initCommandQuote(configPath, runtime.GOOS) + "\n"
			}
			if !strings.Contains(out, want) {
				t.Errorf("output is missing %q\n%s", want, out)
			}
		})
	}
}

func TestInitInspectHTTPSRefusesExpiredCA(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "pipelock.yaml")
	certPath, keyPath := initCAPaths(configPath)
	ca, key, _, err := certgen.GenerateCA("Old", time.Nanosecond)
	if err != nil {
		t.Fatal(err)
	}
	if err := certgen.SaveCA(certPath, keyPath, ca, key); err != nil {
		t.Fatal(err)
	}
	if out, err := runFirstRunInit(t, configPath, "--inspect-https"); err == nil {
		t.Fatalf("reused an expired CA that pipelock exec would reject:\n%s", out)
	}
	if _, err := os.Stat(configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused setup wrote a config: %v", err)
	}
}

func TestInitCoverageUnknownWhenRetainedConfigDoesNotLoad(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(configPath, []byte("mode: [broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runFirstRunInit(t, configPath, "--skip-validate", "--skip-canary")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if !strings.Contains(out, "What is protected: unknown") || strings.Contains(out, "stopped if it contains") {
		t.Fatalf("described protection of a config that does not load:\n%s", out)
	}
}

func TestInitCoverageFollowsConfig(t *testing.T) {
	const (
		stopped    = "checked; problems are stopped"
		recorded   = "checked; most problems are recorded but not stopped"
		removed    = "checked; problems are removed"
		unchecked  = "not checked"
		addrOn     = "stopped if it contains a secret or points somewhere unsafe"
		addrOff    = "problems are recorded, but most are not stopped (enforce is off)"
		httpsName  = "ONLY THE SITE NAME is checked"
		httpsCheck = "same checks as above"
	)
	off := false
	for _, tc := range []struct {
		name                       string
		mutate                     func(*config.Config)
		address, sent, recv, https string
	}{
		{
			name:    "block",
			mutate:  func(*config.Config) {},
			address: addrOn, sent: stopped, recv: stopped, https: httpsName,
		},
		{
			name:    "enforce off",
			mutate:  func(c *config.Config) { c.Enforce = &off },
			address: addrOff, sent: recorded, recv: recorded, https: httpsName,
		},
		{
			name: "scanning disabled",
			mutate: func(c *config.Config) {
				c.RequestBodyScanning.Enabled = false
				c.ResponseScanning.Enabled = false
			},
			address: addrOn, sent: unchecked, recv: unchecked, https: httpsName,
		},
		{
			name: "warn",
			mutate: func(c *config.Config) {
				c.RequestBodyScanning.Action = config.ActionWarn
				c.ResponseScanning.Action = config.ActionWarn
			},
			address: addrOn, sent: recorded, recv: recorded, https: httpsName,
		},
		{
			name:    "strip responses",
			mutate:  func(c *config.Config) { c.ResponseScanning.Action = config.ActionStrip },
			address: addrOn, sent: stopped, recv: removed, https: httpsName,
		},
		{
			name:    "interception on",
			mutate:  func(c *config.Config) { c.TLSInterception.Enabled = true },
			address: addrOn, sent: stopped, recv: stopped, https: httpsCheck,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.Action = config.ActionBlock
			cfg.ResponseScanning.Enabled = true
			cfg.ResponseScanning.Action = config.ActionBlock
			tc.mutate(cfg)

			var buf bytes.Buffer
			printInitCoverage(&buf, &initResult{}, cfg)
			got := map[string]string{}
			for _, line := range strings.Split(buf.String(), "\n") {
				for _, label := range []string{"Web address", "Data sent", "Data received", "HTTPS sites"} {
					if value, ok := strings.CutPrefix(strings.TrimSpace(line), label); ok {
						got[label] = strings.TrimSpace(value)
					}
				}
			}
			for label, want := range map[string]string{"Web address": tc.address, "Data sent": tc.sent, "Data received": tc.recv} {
				if got[label] != want {
					t.Errorf("%s = %q, want %q", label, got[label], want)
				}
			}
			if !strings.HasPrefix(got["HTTPS sites"], tc.https) {
				t.Errorf("HTTPS sites = %q, want %q", got["HTTPS sites"], tc.https)
			}
		})
	}
}

func TestInitInspectHTTPSCreatesAndReusesCA(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "pipelock.yaml")
	certPath := filepath.Join(dir, "tls", "ca.pem")
	keyPath := filepath.Join(dir, "tls", "ca-key.pem")

	out, err := runFirstRunInit(t, configPath, "--inspect-https")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("load generated config: %v", err)
	}
	if !cfg.TLSInterception.Enabled {
		t.Error("tls_interception.enabled = false, want true")
	}
	if cfg.TLSInterception.CACertPath != certPath || cfg.TLSInterception.CAKeyPath != keyPath {
		t.Errorf("CA paths = %q, %q, want %q, %q",
			cfg.TLSInterception.CACertPath, cfg.TLSInterception.CAKeyPath, certPath, keyPath)
	}
	if _, _, err := certgen.LoadCA(certPath, keyPath); err != nil {
		t.Fatalf("load generated CA: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Errorf("CA key mode = %o, want 600", got)
		}
	}
	if !strings.Contains(out, "same checks as above") {
		t.Errorf("coverage does not report HTTPS inspection\n%s", out)
	}

	cert, key := readFirstRunFile(t, certPath), readFirstRunFile(t, keyPath)
	out, err = runFirstRunInit(t, configPath, "--inspect-https", "--force")
	if err != nil {
		t.Fatalf("rerun: %v\n%s", err, out)
	}
	if !bytes.Equal(cert, readFirstRunFile(t, certPath)) || !bytes.Equal(key, readFirstRunFile(t, keyPath)) {
		t.Error("rerun replaced a CA that clients may already trust")
	}
}

func TestInitInspectHTTPSUnusableCA(t *testing.T) {
	// A real pair to take halves from, and a second to build a mismatch.
	newPair := func(t *testing.T) (cert, key []byte) {
		t.Helper()
		dir := t.TempDir()
		certPath, keyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
		if err := ensureInitCA(certPath, keyPath); err != nil {
			t.Fatal(err)
		}
		return readFirstRunFile(t, certPath), readFirstRunFile(t, keyPath)
	}
	cert, key := newPair(t)
	_, otherKey := newPair(t)
	garbage := []byte("not a certificate")

	for _, tc := range []struct {
		name      string
		cert, key []byte // nil means the file is absent
	}{
		{name: "cert only", cert: cert},
		{name: "key only", key: key},
		{name: "garbage pair", cert: garbage, key: garbage},
		{name: "mismatched pair", cert: cert, key: otherKey},
	} {
		for _, existing := range []bool{false, true} {
			name := tc.name
			if existing {
				name += " with --force over a config"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				configPath := filepath.Join(dir, "pipelock.yaml")
				certPath := filepath.Join(dir, "tls", "ca.pem")
				keyPath := filepath.Join(dir, "tls", "ca-key.pem")
				if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
					t.Fatal(err)
				}
				leftovers := map[string][]byte{certPath: tc.cert, keyPath: tc.key}
				for path, data := range leftovers {
					if data != nil {
						if err := os.WriteFile(path, data, 0o600); err != nil {
							t.Fatal(err)
						}
					}
				}
				previous := []byte("mode: balanced\n")
				extra := []string{"--inspect-https"}
				if existing {
					if err := os.WriteFile(configPath, previous, 0o600); err != nil {
						t.Fatal(err)
					}
					extra = append(extra, "--force")
				}

				out, err := runFirstRunInit(t, configPath, extra...)
				if err == nil || !strings.Contains(err.Error(), "existing certificate authority") {
					t.Fatalf("error = %v, want the unusable CA to be refused\n%s", err, out)
				}
				if existing {
					if !bytes.Equal(previous, readFirstRunFile(t, configPath)) {
						t.Error("existing config changed despite the error")
					}
				} else {
					assertAbsent(t, configPath)
				}
				for path, data := range leftovers {
					if data == nil {
						assertAbsent(t, path)
					} else if !bytes.Equal(data, readFirstRunFile(t, path)) {
						t.Errorf("%s was overwritten", path)
					}
				}
			})
		}
	}
}

func TestInitInspectHTTPSRefusesRetainedConfig(t *testing.T) {
	for _, extra := range [][]string{
		{"--inspect-https"},
		{"--inspect-https", "--json"},
		{"--inspect-https", "--skip-validate", "--skip-canary"},
	} {
		t.Run(strings.Join(extra, " "), func(t *testing.T) {
			dir := t.TempDir()
			configPath := filepath.Join(dir, "pipelock.yaml")
			previous := []byte("mode: balanced\n# keep me\n")
			if err := os.WriteFile(configPath, previous, 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := runFirstRunInit(t, configPath, extra...)
			if err == nil || !strings.Contains(err.Error(), "--force") {
				t.Fatalf("error = %v, want a refusal naming --force\n%s", err, out)
			}
			if !bytes.Equal(previous, readFirstRunFile(t, configPath)) {
				t.Error("existing config changed")
			}
			if got := filesUnder(t, dir); !slices.Equal(got, []string{"pipelock.yaml"}) {
				t.Errorf("files = %q, want only the existing config", got)
			}
		})
	}
}

func TestInitInspectHTTPSDryRunWritesNothing(t *testing.T) {
	dir := t.TempDir()
	out, err := runFirstRunInit(t, filepath.Join(dir, "cfg", "pipelock.yaml"), "--inspect-https", "--dry-run")
	assertAbsent(t, filepath.Join(dir, "cfg"))
	// The proposed config names a CA that a dry run deliberately does not
	// create, so validation must not fail for that reason.
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
}

func TestInitWithoutInspectHTTPSCreatesNoCA(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra []string
	}{
		{name: "flag absent"},
		{name: "explicit false", extra: []string{"--inspect-https=false"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			configPath := filepath.Join(dir, "pipelock.yaml")
			out, err := runFirstRunInit(t, configPath, tc.extra...)
			if err != nil {
				t.Fatalf("init: %v\n%s", err, out)
			}
			cfg, err := config.Load(configPath)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.TLSInterception.Enabled {
				t.Error("tls_interception.enabled = true without --inspect-https")
			}
			assertAbsent(t, filepath.Join(dir, "tls"))
		})
	}
}

// The CA is offered to programs through pipelock exec only. Init must not place
// anything in per-user locations or tell the operator to change system trust.
func TestInitInspectHTTPSStaysInTheOutputDirectory(t *testing.T) {
	home, outDir := t.TempDir(), t.TempDir()
	for _, name := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(name, home)
	}
	for _, name := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "AppData", "LocalAppData"} {
		t.Setenv(name, filepath.Join(home, name))
	}
	configPath := filepath.Join(outDir, "pipelock.yaml")
	out, err := runFirstRunInit(t, configPath, "--inspect-https")
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	if got := filesUnder(t, home); len(got) != 0 {
		t.Errorf("init wrote outside the output directory: %q", got)
	}
	got := filesUnder(t, outDir)
	for _, want := range []string{"pipelock.yaml", "tls/ca.pem", "tls/ca-key.pem"} {
		if !slices.Contains(got, want) {
			t.Errorf("files = %q, want %q", got, want)
		}
	}
	// certgen.InstallCA works by printing these trust-store commands.
	for _, unwanted := range []string{"update-ca-", "add-trusted-cert", "certutil"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("output tells the operator to change system trust (%q)\n%s", unwanted, out)
		}
	}
}

// A rerun keeps the existing config, so the summary must describe that file and
// not the preset init would have written, whichever checks are skipped.
func TestInitCoverageDescribesRetainedConfig(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra []string
	}{
		{name: "validated"},
		{name: "checks skipped", extra: []string{"--skip-validate", "--skip-canary"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
			weak := []byte("mode: balanced\nenforce: false\nresponse_scanning:\n  enabled: false\n")
			if err := os.WriteFile(configPath, weak, 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := runFirstRunInit(t, configPath, tc.extra...)
			if err != nil {
				t.Fatalf("init: %v\n%s", err, out)
			}
			for _, want := range []string{"(enforce is off)", "Data received  not checked"} {
				if !strings.Contains(out, want) {
					t.Errorf("summary does not describe the retained config: missing %q\n%s", want, out)
				}
			}
		})
	}
}
