// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/serviceenv"
)

func TestInstallPreviewIncomingFiles(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
	}{
		{"home relative", "selected.txt", "will be copied from the operator's home"},
		{"home absolute", "absolute", "will be copied from the operator's home"},
		{"home shorthand", "~/selected.txt", "will be copied from the operator's home"},
		{"empty", "empty.txt", "points to an empty file"},
		{"missing", "missing.txt", "is missing from the operator's home"},
		{"directory", "config", "does not point to a regular file"},
		{"linked source", "link.txt", "symbolic link"},
		{"linked parent", "link-dir/selected.txt", "symbolic link"},
		{"outside", "outside", "keeps its configured path"},
		{"relative outside", "relative-outside", "keeps its configured path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, out := newPreflightInstallEnv(t)
			writePreflightToolsList(t, env)
			home := filepath.Dir(preflightManifestSource(t, env))
			other := t.TempDir()
			private := filepath.Join(home, "selected.txt")
			mustWriteFile(t, private, "incoming example")
			mustWriteFile(t, filepath.Join(home, "empty.txt"), "")
			if err := os.Mkdir(filepath.Join(home, "config"), 0o750); err != nil {
				t.Fatal(err)
			}
			setting, dir := tc.input, home
			switch tc.input {
			case "link.txt":
				if err := os.Symlink(private, filepath.Join(home, setting)); err != nil {
					t.Fatal(err)
				}
			case "link-dir/selected.txt":
				if err := os.Symlink(home, filepath.Join(home, "link-dir")); err != nil {
					t.Fatal(err)
				}
			case "absolute":
				setting, dir = private, other
			case "outside":
				setting = filepath.Join(other, "other.txt")
			case "relative-outside":
				setting, dir = "selected.txt", other
			}
			src := filepath.Join(dir, "candidate.yaml")
			mustWriteFile(t, src, "forward_proxy:\n  enabled: true\nlicense_file: "+setting+"\n")
			installed := filepath.Join(env.configDir, "license.token")
			mustWriteFile(t, installed, "prior example")
			called := 0
			env.checkServiceConfig = func(_ context.Context, c serviceenv.CheckOptions) error {
				if c.ConfigFile != src || c.PlannedConfigDir != env.configDir {
					t.Fatal("preview validated in the wrong directory")
				}
				called++
				return nil
			}
			if err := runInstall(t.Context(), env, installOpts{dryRun: true, configSource: src}); err != nil {
				t.Fatal(err)
			}
			got := out.String()
			if called != 1 || strings.Count(got, "license_file ") != 1 || !strings.Contains(got, tc.want) {
				t.Fatalf("checks=%d, want %q in plan: %s", called, tc.want, got)
			}
			for _, v := range []string{"incoming example", "prior example", "selected.txt", "link.txt"} {
				if strings.Contains(got, v) {
					t.Fatalf("plan printed a source value %q", v)
				}
			}
			assertFileContents(t, installed, []byte("prior example"))
			assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
		})
	}
}

func TestInstallPreviewIncomingFilesBeforeValidation(t *testing.T) {
	refusal := errors.New("invalid service configuration")
	for _, tc := range []struct {
		name              string
		checkErr, wantErr error
	}{
		{"refused", refusal, refusal},
		{"deferred", serviceenv.ErrUnavailable, nil},
		{"stale", serviceenv.ErrStaleDefinitions, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, out := newPreflightInstallEnv(t)
			writePreflightToolsList(t, env)
			src := preflightManifestSource(t, env)
			mustWriteFile(t, src, "forward_proxy: {enabled: true}\n"+
				"license_file: input.txt\n"+
				"mediation_envelope: {signing_key_path: envelope.txt}\n"+
				"mcp_binary_integrity: {manifest_path: manifest.json}\n"+
				"learn_lock: {roster_path: list.json}\n"+
				"learn: {privacy: {salt_source: 'file:"+filepath.Join(filepath.Dir(src), "private.txt")+"'}}\n"+
				"flight_recorder: {signing_key_path: recovery.txt, witness_key_path: witness.key}\n")
			want := []string{"license_file", "mediation_envelope.signing_key_path", "flight_recorder.witness_key_path", "mcp_binary_integrity.manifest_path", "learn_lock.roster_path", "learn.privacy.salt_source"}
			calls := 0
			env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error {
				calls++
				for _, field := range want {
					if !strings.Contains(out.String(), field) {
						t.Fatalf("%s not explained before validation", field)
					}
				}
				return tc.checkErr
			}
			err := runInstall(t.Context(), env, installOpts{dryRun: true, configSource: src})
			if calls != 1 || !errors.Is(err, tc.wantErr) {
				t.Fatalf("unexpected validation outcome: %d checks, %v", calls, err)
			}
			got := out.String()
			for _, field := range want {
				if strings.Count(got, field+" ") != 1 {
					t.Fatalf("want one notice for %s: %s", field, got)
				}
			}
			if strings.Contains(got, "flight_recorder.signing_key_path") || strings.Contains(got, "recovery.txt") {
				t.Fatal("recorder recovery is not a simple file copy")
			}
			for _, name := range []string{"keys", "license.token", "integrity/manifest.json", "roster.json", "learn-privacy-salt"} {
				if _, err := os.Lstat(filepath.Join(env.configDir, name)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("preview staged %s (%v)", name, err)
				}
			}
			assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
		})
	}
}

func TestInstallPreviewIncomingFilesSaltSource(t *testing.T) {
	for _, tc := range []struct {
		name, value, want string
	}{
		{"existing", "file:local", "will be copied from the operator's home"},
		{"missing", "file:missing", "is missing from the operator's home"},
		{"outside", "file:outside", "keeps its configured path"},
		{"literal", "example-value", ""},
		{"variable", "${EXAMPLE_VAR}", ""},
		{"blank", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, out := newPreflightInstallEnv(t)
			src := preflightManifestSource(t, env)
			dir := filepath.Dir(src)
			if tc.name == "outside" {
				dir = t.TempDir()
			}
			value := tc.value
			if strings.HasPrefix(value, "file:") {
				path := filepath.Join(dir, "private.txt")
				value = "file:" + path
				if tc.name != "missing" {
					mustWriteFile(t, path, "inert fixture")
				}
			}
			data := []byte("learn:\n  privacy:\n    salt_source: '" + value + "'\n")
			if _, err := previewContainWritablePaths(env, src, data, true); err != nil {
				t.Fatal(err)
			}
			msg := out.String()
			if tc.want == "" && msg != "" || tc.want != "" && !strings.Contains(msg, "learn.privacy.salt_source "+tc.want) {
				t.Fatalf("unexpected copy notice %q", msg)
			}
			for _, private := range []string{"private.txt", "inert fixture", "example-value", "EXAMPLE_VAR"} {
				if strings.Contains(msg, private) {
					t.Fatal("preview disclosed a private setting")
				}
			}
			if _, err := os.Lstat(filepath.Join(env.configDir, "learn-privacy-salt")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("preview staged the file")
			}
		})
	}
}

func TestPreviewUnavailableCopySource(t *testing.T) {
	home := t.TempDir()
	for _, file := range []struct{ base, src string }{
		{home, filepath.Join(t.TempDir(), "file.txt")},
		{filepath.Join(home, "unavailable"), filepath.Join(home, "unavailable", "file.txt")},
		{".", "file.txt"},
	} {
		if status, detail := describeCopySource(file.base, file.src); status != "DEFERRED" || !strings.Contains(detail, "could not be checked") {
			t.Errorf("expected uncertain metadata, got %s %q", status, detail)
		}
	}
}
