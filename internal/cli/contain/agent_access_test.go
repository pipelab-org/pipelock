// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Exercise the actual conditionals as the current user. Only the identity
// switch is simulated. In particular, never run the executable under test.
func TestAgentPathAccess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux containment")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "order [1] $draft 'report'")
	mustWriteFile(t, file, "input\n")
	tool := filepath.Join(dir, "order-report")
	mustWriteFile(t, tool, "#!/bin/sh\necho executed\nexit 99\n")
	if err := os.Chmod(tool, 0o700); err != nil { //nolint:gosec // the fixture is executable only by its owner
		t.Fatal(err)
	}
	// Bash expands $vars in BASH_ENV before opening it, so use a plain filename
	// that would actually run and mask denials if env -i were dropped.
	startup := filepath.Join(dir, "startup.sh")
	mustWriteFile(t, startup, "exit 0\n")
	t.Setenv("BASH_ENV", startup)
	run := func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name != "sudo" || len(args) < 7 || !slices.Equal(args[:4], []string{"-n", "-u", testAgentUser, "--"}) {
			t.Fatalf("unexpected identity switch: %s %q", name, args)
		}
		return realRunCommand(ctx, args[4], args[5:]...)
	}
	for _, tc := range []struct {
		name, mode, path string
		code             int
	}{
		{"exists", "-e", "/", 0},
		{"read", "-r", file, 0},
		{"read directory", "-rx", dir, 0},
		{"traverse", "-x", dir, 0},
		{"executable", "-x", tool, 0},
		{"regular tool", "-fx", tool, 0},
		{"directory is not a tool", "-fx", dir, agentPathDenied},
		{"not executable", "-x", file, agentPathDenied},
		{"missing", "-r", filepath.Join(dir, "absent"), agentPathDenied},
		{"invalid condition", "other", tool, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, code, err := runAgentPathTest(t.Context(), run, testAgentUser, tc.mode, tc.path)
			if err != nil || code != tc.code || output != "" {
				t.Fatalf("result = (%q, %d, %v), want silent exit %d", output, code, err, tc.code)
			}
		})
	}
}

func TestAgentPathCheckUnavailable(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "order-report")
	writeFakeWrapper(t, target, 0o755)
	env := makeProbeEnv(t)
	env.workspacePaths = []string{dir}
	env.readFile = func(path string) ([]byte, error) {
		if path == env.toolsListPath {
			return []byte("report\t" + target + "\n"), nil
		}
		return nil, os.ErrNotExist
	}
	env.runCmd = func(_ context.Context, name string, _ ...string) (string, int, error) {
		if name != "sudo" {
			t.Fatalf("unexpected command after helper failure: %s", name)
		}
		return "unable to start checker", 127, nil
	}
	for _, check := range []func(context.Context, *probeEnv) (string, string){probeWorkspaceAccess, probeListedToolTargets} {
		status, detail := check(t.Context(), env)
		if status != statusFail || !strings.Contains(detail, "exit 127") || strings.Contains(detail, "grant-workspace") {
			t.Errorf("unexpected result for unavailable checker: %s %q", status, detail)
		}
	}
}

func TestAgentPathFileDenial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "order.txt")
	mustWriteFile(t, path, "input")
	env := makeProbeEnv(t)
	env.workspacePaths = []string{path}
	env.runCmd = func(_ context.Context, name string, args ...string) (string, int, error) {
		if name != testSudoCmd || !containsArg(args, "-r") || args[len(args)-1] != path {
			t.Fatalf("unexpected file check %s %v", name, args)
		}
		return "", agentPathDenied, nil
	}
	status, detail := probeWorkspaceAccess(t.Context(), env)
	if status != statusFail || !strings.Contains(detail, "file permissions") || strings.Contains(detail, "grant-workspace") {
		t.Fatalf("a file cannot be passed to grant-workspace: %s %q", status, detail)
	}
}

func TestAgentPathRegistrationCheckFailed(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	target := filepath.Join(t.TempDir(), "order-report")
	writeFakeWrapper(t, target, 0o755)
	env.runCmd = func(context.Context, string, ...string) (string, int, error) {
		return "", 1, nil
	}
	err := runAddTool(t.Context(), env, "report", addToolOpts{target: target})
	if err == nil || !strings.HasSuffix(err.Error(), "access check failed (exit 1)") {
		t.Fatalf("silent checker failure: %v", err)
	}
	for _, p := range []string{env.wrapperInvPath, env.toolsListPath, filepath.Join(env.wrapperDir, "plk-report")} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("registration changed %s: %v", p, err)
		}
	}
}

func TestAgentPathInstalledTool(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    os.FileMode
		code    int
		output  string
		runErr  error
		wantErr string
	}{
		{"granted despite private parent", 0o700, 0, "", nil, ""},
		{"denied despite executable bits", 0o755, agentPathDenied, "", nil, "no agent tools found"},
		{"silent checker failure", 0o755, 1, "", nil, "access check failed (exit 1)"},
		{"checker missing", 0o755, 127, "cannot start checker", nil, "cannot start checker"},
		{"could not run", 0o755, -1, "", errors.New("runner unavailable"), "runner unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, target := installedToolFixture(t, tc.mode)
			checks := 0
			env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
				if name != testSudoCmd || !containsArg(args, env.agentUserName) || !containsArg(args, "-fx") || args[len(args)-1] != target {
					t.Fatalf("unexpected check %s %v", name, args)
				}
				checks++
				return tc.output, tc.code, tc.runErr
			}
			for _, step := range []step{stepPreflight(installOpts{}), stepWriteToolsList()} {
				_, err := step.apply(t.Context(), env)
				if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
					t.Fatalf("%s error = %v, want %q", step.name, err, tc.wantErr)
				}
			}
			if checks != 2 {
				t.Fatalf("checked %d times, want preflight and write", checks)
			}
		})
	}
}

func TestAgentPathToolPreview(t *testing.T) {
	t.Run("unprivileged preview defers without trying sudo", func(t *testing.T) {
		env, _ := installedToolFixture(t, 0o700)
		env.euid = func() int { return 1000 }
		env.runCmd = rejectAllRun
		if err := dryRunHostPreflight(t.Context(), env, installOpts{dryRun: true}); err != nil {
			t.Fatal(err)
		}
		if out := envOutput(env); !strings.Contains(out, "[DEFERRED]") || !strings.Contains(out, "checking execution as "+env.agentUserName) {
			t.Fatalf("expected an explicit deferral, got %q", out)
		}
	})
	t.Run("unknown identity is not a fresh install", func(t *testing.T) {
		env, _ := installedToolFixture(t, 0o755)
		errLookup := errors.New("user lookup unavailable")
		env.lookupUser = func(string) (*user.User, error) { return nil, errLookup }
		env.runCmd = rejectAllRun
		if err := agentToolsPrereq(t.Context(), env); !errors.Is(err, errLookup) {
			t.Fatalf("lookup failure: %v", err)
		}
	})
	t.Run("new account is checked again after creation", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("Linux containment")
		}
		env, _ := installedToolFixture(t, 0o755)
		mustWriteFile(t, env.toolsListPath, "tool\t/bin/sh\n")
		env.lookupUser = func(name string) (*user.User, error) { return nil, user.UnknownUserError(name) }
		env.runCmd = rejectAllRun
		if err := agentToolsPrereq(t.Context(), env); err != nil {
			t.Fatalf("fresh install: %v", err)
		}
		// The write requires an actual account even if the estimate passed.
		env.runCmd = func(context.Context, string, ...string) (string, int, error) {
			return "sudo: unknown user", 1, nil
		}
		if _, err := stepWriteToolsList().apply(t.Context(), env); err == nil || !strings.Contains(err.Error(), "unknown user") {
			t.Fatalf("write skipped the identity check: %v", err)
		}
		env.runCmd = func(context.Context, string, ...string) (string, int, error) { return "", agentPathDenied, nil }
		if _, err := stepWriteToolsList().apply(t.Context(), env); err == nil || !strings.Contains(err.Error(), "no agent tools found") {
			t.Fatalf("fresh estimate improperly reused after account creation: %v", err)
		}
	})
	t.Run("one working target suffices", func(t *testing.T) {
		env, target := installedToolFixture(t, 0o755)
		mustWriteFile(t, env.toolsListPath, "first\t/other/tool\nsecond\t"+target+"\n")
		env.runCmd = func(_ context.Context, _ string, args ...string) (string, int, error) {
			if args[len(args)-1] == target {
				return "", 0, nil
			}
			return "", agentPathDenied, nil
		}
		if err := agentToolsPrereq(t.Context(), env); err != nil {
			t.Fatal(err)
		}
	})
}

func installedToolFixture(t *testing.T, mode os.FileMode) (*installEnv, string) {
	t.Helper()
	env := preflightReadyEnv(t)
	env.toolCanExecute = nil // Exercise the actual installer check under the simulated identity.
	env.euid = func() int { return 0 }
	env.lookupUser = func(name string) (*user.User, error) {
		return &user.User{Uid: "4000000001", Gid: "4000000001", Username: name}, nil
	}
	target := filepath.Join(t.TempDir(), "report")
	writeFakeWrapper(t, target, mode)
	mustWriteFile(t, env.toolsListPath, fmt.Sprintf("report\t%s\n", target))
	return env, target
}
