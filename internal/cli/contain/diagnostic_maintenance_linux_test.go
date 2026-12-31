// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

// Both the namespace health request and the runtime mount assertion use
// the socket-activated doorway. Count calls, even when the check later fails.
func TestStandaloneDiagnosticsRespectMaintenance(t *testing.T) {
	withFilesystemCanaryRoot(t, t.TempDir())
	for _, tc := range []struct {
		name, state string
		code        int
		err         error
		live        bool
	}{
		{name: "stopped", state: "ActiveState=inactive\nSubState=dead\n"},
		{name: "failed", state: "ActiveState=failed\nSubState=failed\n"},
		{name: "stopping", state: "ActiveState=deactivating\nSubState=stop-sigterm\n"},
		{name: "exited", state: "ActiveState=active\nSubState=exited\n"},
		{name: "incomplete", state: "ActiveState=active\n"},
		{name: "nonzero", state: "ActiveState=active\nSubState=running\n", code: 1},
		{name: "unavailable", err: errors.New("unavailable")},
		{name: "running", state: "ActiveState=active\nSubState=running\n", live: true},
	} {
		for _, mode := range []string{"verify", "enforcement-only", "doctor"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				var calls int
				wrap := func(next runCommand) runCommand {
					return func(ctx context.Context, name string, args ...string) (string, int, error) {
						if name == testSystemctl && containsArg(args, defaultServiceName) && containsArg(args, "--property=ActiveState,SubState") {
							return tc.state, tc.code, tc.err
						}
						if name == systemdRunPath && (containsArg(args, "assert-agent-netns") || strings.HasSuffix(args[len(args)-1], "/health")) {
							calls++
							return "", 0, nil
						}
						return next(ctx, name, args...)
					}
				}
				var buf bytes.Buffer
				cmd := newVerifyCmd(t)
				cmd.SetOut(&buf)
				mounts := func(ctx context.Context, e *probeEnv) (string, string) {
					return probeManagedRuntimeMounts(ctx, e, filesystemProfile{})
				}
				var err error
				want := 2
				if mode == "doctor" {
					want = 1
					env := allPassDoctorEnv(t)
					env.filesystemProbe = mounts
					env.runCmd = wrap(env.runCmd)
					err = runDoctor(cmd, env, doctorOpts{jsonOutput: true})
				} else {
					env := allPassEnv(t)
					env.networkNamespaceProbe = probeContainedProxyReachability
					env.filesystemProbe = mounts
					env.runCmd = wrap(env.runCmd)
					err = runVerify(cmd, env, verifyOpts{jsonOutput: true, enforcementOnly: mode == "enforcement-only"})
				}
				if tc.live {
					if err != nil || calls != want {
						t.Fatalf("running: err=%v, calls=%d, want %d\n%s", err, calls, want, buf.String())
					}
					return
				}
				if err == nil || calls != 0 || strings.Count(buf.String(), `"status":"unknown"`) != want || strings.Count(buf.String(), "not measured") != want {
					t.Fatalf("expected %d incomplete measurements and no activation, err=%v calls=%d\n%s", want, err, calls, buf.String())
				}
				if strings.Contains(buf.String(), "repair containment.filesystem.mode") {
					t.Fatal("a maintenance stop is not a filesystem configuration error")
				}
			})
		}
	}
}

func TestMaintenanceStillChecksFilesystem(t *testing.T) {
	withFilesystemCanaryRoot(t, t.TempDir())
	for _, tc := range []struct {
		name, state, want, detail string
		code                      int
	}{
		{name: "healthy", state: "ActiveState=inactive\nSubState=dead\n", want: statusUnknown, detail: "cannot read the operator home"},
		{name: "failure", state: "ActiveState=inactive\nSubState=dead\n", code: 11, want: statusFail, detail: "operator home canary was visible"},
		{name: "state unavailable", code: 11, want: statusFail, detail: "operator home canary was visible"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			env := filesystemCanaryEnv(func(_ context.Context, name string, args ...string) (string, int, error) {
				if name == testSystemctl && containsArg(args, "--property=ActiveState,SubState") {
					return tc.state, 0, nil
				}
				if name != systemdRunPath || containsArg(args, "assert-agent-netns") {
					t.Fatalf("unexpected command: %s %v", name, args)
				}
				calls++
				if containsArg(args, "--property=ProtectSystem=strict") {
					return "", tc.code, nil
				}
				return "", 0, nil
			})
			env.standaloneDiagnostic = true
			env.serviceName = defaultServiceName
			env.runtimeMountProbe = nil
			status, detail := probeFilesystemConfinement(t.Context(), env)
			if calls != 2 || status != tc.want || !strings.Contains(detail, tc.detail) || !strings.Contains(detail, "runtime mount check not measured") {
				t.Fatalf("baseline and canary calls=%d, result=(%s, %q)", calls, status, detail)
			}
		})
	}
}

func TestMaintenanceStillChecksNamespacesAndPublishedServices(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		outside, drift, expired bool
	}{
		{name: "healthy"},
		{name: "process", outside: true},
		{name: "published service", drift: true},
		{name: "both", outside: true, drift: true},
		{name: "expired loopback service", expired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := allPassEnv(t)
			env.networkNamespaceProbe = probeContainedProxyReachability
			env.agentProcessNetnsProbe = nil
			env.procRoot = t.TempDir()
			env.readDir = os.ReadDir
			pid := filepath.Join(env.procRoot, "102")
			if err := os.Mkdir(pid, 0o750); err != nil {
				t.Fatal(err)
			}
			link := env.readLink
			env.readLink = func(path string) (string, error) {
				if path == filepath.Join(pid, "ns", "net") {
					if tc.outside {
						return "net:[100]", nil
					}
					return "net:[200]", nil
				}
				return link(path)
			}
			read := env.readFile
			env.readFile = func(path string) ([]byte, error) {
				switch {
				case path == filepath.Join(pid, "status"):
					return []byte("Uid:\t987\t987\t987\t987\n"), nil
				case path == filepath.Join(pid, "stat"):
					return procStatFixture("102", "12345"), nil
				case tc.drift && path == publishedServiceRecordPath(env.loopbackForwarderInvPath):
					return []byte("stale"), nil
				case tc.expired && path == env.configPath:
					return []byte(loopbackConfigYAML(loopbackEntryYAML("127.0.0.1", 9201, expiredLoopbackTestStamp))), nil
				default:
					return read(path)
				}
			}
			run := env.runCmd
			env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
				if name == testSystemctl && containsArg(args, "--property=ActiveState,SubState") {
					return "ActiveState=inactive\nSubState=dead\n", 0, nil
				}
				if name == systemdRunPath && strings.HasSuffix(args[len(args)-1], "/health") {
					t.Fatal("proxy probe could activate stopped service")
				}
				return run(ctx, name, args...)
			}
			var out bytes.Buffer
			cmd := newVerifyCmd(t)
			cmd.SetOut(&out)
			err := runVerify(cmd, env, verifyOpts{enforcementOnly: true, jsonOutput: true})
			want, wantStatus := cliutil.ExitConfig, statusUnknown
			if tc.outside || tc.drift || tc.expired {
				want, wantStatus = cliutil.ExitGeneral, statusFail
			}
			var got probeRecord
			for line := range strings.Lines(out.String()) {
				var rec probeRecord
				if err := json.Unmarshal([]byte(line), &rec); err != nil {
					t.Fatal(err)
				}
				if rec.Name == "agent_network_namespace" {
					got = rec
				}
			}
			if cliutil.ExitCodeOf(err) != want || got.Status != wantStatus || !strings.Contains(got.Detail, "contained proxy reachability not measured") ||
				strings.Contains(got.Detail, "outside the managed network namespace") != tc.outside ||
				strings.Contains(got.Detail, "published service records do not match") != tc.drift ||
				strings.Contains(got.Detail, "owner-9201") != tc.expired {
				t.Fatalf("exit=%d, want %d; probe=%+v", cliutil.ExitCodeOf(err), want, got)
			}
		})
	}
}

// Maintenance may start after the first measurement. A later probe must
// check again, and running a diagnostic must not change a launcher's policy.
func TestDiagnosticRechecksServiceWithoutChangingLaunch(t *testing.T) {
	withFilesystemCanaryRoot(t, t.TempDir())
	env := allPassEnv(t)
	env.networkNamespaceProbe = probeContainedProxyReachability
	env.filesystemProbe = func(ctx context.Context, e *probeEnv) (string, string) {
		return probeManagedRuntimeMounts(ctx, e, filesystemProfile{})
	}
	queries, requests := 0, 0
	next := env.runCmd
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == testSystemctl && containsArg(args, defaultServiceName) && containsArg(args, "--property=ActiveState,SubState") {
			queries++
			if requests == 0 {
				return "ActiveState=active\nSubState=running\n", 0, nil
			}
			return "ActiveState=inactive\nSubState=dead\n", 0, nil
		}
		if name == systemdRunPath && (containsArg(args, "assert-agent-netns") || strings.HasSuffix(args[len(args)-1], "/health")) {
			requests++
			return "", 0, nil
		}
		return next(ctx, name, args...)
	}
	cmd := newVerifyCmd(t)
	var output bytes.Buffer
	cmd.SetOut(&output)
	err := runVerify(cmd, env, verifyOpts{jsonOutput: true, enforcementOnly: true})
	if err == nil || queries != 2 || requests != 1 || !strings.Contains(output.String(), `"exit_code":2`) || strings.Count(output.String(), `"status":"unknown"`) != 1 {
		t.Fatalf("err=%v, service queries=%d, socket requests=%d\n%s", err, queries, requests, output.String())
	}
	if status, detail := probeContainedProxyReachability(t.Context(), env); status != statusPass || requests != 2 || queries != 2 {
		t.Fatalf("subsequent launch was affected, status=%s detail=%s requests=%d queries=%d", status, detail, requests, queries)
	}
}
