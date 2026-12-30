// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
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
