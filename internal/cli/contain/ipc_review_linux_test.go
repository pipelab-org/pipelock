// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestLifecycleRuntimeMountsInEveryFilesystemMode(t *testing.T) {
	var mounts []string
	for _, property := range runtimeSocketMountProperties() {
		mounts = append(mounts, strings.TrimPrefix(property, "TemporaryFileSystem="))
	}
	for _, mode := range []string{config.ContainmentFilesystemModeOff, config.ContainmentFilesystemModeEnforce} {
		t.Run(mode, func(t *testing.T) {
			_, fields := lifecycleFixture()
			record := enforceLifecycleRecord(fields)
			record.FilesystemMode = mode
			record.FilesystemTemporaryFileSystem = strings.Join(mounts, " ")
			fields["TemporaryFileSystem"] = record.FilesystemTemporaryFileSystem
			l, _ := lifecycleFixture()
			l.record = record
			bindLifecycleFixture(l, fields)
			backend := lifecycleTestBackend(fields)
			backend.binds = func(context.Context, string) ([]systemdBindEntry, []systemdBindEntry, error) { return nil, nil, nil }
			if err := lifecycleFilesystemOwned(fields, record, nil); err != nil {
				t.Fatalf("emitted mounts rejected: %v", err)
			}
			if err := lifecycleFilesystemAdmission(t.Context(), backend, l, 966); err != nil {
				t.Fatalf("emitted mounts failed admission: %v", err)
			}
			for _, changed := range []string{"", "/dev/shm", "/run:rw /dev/shm:rw,nosuid,nodev,noexec", "/run:ro /dev/shm:rw"} {
				fields["TemporaryFileSystem"] = changed
				if err := lifecycleFilesystemOwned(fields, record, nil); err == nil {
					t.Errorf("accepted missing/changed runtime mount %q", changed)
				}
				if err := lifecycleFilesystemAdmission(t.Context(), backend, l, 966); err == nil {
					t.Errorf("consumer admitted missing/changed runtime mount %q", changed)
				}
			}
		})
	}
}

func TestLaunchRecordsRuntimeMountsWithFilesystemOff(t *testing.T) {
	l, fields := lifecycleFixture()
	fields["LoadState"] = "not-found"
	opts := containedAgentCommandOptions{ctx: t.Context(), args: []string{"tool"}, uid: 966, filesystem: filesystemProfile{Mode: config.ContainmentFilesystemModeOff}}
	err := launchContainedAgentLifecycleWithBackend(opts, l, lifecycleTestBackend(fields), func(containedAgentCommandOptions) (*exec.Cmd, string) {
		if l.record.FilesystemTemporaryFileSystem != strings.Join(runtimeSocketTemporaryFileSystems(), " ") {
			t.Fatalf("runtime mounts were not recorded before starting client: %+v", l.record)
		}
		return exec.CommandContext(t.Context(), "/no/such/pipelock-launch-helper"), ""
	})
	if err == nil {
		t.Fatal("missing helper started")
	}
}

func TestDoctorRuntimeSocketUnits(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "pipelock.yaml")
	data := []byte("containment:\n  loopback_services:\n    - host: 127.0.0.1\n      port: 3000\n      owner: operator\n      reason: synthetic service test\n      expires_at: \"" + farFutureExpiry() + "\"\n  display:\n    enabled: true\n    backend: xvnc\n")
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	units := []string{containedNamespaceForwarderUnit, loopbackForwarderUnitBase("127.0.0.1", 3000) + "-netns.service", filepath.Base(defaultDisplayUnitPath)}
	binds := map[string]string{
		units[0]: filepath.Dir(containedDoorwaySocketPath),
		units[1]: filepath.Dir(declaredLoopbackDoorwayPath("127.0.0.1", 3000)),
	}
	for _, stale := range append([]string{""}, units...) {
		t.Run(stale, func(t *testing.T) {
			seen := make(map[string]bool)
			env := &doctorEnv{wrapperDir: root, configPath: configPath, port: defaultProxyPort}
			env.readFile = func(path string) ([]byte, error) {
				if path == filepath.Join(root, "plk-contained-launch") {
					return []byte(renderContainedLaunchWrapper(&installEnv{wrapperDir: root, networkNamespaceUnitPath: containedNetworkNamespaceUnit})), nil
				}
				return os.ReadFile(filepath.Clean(path))
			}
			env.runCmd = func(_ context.Context, name string, args ...string) (string, int, error) {
				if name != "systemctl" || len(args) != 4 || args[0] != "show" || args[3] != "--value" {
					t.Fatalf("unexpected unit probe: %s %v", name, args)
				}
				if args[2] == "--property=BindReadOnlyPaths" {
					parent, ok := binds[args[1]]
					if !ok {
						t.Fatalf("unexpected doorway bind probe: %v", args)
					}
					return parent + ":" + parent + ":rbind " + notifyBindShow(), 0, nil
				}
				if args[2] != "--property=TemporaryFileSystem" {
					t.Fatalf("unexpected property: %v", args)
				}
				seen[args[1]] = true
				if args[1] == stale {
					return "/dev/shm", 0, nil
				}
				return strings.Join(runtimeSocketTemporaryFileSystems(), " "), 0, nil
			}
			got := checkRuntimeSocketIsolation(t.Context(), env)
			if stale != "" {
				if got.status != statusFail || !strings.Contains(got.detail, stale) {
					t.Fatalf("stale unit result = %+v", got)
				}
				return
			}
			if got.status != statusPass {
				t.Fatalf("current units result = %+v", got)
			}
			for _, unit := range units {
				if !seen[unit] {
					t.Errorf("did not inspect managed unit %s", unit)
				}
			}
		})
	}
}

func TestDoctorRuntimeSocketIsolation(t *testing.T) {
	var check func(context.Context, *doctorEnv) doctorResult
	for _, candidate := range allDoctorChecks() {
		if candidate.name == "runtime_socket_isolation" {
			check = candidate.fn
		}
	}
	if check == nil {
		t.Fatal("doctor has no runtime socket isolation check")
	}
	wrapper := renderContainedLaunchWrapper(&installEnv{wrapperDir: "/fixture", networkNamespaceUnitPath: containedNetworkNamespaceUnit})
	var mounts []string
	for _, property := range runtimeSocketMountProperties() {
		mounts = append(mounts, strings.TrimPrefix(property, "TemporaryFileSystem="))
	}
	for _, tc := range []struct {
		name, body, mounts, want string
		readErr, showErr         error
		showCode                 int
	}{
		{name: "current", body: wrapper, mounts: strings.Join(mounts, " "), want: statusPass},
		{name: "stale wrapper", body: strings.ReplaceAll(wrapper, "  --property=TemporaryFileSystem=/run:ro", ""), mounts: strings.Join(mounts, " "), want: statusFail},
		{name: "comment only", body: "# --property=TemporaryFileSystem=/run:ro\n", mounts: strings.Join(mounts, " "), want: statusFail},
		{name: "stale unit", body: wrapper, mounts: "/dev/shm", want: statusFail},
		{name: "missing wrapper", readErr: os.ErrNotExist, want: statusFail},
		{name: "unreadable wrapper", readErr: os.ErrPermission, want: statusUnknown},
		{name: "unreadable unit", body: wrapper, showErr: errors.New("manager unavailable"), want: statusUnknown},
		{name: "denied unit without Go error", body: wrapper, mounts: "Access denied", showCode: 1, want: statusUnknown},
		{name: "failed unit with mount output", body: wrapper, mounts: strings.Join(mounts, " "), showCode: 1, want: statusUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := &doctorEnv{wrapperDir: "/fixture", readFile: func(path string) ([]byte, error) {
				if path != "/fixture/plk-contained-launch" {
					return nil, os.ErrNotExist
				}
				return []byte(tc.body), tc.readErr
			}, runCmd: func(_ context.Context, _ string, args ...string) (string, int, error) {
				if len(args) == 4 && args[2] == "--property=BindReadOnlyPaths" {
					parent := filepath.Dir(containedDoorwaySocketPath)
					return parent + ":" + parent + ":rbind " + notifyBindShow(), 0, nil
				}
				return tc.mounts, tc.showCode, tc.showErr
			}}
			got := check(t.Context(), env)
			if got.status != tc.want {
				t.Fatalf("result = %+v, want %s", got, tc.want)
			}
			if got.status == statusPass && !strings.Contains(got.detail, "configured") {
				t.Fatalf("configuration-only probe claims applied isolation: %+v", got)
			}
			if (got.status == statusFail || tc.readErr != nil) && !strings.Contains(got.remediation, "contain install") {
				t.Fatalf("unusable remedy: %+v", got)
			}
			if tc.showCode != 0 && (!strings.Contains(got.remediation, "restore access to systemctl") || strings.Contains(got.remediation, "contain install")) {
				t.Fatalf("command failure got reinstall remedy: %+v", got)
			}
		})
	}
}

func TestDoctorRuntimeDoorwayBinds(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "pipelock.yaml")
	data := []byte("containment:\n  loopback_services:\n    - host: 127.0.0.1\n      port: 3000\n      owner: operator\n      reason: synthetic service test\n      expires_at: \"" + farFutureExpiry() + "\"\n  display:\n    enabled: true\n    backend: xvnc\n")
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	loopbackUnit := loopbackForwarderUnitBase("127.0.0.1", 3000) + "-netns.service"
	doorways := map[string]string{
		containedNamespaceForwarderUnit: filepath.Dir(containedDoorwaySocketPath),
		loopbackUnit:                    filepath.Dir(declaredLoopbackDoorwayPath("127.0.0.1", 3000)),
	}
	for _, unit := range []string{containedNamespaceForwarderUnit, loopbackUnit} {
		t.Run(unit, func(t *testing.T) {
			parent := doorways[unit]
			valid := parent + ":" + parent + ":rbind " + notifyBindShow()
			for _, tc := range []struct {
				name, bind, want string
				code             int
				err              error
			}{
				{name: "current colon", bind: valid, want: statusPass},
				{name: "current tuple", bind: parent + " " + parent + " false 16384 " + systemdNotifySocketPath + " " + systemdNotifySocketPath + " false 16384", want: statusPass},
				{name: "doorway only without notify", bind: parent + ":" + parent + ":rbind", want: statusFail},
				{name: "missing", want: statusFail},
				{name: "wrong source", bind: "/other:" + parent + ":rbind " + notifyBindShow(), want: statusFail},
				{name: "wrong destination", bind: parent + ":/other:rbind " + notifyBindShow(), want: statusFail},
				{name: "nonrecursive", bind: parent + ":" + parent + ":norbind", want: statusFail},
				{name: "missing flags", bind: parent + ":" + parent, want: statusFail},
				{name: "ignore missing", bind: "-" + valid, want: statusFail},
				{name: "extra bind", bind: valid + " /other:/other:rbind", want: statusFail},
				{name: "malformed", bind: "\"unterminated", want: statusFail},
				{name: "reader error", err: errors.New("manager unavailable"), want: statusUnknown},
				{name: "nonzero exit", code: 1, bind: "Access denied", want: statusUnknown},
				{name: "nonzero with valid output", code: 1, bind: valid, want: statusUnknown},
			} {
				t.Run(tc.name, func(t *testing.T) {
					env := &doctorEnv{wrapperDir: root, configPath: configPath, port: defaultProxyPort}
					env.readFile = func(path string) ([]byte, error) {
						if path == filepath.Join(root, "plk-contained-launch") {
							return []byte(renderContainedLaunchWrapper(&installEnv{wrapperDir: root, networkNamespaceUnitPath: containedNetworkNamespaceUnit})), nil
						}
						return os.ReadFile(filepath.Clean(path))
					}
					env.runCmd = func(_ context.Context, name string, args ...string) (string, int, error) {
						if name != "systemctl" || len(args) != 4 || args[0] != "show" || args[3] != "--value" {
							t.Fatalf("unexpected unit probe: %s %v", name, args)
						}
						switch args[2] {
						case "--property=TemporaryFileSystem":
							return strings.Join(runtimeSocketTemporaryFileSystems(), " "), 0, nil
						case "--property=BindReadOnlyPaths":
							if args[1] == unit {
								return tc.bind, tc.code, tc.err
							}
							other, ok := doorways[args[1]]
							if !ok {
								t.Fatalf("non-forwarder unit requires a doorway bind: %s", args[1])
							}
							return other + ":" + other + ":rbind " + notifyBindShow(), 0, nil
						default:
							t.Fatalf("unexpected property: %v", args)
							return "", 1, nil
						}
					}
					got := probeDoctorRuntimeSockets(t.Context(), env)
					if got.status != tc.want {
						t.Fatalf("doorway bind result = %+v, want %s", got, tc.want)
					}
					if got.status == statusFail && (!strings.Contains(got.detail, unit) || !strings.Contains(got.remediation, "contain install")) {
						t.Fatalf("missing unit/install remedy: %+v", got)
					}
					if got.status == statusUnknown && (!strings.Contains(got.detail, unit) || !strings.Contains(got.remediation, "restore access to systemctl") || strings.Contains(got.remediation, "contain install")) {
						t.Fatalf("reader error has wrong remedy: %+v", got)
					}
				})
			}
		})
	}
}

func TestReviewDoctorUnusedFlagsReproduction(t *testing.T) {
	wrapper := renderContainedLaunchWrapper(&installEnv{wrapperDir: "/fixture", networkNamespaceUnitPath: containedNetworkNamespaceUnit})
	env := &doctorEnv{
		wrapperDir: "/fixture",
		readFile: func(path string) ([]byte, error) {
			if path != "/fixture/plk-contained-launch" {
				return nil, os.ErrNotExist
			}
			return []byte(wrapper), nil
		},
		runCmd: func(_ context.Context, _ string, args ...string) (string, int, error) {
			if len(args) == 4 && args[2] == "--property=BindReadOnlyPaths" {
				parent := filepath.Dir(containedDoorwaySocketPath)
				return parent + ":" + parent + ":rbind " + notifyBindShow(), 0, nil
			}
			return strings.Join(runtimeSocketTemporaryFileSystems(), " "), 0, nil
		},
	}
	if got := probeDoctorRuntimeSockets(t.Context(), env); got.status != statusPass {
		t.Fatalf("generated wrapper positive control = %+v", got)
	}
	// The properties remain in an unused array, but the actual invocation
	// omits them. Their presence alone must not establish runtime isolation.
	wrapper = strings.ReplaceAll(wrapper, `exec /usr/bin/systemd-run "${systemd_args[@]}" "$@"`, `exec /usr/bin/systemd-run --wait --collect -- "$@"`)
	got := probeDoctorRuntimeSockets(t.Context(), env)
	if got.status != statusFail || !strings.Contains(got.remediation, "contain install") {
		t.Fatalf("unused properties result = %+v, want FAIL with install remedy", got)
	}
}

func TestDoctorRuntimeSocketWrapperTemplate(t *testing.T) {
	env := &doctorEnv{
		wrapperDir:     "/fixture",
		pipelockTarget: "/fixture/pipelock",
		agentUserName:  "fixture-agent",
		agentHome:      "/fixture/agent home",
		bashPath:       "/usr/bin/bash",
	}
	installed := &installEnv{
		wrapperDir:               env.wrapperDir,
		networkNamespaceUnitPath: containedNetworkNamespaceUnit,
		pipelockTarget:           env.pipelockTarget,
		agentUserName:            env.agentUserName,
		agentHome:                env.agentHome,
		bashPath:                 env.bashPath,
	}
	legacy := renderContainedLaunchWrapper(installed)
	installed.systemdVersion = systemdExpandEnvironmentMinVersion
	current := renderContainedLaunchWrapper(installed)
	const invocation = `exec /usr/bin/systemd-run "${systemd_args[@]}" "$@"`
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{name: "legacy systemd", body: legacy, want: true},
		{name: "current systemd", body: current, want: true},
		{name: "unused properties", body: strings.ReplaceAll(current, invocation, `exec /usr/bin/systemd-run -- "$@"`)},
		{name: "cleared array", body: strings.ReplaceAll(current, invocation, "systemd_args=()\n"+invocation)},
		{name: "unreachable invocation", body: strings.ReplaceAll(current, invocation, "exit 0\n"+invocation)},
		{name: "uninvoked function", body: "#!/usr/bin/bash\nunused() {\n" + current + "\n}\n"},
		{name: "different interpreter", body: strings.ReplaceAll(current, "#!/usr/bin/bash", "#!/usr/bin/false")},
		{name: "different target", body: strings.ReplaceAll(current, "'/fixture/pipelock'", "'/fixture/other'")},
		{name: "different home", body: strings.ReplaceAll(current, "'/fixture/agent home'", "'/fixture/other home'")},
		{name: "missing identity bind", body: strings.ReplaceAll(current, "  --property=BindReadOnlyPaths="+containedNamespaceIdentityPath, "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := doctorContainedLaunchWrapperMatches([]byte(tc.body), env.wrapperDir, env); got != tc.want {
				t.Fatalf("template match = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestDoctorRuntimeSocketsDisplayFollowsXvfb reproduces a fresh install on a
// host without Xvfb: display.enabled is omitted, so install writes no display
// unit, and doctor must not demand one. When Xvfb is present, or a display
// unit is installed, the display unit is still inspected.
func TestDoctorRuntimeSocketsDisplayFollowsXvfb(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(configPath, []byte("forward_proxy:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper := renderContainedLaunchWrapper(&installEnv{wrapperDir: "/fixture", networkNamespaceUnitPath: containedNetworkNamespaceUnit})
	displayUnit := filepath.Base(defaultDisplayUnitPath)
	for _, tc := range []struct {
		name                 string
		xvfb, unitInstalled  bool
		wantDisplayInspected bool
	}{
		{name: "no xvfb no unit", wantDisplayInspected: false},
		{name: "xvfb installed", xvfb: true, wantDisplayInspected: true},
		{name: "display unit installed", unitInstalled: true, wantDisplayInspected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inspected := false
			env := &doctorEnv{
				wrapperDir: "/fixture",
				configPath: configPath,
				port:       defaultProxyPort,
				readFile: func(path string) ([]byte, error) {
					if path == "/fixture/plk-contained-launch" {
						return []byte(wrapper), nil
					}
					return os.ReadFile(filepath.Clean(path))
				},
				stat: func(path string) (os.FileInfo, error) {
					if (path == defaultXvfbPath && tc.xvfb) || (path == defaultDisplayUnitPath && tc.unitInstalled) {
						return nil, nil
					}
					return nil, os.ErrNotExist
				},
				runCmd: func(_ context.Context, _ string, args ...string) (string, int, error) {
					if len(args) == 4 && args[1] == displayUnit {
						inspected = true
						// An unmasked display unit: the check must fail on it.
						return "", 0, nil
					}
					if len(args) == 4 && args[2] == "--property=BindReadOnlyPaths" {
						parent := filepath.Dir(containedDoorwaySocketPath)
						return parent + ":" + parent + ":rbind " + notifyBindShow(), 0, nil
					}
					return strings.Join(runtimeSocketTemporaryFileSystems(), " "), 0, nil
				},
			}
			got := probeDoctorRuntimeSockets(t.Context(), env)
			if inspected != tc.wantDisplayInspected {
				t.Fatalf("display unit inspected = %v, want %v (result %+v)", inspected, tc.wantDisplayInspected, got)
			}
			wantStatus := statusPass
			if tc.wantDisplayInspected {
				wantStatus = statusFail
			}
			if got.status != wantStatus {
				t.Fatalf("result = %+v, want %s", got, wantStatus)
			}
		})
	}
}
