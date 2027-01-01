// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func writeUserUnitText(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestUserProxyListeners(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if got := userProxyListeners(os.Getpid(), os.Geteuid()); !slices.Contains(got, ln.Addr().String()) {
		t.Fatalf("own listener missing: got %v, want %s", got, ln.Addr())
	}
}

func TestUserProxyListenerIdentity(t *testing.T) {
	const (
		header = "sl local_address rem_address st tx_queue tr tm retrnsmt uid inode\n"
		rows   = "0: 0100007F:22B8 00000000:0000 0A 0:0 0:0 0 1000 0 31\n" + // another process, same user
			"1: 0100007F:22B8 0100007F:FFFF 01 0:0 0:0 0 1000 0 32\n" + // established
			"2: 0100007F:49C1 00000000:0000 0A 0:0 0:0 0 1000 0 33\n" // our listener
	)
	proc := t.TempDir()
	inspect := func() []string { return userProxyListenersAt(proc, 37, 1000) }
	wantUnknown := func() {
		t.Helper()
		if got := inspect(); got != nil {
			t.Fatalf("expected unknown, got %v", got)
		}
	}
	wantUnknown()
	status := filepath.Join(proc, "37/status")
	writeUserUnitText(t, status, "Uid:\t1000 1000 1000 1000\n")
	wantUnknown()
	fds := filepath.Join(proc, "37/fd")
	if err := os.Mkdir(fds, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, link := range map[string]string{"1": "/dev/null", "5": "socket:[32]", "6": "socket:[33]", "7": "socket:[34]"} {
		if err := os.Symlink(link, filepath.Join(fds, name)); err != nil {
			t.Fatal(err)
		}
	}
	wantUnknown()
	table := header + rows
	if binary.NativeEndian.Uint16([]byte{0, 1}) == 1 {
		table = strings.ReplaceAll(table, "0100007F", "7F000001")
	}
	writeUserUnitText(t, filepath.Join(proc, "net/tcp"), table)
	if got := inspect(); !slices.Equal(got, []string{"127.0.0.1:18881"}) {
		t.Fatalf("wrong IPv4 address: %v", got)
	}
	tcp6 := filepath.Join(proc, "net/tcp6")
	writeUserUnitText(t, tcp6, header+"3: 00000000000000000000000000000000:22B8 00000000:0000 0A 0:0 0:0 0 1000 0 34\n")
	if got := inspect(); !slices.Equal(got, []string{"127.0.0.1:18881", "[::]:8888"}) {
		t.Fatalf("wrong listeners: %v", got)
	}
	if userProxyListenersAt(proc, 1, 1000) != nil || userProxyListenersAt(proc, 37, -1) != nil {
		t.Fatal("invalid service identity accepted")
	}
	writeUserUnitText(t, status, "Uid:\t1000 1001 1000 1000\n")
	wantUnknown()
	writeUserUnitText(t, status, "Uid:\t1000 1000 1000 1000\n")
	writeUserUnitText(t, filepath.Join(fds, "8"), "not a descriptor")
	wantUnknown()
}

func TestUserProxyUnit(t *testing.T) {
	const (
		alternate  = "127.0.0.1:18889"
		configText = "fetch_proxy:\n  listen: " + alternate + "\n"
	)
	for _, tc := range []struct {
		name, args, config, listen string
		enabled, absolute, unknown bool
	}{
		{name: "not enabled by WantedBy", listen: config.DefaultListen},
		{name: "default enabled", enabled: true, listen: config.DefaultListen},
		{name: "absolute link", enabled: true, absolute: true, args: "--listen=" + alternate, listen: alternate},
		{name: "quoted path", enabled: true, args: `--config "%h/report file.yaml"`, config: configText, listen: alternate},
		{name: "single quote", enabled: true, args: "-c '%h/report file.yaml'", config: configText, listen: alternate},
		{name: "default from config", args: "--config=%h/proxy.yaml", config: "mode: balanced\n", listen: config.DefaultListen},
		{name: "relative to home", args: "--config ./proxy.yaml", config: configText, listen: alternate},
		{name: "relative outside home", args: "--config ../proxy.yaml", config: configText, unknown: true},
		{name: "explicit overrides config", args: "--config /outside.yaml --listen " + alternate, listen: alternate},
		{name: "port in other option", args: "--mcp-listen " + alternate, listen: config.DefaultListen},
		{name: "short and extra flags", args: "--mode balanced -l" + alternate, listen: alternate},
		{name: "attached mode and implicit listener", args: "-mbalanced", enabled: true, listen: config.DefaultListen},
		{name: "attached mode after config", args: "-c %h/proxy.yaml -mstrict", config: configText, enabled: true, listen: alternate},
		{name: "attached mode after listener", args: "-l" + alternate + " -mbalanced", listen: alternate},
		{name: "last listener", args: "-l " + config.DefaultListen + " --listen=" + alternate, listen: alternate},
		{name: "config unreadable", args: "--config %h/missing.yaml", unknown: true},
		{name: "outside home", args: "-c %h/../config.yaml", unknown: true},
		{name: "unresolved expansion", args: "--listen $BIND", unknown: true},
		{name: "invalid config", args: "-c %h/proxy.yaml", config: "[", unknown: true},
		{name: "invalid address", args: "--listen somewhere", unknown: true},
		{name: "missing value", args: "--listen", unknown: true},
		{name: "ambiguous quote", args: "--listen 'bad", unknown: true},
		{name: "mixed quoting", args: "--config 'start' \"end\"", unknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			unit := filepath.Join(home, userUnitDir, defaultServiceName)
			if tc.config != "" {
				file := "proxy.yaml"
				if strings.Contains(tc.args, "report file") {
					file = "report file.yaml"
				}
				writeUserUnitText(t, filepath.Join(home, file), tc.config)
			}
			writeUserUnitText(t, unit, "[Unit]\nDescription=Example\n[Service]\nExecStart=/opt/pipelock run \\\n # continued command\n "+tc.args+"\n[Install]\nWantedBy=default.target\n")
			if tc.enabled {
				link := filepath.Join(filepath.Dir(unit), "default.target.wants", defaultServiceName)
				if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
					t.Fatal(err)
				}
				dest := "../pipelock.service"
				if tc.absolute {
					dest = unit
				}
				if err := os.Symlink(dest, link); err != nil {
					t.Fatal(err)
				}
			}
			got, err := readUserProxy(home)
			if (err != nil) != tc.unknown || got.enabled != tc.enabled || got.listen != tc.listen {
				t.Fatalf("got %+v err=%v", got, err)
			}
		})
	}
}

func TestUserProxyFiles(t *testing.T) {
	home := t.TempDir()
	unit := filepath.Join(home, userUnitDir, defaultServiceName)
	if proxy, err := readUserProxy(home); err != nil || proxy != (userProxy{}) {
		t.Fatalf("absent %+v, %v", proxy, err)
	}
	for _, bad := range []string{"/", "."} {
		if _, err := readUserProxy(bad); !errors.Is(err, errUserProxyAddress) {
			t.Fatal(err)
		}
	}
	writeUserUnitText(t, unit, "[Service]\nExecStart=/opt/pipelock run\n")
	dropIn := filepath.Join(unit+".d", "override.conf")
	writeUserUnitText(t, dropIn, "[Service]\nExecStart=\nExecStart=/opt/pipelock run -l 127.0.0.1:18889\n")
	if proxy, err := readUserProxy(home); err != nil || proxy.listen != "127.0.0.1:18889" {
		t.Fatalf("drop-in %+v, %v", proxy, err)
	}
	for _, text := range []string{
		"[Service]\nExecStart=/opt/pipelock run\n",
		"[Service]\nExecStart=\nExecStart=/bin/sh other\n",
		strings.Repeat("x", maxCmdOutputBytes+1),
	} {
		writeUserUnitText(t, dropIn, text)
		if _, err := readUserProxy(home); err == nil {
			t.Fatal("unexpected known address")
		}
	}
	if err := os.Remove(dropIn); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(dropIn, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readUserProxy(home); err == nil {
		t.Fatal("pipe was accepted")
	}
}

func TestUserProxyLoginLink(t *testing.T) {
	home := t.TempDir()
	absent := filepath.Join(home, "absent")
	if p, err := readUserProxy(absent); err != nil || p != (userProxy{}) {
		t.Fatalf("absent home: %+v, %v", p, err)
	}
	unit := filepath.Join(home, userUnitDir, defaultServiceName)
	link := filepath.Join(filepath.Dir(unit), "default.target.requires", defaultServiceName)
	writeUserUnitText(t, link, "not an enablement link")
	if _, err := readUserProxy(home); err == nil {
		t.Fatal("an unreadable login link was treated as disabled")
	}
	if _, err := readUserProxy(link); err == nil {
		t.Fatal("regular file accepted as home")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../other.service", link); err != nil {
		t.Fatal(err)
	}
	if _, err := readUserProxy(home); !errors.Is(err, errUserProxyAddress) {
		t.Fatalf("inferred an address from a different unit: %v", err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../pipelock.service", link); err != nil {
		t.Fatal(err)
	}
	if _, err := readUserProxy(home); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing enabled unit: %v", err)
	}
	writeUserUnitText(t, unit, "[Service]\nExecStart=/opt/pipelock run\n")
	if proxy, err := readUserProxy(home); err != nil || !proxy.enabled || proxy.listen != config.DefaultListen {
		t.Fatalf("login requirement: %+v, %v", proxy, err)
	}
}

func TestUserProxyWorkingDirectory(t *testing.T) {
	home := t.TempDir()
	unit := filepath.Join(home, userUnitDir, defaultServiceName)
	writeUserUnitText(t, unit, "[Service]\nExecStart=/opt/pipelock run -c local.yaml\n")
	writeUserUnitText(t, filepath.Join(home, "local.yaml"), "fetch_proxy:\n  listen: 127.0.0.1:8888\n")
	writeUserUnitText(t, filepath.Join(home, "reports", "local.yaml"), "fetch_proxy:\n  listen: 127.0.0.1:18889\n")
	if err := unix.Mkfifo(unit+".d", 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readUserProxy(home); err == nil {
		t.Fatal("treated unreadable overrides as absent")
	}
	if err := os.Remove(unit + ".d"); err != nil {
		t.Fatal(err)
	}
	override := filepath.Join(unit+".d", "20-reports.conf")
	writeUserUnitText(t, override, "[Service]\nWorkingDirectory=%h/reports\n")
	writeUserUnitText(t, filepath.Join(unit+".d", "10-home.conf"), "[Service]\nWorkingDirectory=~\n")
	writeUserUnitText(t, filepath.Join(unit+".d", "30-old.conf.bak"), "[Service]\nWorkingDirectory=/old\n")
	if proxy, err := readUserProxy(home); err != nil || proxy.listen != "127.0.0.1:18889" {
		t.Fatalf("effective working directory: %+v, %v", proxy, err)
	}
	writeUserUnitText(t, override, "[Service]\nWorkingDirectory=%t/runtime\n")
	if _, err := readUserProxy(home); !errors.Is(err, errUserProxyAddress) {
		t.Fatalf("assumed a dynamic working directory: %v", err)
	}
}

func TestUserProxyConflictUsesPlannedHostListener(t *testing.T) {
	const other = "127.0.0.2:8888"
	env, runner, out := newPreflightInstallEnv(t)
	seedManagedConfig(t, env)
	env.readUserProxy = func(string) (userProxy, error) {
		return userProxy{enabled: true, listen: other}, nil
	}
	if err := runInstall(t.Context(), env, installOpts{dryRun: true}); err != nil || strings.Contains(out.String(), "--take-user-proxy-address") {
		t.Fatalf("two different loopback addresses: %v, %s", err, out.String())
	}
	source := writePreflightConfig(t, "planned.yaml", "fetch_proxy:\n  listen: 0.0.0.0:8888\nforward_proxy:\n  enabled: true\n")
	opts := installOpts{configSource: source, dryRun: true}
	want := "--take-user-proxy-address " + other
	out.Reset()
	if err := runInstall(t.Context(), env, opts); err != nil || !strings.Contains(out.String(), want) {
		t.Fatalf("preview missed %s: %v, %s", want, err, out.String())
	}
	for _, part := range []string{"either service", "policy and activity log", "separate ports"} {
		if !strings.Contains(out.String(), part) {
			t.Fatalf("shared address preview missing %q: %s", part, out.String())
		}
	}
	opts.dryRun = false
	opts.takeUserProxyAddress = "127.0.0.1:8888"
	if err := runInstall(t.Context(), env, opts); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("expected refusal with %q, got %v", want, err)
	}
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
	opts.takeUserProxyAddress = other
	if err := checkUserProxyChange(t.Context(), env, opts, false); err != nil {
		t.Fatal(err)
	}
}
