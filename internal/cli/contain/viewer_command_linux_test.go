// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cli/contain/viewer"
	"github.com/luckyPipewrench/pipelock/internal/testsocket"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestViewerControlProtocolAndPeer(t *testing.T) {
	for _, tc := range []struct {
		name, mode, response string
		uid                  uint32
	}{
		{"view", "view\n", "ok\n", currentViewerUID()},
		{"control", "control\n", "ok\n", currentViewerUID()},
		{"unknown mode", "other\n", "denied\n", currentViewerUID()},
		{"wrong peer", "view\n", "denied\n", currentViewerUID() + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := testsocket.Path(t, "control.sock")
			ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			upstream, server := net.Pipe()
			defer func() { _ = server.Close() }()
			v, err := viewer.New(viewer.Config{Display: ":99", ExpectedUID: 4242, Dial: func() (net.Conn, error) { return upstream, nil }, PeerUID: func(net.Conn) (uint32, error) { return 4242, nil }})
			if err != nil {
				t.Fatal(err)
			}
			go serveViewerControl(ctx, ln, tc.uid, v)
			conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			// A rejected peer is answered and closed before the server reads
			// anything, so the client's write can land after the close. The
			// answer is already in the client's receive buffer, so the read
			// below still decides the case.
			if _, err := conn.Write([]byte(tc.mode)); err != nil {
				rejected := tc.response == "denied\n" && tc.uid != currentViewerUID()
				if !rejected || (!errors.Is(err, syscall.EPIPE) && !errors.Is(err, syscall.ECONNRESET)) {
					t.Fatal(err)
				}
			}
			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil || line != tc.response {
				t.Fatalf("response = %q: %v", line, err)
			}
		})
	}
}

func TestViewerServeDependencies(t *testing.T) {
	path := testsocket.Path(t, "control.sock")
	root := filepath.Dir(path)
	opts := serveOptions{display: ":99", rfbSocket: filepath.Join(root, "rfb.sock"), operator: "operator", agentUser: "agent"}
	base := realServeDeps()
	base.path = path
	base.lookup = func(name string) (*user.User, error) {
		if name == "agent" {
			return &user.User{Uid: fakeAgentUID()}, nil
		}
		return &user.User{Uid: fakeOperatorUID()}, nil
	}
	base.run = func(context.Context, string, ...string) (string, int, error) { return "", 0, nil }
	for _, tc := range []struct {
		name, want string
		change     func(*serveDeps)
		opts       serveOptions
	}{
		{"required", "requires operator", func(*serveDeps) {}, serveOptions{}},
		{"lookup", "viewer operator", func(d *serveDeps) { d.lookup = func(string) (*user.User, error) { return nil, errors.New("missing") } }, opts},
		{"invalid uid", "viewer operator uid", func(d *serveDeps) { d.lookup = func(string) (*user.User, error) { return &user.User{Uid: "bad"}, nil } }, opts},
		{"listen", "viewer control socket", func(d *serveDeps) {
			d.listen = func(context.Context, string, string) (net.Listener, error) { return nil, errors.New("unavailable") }
		}, opts},
		{"setfacl exit", "exit 1", func(d *serveDeps) {
			d.run = func(context.Context, string, ...string) (string, int, error) { return "denied", 1, nil }
		}, opts},
		{"setfacl exec", "grant viewer control socket to operator", func(d *serveDeps) {
			d.run = func(context.Context, string, ...string) (string, int, error) {
				return "", 0, errors.New("missing setfacl")
			}
		}, opts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := base
			tc.change(&deps)
			if err := runViewerServe(context.Background(), deps, tc.opts); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			_ = os.Remove(path)
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runViewerServe(ctx, base, opts) }()
	testwait.For(t, time.Second, func() bool {
		_, err := os.Lstat(path)
		return err == nil
	}, "positive control did not listen on %s", path)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket cleanup: %v", err)
	}
}

func TestViewerServeRejectsInvalidAgentIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, agentUID, want string
		agentErr             error
	}{
		{"missing agent", "", "viewer agent user", errors.New("identity unavailable")},
		{"invalid agent uid", "bad", "viewer agent uid", nil},
		{"root agent", "0", "must not be root", nil},
		{"operator is agent", fakeOperatorUID(), "distinct identities", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := realServeDeps()
			deps.path = testsocket.Path(t, "control.sock")
			deps.lookup = func(name string) (*user.User, error) {
				if name == "operator" {
					return &user.User{Uid: fakeOperatorUID()}, nil
				}
				if tc.agentErr != nil {
					return nil, tc.agentErr
				}
				return &user.User{Uid: tc.agentUID}, nil
			}
			err := runViewerServe(context.Background(), deps, serveOptions{display: ":99", rfbSocket: "/unused", operator: "operator", agentUser: "agent"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("serve = %v, want %q", err, tc.want)
			}
			if _, err := os.Lstat(deps.path); !os.IsNotExist(err) {
				t.Fatalf("control socket created: %v", err)
			}
		})
	}
}

func TestViewerServeRejectsServiceAgentIdentity(t *testing.T) {
	deps := realServeDeps()
	deps.path = testsocket.Path(t, "control.sock")
	deps.lookup = func(name string) (*user.User, error) {
		if name == "agent" {
			return &user.User{Uid: strconv.FormatUint(uint64(currentViewerUID()), 10)}, nil
		}
		return &user.User{Uid: strconv.FormatUint(uint64(currentViewerUID())+1, 10)}, nil
	}
	err := runViewerServe(context.Background(), deps, serveOptions{display: ":99", rfbSocket: "/unused", operator: "operator", agentUser: "agent"})
	if err == nil || !strings.Contains(err.Error(), "service and agent") {
		t.Fatalf("shared service identity accepted: %v", err)
	}
}

func TestReadViewerModeRejectsIncompleteAndLongLines(t *testing.T) {
	for _, tc := range []struct{ name, payload, want string }{
		{"incomplete", "view", "read viewer mode"},
		{"too long", "controlx", "too long"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			go func() { _, _ = client.Write([]byte(tc.payload)); _ = client.Close() }()
			defer func() { _ = server.Close() }()
			mode, err := readViewerMode(server)
			if mode != "" || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mode=%q err=%v", mode, err)
			}
		})
	}
}

func TestReadViewerModeDoesNotConsumeRFB(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close(); _ = client.Close() }()
	go func() { _, _ = client.Write([]byte("view\nRFB 003.008\n")) }()
	mode, err := readViewerMode(server)
	if err != nil || mode != "view\n" {
		t.Fatalf("mode = %q: %v", mode, err)
	}
	buf := make([]byte, 12)
	if _, err := server.Read(buf); err != nil || !strings.HasPrefix(string(buf), "RFB") {
		t.Fatalf("RFB prefix = %q: %v", buf, err)
	}
}

func TestViewerServeReplacesOnlyStaleOwnedSocket(t *testing.T) {
	path := testsocket.Path(t, "control.sock")
	root := filepath.Dir(path)
	opts := serveOptions{display: ":99", rfbSocket: filepath.Join(root, "rfb.sock"), operator: "operator", agentUser: "agent"}
	deps := realServeDeps()
	deps.path = path
	deps.lookup = func(name string) (*user.User, error) {
		if name == "agent" {
			return &user.User{Uid: fakeAgentUID()}, nil
		}
		return &user.User{Uid: fakeOperatorUID()}, nil
	}
	deps.run = func(context.Context, string, ...string) (string, int, error) { return "", 0, nil }
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runViewerServe(ctx, deps, opts) }()
	testwait.For(t, time.Second, func() bool {
		conn, dialErr := (&net.Dialer{}).DialContext(context.Background(), "unix", path)
		if dialErr != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, "stale viewer socket was not replaced")
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testwait.Deadline(time.Second)):
		t.Fatal("viewer did not stop")
	}
	for _, kind := range []string{"regular", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "regular" {
				if err := os.WriteFile(path, []byte("occupied"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Symlink(filepath.Join(root, "target"), path); err != nil {
				t.Fatal(err)
			}
			if err := runViewerServe(context.Background(), deps, opts); err == nil {
				t.Fatal("unsafe socket path accepted")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Fake agent and operator uids are offset from the test process's own uid, so
// they never collide with it on a host (such as a CI runner at uid 1001) whose
// uid happens to equal a hard-coded value.
func fakeAgentUID() string { return strconv.FormatUint(uint64(currentViewerUID())+1, 10) }

func fakeOperatorUID() string { return strconv.FormatUint(uint64(currentViewerUID())+2, 10) }
