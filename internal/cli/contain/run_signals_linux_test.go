// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// fakeService stands in for a service PID 1 owns: the client exiting doesn't
// stop it, only systemctl does.
type fakeService struct {
	mu      sync.Mutex
	running bool
	ignores string // a signal the tool doesn't react to
	calls   []string
	showErr error
	ended   chan struct{}
	called  chan struct{} // one entry per signal sent
}

func (f *fakeService) systemctl(_ context.Context, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if args[0] == "show" {
		if f.showErr != nil {
			return "", f.showErr
		}
		if f.running {
			return "active", nil
		}
		return "inactive", nil
	}
	sig := strings.TrimPrefix(args[2], "--signal=")
	f.calls = append(f.calls, sig)
	f.called <- struct{}{}
	if sig != f.ignores && f.running {
		f.running = false
		close(f.ended)
	}
	return "", nil
}

func (f *fakeService) signals() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// useFakeService replaces the client and systemctl. client gets the channel
// that closes when the service ends.
func useFakeService(t *testing.T, f *fakeService, client func(ended <-chan struct{}) error) {
	t.Helper()
	f.running, f.ended, f.called = true, make(chan struct{}), make(chan struct{}, 8)
	// A late delivery must not kill the test binary.
	guard := make(chan os.Signal, 8)
	signal.Notify(guard, os.Interrupt)
	t.Cleanup(func() { signal.Stop(guard) })
	oldRun, oldCtl := runContainedAgentCommand, containedAgentSystemctl
	t.Cleanup(func() { runContainedAgentCommand, containedAgentSystemctl = oldRun, oldCtl })
	containedAgentSystemctl = f.systemctl
	runContainedAgentCommand = func(*exec.Cmd) error { return client(f.ended) }
}

func interruptSelf(t *testing.T) {
	t.Helper()
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Error(err)
	}
}

func runUntilStopped(ctx context.Context, t *testing.T, kill context.CancelFunc) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- runContainedAgentUntilStopped(ctx, kill, &exec.Cmd{}, "unit") }()
	select {
	case err := <-done:
		return err
	case <-time.After(testwait.Deadline(30 * time.Second)):
		t.Fatal("the run never returned")
		return nil
	}
}

func TestInterruptReachesToolAndItsOwnStatusSurvives(t *testing.T) {
	f := &fakeService{}
	useFakeService(t, f, func(ended <-chan struct{}) error {
		interruptSelf(t)
		<-ended
		return exec.CommandContext(t.Context(), "/bin/sh", "-c", "exit 9").Run()
	})
	err := runUntilStopped(t.Context(), t, func() {})
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 9 {
		t.Fatalf("err = %v, want the tool's own exit status 9", err)
	}
	if got := f.signals(); !slices.Equal(got, []string{"2"}) {
		t.Fatalf("signals sent to the tool = %v, want only SIGINT", got)
	}
}

// Ctrl-C reaches the whole foreground process group, client included.
func TestClientKilledByInterruptStillStopsTheTool(t *testing.T) {
	f := &fakeService{}
	useFakeService(t, f, func(<-chan struct{}) error {
		interruptSelf(t)
		return exec.CommandContext(t.Context(), "/bin/sh", "-c", "kill -INT $$").Run()
	})
	err := runUntilStopped(t.Context(), t, func() {})
	if err == nil {
		t.Fatal("an interrupted run reported success")
	}
	if got := f.signals(); !slices.Equal(got, []string{"2"}) || f.running {
		t.Fatalf("signals = %v, running = %v; the tool outlived its client", got, f.running)
	}
}

func TestClientLostWithoutASignalStopsTheTool(t *testing.T) {
	f := &fakeService{}
	useFakeService(t, f, func(<-chan struct{}) error { return errors.New("lost connection") })
	if err := runUntilStopped(t.Context(), t, func() {}); err == nil || !strings.Contains(err.Error(), "lost connection") {
		t.Fatalf("err = %v", err)
	}
	if got := f.signals(); !slices.Equal(got, []string{"15"}) || f.running {
		t.Fatalf("signals = %v, running = %v", got, f.running)
	}
}

func TestSecondInterruptKillsAToolThatIgnoresTheFirst(t *testing.T) {
	f := &fakeService{ignores: "2"}
	useFakeService(t, f, func(ended <-chan struct{}) error {
		interruptSelf(t)
		<-f.called
		interruptSelf(t)
		<-ended
		return exec.CommandContext(t.Context(), "/bin/sh", "-c", "kill -KILL $$").Run()
	})
	started := time.Now()
	if err := runUntilStopped(t.Context(), t, func() {}); err == nil {
		t.Fatal("a killed run reported success")
	}
	if got := f.signals(); !slices.Equal(got, []string{"2", "SIGKILL"}) || f.running {
		t.Fatalf("signals = %v, running = %v", got, f.running)
	}
	if elapsed := time.Since(started); elapsed >= containedInterruptGrace {
		t.Fatalf("the second interrupt still waited %s", elapsed)
	}
}

func TestCancelledRunStopsTheTool(t *testing.T) {
	f := &fakeService{}
	ctx, cancel := context.WithCancel(t.Context())
	useFakeService(t, f, func(ended <-chan struct{}) error { cancel(); <-ended; return errors.New("client ended") })
	if err := runUntilStopped(ctx, t, func() {}); err == nil {
		t.Fatal("a cancelled run reported success")
	}
	if got := f.signals(); !slices.Equal(got, []string{"15"}) || f.running {
		t.Fatalf("signals = %v, running = %v", got, f.running)
	}
}

func TestUnknownServiceStateIsReported(t *testing.T) {
	f := &fakeService{showErr: errors.New("no bus")}
	useFakeService(t, f, func(<-chan struct{}) error { return errors.New("lost connection") })
	err := runUntilStopped(t.Context(), t, func() {})
	if err == nil || !strings.Contains(err.Error(), "can't tell whether the contained tool") || !strings.Contains(err.Error(), "lost connection") {
		t.Fatalf("err = %v", err)
	}
}

// The signal can arrive before systemd has the service, with the client alive.
func TestInterruptBeforeTheServiceExistsEndsTheClient(t *testing.T) {
	f := &fakeService{}
	killed := make(chan struct{})
	useFakeService(t, f, func(<-chan struct{}) error {
		f.mu.Lock()
		f.running = false
		f.mu.Unlock()
		interruptSelf(t)
		<-killed
		return errors.New("client killed")
	})
	err := runUntilStopped(t.Context(), t, sync.OnceFunc(func() { close(killed) }))
	var interrupted *containedInterruptError
	if !errors.As(err, &interrupted) || interrupted.signal != syscall.SIGINT {
		t.Fatalf("err = %v, want an interrupted run", err)
	}
}

func TestSuccessfulRunAsksSystemdNothing(t *testing.T) {
	f := &fakeService{showErr: errors.New("asked")}
	useFakeService(t, f, func(<-chan struct{}) error { return nil })
	if err := runUntilStopped(t.Context(), t, func() {}); err != nil {
		t.Fatal(err)
	}
}

func TestInterruptedRunExitStatus(t *testing.T) {
	f := &fakeService{}
	useFakeService(t, f, func(<-chan struct{}) error {
		interruptSelf(t)
		return exec.CommandContext(t.Context(), "/bin/sh", "-c", "exit 1").Run()
	})
	current := testContainedAgentUser()
	env := &probeEnv{
		agentUserName: current.Username,
		launchPath:    defaultLaunchScript,
		lookupUser:    func(string) (*user.User, error) { return current, nil },
		groupIDs:      func(*user.User) ([]string, error) { return []string{current.Gid}, nil },
	}
	err := launchContainedAgent(t.Context(), env, []string{"claude"}, nil, io.Discard, io.Discard)
	if code := cliutil.ExitCodeOf(err); code != 130 {
		t.Fatalf("exit code = %d (%v), want 130", code, err)
	}
	if f.running {
		t.Fatal("the tool is still running")
	}
}
