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
	mu                  sync.Mutex
	running             bool
	pending             bool
	ignores             string // a signal the tool doesn't react to
	calls               []string
	showErr             error
	ended               chan struct{}
	called              chan struct{} // one entry per signal sent
	inactiveObservation chan struct{}
}

func (f *fakeService) systemctl(_ context.Context, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if args[0] == "show" {
		if f.showErr != nil {
			return "", f.showErr
		}
		if f.running {
			return "ActiveState=active\nJob=", nil
		}
		if f.pending {
			return "ActiveState=inactive\nJob=17", nil
		}
		if f.inactiveObservation != nil {
			close(f.inactiveObservation)
			f.inactiveObservation = nil
		}
		return "ActiveState=inactive\nJob=", nil
	}
	if args[0] == "stop" {
		f.pending = false
		f.calls = append(f.calls, "stop")
		return "", nil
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
	oldRun, oldCtl, oldCleanup := runContainedAgentCommand, containedAgentSystemctl, containedAgentSystemdCleanup
	t.Cleanup(func() {
		runContainedAgentCommand, containedAgentSystemctl, containedAgentSystemdCleanup = oldRun, oldCtl, oldCleanup
	})
	containedAgentSystemctl = f.systemctl
	runContainedAgentCommand = func(*exec.Cmd) error { return client(f.ended) }
	containedAgentSystemdCleanup = func(context.Context, string) {}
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
	useFakeService(t, f, func(ended <-chan struct{}) error { cancel(); <-ended; return nil })
	if err := runUntilStopped(ctx, t, func() {}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a cancelled run reported %v, want context.Canceled", err)
	}
	if got := f.signals(); !slices.Equal(got, []string{"15"}) || f.running {
		t.Fatalf("signals = %v, running = %v", got, f.running)
	}
}

func TestAlreadyCancelledRunDoesNotLaunch(t *testing.T) {
	f := &fakeService{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	started := false
	useFakeService(t, f, func(<-chan struct{}) error {
		started = true
		return nil
	})
	if err := runUntilStopped(ctx, t, func() {}); !errors.Is(err, context.Canceled) || started {
		t.Fatalf("err = %v, client started = %v, want cancellation before launch", err, started)
	}
}

func TestUnknownServiceStateIsReported(t *testing.T) {
	f := &fakeService{showErr: errors.New("no bus")}
	useFakeService(t, f, func(<-chan struct{}) error { return errors.New("lost connection") })
	err := runUntilStopped(t.Context(), t, func() {})
	if err == nil || !strings.Contains(err.Error(), "can't tell whether the contained tool") || !strings.Contains(err.Error(), "lost connection") {
		t.Fatalf("err = %v", err)
	}
	if got := f.signals(); !slices.Equal(got, []string{"15", "SIGKILL", "stop"}) || f.running {
		t.Fatalf("signals = %v, running = %v, want cleanup attempted despite unknown state", got, f.running)
	}
}

func TestUnavailableManagerLeavesCleanupUnconfirmed(t *testing.T) {
	f := &fakeService{}
	useFakeService(t, f, func(<-chan struct{}) error { return errors.New("lost connection") })
	containedAgentSystemctl = func(context.Context, ...string) (string, error) {
		return "", errors.New("no bus")
	}
	err := runUntilStopped(t.Context(), t, func() {})
	if !errors.Is(err, errContainedCleanupUnconfirmed) || !strings.Contains(err.Error(), "sudo systemctl stop unit") {
		t.Fatalf("err = %v, want explicit unconfirmed cleanup for unit", err)
	}
}

func TestPendingStartIsCancelled(t *testing.T) {
	f := &fakeService{}
	useFakeService(t, f, func(<-chan struct{}) error { return nil })
	f.running, f.pending = false, true
	more := make(chan os.Signal, 1)
	more <- os.Interrupt
	if err := stopContainedService(t.Context(), "unit", os.Interrupt, more); err != nil {
		t.Fatal(err)
	}
	if got := f.signals(); !slices.Equal(got, []string{"2", "SIGKILL", "stop"}) || f.pending {
		t.Fatalf("signals = %v, job pending = %v, want the queued start cancelled", got, f.pending)
	}
}

func TestNonzeroToolExitRetainsCleanupDiagnostic(t *testing.T) {
	f := &fakeService{showErr: errors.New("no bus")}
	useFakeService(t, f, func(<-chan struct{}) error {
		return exec.CommandContext(t.Context(), "/bin/sh", "-c", "exit 7").Run()
	})
	current := testContainedAgentUser()
	env := &probeEnv{
		agentUserName: current.Username,
		launchPath:    defaultLaunchScript,
		lookupUser:    func(string) (*user.User, error) { return current, nil },
		groupIDs:      func(*user.User) ([]string, error) { return []string{current.Gid}, nil },
	}
	err := launchContainedAgent(t.Context(), env, []string{"claude"}, nil, io.Discard, io.Discard)
	if cliutil.ExitCodeOf(err) != 7 || !strings.Contains(err.Error(), "sudo systemctl stop") {
		t.Fatalf("err = %v, want exit status 7 and cleanup diagnostic", err)
	}
}

// The service can appear during cancellation, after the first state check.
func TestInterruptBeforeTheServiceExistsEndsTheClient(t *testing.T) {
	f := &fakeService{}
	killed := make(chan struct{})
	useFakeService(t, f, func(<-chan struct{}) error {
		f.mu.Lock()
		f.running = false
		f.mu.Unlock()
		interruptSelf(t)
		<-killed
		f.mu.Lock()
		f.running = true
		f.mu.Unlock()
		return errors.New("client killed")
	})
	err := runUntilStopped(t.Context(), t, sync.OnceFunc(func() { close(killed) }))
	var interrupted *containedInterruptError
	if !errors.As(err, &interrupted) || interrupted.signal != syscall.SIGINT {
		t.Fatalf("err = %v, want an interrupted run", err)
	}
	if got := f.signals(); !slices.Equal(got, []string{"SIGKILL"}) || f.running {
		t.Fatalf("signals = %v, running = %v, want cleanup after the client was reaped", got, f.running)
	}
}

// Nothing to stop, and the client hangs. The second interrupt ends the wait.
func TestSecondInterruptEndsTheWaitForAStuckClient(t *testing.T) {
	inactive, killed := make(chan struct{}), make(chan struct{})
	f := &fakeService{inactiveObservation: inactive}
	useFakeService(t, f, func(<-chan struct{}) error {
		f.mu.Lock()
		f.running = false
		f.mu.Unlock()
		interruptSelf(t)
		<-inactive
		interruptSelf(t)
		<-killed
		return errors.New("client killed")
	})
	started := time.Now()
	err := runUntilStopped(t.Context(), t, sync.OnceFunc(func() { close(killed) }))
	var interrupted *containedInterruptError
	if !errors.As(err, &interrupted) {
		t.Fatalf("err = %v, want an interrupted run", err)
	}
	if elapsed := time.Since(started); elapsed >= containedInterruptGrace {
		t.Fatalf("the second interrupt still waited %s", elapsed)
	}
}

func TestSuccessfulRunLeavesStoppedServiceAlone(t *testing.T) {
	f := &fakeService{}
	useFakeService(t, f, func(<-chan struct{}) error { return nil })
	f.running = false
	if err := runUntilStopped(t.Context(), t, func() {}); err != nil {
		t.Fatal(err)
	}
	if got := f.signals(); len(got) != 0 {
		t.Fatalf("signals = %v, want no signal after clean exit", got)
	}
}

func TestZeroClientStatusDoesNotHideRunningService(t *testing.T) {
	f := &fakeService{}
	// In PTY mode systemd-run can leave its event loop on SIGTERM while its
	// cached unit Result still says success.
	useFakeService(t, f, func(<-chan struct{}) error { return nil })
	if err := runUntilStopped(t.Context(), t, func() {}); err == nil || !strings.Contains(err.Error(), "client exited before") {
		t.Fatalf("err = %v, want early client exit", err)
	}
	if got := f.signals(); !slices.Equal(got, []string{"15"}) || f.running {
		t.Fatalf("signals = %v, running = %v, want service cleanup", got, f.running)
	}
}

// The tool was already done when the interrupt landed.
func TestLateInterruptKeepsTheFinishedToolsStatus(t *testing.T) {
	f := &fakeService{}
	useFakeService(t, f, func(<-chan struct{}) error {
		f.mu.Lock()
		f.running = false
		f.mu.Unlock()
		err := exec.CommandContext(t.Context(), "/bin/sh", "-c", "exit 9").Run()
		interruptSelf(t)
		return err
	})
	err := runUntilStopped(t.Context(), t, func() {})
	var exit *exec.ExitError
	var interrupted *containedInterruptError
	if errors.As(err, &interrupted) || !errors.As(err, &exit) || exit.ExitCode() != 9 {
		t.Fatalf("err = %v, want the tool's own exit status 9", err)
	}
	if got := f.signals(); len(got) != 0 {
		t.Fatalf("signals sent to a finished tool = %v", got)
	}
}

// The client gets the service admitted after the first look, then fails.
func TestServiceAdmittedAfterTheInterruptIsStopped(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "client error", err: errors.New("lost connection")},
		{name: "stale success"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inactive := make(chan struct{})
			f := &fakeService{inactiveObservation: inactive}
			useFakeService(t, f, func(<-chan struct{}) error {
				f.mu.Lock()
				f.running = false
				f.mu.Unlock()
				interruptSelf(t)
				<-inactive
				f.mu.Lock()
				f.running = true
				f.mu.Unlock()
				return tc.err
			})
			if err := runUntilStopped(t.Context(), t, func() {}); err == nil {
				t.Fatal("a failed launch reported success")
			}
			if f.running {
				t.Fatal("the tool is still running")
			}
		})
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

// Only an explicit "stopped, with nothing queued" may count as stopped.
func TestContainedServiceStateNeedsAFullAnswer(t *testing.T) {
	old := containedAgentSystemctl
	t.Cleanup(func() { containedAgentSystemctl = old })
	for _, tc := range []struct {
		answer             string
		running, confirmed bool
		unknown            bool
	}{
		{answer: "ActiveState=inactive\nJob=", confirmed: true},
		{answer: "Job=\nActiveState=inactive", confirmed: true},
		{answer: "ActiveState=failed\nJob="},
		{answer: "ActiveState=deactivating\nJob=", running: true},
		{answer: "ActiveState=inactive\nJob=12", running: true},
		{answer: "ActiveState=inactive", unknown: true, running: true},
		{answer: "ActiveState=\nJob=", unknown: true, running: true},
		{answer: "", unknown: true, running: true},
	} {
		containedAgentSystemctl = func(context.Context, ...string) (string, error) { return tc.answer, nil }
		running, err := containedServiceRunning(t.Context(), "unit")
		if running != tc.running || (err != nil) != tc.unknown {
			t.Errorf("%q: running = %v err = %v", tc.answer, running, err)
		}
		if err := confirmContainedClientSuccess(t.Context(), "unit"); (err == nil) != tc.confirmed {
			t.Errorf("%q: success confirmed = %v (%v)", tc.answer, err == nil, err)
		}
	}
}
