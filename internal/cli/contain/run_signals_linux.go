// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const (
	// containedInterruptGrace is how long an interrupted tool has to finish by
	// itself before its service is killed. It is a Pipelock choice, not a
	// systemd default; a second signal ends it early.
	containedInterruptGrace = 5 * time.Second
	// containedStopTimeout bounds the wait for systemd after SIGKILL.
	containedStopTimeout = 10 * time.Second
	containedStopPoll    = 50 * time.Millisecond
)

// containedAgentSystemctl runs systemctl for one contained service. Variable
// for tests.
var containedAgentSystemctl = func(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, containSystemctlPath)
	cmd.Args = append([]string{containSystemctlPath}, args...)
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// runContainedAgentUntilStopped runs the systemd-run client and doesn't return
// while the tool's service is still running. PID 1 owns that service, so a
// client that dies, for example because Ctrl-C reached the whole foreground
// process group, would otherwise leave the tool running with nobody watching.
//
// An interrupt goes to the tool first, as it would in a terminal. killClient
// ends cmd; cmd must not be tied to ctx, or cancelling it would drop the client
// before its service has stopped.
func runContainedAgentUntilStopped(ctx context.Context, killClient context.CancelFunc, cmd *exec.Cmd, unit string) error {
	signals := make(chan os.Signal, 2)
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		// Notify would undo nohup, or a shell that starts background jobs with
		// SIGINT ignored.
		if !signal.Ignored(sig) {
			signal.Notify(signals, sig)
		}
	}
	defer signal.Stop(signals)

	stopCtx := context.WithoutCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- runContainedAgentCommand(cmd) }()

	// A client that ends before its service, usually killed by the same
	// signal, knows nothing about how the tool ended.
	var clientErr error
	var received os.Signal
	clientLost := false
	select {
	case clientErr = <-done:
		clientLost = true
		if clientErr == nil {
			return nil
		}
		select {
		case received = <-signals:
		case <-time.After(containedStopPoll):
		}
	case received = <-signals:
	case <-ctx.Done():
	}
	if !clientLost {
		select {
		case clientErr = <-done:
			clientLost = true
		case <-time.After(containedStopPoll):
		}
	}

	stopErr := stopContainedService(stopCtx, unit, received, signals)
	if clientLost {
		return interruptedError(errors.Join(clientErr, stopErr), received)
	}
	select {
	case clientErr = <-done:
		// It waited for the service, so this is the tool's own status.
		return errors.Join(clientErr, stopErr)
	case <-time.After(containedInterruptGrace):
	}
	// The signal came before systemd had the service, or the client is stuck.
	// Look again once it is gone, in case it started the service after all.
	killClient()
	clientErr = <-done
	stopErr = errors.Join(stopErr, stopContainedService(stopCtx, unit, syscall.SIGKILL, signals))
	return interruptedError(errors.Join(clientErr, stopErr), received)
}

// interruptedError reports the signal that ended the run, not how the client
// happened to die from it.
func interruptedError(err error, received os.Signal) error {
	if sig, ok := received.(syscall.Signal); ok && err != nil {
		return &containedInterruptError{signal: sig, err: err}
	}
	return err
}

type containedInterruptError struct {
	signal syscall.Signal
	err    error
}

func (e *containedInterruptError) Error() string {
	return fmt.Sprintf("interrupted by signal %s: %v", e.signal, e.err)
}

func (e *containedInterruptError) Unwrap() error { return e.err }

// stopContainedService returns once the service isn't running. received is
// passed on first when there is one.
func stopContainedService(ctx context.Context, unit string, received os.Signal, more <-chan os.Signal) error {
	running, err := containedServiceRunning(ctx, unit)
	if err != nil || !running {
		return err
	}
	sig, ok := received.(syscall.Signal)
	if !ok {
		sig = syscall.SIGTERM
	}
	if sig != syscall.SIGKILL {
		_, _ = containedAgentSystemctl(ctx, "kill", "--kill-whom=all", fmt.Sprintf("--signal=%d", int(sig)), unit)
		if stopped, err := waitContainedServiceStopped(ctx, unit, containedInterruptGrace, more); err != nil || stopped {
			return err
		}
	}
	_, killErr := containedAgentSystemctl(ctx, "kill", "--kill-whom=all", "--signal=SIGKILL", unit)
	stopped, err := waitContainedServiceStopped(ctx, unit, containedStopTimeout, nil)
	if err != nil || stopped {
		return err
	}
	return errors.Join(fmt.Errorf("the contained tool is still running in %s; stop it with: sudo systemctl stop %s", unit, unit), killErr)
}

func waitContainedServiceStopped(ctx context.Context, unit string, limit time.Duration, more <-chan os.Signal) (bool, error) {
	deadline := time.After(limit)
	ticker := time.NewTicker(containedStopPoll)
	defer ticker.Stop()
	for {
		running, err := containedServiceRunning(ctx, unit)
		if err != nil || !running {
			return !running, err
		}
		select {
		case <-more:
			return false, nil
		case <-deadline:
			return false, nil
		case <-ticker.C:
		}
	}
}

func containedServiceRunning(ctx context.Context, unit string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, containedStopTimeout)
	defer cancel()
	state, err := containedAgentSystemctl(ctx, "show", "--property=ActiveState", "--value", unit)
	if err != nil {
		return false, fmt.Errorf("can't tell whether the contained tool in %s has stopped (check: systemctl status %s): %w", unit, unit, err)
	}
	// A service systemd no longer knows reads as inactive.
	return state != "inactive" && state != "failed", nil
}
