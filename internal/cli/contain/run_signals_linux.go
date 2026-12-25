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
	out, code, err := lifecycleSystemctl(ctx, args...)
	if err == nil && code != 0 {
		err = fmt.Errorf("systemctl exited %d: %s", code, oneLine(out))
	}
	return strings.TrimSpace(out), err
}

// runContainedAgentUntilStopped supervises the tool's service even if its
// systemd-run client dies. PID 1 owns the service, so a Ctrl-C that reaches the
// launcher and client can leave the tool running. Report a cleanup error if
// the manager cannot confirm that it stopped.
//
// An interrupt goes to the tool first, as it would in a terminal. killClient
// ends cmd; cmd must not be tied to ctx, or cancelling it would drop the client
// before its service has stopped.
func runContainedAgentUntilStopped(ctx context.Context, killClient context.CancelFunc, cmd *exec.Cmd, unit string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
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
	var cancelErr error
	clientLost := false
	select {
	case clientErr = <-done:
		clientLost = true
		if clientErr == nil {
			clientErr = confirmContainedClientSuccess(stopCtx, unit)
			if clientErr == nil {
				return ctx.Err()
			}
		}
		select {
		case received = <-signals:
		case <-time.After(containedStopPoll):
		}
	case received = <-signals:
	case <-ctx.Done():
		cancelErr = ctx.Err()
	}
	if !clientLost {
		select {
		case clientErr = <-done:
			clientLost = true
			if clientErr == nil {
				clientErr = confirmContainedClientSuccess(stopCtx, unit)
				if clientErr == nil {
					return cancelErr
				}
			}
		case <-time.After(containedStopPoll):
		}
	}

	// A tool that finished on its own keeps its status even if the
	// signal raced with the client's result.
	var exit *exec.ExitError
	if clientLost && cancelErr == nil && errors.As(clientErr, &exit) && exit.Exited() {
		if running, err := containedServiceRunning(stopCtx, unit); err == nil && !running {
			return clientErr
		}
	}

	stopErr := stopContainedService(stopCtx, unit, received, signals)
	if clientLost {
		return interruptedError(errors.Join(clientErr, stopErr, cancelErr), received)
	}
	select {
	case clientErr = <-done:
		if stopErr == nil {
			if clientErr == nil {
				clientErr = confirmContainedClientSuccess(stopCtx, unit)
			}
			if clientErr != nil {
				// The client may have submitted the service after the first look.
				stopErr = stopContainedService(stopCtx, unit, received, signals)
			}
		}
		return errors.Join(clientErr, stopErr, cancelErr)
	case <-signals: // A second interrupt ends the wait.
	case <-time.After(containedInterruptGrace):
	}
	// The signal came before systemd had the service, or the client is stuck.
	// Look again once it is gone, in case it started the service after all.
	killClient()
	clientErr = <-done
	stopErr = errors.Join(stopErr, stopContainedService(stopCtx, unit, syscall.SIGKILL, signals))
	return interruptedError(errors.Join(clientErr, stopErr, cancelErr), received)
}

// The PTY client can leave its event loop on a signal with a cached success
// result while the service itself is still running.
func confirmContainedClientSuccess(ctx context.Context, unit string) error {
	state, err := containedServiceState(ctx, unit)
	if err != nil {
		return err
	}
	switch state {
	case "inactive":
		return nil
	case "failed":
		return fmt.Errorf("contained service %s failed", unit)
	default:
		return fmt.Errorf("systemd-run client exited before contained service %s stopped", unit)
	}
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

// stopContainedService forwards the signal, then confirms the resulting stop.
func stopContainedService(ctx context.Context, unit string, received os.Signal, more <-chan os.Signal) error {
	running, err := containedServiceRunning(ctx, unit)
	if err == nil && !running {
		return nil
	}
	sig, ok := received.(syscall.Signal)
	if !ok {
		sig = syscall.SIGTERM
	}
	if sig != syscall.SIGKILL {
		_, _ = containedAgentSystemctl(ctx, "kill", "--kill-whom=all", fmt.Sprintf("--signal=%d", int(sig)), unit)
		if stopped, err := waitContainedServiceStopped(ctx, unit, containedInterruptGrace, more); err == nil && stopped {
			return nil
		}
	}
	_, killErr := containedAgentSystemctl(ctx, "kill", "--kill-whom=all", "--signal=SIGKILL", unit)
	if running, err := containedServiceRunning(ctx, unit); err == nil && !running {
		return nil
	}
	// A signal cannot cancel an enqueued start with no process yet. A stop
	// job replaces the pending start and covers a failed signal request.
	_, stopErr := containedAgentSystemctl(ctx, "stop", "--no-block", unit)
	stopped, err := waitContainedServiceStopped(ctx, unit, containedStopTimeout, nil)
	if err == nil && stopped {
		return nil
	}
	return errors.Join(fmt.Errorf("%w for %s. Run sudo systemctl stop %s", errContainedCleanupUnconfirmed, unit, unit), killErr, stopErr, err)
}

func waitContainedServiceStopped(ctx context.Context, unit string, limit time.Duration, more <-chan os.Signal) (bool, error) {
	waitCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	ticker := time.NewTicker(containedStopPoll)
	defer ticker.Stop()
	for {
		running, err := containedServiceRunning(waitCtx, unit)
		if err != nil {
			return false, err
		}
		if !running {
			return true, nil
		}
		select {
		case <-more:
			return false, nil
		case <-waitCtx.Done():
			return false, waitCtx.Err()
		case <-ticker.C:
		}
	}
}

func containedServiceRunning(ctx context.Context, unit string) (bool, error) {
	state, err := containedServiceState(ctx, unit)
	return state != "inactive" && state != "failed", err
}

func containedServiceState(ctx context.Context, unit string) (string, error) {
	out, err := containedAgentSystemctl(ctx, "show", "--all", "--property=ActiveState,Job", unit)
	if err != nil {
		return "", fmt.Errorf("can't tell whether the contained tool in %s has stopped (check: systemctl status %s): %w", unit, unit, err)
	}
	var state, job string
	var sawJob bool
	for line := range strings.SplitSeq(out, "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "ActiveState":
			state = value
		case "Job":
			job, sawJob = value, true
		}
	}
	if state == "" || !sawJob {
		return "", fmt.Errorf("can't tell whether the contained tool in %s has stopped: incomplete manager state", unit)
	}
	// An inactive unit with a pending job can still start.
	if job != "" {
		return "pending", nil
	}
	return state, nil
}
