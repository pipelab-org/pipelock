// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	llsys "github.com/landlock-lsm/go-landlock/landlock/syscall"
)

// Capabilities reports what sandbox layers are available on this system.
type Capabilities struct {
	LandlockABI    int    // 0 = unavailable, 1-7 = ABI version
	UserNamespaces bool   // can create user namespaces (unprivileged)
	Seccomp        bool   // seccomp filter mode available
	MaxUserNS      int    // max_user_namespaces sysctl value
	SELinux        string // "enforcing", "permissive", "disabled", or ""
}

// Detect probes the current system for sandbox capability support.
func Detect() Capabilities {
	var c Capabilities

	// Landlock ABI version.
	if abi, err := llsys.LandlockGetABIVersion(); err == nil && abi > 0 {
		c.LandlockABI = abi
	}

	// User namespaces: try a quick unshare probe.
	c.UserNamespaces = probeUserNamespace()

	// Max user namespaces sysctl.
	if data, err := os.ReadFile("/proc/sys/user/max_user_namespaces"); err == nil {
		if val, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
			c.MaxUserNS = val
		}
	}

	// Seccomp is available only when this binary includes Pipelock's filter
	// and the kernel exposes seccomp support.
	if seccompFilterSupportedByBuild() {
		if data, err := os.ReadFile("/proc/self/status"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "Seccomp:") {
					// Value 0 = disabled, 1 = strict, 2 = filter. The field
					// existing means the kernel supports seccomp.
					c.Seccomp = true
					break
				}
			}
		}
	}

	// SELinux status.
	ctx := context.Background()
	if data, err := exec.CommandContext(ctx, "getenforce").Output(); err == nil {
		c.SELinux = strings.TrimSpace(strings.ToLower(string(data)))
	}

	return c
}

const namespaceProbeTimeout = 2 * time.Second

// probeUserNamespace attempts to create a user namespace via clone.
// Returns true if the kernel allows unprivileged user namespace creation.
func probeUserNamespace() bool {
	// Fork a child with CLONE_NEWUSER. If it succeeds, user namespaces work.
	// The child immediately exits.
	r, _, errno := syscall.RawSyscall6(
		syscall.SYS_CLONE,
		uintptr(syscall.CLONE_NEWUSER|syscall.SIGCHLD),
		0, 0, 0, 0, 0,
	)
	if errno != 0 {
		return false
	}
	if r == 0 {
		// Child: exit immediately.
		syscall.Exit(0)
	}
	return waitForUserNamespaceProbeChild(int(r), namespaceProbeTimeout) //nolint:gosec // G115: clone returns pid which fits in int
}

func waitForUserNamespaceProbeChild(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	var ws syscall.WaitStatus
	for {
		waited, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		switch {
		case waited == pid:
			return true
		case err != nil && err != syscall.EINTR:
			return false
		}

		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			_, _ = syscall.Wait4(pid, &ws, 0, nil)
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// probePrivateNetwork exercises the launcher's namespace setup without a
// workspace, workload, proxy listener, or any caller-supplied environment.
func probePrivateNetwork(strict bool) error {
	parent, err := os.Open(selfNetNS)
	if err != nil {
		return fmt.Errorf("open parent network namespace: %w", err)
	}
	defer func() { _ = parent.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), namespaceProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", networkProbeArg)
	cmd.Env = []string{standaloneInitEnv + "=1"}
	cmd.ExtraFiles = []*os.File{parent}
	cmd.SysProcAttr = sandboxProcessAttrs(true, strict)
	return runPrivateNetworkProbe(ctx, cmd)
}

func runPrivateNetworkProbe(ctx context.Context, cmd *exec.Cmd) error {
	output, err := cmd.Output()
	if ctx.Err() != nil {
		return fmt.Errorf("private network check: %w", ctx.Err())
	}
	if err != nil {
		return privateNetworkProbeError(output, err)
	}
	if string(output) != networkProbeOK {
		return errors.New("private network check did not confirm loopback setup")
	}
	return nil
}

// privateNetworkProbeError keeps the probe's own message, because its exit
// status alone doesn't tell the operator what to fix.
func privateNetworkProbeError(output []byte, err error) error {
	if string(output) == networkProbeDenied {
		return errors.New("the host denied loopback setup in the private network (check AppArmor or container policy)")
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		detail, _, _ := strings.Cut(strings.TrimSpace(string(exitErr.Stderr)), "\n")
		if detail != "" {
			return fmt.Errorf("private network and loopback setup failed: %s: %w", detail, err)
		}
	}
	return fmt.Errorf("private network and loopback setup failed: %w", err)
}

// Summary returns a human-readable summary of available capabilities.
func (c Capabilities) Summary() string {
	var parts []string

	if c.LandlockABI > 0 {
		parts = append(parts, fmt.Sprintf("Landlock ABI v%d", c.LandlockABI))
	} else {
		parts = append(parts, "Landlock: unavailable")
	}

	if c.UserNamespaces {
		parts = append(parts, "user namespaces: available")
	} else {
		parts = append(parts, "user namespaces: unavailable")
	}

	if c.Seccomp {
		parts = append(parts, "seccomp: available")
	} else {
		parts = append(parts, "seccomp: unavailable")
	}

	return strings.Join(parts, ", ")
}
