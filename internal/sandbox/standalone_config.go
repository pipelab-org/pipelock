// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"context"
	"net"
	"strconv"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func standaloneChildTempDir(pid int) string {
	return "/tmp/pipelock-sandbox-" + strconv.Itoa(pid)
}

func (cfg StandaloneLaunchConfig) requiresNetworkNamespace() bool {
	return cfg.RequireNetNS || !cfg.BestEffort
}

// StandaloneLaunchConfig configures the standalone sandbox launcher.
type StandaloneLaunchConfig struct {
	// Ctx controls the child's lifetime.
	Ctx context.Context
	// Command is the command and arguments to execute inside the sandbox.
	Command []string
	// Workspace is the resolved absolute workspace path.
	Workspace string
	// AuditFile is the absolute audit log the parent records to, or empty
	// when this launch does not record one. The child rechecks it against
	// the grants added after the parent check.
	AuditFile string
	// Policy overrides the default sandbox policy.
	Policy *Policy
	// Strict enables strict containment.
	Strict bool
	// BestEffort permits supported degraded containment.
	BestEffort bool
	// BridgeIdleTimeout bounds how long a bridged connection may carry no bytes
	// in either direction. Zero uses DefaultBridgeIdleTimeout.
	BridgeIdleTimeout time.Duration
	// BestEffortReason and BestEffortExpiry authorize an advisory network
	// override at launch admission. Expiry never terminates a running child;
	// each later launch needs a fresh authorization.
	BestEffortReason string
	BestEffortExpiry string
	// RequireNetNS rejects launches without a network namespace.
	RequireNetNS bool
	// ExtraEnv contains additional KEY=VALUE pairs for the child.
	ExtraEnv []string
	// DeveloperEnvironment is transported over an anonymous pipe.
	DeveloperEnvironment []string
	// UseDeveloperEnvironment selects DeveloperEnvironment.
	UseDeveloperEnvironment bool
	// ProxyHandler handles each connection from the sandboxed command. Its
	// context ends when the command has exited and the launcher is shutting
	// down; the handler must then release both ends of any tunnel.
	ProxyHandler func(context.Context, net.Conn)
	// RequireProxyHandler rejects a nil ProxyHandler before child start.
	RequireProxyHandler bool
	// GuardDeclaration enables the Linux-only final pre-exec Guard helper.
	GuardDeclaration *config.Guard
	// GuardProfile selects the declaration profile.
	GuardProfile string
	// GuardPolicyHash binds the canonical runtime configuration.
	GuardPolicyHash string
	// GuardAppliedPreExec receives the parent-created temporary directory and
	// proof that the helper applied the filesystem ruleset before attempting
	// exec. Pipe completion cannot prove that the operator command started;
	// returning an error terminates the launch.
	GuardAppliedPreExec func(tempDir string, proof []byte) error
}
