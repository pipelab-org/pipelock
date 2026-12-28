// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"os"
	"path/filepath"
)

// standaloneInitEnv signals the child is in standalone sandbox-init mode
// (with bridge proxy, unlike MCP mode which uses syscall.Exec).
const standaloneInitEnv = "__PIPELOCK_SANDBOX_STANDALONE"

// The probe uses the standalone init entry point without a target command.
const (
	networkProbeArg    = "--pipelock-check-private-network"
	networkProbeOK     = "loopback ready"
	networkProbeDenied = "loopback denied"
	selfNetNS          = "/proc/self/ns/net"
)

const (
	standaloneGuardDeclarationEnv = "__PIPELOCK_SANDBOX_GUARD_DECLARATION"
	standaloneGuardProfileEnv     = "__PIPELOCK_SANDBOX_GUARD_PROFILE"
	standaloneGuardPolicyHashEnv  = "__PIPELOCK_SANDBOX_GUARD_POLICY_HASH"
	standaloneCommandJSONEnv      = "__PIPELOCK_SANDBOX_COMMAND_JSON"
)

// sandboxSocketEnv carries the parent Unix socket path used by sandbox
// bridge mode. The child-side loopback proxy forwards connections there.
const sandboxSocketEnv = "__PIPELOCK_SANDBOX_SOCKET"

// sandboxAuditFileEnv is the audit file the parent already opened. The child
// checks it against the filesystem grants it adds and does not pass it on.
const sandboxAuditFileEnv = "__PIPELOCK_SANDBOX_AUDIT_FILE"

// IsStandaloneInitMode returns true if the current process is a re-exec'd
// standalone sandbox child.
func IsStandaloneInitMode() bool {
	return os.Getenv(standaloneInitEnv) == "1"
}

// bringUpLoopback brings up the loopback interface inside a new network
// namespace using raw netlink syscalls. No external tools required - works
// in minimal containers without iproute2.
func bringUpLoopback() error {
	return loopbackUp()
}

// ProxySocketPath returns the Unix socket path for the parent's proxy,
// scoped to the given sandbox directory.
func ProxySocketPath(sandboxDir string) string {
	return filepath.Join(sandboxDir, "proxy.sock")
}
