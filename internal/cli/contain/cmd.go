// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"github.com/spf13/cobra"
)

// Cmd returns the `pipelock contain` cobra command tree.
func Cmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "contain",
		Short: "Set up and check managed tool launches on Linux",
		Long: `Run registered tools under a separate Linux account with a private
network. The operator starts the tool as pipelock-agent. The system
proxy runs as pipelock-proxy. Check file access separately.

Installing the proxy alone leaves ordinary programs on their existing
network. Use pipelock exec to point a cooperative tool at a running
proxy. For one Linux command with its own proxy, see pipelock sandbox.

Subcommands:
  install     Create users, systemd unit, nft rules, wrappers, sudoers.
  upgrade     Download, verify, replace, re-pin, restart, verify (one command).
  run         Verify containment, then launch a registered agent tool.
  audit-workspace
              Compare workspace control paths against a local baseline.
  verify      Check the installation and report incomplete measurements.
  doctor      Test common clients and show how to fix failures.
  view        Connect a VNC client to the contained display.
  rollback    Undo install (idempotent).
  add-tool    Drop a new /usr/local/bin/plk-<name> wrapper.
  grant-workspace
              Grant pipelock-agent ACL access to a project directory.
  revoke-workspace
              Revoke pipelock-agent ACL access from a project directory.
  list-workspaces
              List recorded workspace grants (path, mode, owner, expiry, status).
  ca-refresh  Rebuild the combined CA bundle after a CA rotation.

Run pipelock contain install --dry-run as root to see which changes
need permission.
The verify and doctor checks leave a stopped system service stopped.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.AddCommand(
		verifyCmd(),
		doctorCmd(),
		runCmd(),
		auditWorkspaceCmd(),
		servicePostureCmd(),
		installCmd(),
		rollbackCmd(),
		addToolCmd(),
		explainCmd(),
		grantWorkspaceCmd(),
		revokeWorkspaceCmd(),
		listWorkspacesCmd(),
		caRefreshCmd(),
		reloadNFTRulesCmd(),
		netnsForwardCmd(),
		netnsAssertCmd(),
		viewerCmd(),
		viewCmd(),
		upgradeCmd(),
		launchPropertiesCmd(),
	)

	return cmd
}
