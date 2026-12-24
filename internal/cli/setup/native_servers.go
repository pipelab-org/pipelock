// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

const skipServerFlag = "skip-server"

func addSkipServerFlag(cmd *cobra.Command) {
	cmd.Flags().StringArray(skipServerFlag, nil, "leave a named MCP server native (repeatable)")
}

type nativeServers struct {
	requested     map[string]bool
	available     map[string]bool
	wrappedRemote bool
	committed     []restoredServer // already written, for a later failure to name
	unsandboxed   map[string]bool
}

// restoredServer is one server a file leaves native.
type restoredServer struct {
	entry       string
	unsandboxed bool // its wrapper ran it in Pipelock's sandbox
}

func newNativeServers(cmd *cobra.Command) *nativeServers {
	names, _ := cmd.Flags().GetStringArray(skipServerFlag)
	s := &nativeServers{requested: make(map[string]bool), available: make(map[string]bool), unsandboxed: make(map[string]bool)}
	for _, name := range names {
		s.requested[name] = true
	}
	return s
}

func (s *nativeServers) add(name string) {
	if s != nil && len(s.requested) != 0 {
		s.available[name] = true
	}
}

func (s *nativeServers) skip(name string) bool {
	return s != nil && s.requested[name]
}

func (s *nativeServers) validate() error {
	for _, name := range slices.Sorted(maps.Keys(s.requested)) {
		if !s.available[name] {
			available := "(none)"
			if len(s.available) > 0 {
				names := slices.Sorted(maps.Keys(s.available))
				for i, choice := range names {
					names[i] = fmt.Sprintf("%q", choice)
				}
				available = strings.Join(names, ", ")
			}
			return fmt.Errorf("--%s: unknown server %q (available servers: %s)", skipServerFlag, name, available)
		}
	}
	return nil
}

// reportCommitted names what already changed when a later step failed.
func (s *nativeServers) reportCommitted(cmd *cobra.Command) {
	for _, restored := range s.committed {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Before the error, server %s was left native. Pipelock does not scan its MCP traffic unless the client routes it through the proxy.\n", restored.entry)
		if restored.unsandboxed {
			reportLostSandbox(cmd, restored.entry)
		}
	}
}

func (s *nativeServers) report(cmd *cobra.Command, dryRun bool) {
	for _, name := range slices.Sorted(maps.Keys(s.requested)) {
		if dryRun {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Would leave server %q native. Pipelock does not scan its MCP traffic unless the client routes it through the proxy.\n", name)
		} else {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Server %q left native. Pipelock does not scan its MCP traffic unless the client routes it through the proxy.\n", name)
		}
		if s.unsandboxed[name] {
			reportLostSandbox(cmd, fmt.Sprintf("%q", name))
		}
	}
	if s.wrappedRemote {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "If a remote server uses the client's own sign-in, rerun install with --%s NAME.\n", skipServerFlag)
	}
}

func reportLostSandbox(cmd *cobra.Command, entry string) {
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Server %s also loses the sandbox its wrapper ran it in.\n", entry)
}

// noteSandbox records a restored server whose wrapper, started with args, ran
// it in Pipelock's sandbox.
func (s *nativeServers) noteSandbox(name string, args []string) bool {
	lost := argsSandboxed(args)
	if lost {
		s.unsandboxed[name] = true
	}
	return lost
}

type nativeServerUnwrap func(map[string]interface{}, string, string) (map[string]interface{}, *sidecarOp, error)

func restoreNamedServers(s *nativeServers, servers map[string]map[string]interface{}, path string, unwrap nativeServerUnwrap) ([]sidecarOp, bool, error) {
	var cleanup []sidecarOp
	changed := false
	for name, server := range servers {
		if !s.skip(name) {
			continue
		}
		restore, err := shouldRestoreNativeServer(name, server)
		if err != nil {
			return nil, false, err
		}
		if !restore {
			continue
		}
		restored, op, err := unwrap(server, path, name)
		if err != nil {
			return nil, false, fmt.Errorf("restoring server %q: %w", name, err)
		}
		s.noteSandbox(name, wrapperArgs(server))
		servers[name] = restored
		changed = true
		if op != nil {
			cleanup = append(cleanup, *op)
		}
	}
	return cleanup, changed, nil
}

// wrapperArgs returns a wrapper's arguments. OpenCode keeps the whole command
// line in "command", which is a string for every other client.
func wrapperArgs(server map[string]interface{}) []string {
	if line := interfaceSliceToStrings(server[mcpFieldCommand]); len(line) > 0 {
		return line
	}
	return interfaceSliceToStrings(server[mcpFieldArgs])
}

// argsSandboxed reports whether a wrapper starts its server in Pipelock's
// sandbox, through its own options before the wrapped command or through the
// config file they name. A config that no longer loads can't start the server.
func argsSandboxed(args []string) bool {
	if i := slices.Index(args, "--"); i >= 0 {
		args = args[:i]
	}
	if slices.Contains(args, "--sandbox") {
		return true
	}
	i := slices.Index(args, "--config")
	if i < 0 || i+1 >= len(args) || slices.Contains(args, "--upstream") {
		return false
	}
	cfg, err := config.Load(args[i+1])
	return err == nil && cfg.Sandbox.Enabled
}

func shouldRestoreNativeServer(name string, server map[string]interface{}) (bool, error) {
	if classifyWrapper(server) == stateNotWrapper {
		return false, nil
	}
	if !isRestorableWrapper(server) {
		return false, fmt.Errorf("restoring server %q: install did not write its Pipelock wrapper, so the original is unknown; edit that entry by hand", name)
	}
	return true, nil
}

func (s *nativeServers) addEntries(servers map[string]map[string]interface{}) {
	for name := range servers {
		s.add(name)
	}
}
