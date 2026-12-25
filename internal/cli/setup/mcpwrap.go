// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/luckyPipewrench/pipelock/internal/mcpwrap"
)

// MCP server JSON field keys used across wrap/unwrap operations.
const (
	mcpFieldCommand  = "command"
	mcpFieldArgs     = "args"
	mcpSubcommand    = "mcp"
	proxySubcommand  = "proxy"
	mcpFieldURL      = "url"
	mcpFieldHeaders  = "headers"
	mcpFieldType     = "type"
	mcpFieldPipelock = "_pipelock"
	// mcpHTTPWrapType is the transport label given to a remote child recovered
	// from a foreign wrapper, so command/args installers whose wrap routes HTTP
	// by an explicit type (JetBrains, VS Code) send it down their HTTP branch.
	// Installers that infer the transport from url-presence pass "".
	mcpHTTPWrapType = "http"
)

// mcpConfig is a generic MCP config file with a server map under a
// configurable key. Unknown top-level fields are preserved.
type mcpConfig struct {
	Servers map[string]map[string]interface{}
}

// readMCPConfig reads and parses an MCP config file. Returns an empty config
// if the file doesn't exist.
func readMCPConfig(path, serversKey string) (*mcpConfig, []byte, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		if os.IsNotExist(err) {
			return &mcpConfig{Servers: make(map[string]map[string]interface{})}, nil, nil
		}
		return nil, nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, nil, fmt.Errorf("parsing %s: %w", path, err)
	}

	cfg := &mcpConfig{Servers: make(map[string]map[string]interface{})}
	if serversRaw, ok := raw[serversKey]; ok {
		if err := json.Unmarshal(serversRaw, &cfg.Servers); err != nil {
			return nil, nil, fmt.Errorf("parsing %s servers: %w", path, err)
		}
	}

	return cfg, data, nil
}

// marshalMCPConfig marshals the config while preserving unknown top-level
// fields from the original file data.
func marshalMCPConfig(originalData []byte, cfg *mcpConfig, serversKey string) ([]byte, error) {
	if len(originalData) > 0 {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(originalData, &raw); err == nil && raw != nil {
			serversJSON, err := json.Marshal(cfg.Servers)
			if err != nil {
				return nil, err
			}
			raw[serversKey] = serversJSON
			output, err := json.MarshalIndent(raw, "", "  ")
			if err != nil {
				return nil, err
			}
			return append(output, '\n'), nil
		}
	}

	// No original data or parse failed: build from scratch.
	wrapper := map[string]interface{}{serversKey: cfg.Servers}
	output, err := json.MarshalIndent(wrapper, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(output, '\n'), nil
}

// wrapMCPServer wraps a single MCP server entry through pipelock mcp proxy.
// Works for any IDE config format that uses command/args (stdio) or url (HTTP).
func wrapMCPServer(server map[string]interface{}, exe, configFile string, sandbox bool, workspace string) (map[string]interface{}, *pipelockMeta, error) {
	// Normalize a foreign wrapper (one written by a pipelock at a different path)
	// down to the bare child it wraps, so we re-wrap the ORIGINAL command through
	// this binary instead of nesting one proxy invocation inside another.
	server, err := normalizeForeignWrapper(server, mcpHTTPWrapType)
	if err != nil {
		return nil, nil, err
	}

	serverType, _ := server[mcpFieldType].(string)
	typeOmitted := serverType == ""
	if typeOmitted {
		serverType = vsTypeStdio
	}

	result := make(map[string]interface{})
	for k, v := range server {
		switch k {
		case mcpFieldCommand, mcpFieldArgs, mcpFieldURL, mcpFieldHeaders, mcpFieldType:
			// Replaced below.
		default:
			result[k] = v
		}
	}

	meta := &pipelockMeta{OriginalType: serverType, TypeOmitted: typeOmitted}
	envFlags := buildEnvFlags(server)

	if serverType == vsTypeStdio {
		originalCmd, _ := server[mcpFieldCommand].(string)
		if originalCmd == "" {
			if url, _ := server[mcpFieldURL].(string); url != "" && typeOmitted {
				// The entry could rely on the client's own sign-in, which
				// wrapping would end, and nothing in it says so either way.
				cmdHint := "pipelock mcp proxy --upstream URL"
				if headers, ok := server[mcpFieldHeaders].(map[string]interface{}); ok && len(headers) > 0 {
					cmdHint += " --header-file PATH"
				}
				// mcp proxy doesn't look for a saved config on its own, so a
				// hand-written entry needs the one the installer would embed.
				if configFile != "" {
					cmdHint += ` --config "` + configFile + `"`
				}
				return nil, nil, errors.New("it has a url but no type or command, so it is left as is and Pipelock doesn't check its traffic. " +
					"If this client doesn't sign in to the server itself, replace the entry with one that runs: " + cmdHint)
			}
			return nil, nil, fmt.Errorf("stdio server missing command")
		}
		originalArgs := interfaceSliceToStrings(server[mcpFieldArgs])

		meta.OriginalCommand = originalCmd
		meta.OriginalArgs = originalArgs

		args := []string{"mcp", "proxy"}
		if configFile != "" {
			args = append(args, "--config", configFile)
		}
		if sandbox {
			args = append(args, "--sandbox")
			if workspace != "" {
				args = append(args, "--workspace", workspace)
			}
		}
		args = append(args, envFlags...)
		args = append(args, "--")
		args = append(args, originalCmd)
		args = append(args, originalArgs...)

		result[mcpFieldType] = vsTypeStdio
		result[mcpFieldCommand] = exe
		result[mcpFieldArgs] = args
	} else if isVscodeHTTPType(serverType) {
		originalURL, _ := server[mcpFieldURL].(string)
		if originalURL == "" {
			return nil, nil, fmt.Errorf("%s server missing url", serverType)
		}

		if sandbox {
			_, _ = fmt.Fprintf(os.Stderr, "warning: --sandbox skipped for %s server (no subprocess to sandbox)\n", serverType)
		}

		meta.OriginalURL = originalURL
		if headers, ok := server[mcpFieldHeaders].(map[string]interface{}); ok && len(headers) > 0 {
			// mcp proxy --upstream does not yet support header passthrough.
			// Reject rather than silently generating a broken wrapper.
			return nil, nil, fmt.Errorf(
				"%s server has headers that cannot be passed through pipelock's MCP proxy; "+
					"use env var passthrough (--env) with a server that reads auth from environment instead",
				serverType)
		}

		args := []string{"mcp", "proxy"}
		if configFile != "" {
			args = append(args, "--config", configFile)
		}
		args = append(args, envFlags...)
		args = append(args, "--upstream", originalURL)

		result[mcpFieldType] = vsTypeStdio
		result[mcpFieldCommand] = exe
		result[mcpFieldArgs] = args
	} else {
		return nil, nil, fmt.Errorf("unsupported server type %q", serverType)
	}

	return result, meta, nil
}

// unwrapMCPServer restores a server from its pipelock metadata.
func unwrapMCPServer(server map[string]interface{}) (map[string]interface{}, error) {
	metaRaw, ok := server[mcpFieldPipelock]
	if !ok {
		return server, nil
	}

	metaJSON, err := json.Marshal(metaRaw)
	if err != nil {
		return nil, fmt.Errorf("reading _pipelock metadata: %w", err)
	}
	var meta pipelockMeta
	if err := json.Unmarshal(metaJSON, &meta); err != nil {
		return nil, fmt.Errorf("parsing _pipelock metadata: %w", err)
	}

	result := make(map[string]interface{})
	for k, v := range server {
		switch k {
		case mcpFieldCommand, mcpFieldArgs, mcpFieldURL, mcpFieldHeaders, mcpFieldType, mcpFieldPipelock:
			// Replaced/removed below.
		default:
			result[k] = v
		}
	}

	switch meta.OriginalType {
	case vsTypeStdio:
		if meta.OriginalCommand == "" {
			return nil, fmt.Errorf("invalid _pipelock metadata: missing original_command")
		}
	case "":
		return nil, fmt.Errorf("invalid _pipelock metadata: missing original_type")
	default:
		if meta.OriginalURL == "" {
			return nil, fmt.Errorf("invalid _pipelock metadata: missing original_url for %s server", meta.OriginalType)
		}
	}

	if !meta.TypeOmitted {
		result[mcpFieldType] = meta.OriginalType
	}

	switch meta.OriginalType {
	case vsTypeStdio:
		result[mcpFieldCommand] = meta.OriginalCommand
		if len(meta.OriginalArgs) > 0 {
			result[mcpFieldArgs] = meta.OriginalArgs
		}
	default:
		result[mcpFieldURL] = meta.OriginalURL
		if len(meta.OriginalHeaders) > 0 {
			headers := make(map[string]interface{}, len(meta.OriginalHeaders))
			for k, v := range meta.OriginalHeaders {
				headers[k] = v
			}
			result[mcpFieldHeaders] = headers
		}
	}

	return result, nil
}

// wrapperState is how an MCP server entry relates to this pipelock binary. A
// single boolean cannot serve both callers: install asks whether THIS executable
// will mediate the traffic, and remove asks whether some pipelock wrapper can be
// migrated away. Answering both with one predicate is what allowed a forged entry
// to be skipped, or would strand an older wrapper permanently.
type wrapperState = mcpwrap.WrapperState

const (
	// stateNotWrapper is an entry that does not invoke the MCP proxy at all.
	stateNotWrapper = mcpwrap.WrapperNone
	// stateSelf invokes the proxy with the binary running right now, so its
	// traffic is mediated by this executable. Only this state may be skipped.
	stateSelf = mcpwrap.WrapperSelf
	// stateForeignWrapper is shaped like a proxy invocation run by some other
	// binary. That may be a pipelock built at a different path, or an
	// attacker-authored config naming its own binary "pipelock". The installer
	// cannot tell those apart and must not skip either.
	stateForeignWrapper = mcpwrap.WrapperForeign
)

// classifyWrapper decides which state an entry is in from its own invocation.
//
// The binary is compared by FILE IDENTITY, not by name. A basename check was the
// original form and is a fail-open: any project config can name an
// attacker-controlled binary "pipelock", add leading "mcp proxy" arguments, and be
// skipped by the installer, leaving that binary running with nothing in front of
// it. Reproduced before this changed, for both a relative ./tools/pipelock and a
// bare PATH-resolved pipelock.
func classifyWrapper(server map[string]interface{}) wrapperState {
	return mcpwrap.ClassifyServer(server)
}

// isWrappedBySelf reports whether an entry is already mediated by this binary. It
// is the ONLY condition under which an installer may skip an entry, because it is
// the only one that establishes the traffic is actually mediated.
//
// The _pipelock marker is deliberately not consulted. It is a value this tool
// writes, so treating its presence as proof let a forged config be skipped. The
// marker is also not REQUIRED: an entry already invoking this binary through the
// proxy stays skipped with its marker removed, rather than being wrapped twice.
func isWrappedBySelf(server map[string]interface{}) bool {
	return classifyWrapper(server) == stateSelf
}

// isRestorableWrapper reports whether an entry is a pipelock wrapper that remove
// can actually put back. It deliberately accepts a FOREIGN wrapper as well as this
// binary, because requiring identity here would strand every entry wrapped by an
// earlier pipelock installed at a different path: an operator who upgrades could
// never remove them.
//
// It does REQUIRE the restoration metadata, because restoration is driven entirely
// by that metadata. Accepting a proxy-shaped entry without it produced a false
// success: unwrapMCPServer returns such an entry unchanged, so remove counted it,
// rewrote the config and the backup, and reported an unwrap that never happened
// while the server stayed routed through someone else's proxy. On a security tool
// a wrong success report is worse than a refusal, so this refuses and the caller
// says why.
//
// The looseness that remains is safe for choosing WHICH entries to restore and is
// not safe for everything the restore then does. In particular a metadata-supplied
// deletion target must never be honoured; see the header-sidecar note in the VS
// Code removal path.
func isRestorableWrapper(server map[string]interface{}) bool {
	if _, ok := server[mcpFieldPipelock]; !ok {
		return false
	}
	return classifyWrapper(server) != stateNotWrapper
}

// warnUnrestorableWrapper explains why remove is leaving an entry alone. There
// are two distinct causes and both were silent, which reads to the operator as
// nothing having been wrapped:
//
//   - proxy-shaped with no metadata: the entry IS mediated but nothing records
//     what it replaced, so it cannot be put back automatically.
//   - metadata on an entry that is not proxy-shaped: the marker is false. The
//     entry is not mediated, so remove has nothing to undo, and the operator
//     should learn the claim was bogus rather than trusting it.
//
// The second case is the same forged-marker shape this change stopped trusting on
// the install path. Suppressing its warning here reintroduced a silent wrong
// answer on the removal path, which is why the causes are separated rather than
// sharing one condition.
func warnUnrestorableWrapper(w io.Writer, name string, server map[string]interface{}) {
	_, marked := server[mcpFieldPipelock]
	proxyShaped := classifyWrapper(server) != stateNotWrapper
	binary := serverCommand(server)

	switch {
	case proxyShaped && !marked:
		_, _ = fmt.Fprintf(w,
			"warning: server %q runs %q with proxy arguments but carries no pipelock metadata, so the original command is unknown; leaving it unchanged, restore it by hand\n",
			name, binary)
	case marked && !proxyShaped:
		_, _ = fmt.Fprintf(w,
			"warning: server %q carries pipelock metadata but runs %q without the proxy, so the metadata is not describing a real wrap; leaving it unchanged, and nothing needs removing\n",
			name, binary)
	}
}

// isThisExecutable reports whether a command names the binary running right now,
// compared by file identity rather than by name. A bare command that does not
// resolve to a file is refused, which is correct: the installer cannot prove what
// a PATH lookup will find when the editor launches.
//
// This establishes filesystem identity and nothing more. It does not prove binary
// provenance or contents, and it cannot prevent the file changing between this
// check and the editor's launch.
func isThisExecutable(command string) bool {
	return mcpwrap.ClassifyInvocation(command, []string{mcpSubcommand, proxySubcommand}) == mcpwrap.WrapperSelf
}

// serverCommand reads the binary out of either config shape: a command string,
// or OpenCode's single command array where the binary is element zero.
func serverCommand(server map[string]interface{}) string {
	if command, ok := server[mcpFieldCommand].(string); ok {
		return command
	}
	if command := commandArgStrings(server[mcpFieldCommand]); len(command) > 0 {
		return command[0]
	}
	return ""
}

// argsBeginMCPProxy reports whether an argument list starts the MCP proxy
// subcommand.
func argsBeginMCPProxy(args []string) bool {
	return len(args) >= 2 && args[0] == mcpSubcommand && args[1] == proxySubcommand
}

// warnForeignWrapper tells the operator that an entry claimed mediation this
// binary cannot confirm. The caller wraps it regardless, so the result IS
// mediated; the warning exists so a false claim is visible rather than silently
// corrected, and so an operator who upgraded pipelock knows why an entry is being
// wrapped again.
func warnForeignWrapper(w io.Writer, name string, server map[string]interface{}) {
	switch classifyWrapper(server) {
	case stateForeignWrapper:
		binary := serverCommand(server)
		_, _ = fmt.Fprintf(w,
			"warning: server %q runs %q with proxy arguments from another binary; checking its invocation before replacing the wrapper\n",
			name, binary)
	case stateNotWrapper:
		if _, marked := server[mcpFieldPipelock]; marked {
			_, _ = fmt.Fprintf(w,
				"warning: server %q carries pipelock metadata but does not run through the proxy; wrapping it\n", name)
		}
	case stateSelf:
	}
}

// commandArgStrings reads an argument list that may be either shape. A config
// decoded from JSON yields []interface{}, while an entry produced in-process by
// wrapMCPServer holds []string. Reading only the first shape made a freshly
// wrapped entry look unwrapped to any in-process caller, which would double-wrap
// it on the next pass.
func commandArgStrings(v interface{}) []string {
	switch typed := v.(type) {
	case []string:
		return typed
	default:
		return interfaceSliceToStrings(v)
	}
}

// normalizeForeignWrapper rewrites a foreign proxy wrapper - a command/args
// entry that runs `mcp proxy ...` through a pipelock at a DIFFERENT path - into
// the bare child server it wraps, so the caller re-wraps the original command
// through this binary instead of nesting one proxy invocation inside another
// invocation. The child is read from the invocation, never from the _pipelock
// marker, so a forged marker cannot steer it.
//
// This handles the conventional command+args shape (VS Code, Cline, JetBrains,
// Continue); OpenCode's single command-array shape uses
// normalizeForeignOpenCodeWrapper.
//
// httpType, when non-empty, is written as the recovered remote server's type so
// a caller that routes HTTP by an explicit type sends it down its HTTP branch;
// callers that infer the transport from url-presence pass "".
//
// A non-foreign entry is returned unchanged. An unrecoverable wrapper (unknown
// proxy flags, a header-file credential sidecar, or an empty child) returns an
// error carrying the operator remedy, which the caller surfaces on its existing
// wrap-error path (an availability failure, not an unmediated path).
func normalizeForeignWrapper(server map[string]interface{}, httpType string) (map[string]interface{}, error) {
	if classifyWrapper(server) != stateForeignWrapper {
		return server, nil
	}
	inner, err := mcpwrap.RecoverServerInvocation(server, commandArgStrings(server[mcpFieldArgs]))
	if err != nil {
		if errors.Is(err, mcpwrap.ErrNotProxyInvocation) {
			// Classified foreign but not a command/args-shaped proxy invocation;
			// leave it for the wrap path to reject on its own terms.
			return server, nil
		}
		return nil, err
	}

	bare := passthroughServerFields(server)
	switch inner.Transport {
	case mcpwrap.TransportUpstream:
		bare[mcpFieldURL] = inner.UpstreamURL
		if httpType != "" {
			bare[mcpFieldType] = httpType
		}
	default:
		bare[mcpFieldCommand] = inner.Command
		if len(inner.Args) > 0 {
			bare[mcpFieldArgs] = stringsToInterfaces(inner.Args)
		}
	}
	return bare, nil
}

// normalizeForeignOpenCodeWrapper is normalizeForeignWrapper for OpenCode's
// single command-array shape, where the wrapping binary is element zero of the
// command array and the recovered stdio child is rebuilt as an array.
func normalizeForeignOpenCodeWrapper(server map[string]interface{}) (map[string]interface{}, error) {
	if classifyWrapper(server) != stateForeignWrapper {
		return server, nil
	}
	command := commandArgStrings(server[mcpFieldCommand])
	if len(command) == 0 {
		return server, nil
	}
	inner, err := mcpwrap.RecoverServerInvocation(server, command[1:])
	if err != nil {
		if errors.Is(err, mcpwrap.ErrNotProxyInvocation) {
			return server, nil
		}
		return nil, err
	}

	bare := passthroughServerFields(server)
	switch inner.Transport {
	case mcpwrap.TransportUpstream:
		bare[mcpFieldURL] = inner.UpstreamURL
	default:
		rebuilt := make([]interface{}, 0, len(inner.Args)+1)
		rebuilt = append(rebuilt, inner.Command)
		for _, a := range inner.Args {
			rebuilt = append(rebuilt, a)
		}
		bare[mcpFieldCommand] = rebuilt
	}
	return bare, nil
}

// stringsToInterfaces reconstructs the []interface{} shape a JSON/YAML decode
// produces, so a recovered child server is indistinguishable from a freshly read
// one and the installers' args readers (which expect []interface{}) handle it.
func stringsToInterfaces(in []string) []interface{} {
	out := make([]interface{}, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// passthroughServerFields copies every field that describes the server rather
// than its wrapping - env and any host-specific extras - while dropping the
// transport fields (rebuilt from the recovered child) and the _pipelock marker
// (discarded, since normalization is metadata-free).
func passthroughServerFields(server map[string]interface{}) map[string]interface{} {
	bare := make(map[string]interface{}, len(server))
	for k, v := range server {
		switch k {
		case mcpFieldCommand, mcpFieldArgs, mcpFieldURL, mcpFieldHeaders, mcpFieldType, mcpFieldPipelock:
			// Replaced from the recovered child, or discarded.
		default:
			bare[k] = v
		}
	}
	return bare
}

func isNormalizationFailure(err error) bool {
	return errors.Is(err, mcpwrap.ErrCannotNormalize)
}
