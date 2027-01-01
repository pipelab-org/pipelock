# Using Pipelock with JetBrains IDEs

Pipelock wraps Junie MCP server configurations through its MCP proxy, scanning
all tool calls and responses bidirectionally. Works with IntelliJ IDEA, PyCharm,
WebStorm, GoLand, and any JetBrains IDE that uses Junie.

## Quick Start

```bash
# 1. Install pipelock (requires Go 1.26+)
git clone --branch v3.10.0 --depth 1 https://github.com/pipelab-org/pipelock.git
make -C pipelock install
# or (macOS): brew install luckyPipewrench/tap/pipelock

# 2. Wrap supported Junie MCP servers (user-level)
pipelock jetbrains install

# 3. Restart your JetBrains IDE

# 4. Verify protection
pipelock discover
```

## What Gets Scanned

Once installed, pipelock sits between your JetBrains IDE and every MCP server:

```text
JetBrains IDE  <-->  pipelock mcp proxy  <-->  MCP Server
  (Junie)            (scan both directions)     (subprocess)
```

The wrapper runs the MCP checks your config turns on: DLP pattern matching,
opt-in wording rules, tool drift checks, chain detection, and session binding.

## Install Options

```bash
# User-level (default, visible to pipelock discover)
pipelock jetbrains install

# Project-level (current directory only)
pipelock jetbrains install --project

# Preview changes without writing
pipelock jetbrains install --dry-run

# Use a specific pipelock config
pipelock jetbrains install --config ~/.config/pipelock/pipelock.yaml
```

During install, Pipelock validates the selected config and writes the resolved
absolute path into each wrapped MCP server. Without `--config`, it uses the
standard config discovery order and prints the source it embedded.

Re-running after upgrading Pipelock also recovers and re-wraps an older Pipelock-authored entry using the current binary's invocation shape; an entry it cannot safely normalize is refused with a message identifying the file and entry, and nothing is changed.

## Remove

```bash
# Restore original configs
pipelock jetbrains remove

# Preview what would be restored
pipelock jetbrains remove --dry-run
```

## How It Works

The `jetbrains install` command reads `~/.junie/mcp/mcp.json` (or
`.junie/mcp/mcp.json` with `--project`), wraps each MCP server entry through
`pipelock mcp proxy`, and writes the modified config back. Original server
configurations are stored in a `_pipelock` metadata field for clean removal.

**Stdio servers** get their command wrapped:
```json
// Before
{"command": "node", "args": ["server.js"]}

// After
{"command": "/usr/local/bin/pipelock", "args": ["mcp", "proxy", "--", "node", "server.js"]}
```

**Environment variables:** If your MCP server config has an `env` block, pipelock adds `--env KEY` flags so the child process receives allowed values. The proxy refuses code-loading and other blocked names at startup. See [child environment restrictions](sandbox.md#child-environment-restrictions) before passing runtime settings; ordinary credentials can still pass through.

**HTTP/SSE servers** with a `type` and no custom headers are converted to stdio with `--upstream`. The installer skips servers with custom headers and prints a warning. To wrap one by hand, put one `Header-Name: value` per line in a private file. On Unix, set its mode to `0600`. On Windows, restrict access with file permissions. Run `pipelock mcp proxy --config <config> --upstream <url> --header-file <path>`.

The installer leaves an entry with a `url` and no `type` or `command` in place and prints a warning. Pipelock doesn't check that server's traffic. If the IDE doesn't sign in to the server itself, replace the entry with one that runs `pipelock mcp proxy --config <config> --upstream <url>`. If the entry has custom headers, add `--header-file <path>` using the file format above.

In both commands, `<config>` is the path the installer prints. `mcp proxy` doesn't search for a saved config, so without `--config` it runs on built-in defaults. Leave the flag out only if the installer reports built-in defaults.

`pipelock jetbrains install` converts remote entries that have a `type` and no `headers`, so a server that uses the client's own sign-in can no longer sign in. Put that entry back to its original remote form after each install, and see [remote MCP sign-in](claude-code.md#remote-mcp-servers-that-use-the-clients-own-sign-in).

## Limitations

- **Header passthrough:** the installer cannot wrap HTTP/SSE servers that send
  custom headers. Use the manual command above with `--header-file` and the
  selected `--config` when the installer reports a config path.
- **Project-local configs** are not visible to `pipelock discover`. The default
  user-level install (omit `--project`) is visible to discover.
- **IDE restart required** after install or remove. Junie reads MCP config at
  startup.
