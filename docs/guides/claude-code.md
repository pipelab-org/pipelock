# Using Pipelock with Claude Code

Pipelock sits between Claude Code and MCP servers. It checks mediated traffic
for secret leaks, blocked destinations, and tool rules you set. It doesn't
detect prompt injection. Built-in phrase rules are off unless you opt in.
This guide covers both MCP proxy mode and HTTP fetch proxy mode.

## Quick Start

```bash
# 1. Install pipelock
git clone --branch v3.9.0 --depth 1 https://github.com/pipelab-org/pipelock.git
make -C pipelock install

# 2. Verify it works
pipelock version

# 3. Generate a config from the Claude Code preset
pipelock generate config --preset claude-code -o pipelock.yaml

# 4. Wrap an MCP server with it
pipelock mcp proxy --config pipelock.yaml -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

## MCP Proxy Mode

Pipelock wraps any MCP server as a stdio proxy with bidirectional scanning.
Client requests are scanned for DLP leaks, and by any wording rules that are on, in tool arguments.
Server responses are checked for secrets and for wording rules that are on before forwarding to the client.
Tool descriptions are tracked for rug-pull changes and lookalike names.

```text
# Local subprocess (stdio)
Claude Code  <-->  pipelock mcp proxy  <-->  MCP Server
  (client)         (scan both directions)     (subprocess)

# Remote server (Streamable HTTP)
Claude Code  <-->  pipelock mcp proxy --upstream  <-->  Remote MCP Server
  (client)         (scan both directions)                (HTTP)
```

### How It Works

1. Pipelock starts the MCP server as a child process (or connects to `--upstream` URL)
2. Client requests (stdin) are scanned for DLP patterns, env leaks, and wording rules that are on
3. Clean requests are forwarded; flagged requests are blocked or warned per config
4. Server responses (stdout) are scanned line-by-line for secrets and for wording rules that are on
5. Clean responses are forwarded; threats trigger the configured action
6. Server stderr is forwarded to pipelock's stderr for diagnostics

### Actions

| Action | Behavior | Use When |
|--------|----------|----------|
| `warn` | Log detection, forward response unchanged. Applies only to servers with the `reasoning` [trust class](../configuration.md#response-scanning); others still block | Tuning patterns, low-risk environments |
| `block` | Replace response with JSON-RPC error (-32000) | Production, unattended agents |
| `strip` | Redact matched patterns, forward modified response | When partial content is acceptable |
| `ask` | Deprecated; interactive traffic approval is retired and fails closed as `block` | Legacy configs only (migrate to `block`, `strip`, or `warn`) |

## Configuring Claude Code

### Project-Level (`.mcp.json`)

Create `.mcp.json` in your project root. This is shared via git so all team
members get the same MCP security configuration.

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "pipelock",
      "args": [
        "mcp", "proxy",
        "--config", "pipelock.yaml",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"
      ]
    }
  }
}
```

Restart Claude Code after changing `.mcp.json`. When Claude Code asks you to
approve a project MCP server, review the server and make that approval yourself.
Then use Claude Code's MCP status view and a harmless tool action to confirm it
connected. A project configuration entry is not itself a connection result.

### User-Level (`~/.claude.json`)

For personal MCP servers that shouldn't be in git:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "pipelock",
      "args": [
        "mcp", "proxy",
        "--config", "/home/you/.config/pipelock.yaml",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/you/projects"
      ]
    }
  }
}
```

### Multiple Servers

Wrap each MCP server independently:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "pipelock",
      "args": ["mcp", "proxy", "--config", "pipelock.yaml", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"]
    },
    "postgres": {
      "command": "pipelock",
      "args": ["mcp", "proxy", "--config", "pipelock.yaml", "--",
               "npx", "-y", "@modelcontextprotocol/server-postgres",
               "postgresql://localhost/mydb"]
    },
    "github": {
      "command": "pipelock",
      "args": ["mcp", "proxy", "--config", "pipelock.yaml", "--",
               "npx", "-y", "@modelcontextprotocol/server-github"]
    }
  }
}
```

### Remote MCP Servers (Streamable HTTP)

If the client signs in to the server itself, as with most hosted OAuth servers, go to [Remote MCP servers that use the client's own sign-in](#remote-mcp-servers-that-use-the-clients-own-sign-in). For a server that accepts a static token or needs no sign-in, use `--upstream` instead of `--`:

```json
{
  "mcpServers": {
    "remote-tools": {
      "command": "pipelock",
      "args": [
        "mcp", "proxy",
        "--config", "pipelock.yaml",
        "--upstream", "https://mcp.vendor.example/mcp"
      ]
    }
  }
}
```

Pipelock bridges Claude Code's stdio transport to the upstream HTTP server,
applying the same bidirectional scanning as subprocess mode. Session IDs are
tracked automatically, and a GET SSE stream is opened for server-initiated
messages when the server supports it.

If the server accepts a static bearer token you supply, add `--header-file` with the path to a private file containing one `Authorization: Bearer <token>` line. On Unix, set the file mode to `0600`. When the server answers 401 without a JSON-RPC error for this call, the client and Pipelock's log get an error that says so and names this option. That error never includes the server's own text. A JSON-RPC error body is still scanned and relayed.

#### Remote MCP servers that use the client's own sign-in

Keep the server's HTTPS URL configured directly in the client so it can sign in with OAuth. Start `pipelock run --config pipelock.yaml` with [TLS interception configured](tls-interception.md). Then launch the client and sign in as usual.

```sh
pipelock exec --config pipelock.yaml --require-intercept -- claude
```

For another client, replace `claude` with the command that starts it. See [pipelock exec](../cli/exec.md) for proxy and CA trust settings. If Pipelock logs an entropy block on the authorization request's `state` or `nonce` parameter, see [exact OAuth authorization endpoint grants](../configuration.md#fetch-proxy). A separate browser uses its own proxy and CA settings.

| | Native HTTPS through the intercepting proxy | `mcp proxy --upstream` |
|---|---|---|
| Sign-in | The client handles OAuth. | Pipelock sends the static headers you supply. The client sees a local stdio server and its remote OAuth flow never starts. |
| Scanned | HTTP request headers and bodies for secrets, and responses for wording rules that are on, according to your HTTP settings. This includes tool arguments in the request body. | MCP tool arguments, results and tool descriptions, with MCP tool policy and other [MCP checks](transport-modes.md#mcp-http-proxy-pipelock-mcp-proxy---upstream-url) as configured. |
| Outside these checks | The dedicated `mcp_input_scanning`, `mcp_tool_scanning` and `mcp_tool_policy` checks do not run. Configured [MCP HTTP taint rules](../configuration.md#taint-aware-policy-escalation-v21) can classify calls by method and tool. | The client's other HTTP traffic, such as model requests, is outside this wrapper. |
| Signed receipt for a call | Names the HTTPS destination (scheme, host and port), HTTP method and verdict. The legacy outcome also records HTTP status and response bytes. | Names the MCP tool and verdict. V3 also records the MCP method and JSON-RPC request ID. |

Pipelock writes signed receipts only when a [recorder directory and signing key](flight-recorder.md) are configured. Call receipts do not include the tool arguments. The intercepted HTTP receipt has no ID from the remote service's records. Use time and destination to match records, and treat the match as approximate.

If you put model hosts in `tls_interception.passthrough_domains`, those requests stay encrypted through Pipelock, so it cannot scan their request or response bodies. TLS interception starts off in both the defaults and the Claude Code preset. When enabled, the built-in passthrough list contains only `*.googlevideo.com`, and the Claude Code preset starts with an empty list.

Programs that ignore the proxy settings can connect directly. See [pipelock contain](../contain-cli.md) for operating-system enforcement on supported Linux setups.

## HTTP Fetch Proxy Mode

For scanning URLs fetched by Claude Code (via WebFetch or other tools), run
pipelock as an HTTP proxy server:

```bash
# Start the proxy (background or separate terminal)
pipelock run --config pipelock.yaml
```

The proxy listens on `127.0.0.1:8888` by default and exposes:

| Endpoint | Purpose |
|----------|---------|
| `/fetch?url=<target>` | Fetch a URL through the scanner |
| `/health` | Health check |

The proxy port doesn't serve `/metrics` or `/stats`. Set `metrics_listen` to serve them on a dedicated listener; see [Metrics](../metrics.md).

### Claude Code Hooks (PreToolUse)

Pipelock integrates with Claude Code's hook system to scan tool calls before
execution. The `pipelock claude setup` command installs hooks automatically:

```bash
# Install hooks in the current user's settings
pipelock claude setup

# Install hooks with an explicit policy file
pipelock claude setup --config ~/.config/pipelock/pipelock.yaml

# Or install to a project-local settings file
pipelock claude setup --project

# Preview without writing
pipelock claude setup --dry-run

# Remove hooks
pipelock claude remove
```

At install time, Pipelock validates the config path, embeds the resolved
absolute path into the generated hook command, and prints the config source. If
no standard config is available, the hook is installed with built-in defaults
and the setup output says so.

When the hook refuses a tool call, it adds one line to the config's
[audit log](../configuration.md#logging) if that log keeps blocked requests in a
file, which `pipelock init` sets up. The refusal then gives the
`pipelock explain event ID` command that explains it. To list refusals later,
run `pipelock explain event --blocked`. The line names the tool type and the
rule that refused it, not the command, path or MCP tool name. It is not signed,
and calls the hook allows are not recorded. If the line can't be written, the
call is still refused and the hook says it couldn't keep a record. Use a
writable regular file for `logging.file`. Hooks reject symbolic links at that
path, even if the proxy can write through them.

`pipelock claude setup` writes to `~/.claude/settings.json` by default.
If you set `CLAUDE_CONFIG_DIR`, use an absolute path. Setup writes to
`settings.json` in that directory, and `pipelock claude remove` checks both
that directory and `~/.claude` for Pipelock hooks from earlier installs.
It removes every Pipelock hook in `~/.claude`, including one that sessions
started without the variable still use.

If one profile's `settings.json` links directly to the other, setup and removal
update the shared file and keep the link. If both link to the same existing third
file, edit that file directly. Repair a broken link before setup
if Pipelock cannot verify its target.

For a custom profile, setup records the absolute directory in the hook command
with `--settings-dir`. The built-in [tool policy](tool-policy.md) checks
recognized file writes and edits to `settings.json`, `settings.local.json`
and `hooks/` in that directory, even if the hook starts without
`CLAUDE_CONFIG_DIR`. If the hook inherits a different absolute profile path,
the rule checks both locations.
The default hook and the Claude Code preset block those changes. If you
supply a config, it must enable the tool policy and include the control-file
rule to get that protection. The rule does not restrict arbitrary shell commands.

Before downgrading, check whether the older binary lists `--settings-dir` in
`pipelock claude hook --help`. If it doesn't, keep the compatible binary at
the path in the saved hook command or restore the previous settings before
switching binaries. Otherwise the hook can fail and block tool calls. Save a
copy of the settings before upgrading because later setup runs can replace
the `.bak` file. Older versions may not recognize the new command for removal.

Add `--project` to either command to use only `.claude/settings.json` in
the current project. Preview the same scope before
writing it. Both operations preserve unrelated settings and hooks, and a real
change saves the previous file as a one-version `.bak` backup.

```bash
# Preview and remove only Pipelock-managed hooks from the user scope.
pipelock claude remove --dry-run
pipelock claude remove

# Use this form for the current project's .claude/settings.json.
pipelock claude remove --project --dry-run
pipelock claude remove --project
```

Restart Claude Code and check the affected hooks or MCP connection after a
change. If the settings file is not usable, inspect the `.bak` alongside that
same settings file before restoring it; it contains only the version that
immediately preceded the last real setup or removal.

Hooks decide each tool call before it runs. They don't route Claude Code's network traffic through Pipelock, so an installed hook isn't proof that traffic passes through Pipelock. To route it, start `pipelock run` and launch Claude Code with `HTTPS_PROXY` pointing at it, as described in [CONNECT tunnels](transport-modes.md#connect-tunnel-via-https_proxy). That covers Claude Code and the tools it starts that honor the proxy variables; HTTPS content is scanned only with TLS interception, and a program that ignores the variables isn't covered. To route every process the agent starts, use [`pipelock contain`](../contain-cli.md).

This registers pipelock as a `PreToolUse` hook for security-relevant tools:

| Matcher | Tools | What's scanned |
|---------|-------|----------------|
| `Bash\|WebFetch\|Write\|Edit` | Built-in tools | Commands, URLs, file content for DLP and policy |
| `Read`, `Grep` | Built-in file reads | File path against the same credential-path policy as other file reads (SSH private keys, AWS credentials, `/etc/shadow` and similar; SSH public keys stay allowed), plus DLP and any enabled wording rules on every argument. A `Grep` whose target (or, with no path, the working directory) is `~/.ssh` or `~/.aws`, sits inside one, or contains one, such as your home directory, is refused. A recursive search that reaches a `.env` or `.netrc` file elsewhere is not path-checked, because the hook sees the search target, not the files the search opens |
| `NotebookEdit` | Built-in notebook edits | Notebook path and new cell content for DLP and policy, the same as `Write`/`Edit` |
| `mcp__.*` | All MCP tools | Tool arguments for DLP and wording rules that are on |

### Fail-closed defaults

`pipelock claude setup` sets `"onFailure": "block"` on its `PreToolUse` hook. With Claude Code 2.1.295 or later, Claude Code blocks the tool call if the hook can't start, crashes, is killed, times out, or returns malformed JSON or JSON that fails validation. On older versions, a hook failure can still let the tool call proceed. Run `pipelock doctor` to check the installed setting. Rerun setup with the original scope and config arguments to upgrade an existing hook. [Claude Code hooks reference](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails)

The hook fails closed (denies) on every supported input path it cannot positively classify as safe. Concretely:

- **Unsupported hook events** — any `hook_event_name` outside the supported set deny rather than fall through to allow.
- **Unknown tools** — unrecognized `tool_name` values route through the generic tool-use scanner with their full `tool_name` and `tool_input` instead of falling through to allow.
- **Malformed payloads** — missing or unparseable JSON returns a deny verdict.
- **Null tool input** — a null `tool_input` returns an explicit error rather than bypassing tool-use inspection.

The closed default applies in both `JSON-decision` mode (`permissionDecision: "deny"`) and `--exit-code` mode (exit 2). The black-box pen-test suite covers both decision modes for unsupported-event and unknown-tool paths.

The hook reads JSON from stdin and returns allow/deny decisions. An `--exit-code`
mode uses exit 0 for allow and exit 2 for deny. In that mode,
warnings and denial reasons go to stderr.

```bash
# Default mode (JSON response on stdout)
echo '{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"t1"}' | pipelock claude hook

# Exit-code mode
echo '...' | pipelock claude hook --exit-code
```

## TLS Interception

When using pipelock as an HTTP forward proxy, CONNECT tunnels are opaque by
default: pipelock only sees the hostname, not the request body or response
content. Enabling TLS interception closes this gap by performing a MITM on
HTTPS connections, giving you DLP and, when a wording rule is on, phrase checks through
CONNECT tunnels.

To enable it:

1. Generate a CA and enable TLS interception (see the [TLS Interception Guide](tls-interception.md))
2. Launch Claude Code with the running proxy's config and CA:

```bash
pipelock exec --config pipelock.yaml -- claude
```

[`pipelock exec`](../cli/exec.md) checks the running proxy before launch and sets the proxy and trust variables below. It steers cooperative clients; use containment or sandboxing for operating-system enforcement. For built-in Node HTTP/HTTPS and fetch clients, use Node 22.21+ or 24.5+.

<!-- BEGIN launchcontract:exec -->
| Variable | Value |
|---|---|
| `HTTP_PROXY` | proxy URL |
| `http_proxy` | proxy URL |
| `HTTPS_PROXY` | proxy URL |
| `https_proxy` | proxy URL |
| `ALL_PROXY` | proxy URL |
| `all_proxy` | proxy URL |
| `NO_PROXY` | explicit bypass list |
| `no_proxy` | explicit bypass list |
| `npm_config_noproxy` | explicit bypass list |
| `SSL_CERT_FILE` | combined CA bundle |
| `REQUESTS_CA_BUNDLE` | combined CA bundle |
| `CURL_CA_BUNDLE` | combined CA bundle |
| `GIT_SSL_CAINFO` | combined CA bundle |
| `CARGO_HTTP_CAINFO` | combined CA bundle |
| `PIP_CERT` | combined CA bundle |
| `NODE_EXTRA_CA_CERTS` | combined CA bundle |
| `npm_config_cafile` | combined CA bundle |
| `CODEX_CA_CERTIFICATE` | Pipelock CA file |
| `DENO_CERT` | combined CA bundle |
| `NODE_USE_ENV_PROXY` | 1 |
<!-- END launchcontract:exec -->

MCP proxy mode (stdio wrapping) and Claude Code hooks do not require TLS
interception. They scan traffic directly without certificates.

## Choosing a Config

Pipelock ships with agent-specific presets. A preset is selected when the config is
generated, with `pipelock generate config --preset <name> -o pipelock.yaml`, and the
resulting file is what `run` and `mcp proxy` take through `--config`. Run
`pipelock presets` to list them:

| Preset | Action | Entropy | Rate Limit | Best For |
|--------|--------|---------|------------|----------|
| `claude-code` | block | 5.0 | 120/min | Claude Code (unattended) |
| `cursor` | block | 5.0 | 120/min | Cursor IDE (unattended) |
| `generic-agent` | warn | 5.5 | 120/min | New agents (tuning phase) |
| `balanced` | warn | 4.5 | 60/min | General purpose |
| `strict` | block | 3.5 | 30/min | High-security environments |

Start with `generic-agent` if you're unsure. Once you've verified there
are no false positives for your workflow, switch to `claude-code` or
`strict`.

## Troubleshooting

### Claude Code can't edit `.mcp.json` or its own settings

This is deliberate. `.mcp.json`, `.claude/settings.json` and hook files decide
which tools and commands an agent runs, so the bundled rules stop an agent's file
tools from changing them. The refusal tells the agent to describe the change and
ask you to make it. Edit the file yourself, then restart Claude Code. Shell commands
aren't covered by this rule. See [Tool policy](tool-policy.md#shell-command-text)
for the exact paths and limits.

### MCP server not starting

Verify the command works without pipelock first:

```bash
# Test the server directly
npx -y @modelcontextprotocol/server-filesystem /tmp

# Then wrap it
pipelock mcp proxy --config pipelock.yaml -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

### Config file not found

Use an absolute path in `.mcp.json` if the relative path doesn't resolve:

```json
"args": ["mcp", "proxy", "--config", "/absolute/path/to/pipelock.yaml", "--", ...]
```

### Input scanning and wording rules

MCP input scanning reuses your `response_scanning.patterns` for wording
checks in tool arguments. A rule you write applies in both directions.
Built-in phrase rules do not, unless you opt in. DLP patterns work independently.

### False positives

If you enabled the built-in wording rules, you can log their matches while
you investigate a refusal:

```yaml
prompt_injection_detection:
  action: warn
```

This setting opts into the built-in rules even if you leave `enabled` unset.
It logs matches across wording checks, including tool arguments and descriptions.
A secret in an untrusted server's result still blocks. If only a rule you wrote
is matching, narrow that rule to keep the built-in list off. For a match in a
server's response, you can also [scope a suppression to the server](../mcp/per-server-false-positives.md).
Suppressions don't change checks on tool arguments or descriptions.

Check stderr output for detection logs, then adjust patterns or thresholds.

### Seeing pipelock output

Pipelock logs to stderr (which Claude Code captures). To see real-time output
during development, run the MCP server manually:

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | \
  pipelock mcp proxy --config pipelock.yaml -- npx -y @modelcontextprotocol/server-filesystem /tmp
```
