# Using Pipelock with LangGraph

Pipelock wraps LangGraph's MCP servers as a stdio proxy. It checks requests
and responses for credential leaks and for wording rules that are on, and it
checks tool definitions for changes. Built-in phrase rules are off unless you
opt in. This guide covers `langchain-mcp-adapters` integration and Docker
deployment.

## Quick Start

```bash
# 1. Install pipelock
git clone --branch v3.9.0 --depth 1 https://github.com/pipelab-org/pipelock.git
make -C pipelock install

# 2. Generate a config (or copy a preset)
pipelock generate config --preset generic-agent > pipelock.yaml

# 3. Install the MCP adapter
pip install langchain-mcp-adapters langgraph
```

```python
import asyncio

from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.prebuilt import create_react_agent
from langchain.chat_models import init_chat_model

async def main():
    model = init_chat_model("anthropic:claude-sonnet-4-20250514")

    client = MultiServerMCPClient(
        {
            "filesystem": {
                "transport": "stdio",
                "command": "pipelock",
                "args": [
                    "mcp", "proxy",
                    "--config", "pipelock.yaml",
                    "--",
                    "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"
                ],
            }
        }
    )
    tools = await client.get_tools()
    agent = create_react_agent(model, tools)
    result = await agent.ainvoke(
        {"messages": [("user", "List files in /workspace")]}
    )

asyncio.run(main())
```

Pipelock intercepts all MCP traffic between LangGraph and the filesystem server,
scanning in both directions.

## How It Works

```text
LangGraph Agent  <-->  pipelock mcp proxy  <-->  MCP Server
   (client)           (scan both ways)          (subprocess)
```

Pipelock scans three things:

1. **Outbound requests.** Catches credentials leaking through tool arguments.
2. **Inbound responses.** Checks tool results for secrets and for wording rules that are on. Built-in phrase rules are off unless you opt in.
3. **Tool descriptions.** Catches poisoned definitions and mid-session changes.

## Integration Patterns

### Pattern A: `create_react_agent` (simplest)

The `create_react_agent` helper builds a tool-calling agent loop. Set `command`
to `pipelock` in the `StdioConnection`:

```python
import asyncio

from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.prebuilt import create_react_agent
from langchain.chat_models import init_chat_model

async def main():
    model = init_chat_model("anthropic:claude-sonnet-4-20250514")
    client = MultiServerMCPClient(
        {
            "filesystem": {
                "transport": "stdio",
                "command": "pipelock",
                "args": ["mcp", "proxy", "--config", "pipelock.yaml", "--",
                         "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
            },
            "database": {
                "transport": "stdio",
                "command": "pipelock",
                "args": ["mcp", "proxy", "--config", "pipelock.yaml", "--",
                         "python", "-m", "mcp_server_sqlite", "--db", "/data/app.db"],
            },
        }
    )
    tools = await client.get_tools()
    agent = create_react_agent(model, tools)
    result = await agent.ainvoke(
        {"messages": [("user", "What tables exist in the database?")]}
    )

asyncio.run(main())
```

Each server gets its own Pipelock proxy instance. A poisoned response from one
server doesn't affect the other.

### Pattern B: Custom `StateGraph`

For full control over the agent loop:

```python
import asyncio

from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.graph import StateGraph, MessagesState, START
from langgraph.prebuilt import ToolNode, tools_condition
from langchain.chat_models import init_chat_model

async def main():
    model = init_chat_model("anthropic:claude-sonnet-4-20250514")
    client = MultiServerMCPClient(
        {
            "filesystem": {
                "transport": "stdio",
                "command": "pipelock",
                "args": ["mcp", "proxy", "--config", "pipelock.yaml", "--",
                         "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
            }
        }
    )
    tools = await client.get_tools()

    def call_model(state: MessagesState):
        return {"messages": model.bind_tools(tools).invoke(state["messages"])}

    builder = StateGraph(MessagesState)
    builder.add_node("agent", call_model)
    builder.add_node("tools", ToolNode(tools))
    builder.add_edge(START, "agent")
    builder.add_conditional_edges("agent", tools_condition)
    builder.add_edge("tools", "agent")
    graph = builder.compile()

    result = await graph.ainvoke(
        {"messages": [("user", "Read /workspace/config.yaml")]}
    )

asyncio.run(main())
```

### Pattern C: `load_mcp_tools` (single server)

For wrapping a single MCP server without `MultiServerMCPClient`:

```python
import asyncio

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from langchain_mcp_adapters.tools import load_mcp_tools
from langgraph.prebuilt import create_react_agent
from langchain.chat_models import init_chat_model

async def main():
    server_params = StdioServerParameters(
        command="pipelock",
        args=["mcp", "proxy", "--config", "pipelock.yaml", "--",
              "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await load_mcp_tools(session)

            model = init_chat_model("anthropic:claude-sonnet-4-20250514")
            agent = create_react_agent(model, tools)
            result = await agent.ainvoke(
                {"messages": [("user", "List files in /workspace")]}
            )

asyncio.run(main())
```

### Stdio Transport Fields

| Field | Type | Purpose |
|-------|------|---------|
| `command` | `str` | Set to `"pipelock"` |
| `args` | `list[str]` | Pipelock flags, then `--`, then the real MCP server command |
| `env` | `dict` | Environment variables for the subprocess (optional) |
| `cwd` | `str` | Working directory (optional, useful if config uses relative paths) |
| `transport` | `str` | Must be `"stdio"` |

## Docker Deployment

### LangGraph Docker image with Pipelock

Download and verify the v3.9.0 [Linux amd64 archive](https://github.com/pipelab-org/pipelock/releases/download/v3.9.0/pipelock_3.9.0_linux_amd64.tar.gz) in the build directory.

Use GitHub CLI v2.102.0 or later for attestation verification; this release fixes a [workflow signer-matching vulnerability](https://github.com/cli/cli/security/advisories/GHSA-wjmr-j3rp-mh2g).

Run these commands in a fresh directory. If verification fails or provenance cannot be retrieved, stop without extracting the archive or building the image. Use another fresh directory before retrying so an existing download does not prevent the commands from running.

```bash
gh release download v3.9.0 --repo pipelab-org/pipelock --pattern pipelock_3.9.0_linux_amd64.tar.gz &&
  gh attestation verify pipelock_3.9.0_linux_amd64.tar.gz --repo pipelab-org/pipelock --signer-workflow pipelab-org/pipelock/.github/workflows/release.yaml &&
  tar xzf pipelock_3.9.0_linux_amd64.tar.gz pipelock
```

Then use `dockerfile_lines` in `langgraph.json` to copy the verified binary into the image:

```json
{
    "dependencies": ["."],
    "graphs": {
        "agent": "./graph.py:make_graph"
    },
    "env": ".env",
    "dockerfile_lines": [
        "COPY pipelock /usr/local/bin/pipelock",
        "COPY pipelock-config.yaml /etc/pipelock/config.yaml"
    ]
}
```

Then in your graph factory:

```python
# graph.py
from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.prebuilt import create_react_agent
from langchain.chat_models import init_chat_model

async def make_graph():
    client = MultiServerMCPClient(
        {
            "filesystem": {
                "transport": "stdio",
                "command": "pipelock",
                "args": ["mcp", "proxy", "--config", "/etc/pipelock/config.yaml", "--",
                         "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
            }
        }
    )
    tools = await client.get_tools()
    model = init_chat_model("anthropic:claude-sonnet-4-20250514")
    return create_react_agent(model, tools)
```

Build and run:

```bash
langgraph build -t my-agent:latest
langgraph up
```

### Docker Compose with network isolation

For full network isolation, use separate networks so the agent container can't
reach the internet directly:

```yaml
networks:
  pipelock-internal:
    internal: true
    driver: bridge
  pipelock-external:
    driver: bridge

services:
  pipelock:
    image: ghcr.io/pipelab-org/pipelock:3.9.0
    networks:
      - pipelock-internal
      - pipelock-external
    command: ["run", "--listen", "0.0.0.0:8888", "--config", "/config/pipelock.yaml"]
    stop_grace_period: 10m   # Receipt-group close at shutdown; Compose default is 10 s
    volumes:
      - ./pipelock.yaml:/config/pipelock.yaml:ro
    healthcheck:
      test: ["CMD", "/pipelock", "healthcheck"]
      interval: 10s
      timeout: 3s
      start_period: 5s
      retries: 3

  langgraph-postgres:
    image: postgres:16
    networks:
      - pipelock-internal
    environment:
      POSTGRES_DB: langgraph
      POSTGRES_USER: langgraph
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "langgraph"]
      interval: 5s
      timeout: 1s
      retries: 5

  langgraph-redis:
    image: redis:6
    networks:
      - pipelock-internal
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 1s
      retries: 5

  langgraph-api:
    build: .
    networks:
      - pipelock-internal
    environment:
      - ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY}
      - HTTP_PROXY=http://pipelock:8888
      - HTTPS_PROXY=http://pipelock:8888
      - NO_PROXY=localhost,127.0.0.1
      - DATABASE_URI=postgres://langgraph:${POSTGRES_PASSWORD}@langgraph-postgres:5432/langgraph
      - REDIS_URI=redis://langgraph-redis:6379
    depends_on:
      pipelock:
        condition: service_healthy
      langgraph-postgres:
        condition: service_healthy
      langgraph-redis:
        condition: service_healthy

volumes:
  pgdata:
```

The agent container can only reach Pipelock, Postgres, and Redis. The proxy
environment variables route HTTP libraries that honor them through Pipelock.
`PIPELOCK_FETCH_URL` is an application-defined helper value: it is useful only
when your code explicitly calls the `/fetch` endpoint and does not redirect
LangGraph or an SDK's ordinary requests by itself.

You can also generate a base template with:

```bash
pipelock generate docker-compose --agent generic
```

## TLS Interception

When using pipelock as an HTTP forward proxy (`HTTPS_PROXY`), CONNECT tunnels
are opaque by default: pipelock only sees the hostname, not the request body or
response content. Enabling TLS interception closes this gap by performing a MITM
on HTTPS connections, giving you DLP on request bodies and wording rules that
are on through CONNECT tunnels.

To enable it:

1. Generate a CA and enable TLS interception (see the [TLS Interception Guide](tls-interception.md))
2. Trust the CA in your Python environment:

```bash
export SSL_CERT_FILE=~/.pipelock/ca.pem
# Or for requests/httpx specifically:
export REQUESTS_CA_BUNDLE=~/.pipelock/ca.pem
```

MCP proxy mode (stdio wrapping) does not require TLS interception. It scans
traffic in both directions without certificates.

## Choosing a Config

| Preset | Action | Best For |
|--------|--------|----------|
| `generic-agent` | warn | New agent integrations (recommended starting point) |
| `balanced` | warn | General purpose, fetch proxy tuning |
| `claude-code` | block | Claude Code, unattended agents |
| `strict` | block | High-security, production |

Start with `generic-agent`. It logs many findings without blocking, but still refuses
matching MCP tool results and credentials (see [False positives](#false-positives)). Review the
logs, then switch to `strict` for production.

## Troubleshooting

### MCP server not starting

Verify the command works without Pipelock first:

```bash
npx -y @modelcontextprotocol/server-filesystem /tmp
```

Then wrap it:

```bash
pipelock mcp proxy -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

### Seeing Pipelock output

Pipelock logs to stderr. To see output during development:

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | \
  pipelock mcp proxy --config pipelock.yaml -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

### False positives

Switch to `warn` mode to see what's being flagged:

```yaml
prompt_injection_detection:
  action: warn
```

By default the built-in wording rules are off, so they refuse nothing. Use this only if you opted in, or if a rule you wrote is matching. `action: warn` with `enabled` unset also turns the built-in rules on and logs matches instead of refusing them. `response_scanning.action: warn` alone doesn't
deliver a refused MCP result, because a server without a
[trust class](../configuration.md#response-scanning) is `untrusted`. The setting
applies to every [wording check](../configuration.md#prompt-injection-wording-detection),
including those on outgoing tool arguments and tool descriptions. Credential checks
are unchanged: an untrusted server's tool results that contain one are still refused.

### Environment variable leakage

By default, `StdioConnection` passes a subset of the parent process environment
to the MCP server subprocess. To prevent API keys from leaking to the server
process, set `env` explicitly:

```python
{
    "transport": "stdio",
    "command": "pipelock",
    "args": ["mcp", "proxy", "--config", "pipelock.yaml", "--",
             "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
    "env": {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": "/root",
    },
}
```

This strips everything except `PATH` and `HOME` from the server's environment.
Pipelock's DLP scanner catches credential leaks regardless, but limiting the
environment is defense in depth.
