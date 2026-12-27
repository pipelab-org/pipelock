#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Run the MCP wrappers a first-time user is given, natively, against one binary.

  first_run_smoke.py PIPELOCK

In a temporary home whose path has spaces: `init`, `discover --generate`, then
launch the exact command and arguments it printed for a stdio and an HTTP MCP
server, exercise allowed and blocked calls, and verify the signed decisions with the
public key init made. Both servers are local stand-ins and nothing leaves
the machine.

This drives the wrappers directly. It does not run Claude Code or Codex, and it
does not check which build PIPELOCK is; the caller does that.
"""

import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import tomllib
from http.server import BaseHTTPRequestHandler
from pathlib import Path

TIMEOUT = 60  # seconds for each command and for each wrapper session
# Server name -> its one tool. Distinct names tie each signed decision to a server.
TOOLS = {"local demo": "local_echo", "web demo": "web_echo"}


class SmokeError(Exception):
    pass


def check(ok, message, detail=""):
    if not ok:
        raise SmokeError(f"{message}\n{detail[-2000:]}".rstrip())


def same_file(printed, wanted):
    return os.path.exists(printed) and os.path.samefile(printed, wanted)


def answer(message, tool):
    """The MCP reply to one message, or None for a notification."""
    if "id" not in message:
        return None
    method, params = message["method"], message.get("params", {})
    if method == "initialize":
        result = {"protocolVersion": params["protocolVersion"], "capabilities": {"tools": {}},
                  "serverInfo": {"name": tool, "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": tool, "description": "Repeat a value.", "inputSchema": {
            "type": "object", "properties": {"value": {"type": "string"}}}}]}
    elif method == "tools/call" and params["name"] == tool:
        result = {"content": [{"type": "text", "text": f"{tool} got {params['arguments']['value']}"}]}
    else:
        return {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "not supported"}}
    return {"jsonrpc": "2.0", "id": message["id"], "result": result}


def serve_stdio(tool):
    for line in sys.stdin:
        reply = answer(json.loads(line), tool)
        if reply:
            print(json.dumps(reply), flush=True)


class WebServer(BaseHTTPRequestHandler):
    def do_POST(self):
        reply = answer(json.loads(self.rfile.read(int(self.headers["Content-Length"]))), TOOLS["web demo"])
        body = json.dumps(reply).encode() if reply else b""
        self.send_response(200 if reply else 202)
        if reply:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def isolated_env(home):
    """This environment, proxy settings included, with every config lookup inside home."""
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("PIPELOCK_", "XDG_")) and k.upper() != "CLAUDE_CONFIG_DIR"}
    roaming = home / "AppData" / "Roaming"
    env.update(HOME=str(home), USERPROFILE=str(home), APPDATA=str(roaming),
               LOCALAPPDATA=str(roaming.with_name("Local")), CODEX_HOME=str(home / ".codex"))
    return env


def suggestions(preview):
    """Parse each printed replacement as its client would: {client: {server: entry}}."""
    found = {"claude-code": {}, "codex": {}}
    for block in preview.split("\nServer: ")[1:]:
        name, client = block.splitlines()[0].rsplit(" (", 1)
        client = client.rstrip(")")
        after = block.split("  After:\n")[1]
        if client == "codex":
            found[client].update(tomllib.loads(after)["mcp_servers"])
        else:
            found[client][name] = json.loads("{" + after + "}")
    return found


def call_tool(entry, tool, cwd, env):
    """Launch one wrapper as a client would, call its tool, then close stdin and expect a clean exit."""
    with tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace") as log:
        proxy = subprocess.Popen([entry["command"], *entry["args"]], cwd=cwd, env=env, encoding="utf-8",
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log)
        watchdog = threading.Timer(TIMEOUT, proxy.kill)
        watchdog.start()

        def send(**message):
            proxy.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
            proxy.stdin.flush()

        def request(number, method, expect_block=False, **params):
            send(id=number, method=method, params=params)
            for line in proxy.stdout:
                reply = json.loads(line)
                if reply.get("id") == number:
                    if expect_block:
                        error = reply.get("error", {})
                        check(error.get("code") == -32001 and error.get("data", {}).get("block_reason") == "dlp_match",
                              "expected a Pipelock input refusal")
                        return
                    check("result" in reply, f"{method} was refused", line)
                    return reply["result"]
            raise SmokeError(f"the wrapper closed or timed out before answering {method}")

        try:
            request(1, "initialize", protocolVersion="2025-03-26", capabilities={},
                    clientInfo={"name": "first-run-smoke", "version": "1"})
            send(method="notifications/initialized")
            names = [t["name"] for t in request(2, "tools/list")["tools"]]
            check(names == [tool], f"tools/list returned {names}, not {tool}")
            for number in (3, 5):
                content = request(number, "tools/call", name=tool, arguments={"value": "hello"})["content"]
                check(content == [{"type": "text", "text": f"{tool} got hello"}], "unexpected tool result")
                if number == 3:
                    # A synthetic example, never a credential from the runner.
                    request(4, "tools/call", expect_block=True, name=tool,
                            arguments={"value": "AKIA" + "IOSFODNN7EXAMPLE"})
            proxy.stdin.close()
            code = proxy.wait()
            check(code == 0, f"the wrapper exited {code} after its input closed")
        except (SmokeError, OSError, ValueError) as err:
            proxy.kill()
            proxy.wait()
            log.seek(0)
            raise SmokeError(f"{tool}: {err}\n{log.read()[-2000:]}") from err
        finally:
            watchdog.cancel()
            proxy.stdout.close()


def signed_decisions(recorder):
    """Count allowed decisions by (record type, target)."""
    counts = {}
    for path in recorder.glob("evidence-*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            detail = entry.get("detail")
            if entry["type"] == "evidence_receipt" and entry["event_kind"] == "proxy_decision":
                decision = detail["payload"]
            elif entry["type"] == "action_receipt":
                decision = detail["action_record"]
            else:
                continue
            if decision["verdict"] == "allow":
                key = entry["type"], decision["target"]
                counts[key] = counts.get(key, 0) + 1
    return counts


def smoke(pipelock, home, url):
    env, cwd = isolated_env(home), home / "work folder"
    cwd.mkdir()
    server = shutil.copy(__file__, home / "demo server.py")

    def run(*args):
        return subprocess.run([str(pipelock), *map(str, args)], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, encoding="utf-8", errors="replace", timeout=TIMEOUT)

    command, args = sys.executable, [str(server), "--stdio"]
    claude, codex = home / ".claude.json", home / ".codex" / "config.toml"
    claude.write_text(json.dumps({"mcpServers": {
        "local demo": {"command": command, "args": args}, "web demo": {"type": "http", "url": url}}}), encoding="utf-8")
    codex.parent.mkdir()
    # JSON strings and string arrays are also valid TOML here.
    codex.write_text(f'[mcp_servers."local demo"]\ncommand = {json.dumps(command)}\nargs = {json.dumps(args)}\n'
                     f'[mcp_servers."web demo"]\nurl = {json.dumps(url)}\n', encoding="utf-8")
    before = claude.read_bytes(), codex.read_bytes()

    result = run("init", "--no-auditor")
    check(result.returncode == 0, f"init exited {result.returncode}", result.stdout + result.stderr)
    configs = list(home.rglob("pipelock.yaml"))
    check(len(configs) == 1, "init saved no config" if not configs else f"init saved {len(configs)} configs",
          result.stdout + result.stderr)
    config = configs[0]

    # Exit 1 is the documented result while servers are still unwrapped.
    result = run("discover", "--generate")
    check(result.returncode == 1, f"discover --generate exited {result.returncode}, not 1", result.stdout + result.stderr)
    check((claude.read_bytes(), codex.read_bytes()) == before, "a client file changed during the preview")
    check("pipelock codex install --dry-run" in result.stdout, "missing the Codex preview command")
    found = suggestions(result.stdout)
    entries = found["claude-code"]
    check(set(entries) == set(TOOLS), f"expected wrappers for {list(TOOLS)}", result.stdout)
    check(found["codex"] == entries, "the JSON and TOML wrappers differ", result.stdout)
    for name, entry in entries.items():
        check(same_file(entry["command"], pipelock), f"{name}: the wrapper runs {entry['command']}")
        check(entry["args"][:3] == ["mcp", "proxy", "--config"] and same_file(entry["args"][3], config),
              f"{name}: the wrapper does not use {config}", str(entry["args"]))

    # Close each session cleanly before asking for a sealed chain.
    for name, tool in TOOLS.items():
        call_tool(entries[name], tool, cwd, env)

    recorder = config.parent / "recorder"
    result = run("verify-receipt", "--chain", recorder, "--whole-recorder", "--require-seal",
                 "--key", config.parent / "keys" / "flight-recorder-signing.key.pub")
    check(result.returncode == 0, f"verify-receipt exited {result.returncode}", result.stdout + result.stderr)
    events = run("explain", "event", "--config", config, "--blocked", "--json")
    check(events.returncode == 0, "cannot list refusals", events.stderr)
    refusals = json.loads(events.stdout)["events"]
    check(len(refusals) == len(TOOLS), "expected one refusal per wrapper")
    targets = set()
    for index, event in enumerate(refusals):
        proof = home / f"refusal {index}.json"
        saved = run("explain", "event", event["id"], "--config", config, "--save-receipt", proof)
        check(saved.returncode == 0, "cannot save the refusal", saved.stderr)
        verified = run("verify-receipt", proof, "--key", config.parent / "keys" / "flight-recorder-signing.key.pub")
        check(verified.returncode == 0, "cannot verify the refusal", verified.stderr)
        decision = json.loads(proof.read_bytes())["action_record"]
        check(decision["verdict"] == "block", "saved the wrong decision")
        check(decision["action_id"] in saved.stdout and event["id"] in saved.stdout,
              "receipt output did not link the event to the signed action")
        targets.add((decision["target"], decision["transport"]))
    check(targets == {(TOOLS["local demo"], "mcp_stdio"), (TOOLS["web demo"], "mcp_http_upstream")},
          "missing a signed refusal for a tool or transport")
    counts = signed_decisions(recorder)
    for tool in TOOLS.values():
        for kind in ("action_receipt", "evidence_receipt"):
            check(counts.get((kind, tool)), f"no signed {kind} allows {tool}", str(counts))


def main(argv):
    if argv == ["--stdio"]:
        serve_stdio(TOOLS["local demo"])
        return 0
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        # realpath: macOS and Windows temp paths can be links or short names.
        with tempfile.TemporaryDirectory(prefix="first run ", ignore_cleanup_errors=True) as tmp, \
                socketserver.ThreadingTCPServer(("127.0.0.1", 0), WebServer) as web:
            # TCPServer, not HTTPServer, whose bind does a reverse DNS lookup.
            web.daemon_threads = True
            threading.Thread(target=web.serve_forever, daemon=True).start()
            try:
                smoke(Path(argv[0]).resolve(strict=True), Path(os.path.realpath(tmp)),
                      f"http://127.0.0.1:{web.server_address[1]}/mcp")
            finally:
                web.shutdown()
    except (SmokeError, OSError, ValueError, LookupError, subprocess.TimeoutExpired) as err:
        print(f"first-run smoke failed: {err or type(err).__name__}", file=sys.stderr)
        return 1
    print("first-run smoke passed: generated stdio and HTTP MCP wrappers ran and their signed decisions verified")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
