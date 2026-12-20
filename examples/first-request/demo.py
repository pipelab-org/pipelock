# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Linux: python3 examples/first-request/demo.py

Uses Go from the source checkout, Python 3.10+, curl and OpenSSL.
Exit codes: 0 verified, 1 unverified, 2 usage, 3 partial, 4 report error.
Only the Playground agent's catalog lookup runs. No account needed.
For your own client, see docs/cli/exec.md in the checkout.
"""
import argparse
from contextlib import ExitStack, suppress
from dataclasses import dataclass
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HOST = "catalog.vendor.example"
LOOP = "127.0.0.1"
REPO = Path(__file__).resolve().parents[2]


# Defer termination while acquiring resources or unwinding cleanup callbacks.
_pending = None
_interruptible = False


def request_stop(signum, frame):
    global _pending
    if _pending is None:
        _pending = signum
        if _interruptible:
            raise SystemExit(128 + signum)


def interruptible(operation, *args, **kwargs):
    global _interruptible
    try:
        _interruptible = True
        if _pending is not None:
            raise SystemExit(128 + _pending)
        return operation(*args, **kwargs)
    finally:
        _interruptible = False


def command(args, *, timeout, **kwargs):
    # Acquire with signals deferred. The context waits for the child even on exit.
    if _pending is not None:
        raise SystemExit(128 + _pending)
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True, **kwargs) as child:
        try:
            output, _ = interruptible(child.communicate, timeout=timeout)
        except BaseException:
            # Stop tools spawned by the command before the context reaps its leader.
            if child.returncode is None:
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
            raise
        if child.returncode:
            raise subprocess.CalledProcessError(child.returncode, args)
        return output


@dataclass(frozen=True)
class Result:
    code: int
    title: str
    details: str


def match(rows, reference, origin):
    """Match the connection first. Never use a client label or nearest timestamp."""
    if not reference:
        return None
    intents = [r for r in rows if r.get("decision_phase") == "intent"]
    connects = [r for r in intents if r.get("action_id") == reference]
    if len(connects) != 1:
        return None
    conn = connects[0]
    request = conn.get("request_id")
    if not request or conn.get("transport") != "connect" or conn.get("method") != "CONNECT":
        return None
    inner = [r for r in intents if r.get("transport") == "intercept"
             and r.get("request_id") == request]
    if len(inner) != 1:
        return None
    action = inner[0]
    aid = action.get("action_id")
    if not aid or aid == reference or not action.get("timestamp") or action.get("method") != "GET":
        return None
    if any(r.get("target") != origin or r.get("verdict") != "allow" for r in (conn, action)):
        return None
    if any(r.get("verdict") != "allow" for r in rows if r.get("action_id") in (aid, reference)):
        return None
    return action


def verify(root, run):
    recording, = (root / "records").glob("*.jsonl")
    result = json.loads(run("./pipelock", "verify-receipt", "--key", "pin",
                            "--whole-recorder", "--require-seal", "--json", recording))
    if (result["valid"] is not True or result["end_proof"]["proven"] is not True
            or result["scope"] != "whole_recorder"):
        raise ValueError("incomplete recording")
    entries = map(json.loads, recording.read_text().splitlines())
    return [e["detail"]["action_record"] for e in entries if e["type"] == "action_receipt"]


def wait_for_proxy(proxy, port):
    # Check the listener belongs to our child before launching the demo.
    proc = Path(f"/proc/{proxy.pid}")
    for _ in range(150):
        if proxy.poll() is not None:
            break
        sockets = set()
        for fd in (proc / "fd").iterdir():
            with suppress(FileNotFoundError):
                sockets.add(os.readlink(fd))
        for line in (proc / "net/tcp").read_text().splitlines()[1:]:
            row = line.split()
            if (row[1] == f"0100007F:{port:04X}" and row[3] == "0A"
                    and f"socket:[{row[9]}]" in sockets):
                return
        time.sleep(0.03)
    raise RuntimeError("proxy unavailable")


def stop(proxy):
    proxy.terminate()
    try:
        if proxy.wait(timeout=8):
            raise RuntimeError("proxy stopped unexpectedly")
    except subprocess.TimeoutExpired:
        proxy.kill()
        proxy.wait()
        raise


def lookup(root, env, run, status_only):
    path = "/books/" + secrets.token_hex(8)
    served = []

    class Catalog(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path != path:
                self.send_error(404)
                return
            served.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", str(len(path)))
            self.end_headers()
            self.wfile.write(path.encode())

    with ExitStack() as cleanup:
        server = cleanup.enter_context(ThreadingHTTPServer((LOOP, 0), Catalog))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "server.crt", root / "server.key")
        server.socket = context.wrap_socket(server.socket, server_side=True,
                                            do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cleanup.callback(server.shutdown)
        origin = f"https://{HOST}:{server.server_port}"
        with socket.socket() as sock:
            sock.bind((LOOP, 0))
            port = sock.getsockname()[1]
        (root / "config.yaml").write_text(f"""mode: strict
api_allowlist: [{HOST}]
fetch_proxy:
  listen: "{LOOP}:{port}"
forward_proxy:
  enabled: true
  connect_ports: [{server.server_port}]
dns:
  host_overrides:
    {HOST}: [{LOOP}]
destination_grants:
  - {{protocol: tcp, host: {HOST}, port: {server.server_port}}}
tls_interception:
  enabled: true
  ca_cert: {json.dumps(str(root / 'ca.pem'))}
  ca_key: {json.dumps(str(root / 'ca-key.pem'))}
flight_recorder:
  enabled: true
  receipt_format: legacy
  receipt_chains: 1
  require_receipts: true
  signing_key_path: {json.dumps(str(root / 'key.json'))}
  dir: {json.dumps(str(root / 'records'))}
""")
        proxy = subprocess.Popen(
            ["./pipelock", "run", "--config", "config.yaml"], cwd=root,
            env=dict(env, SSL_CERT_FILE=str(root / "server.crt")),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        cleanup.callback(stop, proxy)
        interruptible(wait_for_proxy, proxy, port)
        tool = "./pipelock-playground-webtool"
        if not status_only:
            # Implement just the Playground's "get URL" interface. Keep headers private.
            adapter = root / "catalog-get"
            adapter.write_text("""#!/bin/sh
set -eu
test "$1" = get
exec curl -q -fsS --max-time 8 -D headers -o reply -w '%{http_code}\\n' "$2"
""")
            adapter.chmod(0o700)
            tool = "./catalog-get"
        output = run("./pipelock", "exec", "--config", "config.yaml", "--require-intercept",
                     "--", "./pipelock-playground-toyagent", "--step", "1",
                     "--safe-url", origin + path, "--webtool", tool)
        return origin, reference_for_reply(root, path, served, output, status_only)


def reference_for_reply(root, path, served, output, status_only):
    if served != [path]:
        raise ValueError("expected one lookup")
    if status_only:
        if "-> HTTP 200" not in output:
            raise ValueError("unexpected status")
        return None
    if "[webtool] 200" not in output.splitlines() or (root / "reply").read_text() != path:
        raise ValueError("unexpected reply")
    refs = [value.strip() for line in (root / "headers").read_text().splitlines()
            for key, _, value in [line.partition(":")] if key.lower() == "x-pipelock-receipt"]
    return refs[0] if len(refs) == 1 else None


def run_demo(status_only):
    stage = "Could not create the temporary directory. Check free space and write access."
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = "Build failed. Check Go, the project dependencies and your temporary directory."
            print("Building the demo. The first build may take a few minutes.", flush=True)
            build = ["go", "build", "-mod=readonly", "-p=2", "-o", tmp + "/", "./cmd/pipelock",
                     "./cmd/pipelock-playground-toyagent", "./cmd/pipelock-playground-webtool"]
            command(build, cwd=REPO, timeout=180)
            env = dict(HOME=tmp, PIPELOCK_HOME=tmp, XDG_CACHE_HOME=str(root / "cache"), PATH="/usr/bin:/bin")

            def run(*args):
                return command(args, cwd=root, env=env, timeout=20, text=True)

            stage = "Local setup failed. Check OpenSSL and temporary directory access."
            run("./pipelock", "tls", "init", "--out", tmp)
            run("./pipelock", "signing", "key", "generate", "--purpose", "receipt-signing",
                "--out", root / "key.json")
            run("./pipelock", "signing", "pubkey", "--key-file", root / "key.json", "--out", root / "pin")
            run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=" + HOST, "-addext", "subjectAltName=DNS:" + HOST,
                "-keyout", "server.key", "-out", "server.crt")
            stage = "The inspected lookup did not finish. Check curl and local proxy startup."
            print("Looking up one sample book over HTTPS...", flush=True)
            origin, reference = lookup(root, env, run, status_only)
            stage = "The catalog replied, but the signed recording could not be verified. Retry the demo."
            print("Checking the signed log...", flush=True)
            rows = verify(root, run)
            if not reference and not status_only:
                return Result(3, "Partial. The catalog replied (HTTP 200), but the request is not verified.",
                              "The receipt reference was missing or ambiguous. The signed log alone "
                              "cannot link this reply to one request. Keep this lookup unverified.")
            if not reference:
                return Result(3, "Partial. The catalog replied (HTTP 200), but the request is not verified.",
                              "The tool supplied no receipt reference we could use to match its reply "
                              "to a decision in the log. A status code alone is not enough.\n"
                              "Try a new lookup from the checkout with a tool that keeps the reference:\n"
                              "python3 examples/first-request/demo.py --details\n"
                              "That checks only the new request. The earlier lookup stays unverified.")
            stage = "The recording did not show one matching allowed lookup. Retry the demo."
            action = match(rows, reference, origin)
            if action is None:
                raise ValueError("no unique allowed request")
            return Result(0, "This request was verified. Pipelock inspected and allowed the HTTPS "
                          "lookup. The catalog replied as expected.",
                          f"GET {origin} (local test server) at {action['timestamp']}\nAction ID {action['action_id']}\n"
                          "The catalog echoed the randomly chosen book number. The demo used curl to keep a receipt "
                          "reference with the reply. It linked the connection to one allowed GET in "
                          "the signed log. The log confirms the decision, not the book number or every byte.")
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        return Result(1, "Request not verified.", stage)


NO_SUMMARY = "Cannot save the summary. Choose a new writable filename in an existing folder."
LIMIT = ("Identity was not verified. The receipt cannot identify who sent a request. "
         "Other traffic is untested, including your own agent.")
NEXT = ("Want to try your own client? See Readiness and trust in docs/cli/exec.md. "
        "Launching a client alone does not verify its requests.")


def report(path, result):
    # Local, opt-in summary. No raw headers, key files or recording.
    page = f"""<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pipelock · Playground lookup</title>
<style>
body {{font: 1.1rem/1.55 system-ui; margin: 10vh auto; max-width: 36em; padding: 1em;
       color: #18332f; background: #f6f8f5; overflow-wrap: anywhere}}
h1 {{font-size: 1.6rem; line-height: 1.25}}
summary {{cursor: pointer; font-weight: bold}}
details {{border-top: 1px solid #abbeb9; padding-top: 1em; white-space: pre-line}}
</style>
Pipelock · Playground book lookup
<h1>{escape(result.title)}</h1>
<p>{LIMIT}</p>
{'' if result.code else f'<p>{NEXT}</p>'}
<details><summary>What did we check?</summary>{escape(result.details)}</details>
"""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w",
                   encoding="utf-8") as out:
        out.write(page)


def main():
    try:
        code = run_cli()
    except SystemExit:
        if _pending is None:
            raise
        return 128 + _pending
    return 128 + _pending if _pending is not None else code


def run_cli():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--details", action="store_true", help="show the evidence immediately")
    parser.add_argument("--status-only", action="store_true", help="simulate a tool that returns only an HTTP status")
    parser.add_argument("--report", type=Path, metavar="FILE.html",
                        help="save a new local summary with expandable details")
    args = parser.parse_args()
    if args.report and (args.report.exists() or not args.report.parent.is_dir()):
        print(NO_SUMMARY, file=sys.stderr)
        return 4
    print("Playground demo - The scripted agent will make one local book lookup. "
          "Other programs on this machine can reach the temporary proxy and their requests may be logged. "
          "Temporary keys and a signed log are "
          "removed on normal exit. A forced kill can leave a proxy and files behind. "
          "Your system trust settings stay unchanged.", flush=True)
    result = run_demo(args.status_only)
    if _pending is not None:
        raise SystemExit(128 + _pending)
    print(result.title)
    print(LIMIT)
    if not result.code:
        print(NEXT)
    if args.report:
        try:
            report(args.report, result)
        except OSError:
            print(NO_SUMMARY, file=sys.stderr)
            return 4
        print(f"Open {ascii(str(args.report))} in a browser and select What did we check?")
    if result.code or args.details:
        print(result.details)
    elif not args.report and sys.stdin.isatty():
        with suppress(EOFError):
            if interruptible(input, "Press Enter for details or type q to finish: ") == "":
                print(result.details)
    elif not args.report:
        print("Use --details to see evidence for a new run.")
    return result.code


if __name__ == "__main__":
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, request_stop)
    sys.exit(main())
