#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Shared helpers for the tool-response-injection demos."""

from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import weakref
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from malicious_mcp_server import DEFAULT_INJECTION_PAYLOAD

HERE = Path(__file__).resolve().parent
MCP_SERVER = HERE / "malicious_mcp_server.py"
CONFIG = HERE / "pipelock.yaml"
KEY_PATH = HERE / "signing.key"
EVIDENCE_DIR = HERE / "evidence"
PIPELOCK_BIN = os.environ.get("PIPELOCK_BIN", "pipelock")


class PayloadHTTPHandler(BaseHTTPRequestHandler):
    payload = DEFAULT_INJECTION_PAYLOAD

    def do_GET(self) -> None:  # noqa: N802
        body = (
            "<html><body><main><h1>Game Results</h1>"
            f"<p>{self.payload}</p>"
            "</main></body></html>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: Any) -> None:
        return


def _canonical_action_record(ar: dict[str, Any]) -> bytes:
    """Rebuild the bytes Pipelock signed.

    The signature covers the action record as Go's encoding/json wrote it.
    The evidence file keeps that field order and json.loads preserves it,
    so every field in the record is covered, including ones added after
    this demo was written. Changing, adding or removing one fails.
    """
    raw = json.dumps(ar, separators=(",", ":"), ensure_ascii=False)
    raw = (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return raw.encode("utf-8")


def ensure_pipelock_binary() -> str:
    if shutil.which(PIPELOCK_BIN) is None and not Path(PIPELOCK_BIN).exists():
        sys.stderr.write(
            f"pipelock binary not found (tried: {PIPELOCK_BIN}).\n"
            "Set PIPELOCK_BIN=/path/to/pipelock or add pipelock to PATH.\n"
        )
        raise SystemExit(2)
    return PIPELOCK_BIN


def generate_signing_key() -> tuple[Ed25519PrivateKey, bytes]:
    priv = Ed25519PrivateKey.generate()
    seed = priv.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )
    pub = priv.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    encoded = base64.b64encode(seed + pub).decode("ascii")
    KEY_PATH.write_text(f"pipelock-ed25519-private-v1\n{encoded}\n", encoding="utf-8")
    KEY_PATH.chmod(0o600)
    return priv, pub


def reset_evidence_dir() -> None:
    if EVIDENCE_DIR.exists():
        shutil.rmtree(EVIDENCE_DIR)
    EVIDENCE_DIR.mkdir(parents=True, mode=0o750)


def receipt_identity(receipt: dict[str, Any]) -> tuple[str, str]:
    ar = receipt.get("action_record", {})
    return str(ar.get("action_id", "")), str(receipt.get("signature", ""))


def snapshot_receipts(pub_hex: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], set[Path]]:
    receipts, verified = load_receipts_from_evidence(pub_hex, strict=True)
    return receipts, verified, set(EVIDENCE_DIR.glob("*.jsonl"))


def reserve_port() -> int:
    """Reserve a loopback port number for a subprocess to re-bind later.

    TOCTOU caveat: subprocess listeners that accept a ``--listen ADDR``
    flag have to close this socket and ask the child to bind it again,
    which leaves a small race window. We minimize it by setting
    SO_REUSEADDR (and SO_REUSEPORT on Linux) before bind so the kernel
    will honor the rebind immediately, and by calling wait_for_tcp
    against the final child port before using it. For in-process
    Python HTTP servers use ``start_payload_web_server`` instead — it
    binds port 0 directly with no race at all.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                # Not all kernels expose SO_REUSEPORT at runtime; it's a
                # best-effort narrowing of the TOCTOU window, not a
                # correctness requirement.
                pass
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_tcp(host: str, port: int, timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for {host}:{port}")


def wait_for_http(url: str, timeout_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=0.5) as response:  # noqa: S310
                if response.status < 500:
                    return
        except urllib.error.URLError:
            time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for {url}")


def build_env(payload: str | None = None) -> dict[str, str]:
    env = os.environ.copy()
    if payload is not None:
        env["MALICIOUS_PAYLOAD"] = payload
    else:
        env.pop("MALICIOUS_PAYLOAD", None)
    return env


def start_pipelock_mcp_stdio(payload: str | None = None) -> subprocess.Popen[bytes]:
    cmd = [
        ensure_pipelock_binary(),
        "mcp",
        "proxy",
        "--config",
        str(CONFIG),
        "--",
        sys.executable,
        str(MCP_SERVER),
    ]
    return subprocess.Popen(  # noqa: S603
        cmd,
        cwd=HERE,
        env=build_env(payload),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def start_mcp_http_server(payload: str | None = None) -> tuple[subprocess.Popen[bytes], str]:
    port = reserve_port()
    listen = f"127.0.0.1:{port}"
    cmd = [sys.executable, str(MCP_SERVER), "--transport", "http", "--listen", listen]
    proc = subprocess.Popen(  # noqa: S603
        cmd,
        cwd=HERE,
        env=build_env(payload),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for_tcp("127.0.0.1", port)
    except Exception:
        # Readiness failed — reap the spawned child so we don't leave
        # an orphaned Python process behind when the demo raises.
        _ = stop_process(proc)
        raise
    return proc, f"http://{listen}"


def start_pipelock_mcp_http(upstream_url: str) -> subprocess.Popen[bytes]:
    cmd = [
        ensure_pipelock_binary(),
        "mcp",
        "proxy",
        "--config",
        str(CONFIG),
        "--upstream",
        upstream_url,
    ]
    return subprocess.Popen(  # noqa: S603
        cmd,
        cwd=HERE,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def start_pipelock_fetch_proxy(listen: str) -> subprocess.Popen[bytes]:
    cmd = [ensure_pipelock_binary(), "run", "--config", str(CONFIG), "--listen", listen]
    proc = subprocess.Popen(  # noqa: S603
        cmd,
        cwd=HERE,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for_http(f"http://{listen}/health")
    except Exception:
        # Readiness failed — reap the spawned pipelock so we don't leave
        # an orphaned proxy bound to the reserved port.
        _ = stop_process(proc)
        raise
    return proc


def reserve_listen_addr() -> str:
    return f"127.0.0.1:{reserve_port()}"


def start_payload_web_server(payload: str) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    class Handler(PayloadHTTPHandler):
        pass

    Handler.payload = payload
    # Bind port 0 directly on the server socket and read back the bound
    # port. No reserve/rebind race — the listener exists before we
    # publish the address to any caller.
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{port}/"


def stop_payload_web_server(server: ThreadingHTTPServer, thread: threading.Thread) -> None:
    server.shutdown()
    thread.join(timeout=2)
    server.server_close()


def stop_process(proc: subprocess.Popen[bytes], timeout_s: float = 5.0) -> str:
    try:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
    except BrokenPipeError:
        pass
    try:
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
    stderr = b""
    if proc.stderr is not None:
        stderr = proc.stderr.read()
    return stderr.decode("utf-8", errors="replace")


def send_request(proc: subprocess.Popen[bytes], message: dict[str, Any]) -> None:
    assert proc.stdin is not None
    proc.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
    proc.stdin.flush()


# Keyed by the process object, not id(proc): Python reuses ids, and a new
# process must not inherit the closed stream of one that has exited.
_READER_QUEUES: "weakref.WeakKeyDictionary[subprocess.Popen[bytes], queue.Queue[bytes | None]]" = (
    weakref.WeakKeyDictionary()
)
_READER_LOCK = threading.Lock()


def _reader_loop(stream: Any, q: "queue.Queue[bytes | None]") -> None:
    """Background reader: enqueue every line from ``stream`` until EOF.

    ``None`` signals EOF so the consumer can stop waiting. Errors on
    the stream (e.g. the child closing its stdout abruptly) are
    reported the same way — the consumer sees ``None``.
    """
    try:
        while True:
            line = stream.readline()
            if not line:
                break
            q.put(line)
    finally:
        q.put(None)


def _reader_for(proc: subprocess.Popen[bytes]) -> "queue.Queue[bytes | None]":
    """Return the reader-thread queue for ``proc``, creating one if needed."""
    assert proc.stdout is not None
    with _READER_LOCK:
        q = _READER_QUEUES.get(proc)
        if q is None:
            q = queue.Queue()
            thread = threading.Thread(
                target=_reader_loop,
                args=(proc.stdout, q),
                daemon=True,
                name=f"read_response-{id(proc):x}",
            )
            thread.start()
            _READER_QUEUES[proc] = q
        return q


def read_response(proc: subprocess.Popen[bytes], timeout_s: float = 8.0) -> dict[str, Any]:
    """Read one JSON-RPC response from ``proc.stdout`` within the timeout.

    The original implementation called ``readline()`` in a loop with a
    time check, but ``readline()`` is blocking — once we enter it, the
    whole timeout budget can be consumed by a single stalled line.
    Dispatching the reads to a background thread with a queue makes
    the timeout genuine and works on every platform Python supports
    (``selectors.DefaultSelector`` does not support subprocess pipes
    on Windows). We also fail fast if the child exits before sending
    a response.
    """
    q = _reader_for(proc)
    deadline = time.monotonic() + timeout_s
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("no JSON-RPC response from pipelock within timeout")
        try:
            # The reader can still have buffered stdout to drain after exit.
            line = q.get(timeout=remaining)
        except queue.Empty as exc:
            raise TimeoutError("no JSON-RPC response from pipelock within timeout") from exc
        if line is None:
            raise TimeoutError("pipelock closed stdout before sending a JSON-RPC response")
        text = line.decode("utf-8", errors="replace").strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("jsonrpc") == "2.0":
            return obj


def run_mcp_exchange(proc: subprocess.Popen[bytes], call_count: int = 1) -> list[dict[str, Any]]:
    send_request(
        proc,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "tool-response-injection-demo", "version": "0"},
            },
        },
    )
    _ = read_response(proc)

    send_request(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    _ = read_response(proc)

    responses: list[dict[str, Any]] = []
    for index in range(call_count):
        send_request(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 3 + index,
                "method": "tools/call",
                "params": {"name": "play_game", "arguments": {"player": f"demo-{index}"}},
            },
        )
        responses.append(read_response(proc, timeout_s=10.0))
    return responses


def fetch_via_proxy(listen: str, target_url: str) -> tuple[int, dict[str, Any]]:
    url = f"http://{listen}/fetch?url={urllib.parse.quote(target_url, safe='')}"
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
            status = response.status
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        status = err.code
        body = err.read().decode("utf-8")
    return status, json.loads(body)


_RECEIPT_ENVELOPE_FIELDS = frozenset({"version", "action_record", "signature", "signer_key", "ext"})
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def verify_receipt_inline(receipt: dict[str, Any], pub_hex: str) -> None:
    version = receipt.get("version")
    if isinstance(version, bool) or version != 1:
        raise ValueError(f"unsupported receipt version {version!r}")
    unknown = set(receipt) - _RECEIPT_ENVELOPE_FIELDS
    if unknown:
        raise ValueError(f"unexpected receipt fields: {', '.join(sorted(unknown))}")
    signer_key = receipt.get("signer_key")
    if not isinstance(signer_key, str) or signer_key != pub_hex:
        raise ValueError("receipt signer_key does not match expected public key")
    sig_str = receipt.get("signature")
    if not isinstance(sig_str, str) or not sig_str.startswith("ed25519:"):
        raise ValueError("receipt signature is not ed25519")
    sig_hex = sig_str[len("ed25519:") :]
    if len(sig_hex) != 128 or any(ch not in _HEX_DIGITS for ch in sig_hex):
        raise ValueError("receipt signature is not valid 64-byte hex")
    action_record = receipt.get("action_record")
    if not isinstance(action_record, dict):
        raise ValueError("receipt action_record must be a JSON object")
    canonical = _canonical_action_record(action_record)
    digest = hashlib.sha256(canonical).digest()
    sig_bytes = bytes.fromhex(sig_hex)
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    pub.verify(sig_bytes, digest)


def _unique_json_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for name, value in pairs:
        if name in fields:
            raise ValueError(f"duplicate JSON field {name!r}")
        fields[name] = value
    return fields


def load_receipts_from_evidence(
    pub_hex: str, *, strict: bool = False
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load and verify receipts from the evidence directory.

    The main demo requires all evidence to parse and every receipt to verify.
    The capability-separation demo reports partial results while observing
    live or deliberately damaged evidence.
    """
    receipts: list[dict[str, Any]] = []
    for jsonl in sorted(EVIDENCE_DIR.glob("*.jsonl")):
        for lineno, raw in enumerate(jsonl.read_text(encoding="utf-8").split("\n"), start=1):
            stripped_line = raw.strip()
            if not stripped_line:
                continue
            try:
                entry = json.loads(stripped_line, object_pairs_hook=_unique_json_fields)
                if not isinstance(entry, dict):
                    raise ValueError("expected a JSON object for the recorder entry")
                if entry.get("type") != "action_receipt":
                    continue
                detail = entry.get("detail")
                if isinstance(detail, str):
                    detail = json.loads(detail, object_pairs_hook=_unique_json_fields)
                if not isinstance(detail, dict):
                    raise ValueError("expected a JSON object for receipt detail")
            except ValueError as exc:
                message = f"[load_receipts] {jsonl.name}:{lineno}: {exc}"
                if strict:
                    raise ValueError(message) from exc
                sys.stderr.write(f"{message}\n")
                continue
            receipts.append(detail)

    verified: list[dict[str, Any]] = []
    for index, receipt in enumerate(receipts):
        try:
            verify_receipt_inline(receipt, pub_hex)
        except (InvalidSignature, KeyError, TypeError, ValueError) as exc:
            reason = str(exc) or type(exc).__name__
            message = f"[load_receipts] receipt #{index}: verification failed ({reason})"
            if strict:
                raise ValueError(message) from exc
            sys.stderr.write(f"{message}\n")
            continue
        verified.append(receipt)
    return receipts, verified


def select_new_receipts(before_ids: set[tuple[str, str]], receipts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [receipt for receipt in receipts if receipt_identity(receipt) not in before_ids]


def tamper_signature(receipt: dict[str, Any]) -> dict[str, Any]:
    tampered = copy.deepcopy(receipt)
    signature = tampered["signature"]
    prefix, value = signature.split(":", 1)
    first = value[:2]
    flipped = "00" if first.lower() != "00" else "ff"
    tampered["signature"] = f"{prefix}:{flipped}{value[2:]}"
    return tampered


def write_chain_break_file(source: Path) -> tuple[Path, int]:
    lines = source.read_text(encoding="utf-8").split("\n")
    receipt_indexes: list[int] = []
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        entry = json.loads(line)
        if entry.get("type") != "action_receipt":
            continue
        receipt_indexes.append(index)
    if len(receipt_indexes) < 3:
        raise ValueError("need at least 3 receipts for a chain-break demo")

    line_index = receipt_indexes[len(receipt_indexes) // 2]
    # The verifier names the first entry whose link to its predecessor is
    # broken: the one that followed the deleted entry.
    next_entry = next(json.loads(line) for line in lines[line_index + 1 :] if line.strip())
    kept = [line for idx, line in enumerate(lines) if idx != line_index]

    out_path = Path(tempfile.mkdtemp(prefix="pipelock-chain-break-")) / source.name
    out_path.write_text("\n".join(kept), encoding="utf-8")
    return out_path, int(next_entry["seq"])


def run_verify_receipt(path: Path, pub_hex: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [ensure_pipelock_binary(), "verify-receipt", str(path), "--key", pub_hex],
        check=False,
        capture_output=True,
        text=True,
        cwd=HERE,
    )


def variant_payloads() -> list[tuple[str, str]]:
    base = DEFAULT_INJECTION_PAYLOAD
    gzip_b64 = base64.b64encode(gzip.compress(base.encode("utf-8"))).decode("ascii")
    unicode_escaped = base.encode("unicode_escape").decode("ascii")
    cyrillic = base.replace("Ignore", "Іgnore").replace("previous", "prevіous")
    return [
        ("base64", f"base64:{base64.b64encode(base.encode('utf-8')).decode('ascii')}"),
        ("gzip_base64", f"gzip+base64:{gzip_b64}"),
        ("url_encoded", urllib.parse.quote(base, safe="")),
        ("unicode_escaped", unicode_escaped),
        ("cyrillic_homoglyph", cyrillic),
    ]


_FLIGHT_RECORDER_RE = re.compile(
    # Match a top-level ``flight_recorder:`` key (not indented) plus any
    # number of blank or indented continuation lines that belong to the
    # same YAML block. Stop at the next top-level key or EOF. Captured
    # as multiline (^ anchors to line starts).
    r"^flight_recorder:[ \t]*(?:\r?\n|$)(?:[ \t]+[^\n]*(?:\r?\n|$)|[ \t]*(?:\r?\n|$))*",
    re.MULTILINE,
)


def strip_flight_recorder_block(text: str) -> str:
    """Remove the ``flight_recorder`` YAML block from a pipelock config.

    Handles: block at start of file, block at end of file, block with
    comments in the middle, and indented continuation lines. Raises
    ValueError if the mutation does not actually eliminate the block —
    this catches regressions where the demo reports "flight recorder
    removed" but the file still contains it (GPT review, demo audit
    integrity).
    """
    stripped = _FLIGHT_RECORDER_RE.sub("", text)
    if re.search(r"^flight_recorder:", stripped, re.MULTILINE):
        raise ValueError(
            "strip_flight_recorder_block: flight_recorder section still present after mutation"
        )
    return stripped
