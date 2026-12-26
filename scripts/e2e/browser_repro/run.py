#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Run generated browser diagnostics through the shipped Pipelock CLI.

Default mode requires the shipped strict sandbox. --mode proxy-only is an
explicit diagnostic with no Pipelock kernel-containment claim. No installations,
managed-host changes, credentials, external target URLs or third-party assets.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import urllib.error

from fixture import CANARY, FORBIDDEN_HOST, HOST, RESPONSE_SCANNING, Fixture
import tls_resource

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUPERVISOR = ROOT / "scripts/ci_process_supervisor.py"
NODE_IDENTITY = "JSON.stringify({execPath:process.execPath,version:process.versions.node,release:process.release.name})"


def write_json(path, data, before_replace=None):
    """Publish JSON only after a private same-directory file is complete."""
    raw = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    descriptor, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        os.fchmod(descriptor, 0o600)
        remaining = memoryview(raw)
        while remaining:
            written = os.write(descriptor, remaining)
            if written <= 0:
                raise OSError("JSON evidence write made no progress")
            remaining = remaining[written:]
        os.fsync(descriptor)
        closing, descriptor = descriptor, None
        os.close(closing)
        if before_replace is not None:
            before_replace()
        os.replace(temporary, path)
        temporary = None
    finally:
        try:
            if descriptor is not None:
                os.close(descriptor)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)


class _ReportInterrupted(Exception):
    """Discard a prepared summary whose cancellation state became stale."""


def write_final_report(path, report, cancellation=None):
    """Reconcile cancellation through the post-publication checkpoint.

    Signals observed after that final checkpoint are after report completion;
    there is no unbounded wait for further signals during process shutdown.
    """
    def normalize():
        if cancellation is not None and cancellation.signum is not None:
            report["status"] = "fail"
            report["interrupted_signal"] = cancellation.signum
            report.setdefault("failure", f"runner interrupted by signal {cancellation.signum}")
        if report.get("status") != "complete" and report.get("containment") != "not_tested_proxy_only":
            report["containment"] = "not_established"

    def check_interruption():
        if (cancellation is not None and cancellation.signum is not None
                and report.get("interrupted_signal") != cancellation.signum):
            raise _ReportInterrupted()

    published = False
    normalize()
    try:
        write_json(path, report, before_replace=check_interruption)
        published = True
        check_interruption()
    except _ReportInterrupted:
        published_complete = published and report.get("status") == "complete"
        normalize()
        if published_complete:
            # A handler can run inside os.replace, after the precommit check.
            # Invalidate that candidate before the one corrective write: a
            # failed correction must not leave its stale positive claim saved.
            # Already-failed records remain available if correction fails.
            try:
                path.unlink()
            except OSError as error:
                raise OSError(f"cancelled summary invalidation failed; {path.name} may retain stale completion: {error}") from error
        # Cancellation is sticky: one retry publishes only a failed record.
        write_json(path, report)


def decode_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def read_regular(path, limit=65536, owner=None, private=False, root_controlled=False):
    """Bounded, alias-free reads with optional evidence/policy ownership gates.

    Root-controlled policy may be readable by others, but neither its bytes nor
    any ancestor may be writable by a nonroot identity. Private evidence retains
    the stronger owner-only file permission requirement.
    """
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("expected a clean absolute path")
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        def check_parent(info):
            if root_controlled and (info.st_uid != 0 or info.st_mode & 0o022):
                raise ValueError("installed policy has an untrusted parent")
            if private and (info.st_uid != owner or info.st_mode & 0o022):
                raise ValueError("evidence path has an untrusted parent")

        check_parent(os.fstat(descriptor))
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            check_parent(os.fstat(descriptor))
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
                raise ValueError("expected one bounded regular file")
            if owner is not None and info.st_uid != owner:
                raise ValueError("unexpected file owner")
            if root_controlled and (info.st_uid != 0 or info.st_mode & 0o022):
                raise ValueError("installed policy is not root-controlled")
            if private and info.st_mode & 0o077:
                raise ValueError("evidence file is not owner-only")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("file exceeds size bound")
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(descriptor)


def preserve_browser_report(result_dir, output, mode, owner, report):
    """Retain bounded child diagnostics without treating them as acceptance."""
    try:
        raw = read_regular(result_dir / "browser.json", 2 * 1024 * 1024, owner=owner)
        browser = decode_json(raw)
        if (not isinstance(browser, dict) or type(browser.get("schema")) is not int
                or browser["schema"] != 1 or browser.get("mode") != mode
                or browser.get("status") not in ("complete", "fail")):
            raise ValueError("invalid browser report identity or status")
    except FileNotFoundError:
        report["browser_artifact_status"] = "missing"
        report["browser_artifact_error"] = "browser result absent; inspect driver.stderr for the exact launch refusal"
        return None
    except (OSError, ValueError, TypeError, RecursionError) as error:
        report["browser_artifact_status"] = "rejected"
        report["browser_artifact_error"] = f"browser result rejected: {error}"[:1024]
        return None
    try:
        (output / "browser.json").write_bytes(raw)
        (output / "browser.json").chmod(0o600)
    except OSError as error:
        report["browser_artifact_status"] = "save_failed"
        report["browser_artifact_error"] = f"browser result could not be saved: {error}"[:1024]
        return None
    report["browser_artifact_status"] = "preserved"
    return browser


def copy_browser_screenshots(result_dir, output, owner, report=None, names=("cold.png", "warm.png", "reload.png", "delayed.png")):
    """Copy only bounded regular PNG artifacts from the generated workspace."""
    # The generated driver emits exactly these four names. Do not enumerate
    # arbitrary workspace entries or turn extra PNGs into unbounded evidence.
    errors = []
    for name in names:
        screenshot = result_dir / name
        try:
            raw = read_regular(screenshot, 8 * 1024 * 1024, owner=owner)
            if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
                raise ValueError("invalid browser screenshot")
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as error:
            errors.append(f"{name}: {error}"[:1024])
            continue
        try:
            (output / screenshot.name).write_bytes(raw)
            (output / screenshot.name).chmod(0o600)
        except OSError as error:
            errors.append(f"{name}: could not be saved: {error}"[:1024])
            if report is not None:
                report["screenshot_artifact_save_failed"] = True
    if errors:
        raise ValueError(("browser screenshots could not all be preserved: " + "; ".join(errors))[:1024])


def finalize_workspace(work, summary_path, report, cleanup_verified):
    """Remove owned scratch only after verified cleanup and saved evidence."""
    report["workspace_removed"] = False
    report["retained_synthetic_workspace"] = str(work)
    if (not cleanup_verified or report.get("browser_artifact_status") not in ("preserved", "missing", "rejected")
            or report.get("screenshot_artifact_save_failed") or "fixture_artifact_error" in report):
        report["status"] = "fail"
        report.setdefault("failure", "workspace retained because cleanup or evidence saving is incomplete")
        return
    try:
        if not shutil.rmtree.avoids_symlink_attacks:
            raise OSError("safe generated-workspace cleanup is unavailable")
        # Do not lose the only evidence if the output directory stops accepting
        # writes. Until removal finishes, this snapshot cannot claim success.
        write_final_report(summary_path, {**report, "status": "incomplete"})
        shutil.rmtree(work)
    except OSError as error:
        report["status"] = "fail"
        report["workspace_cleanup_error"] = str(error)[:1024]
        report.setdefault("failure", f"synthetic workspace cleanup failed: {error}"[:1024])
    else:
        report["workspace_removed"] = True
        report.pop("retained_synthetic_workspace", None)


def node_identity(output):
    """Resolve the runtime reported by Node, never copy a PATH launcher/shim."""
    if len(output) > 4096:
        raise RuntimeError("Node identity output exceeds its bound")
    try:
        identity = json.loads(output)
        version = identity["version"]
        executable = Path(identity["execPath"])
        if identity["release"] != "node" or not isinstance(version, str):
            raise ValueError("not a Node runtime")
        match = re.fullmatch(r"(\d+)\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]+)?", version)
        if not match or int(match[1]) < 22:
            raise ValueError("Node 22+ is required")
        if not executable.is_absolute():
            raise ValueError("Node execPath is not absolute")
        executable = executable.resolve(strict=True)
        if not executable.is_file() or not os.access(executable, os.X_OK):
            raise ValueError("Node execPath is not executable")
        with executable.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise ValueError("Node execPath is not a native Linux executable")
    except (KeyError, TypeError, ValueError, OSError) as error:
        raise RuntimeError(f"invalid Node runtime identity: {error}; use --node with the native executable") from error
    return {"exec_path": str(executable), "version": version}


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def copy_node_runtime(identity, destination):
    source = Path(identity["exec_path"])
    source_hash = file_sha256(source)
    shutil.copyfile(source, destination)
    destination.chmod(0o750)
    copied_hash = file_sha256(destination)
    if copied_hash != source_hash:
        raise RuntimeError("Node runtime changed while being copied")
    return {"source_sha256": source_hash, "copied_sha256": copied_hash}


def isolated_environment(root):
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}
    for name, part in [("HOME", "home"), ("XDG_CONFIG_HOME", "config"),
                       ("XDG_DATA_HOME", "data"), ("XDG_STATE_HOME", "state"),
                       ("XDG_CACHE_HOME", "cache"), ("TMPDIR", "tmp")]:
        directory = root / part
        directory.mkdir(mode=0o700)
        env[name] = str(directory)
    env["PIPELOCK_POSTURE_PROOF"] = str(root / "absent-proof.json")
    return env


class Cancellation:
    """Defer signals to safe checkpoints so process creation/cleanup is atomic."""
    def __init__(self):
        self.signum = None
        self.previous = {}

    def interrupted(self, signum, _frame):
        if self.signum is None:
            self.signum = signum

    def install(self):
        for signum in (signal.SIGTERM, signal.SIGINT):
            self.previous[signum] = signal.signal(signum, self.interrupted)

    def restore(self):
        for signum, handler in self.previous.items():
            signal.signal(signum, handler)

    def check(self):
        if self.signum is not None:
            raise RuntimeError(f"runner interrupted by signal {self.signum}")


class Process:
    """Continuously drain both pipes; cap retained bytes, never stop reading."""
    # The TLS verdict counts every block event in the proxy log, and a current
    # Chromium's own background traffic alone is more than 64 KiB of it.
    retain_bytes = 4 * 1024 * 1024

    def __init__(self, command, output, env, cwd, cancellation=None, signal_grace_seconds=2):
        if type(signal_grace_seconds) is not int or not 2 <= signal_grace_seconds <= 20:
            raise ValueError("signal grace must be an integer from 2 to 20 seconds")
        self.signal_grace_seconds = signal_grace_seconds
        self.cancellation = cancellation
        if cancellation:
            cancellation.check()
        children_file = Path(f"/proc/self/task/{os.getpid()}/children")
        if not children_file.is_file():
            raise RuntimeError("verified process cleanup unavailable: procfs children file is absent")
        self.command = command
        self.output = output
        self.buffers = {"stdout": bytearray(), "stderr": bytearray()}
        self.counts = {"stdout": 0, "stderr": 0}
        self.eof = {"stdout": False, "stderr": False}
        self.read_errors = {}
        self.output_lock = threading.Lock()
        self.process = subprocess.Popen(
            [sys.executable, str(SUPERVISOR), "--status-file", str(output.with_suffix(".cleanup.json")),
             "--signal-grace-seconds", str(signal_grace_seconds), "--", *command],
            cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.threads = []
        for name in self.buffers:
            thread = threading.Thread(target=self.drain, args=(name,), daemon=True)
            thread.start()
            self.threads.append(thread)

    def drain(self, name):
        stream = getattr(self.process, name)
        try:
            # read() may wait for a full buffer while a long-lived child has
            # already emitted its short startup witness. Drain available bytes.
            while chunk := stream.read1(8192):
                with self.output_lock:
                    self.counts[name] += len(chunk)
                    self.buffers[name].extend(chunk)
                    del self.buffers[name][:-self.retain_bytes]
            self.eof[name] = True
        except Exception as error:
            self.read_errors[name] = str(error)[:512]
        finally:
            try:
                stream.close()
            except Exception as error:
                self.read_errors[name] = str(error)[:512]

    def output_snapshot(self, name):
        with self.output_lock:
            return bytes(self.buffers[name]), self.counts[name]

    def wait(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            if self.cancellation:
                self.cancellation.check()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(self.command, timeout)
            try:
                return self.process.wait(timeout=min(0.1, remaining))
            except subprocess.TimeoutExpired:
                pass

    def stop(self):
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(timeout=self.signal_grace_seconds + 6)
            except subprocess.TimeoutExpired as error:
                # The sole descendant owner must remain alive. Preserve bounded
                # diagnosis without accepting a stale witness or killing it.
                result = {"exit_code": None, "supervisor_timeout": True,
                          "streams_drained": False, "read_errors": dict(self.read_errors),
                          "cleanup": {"cleanup_complete": False}, "streams": {}}
                save_errors = self.save_output(result)
                try:
                    write_json(self.output.with_suffix(".process.json"), result)
                except OSError as save_error:
                    save_errors.append(f"process record: {save_error}"[:512])
                message = "process supervisor did not complete descendant cleanup"
                if save_errors:
                    message += "; evidence saving failed: " + "; ".join(save_errors)
                raise RuntimeError(message) from error
        for thread in self.threads:
            thread.join(timeout=2)
        drained = all(self.eof.values()) and not self.read_errors and not any(thread.is_alive() for thread in self.threads)
        result = {"exit_code": self.process.returncode, "streams_drained": drained, "read_errors": self.read_errors, "streams": {}}
        save_errors = self.save_output(result)
        cleanup_path = self.output.with_suffix(".cleanup.json")
        try:
            cleanup = json.loads(cleanup_path.read_text())
        except (OSError, ValueError) as error:
            raise RuntimeError(f"missing or invalid cleanup witness: {self.output.name}") from error
        result["cleanup"] = cleanup
        write_json(self.output.with_suffix(".process.json"), result)
        if save_errors:
            raise RuntimeError("process evidence saving failed: " + "; ".join(save_errors))
        if not drained:
            raise RuntimeError(f"output drain did not reach EOF: {self.output.name}")
        if not cleanup.get("cleanup_complete") or cleanup.get("unexpected_live_descendants"):
            raise RuntimeError(f"descendant cleanup was incomplete or unexpected: {self.output.name}")
        return result

    def save_output(self, result):
        """Save a consistent bounded snapshot even while a failed owner drains."""
        errors = []
        for name in self.buffers:
            data, total = self.output_snapshot(name)
            result["streams"][name] = {"total_bytes": total, "retained_bytes": len(data),
                                       "truncated": total > len(data)}
            try:
                self.output.with_suffix("."+name).write_bytes(data)
                self.output.with_suffix("."+name).chmod(0o600)
            except OSError as error:
                errors.append(f"{name}: {error}"[:512])
        if errors:
            result["evidence_errors"] = errors
        return errors


def probe(command, name, output, env, work, cancellation, report, timeout=5):
    report["processes"][name] = {"streams_drained": False, "cleanup": {"cleanup_complete": False}}
    process = Process(command, output / name, env, work, cancellation)
    try:
        code = process.wait(timeout=timeout)
    finally:
        report["processes"][name] = process.stop()
    if code != 0:
        raise RuntimeError(f"{name} probe failed; use an explicit installed native executable")
    if process.counts["stdout"] > 4096:
        raise RuntimeError(f"{name} probe output exceeds its bound")
    return bytes(process.buffers["stdout"]).decode("utf-8").strip()


def owned_proxy_address(output, total_bytes):
    """Read one complete startup witness from this invocation's stdout pipe."""
    if total_bytes > len(output) or len(output) > 65536:
        raise RuntimeError("proxy startup evidence was truncated")

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate field")
            result[key] = value
        return result

    addresses = []
    for line in output.split(b"\n")[:-1]:
        if not line.strip():
            continue
        try:
            record = json.loads(line, object_pairs_hook=unique_object)
        except (ValueError, UnicodeError) as error:
            raise RuntimeError("proxy startup evidence is not valid JSON") from error
        if not isinstance(record, dict):
            raise RuntimeError("proxy startup evidence is not an object")
        if record.get("event") != "startup":
            continue
        address = record.get("listen")
        match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", address or "") if isinstance(address, str) else None
        if not match or int(match[1]) > 65535:
            raise RuntimeError("proxy startup address is not a bound loopback endpoint")
        addresses.append("http://" + address)
    if len(addresses) > 1:
        raise RuntimeError("proxy startup evidence is ambiguous")
    return addresses[0] if addresses else None


# Below the ranges Linux (32768), macOS and Windows (49152) assign to outgoing
# connections by default, so one of those can't already hold the chosen port.
PROXY_PORTS = range(10240, 32768)


def proxy_command(pipelock, config, listen=None):
    """Let the CLI bind once; an occupied candidate fails closed, never retries."""
    if listen is None:
        # File-backed CLI configs require a nonzero port. Random selection is
        # not an availability/ownership check: only the CLI's exclusive bind
        # and its exact owned startup witness establish the listener identity.
        listen = f"127.0.0.1:{secrets.choice(PROXY_PORTS)}"
    if not re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", listen) or int(listen.rsplit(":", 1)[1]) > 65535:
        raise ValueError("proxy listen address must be nonzero IPv4 loopback")
    return [str(pipelock), "run", "--config", str(config), "--listen", listen]


def wait_owned_proxy(process, opener, cancellation, timeout=15, expected_address=None):
    """A healthy unrelated listener is never a substitute for owned startup."""
    deadline = time.monotonic() + timeout
    while True:
        cancellation.check()
        if process.process.poll() is not None:
            raise RuntimeError("proxy exited before readiness")
        output, count = process.output_snapshot("stdout")
        address = owned_proxy_address(output, count)
        if address:
            if expected_address is not None and address != expected_address:
                raise RuntimeError("owned proxy startup address differs from the requested listener")
            try:
                with opener.open(address + "/health", timeout=0.5) as response:
                    if response.status == 200:
                        cancellation.check()
                        if process.process.poll() is not None:
                            raise RuntimeError("proxy exited during readiness")
                        return address
            except (OSError, urllib.error.URLError):
                pass
        if time.monotonic() >= deadline:
            raise RuntimeError("owned proxy readiness deadline expired")
        time.sleep(0.05)


def config_for():
    # Exact synthetic hostname trust is necessary for host-loopback fixtures.
    # No broad IP exemptions, response exemptions, disabled scanners or relaxed
    # actions are used. This adds a canary and one response rule for the marker page.
    return {
        "mode": "strict", "api_allowlist": [HOST], "trusted_domains": [HOST],
        "dns": {"host_overrides": {HOST: ["127.0.0.1"], FORBIDDEN_HOST: ["127.0.0.1"]}},
        "forward_proxy": {"enabled": True},
        "response_scanning": RESPONSE_SCANNING,
        "canary_tokens": {"enabled": True, "tokens": [{"name": "browser-repro", "value": CANARY}]},
        "logging": {"format": "json", "output": "stdout", "include_allowed": True, "include_blocked": True},
    }


def prepare_tls_scenario(args, work, env, output, cancellation, report):
    """Create every TLS input inside the workspace; no live trust store is touched.

    The Pipelock CA comes from the shipped ``tls init``. The throwaway NSS
    database is under the isolated HOME, which is the only place the generated
    Chromium looks, and it is removed with the workspace. The synthetic upstream
    CA is exposed to the proxy process alone (see ``proxy_environment``).
    """
    ca_dir, keystore = work / "proxy-ca", work / "keystore"
    steps = [("tls-init", [str(args.pipelock), "tls", "init", "--out", str(ca_dir)]),
             ("recorder-keygen", [str(args.pipelock), "keygen", "recorder", "--keystore", str(keystore)])]
    for name, command in steps:
        probe(command, name, output, env, work, cancellation, report, timeout=30)
    ca_cert, ca_key = ca_dir / "ca.pem", ca_dir / "ca-key.pem"
    signing_key = keystore / "agents" / "recorder" / "id_ed25519"
    for path in (ca_cert, ca_key, signing_key):
        if not path.is_file():
            raise RuntimeError(f"expected generated TLS input is missing: {path.name}")
    nssdb = Path(env["HOME"]) / ".pki" / "nssdb"
    if not nssdb.resolve().is_relative_to(work.resolve()):
        raise RuntimeError("browser trust database would leave the runner workspace")
    nssdb.mkdir(mode=0o700, parents=True)
    certutil = ["sql:" + str(nssdb)]
    probe([args.certutil, "-N", "-d", *certutil, "--empty-password"], "nss-init", output, env, work, cancellation, report, timeout=30)
    probe([args.certutil, "-A", "-d", *certutil, "-n", tls_resource.NSS_NICKNAME, "-t", "C,,", "-i", str(ca_cert)],
          "nss-trust", output, env, work, cancellation, report, timeout=30)
    listing = probe([args.certutil, "-L", "-d", *certutil], "nss-list", output, env, work, cancellation, report, timeout=30)
    trusted = [line for line in listing.splitlines() if line.startswith(tls_resource.NSS_NICKNAME)]
    if len(trusted) != 1 or not trusted[0].rstrip().endswith("C,,"):
        raise RuntimeError("the generated proxy CA is not the one trusted CA in the throwaway browser database")
    report["tls"] = {"scenario": "tls-resource", "nss_database_in_workspace": True, "trust_scope": "throwaway browser database only",
                     "live_trust_mutated": False, "broad_tls_weakening": False,
                     "browser_flags": list(browser_flags(args.tls_http1)),
                     "large_html_bytes": args.bundle_bytes if args.tls_large_html else 0,
                     "http_version_variant": "http1.1-forced diagnostic" if args.tls_http1 else "browser default (h2)"}
    return {"ca_cert": ca_cert, "ca_key": ca_key, "signing_key": signing_key}


TLS_BROWSER_FLAGS = ("--disable-quic",)


def browser_flags(http1=False):
    """QUIC is off so every request uses the proxy; HTTP/2 stays on unless a diagnostic asks."""
    return TLS_BROWSER_FLAGS + (("--disable-http2",) if http1 else ())


def proxy_environment(env, upstream_ca):
    """The proxy alone verifies the synthetic upstream through this one CA file."""
    return {**env, "SSL_CERT_FILE": str(upstream_ca)}


def preserve_tls_recorder(work, output):
    """Copy stopped recorder output even when browser acceptance failed."""
    recorder = work / "recorder"
    copied = output / "receipts"
    copied.mkdir(mode=0o700)
    for source in sorted(recorder.glob("evidence-*.jsonl")):
        raw = read_regular(source, 8 * 1024 * 1024, owner=os.geteuid())
        (copied / source.name).write_bytes(raw)
        (copied / source.name).chmod(0o600)


def collect_tls_evidence(work, output, args, env, cancellation, report, fixture, browser):
    """Join fixture arrivals, signed receipts, audit events and browser outcomes."""
    lines, copied = [], output / "receipts"
    for source in sorted(copied.glob("evidence-*.jsonl")):
        raw = read_regular(source, 8 * 1024 * 1024, owner=os.geteuid())
        lines.extend(raw.decode("utf-8", errors="replace").splitlines())
    receipts = tls_resource.declared_resource_receipts(lines)
    stdout = (output / "proxy.stdout").read_text(errors="replace")
    events = tls_resource.proxy_events(stdout)
    failures = tls_resource.evaluate_acceptance(
        port=fixture.port, fixture=fixture.evidence(), receipts=receipts,
        other_kinds=tls_resource.all_issuer_allow_kinds(lines), events=events, browser=browser)
    signer = tls_resource.receipt_signers(lines)
    if report["processes"].get("proxy", {}).get("streams", {}).get("stdout", {}).get("truncated"):
        failures.append("proxy stdout evidence was truncated; block and allowance counts are not complete")
    verification = {"signers": signer, "valid": False}
    if len(signer) == 1:
        public_key = work / "keystore" / "agents" / "recorder" / "id_ed25519.pub"
        process = Process([str(args.pipelock), "verify-receipt", "--chain", str(copied),
                           "--whole-recorder", "--require-seal", "--key", str(public_key), "--json"],
                          output / "verify-receipts", env, work, cancellation)
        try:
            verification_exit = process.wait(timeout=30)
        finally:
            report["processes"]["verify-receipts"] = process.stop()
        try:
            result = decode_json((output / "verify-receipts.stdout").read_bytes())
            verification.update({"valid": verification_exit == 0 and result.get("valid") is True,
                                 "exit_code": verification_exit, "integrity": result.get("integrity"),
                                 "status": result.get("status"), "scope": result.get("scope"),
                                 "end_proof": result.get("end_proof"),
                                 "receipt_scope": "copied whole recorder; sealed run required"})
        except (OSError, ValueError, AttributeError):
            verification["error"] = "verify-receipt output was not valid JSON"
    if not verification["valid"]:
        failures.append("signed receipt chain did not verify offline against the single recorder signer")
    report["tls"].update({
        "declared_resource_receipts": len(receipts), "issuer_allow_kinds": tls_resource.all_issuer_allow_kinds(lines),
        "proxy_blocked_events": sum(1 for event in events if event.get("event") == "blocked"
                                    and tls_resource.event_host(event) in tls_resource.HOSTS),
        "proxy_background_host_blocks": sorted({tls_resource.event_host(event) for event in events
                                                if event.get("event") == "blocked"
                                                and tls_resource.event_host(event) not in tls_resource.HOSTS}),
        "proxy_block_reasons": sorted({str(event.get("reason", ""))[:64] for event in events if event.get("event") == "blocked"
                                       and tls_resource.event_host(event) in tls_resource.HOSTS}),
        "fixture_counts": fixture.evidence()["counts"], "receipt_verification": verification,
        "assertion": "visible DOM ready state, browser-observed network outcomes, fixture arrivals and signed receipts"})
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pipelock", required=True, type=Path, help="explicit candidate binary; never builds/installs automatically")
    parser.add_argument("--output", required=True, type=Path, help="new evidence directory (must not exist)")
    parser.add_argument("--mode", choices=["sandbox", "proxy-only"], default="sandbox")
    parser.add_argument("--node", default=shutil.which("node"))
    parser.add_argument("--chromium", default=shutil.which("chromium"))
    parser.add_argument("--scenario", choices=["default", "tls-resource"], default="default",
                        help="tls-resource: generated HTTPS page and CDN origins through a TLS-decrypting proxy (proxy-only)")
    parser.add_argument("--tls-http1", action="store_true",
                        help="diagnostic variant of tls-resource: force Chromium to HTTP/1.1 (not the browser default)")
    parser.add_argument("--tls-large-html", action="store_true",
                        help="tls-resource: pad the declaring page by --bundle-bytes after its early CDN declarations")
    parser.add_argument("--certutil", default=shutil.which("certutil"))
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    parser.add_argument("--bundle-bytes", type=int, default=2_000_000)
    args = parser.parse_args()
    if not args.node or not args.chromium:
        parser.error("Node 22+ and Chromium are required; pass explicit executable paths")
    tls = args.scenario == "tls-resource"
    if tls and args.mode != "proxy-only":
        parser.error("--scenario tls-resource requires --mode proxy-only; it makes no containment claim")
    if (args.tls_http1 or args.tls_large_html) and not tls:
        parser.error("--tls-http1 and --tls-large-html only apply to --scenario tls-resource")
    if tls and (not args.certutil or not args.openssl):
        parser.error("--scenario tls-resource requires certutil and openssl; pass explicit executable paths")
    args.pipelock = args.pipelock.resolve(strict=True)
    args.output = args.output.resolve()
    args.output.mkdir(mode=0o700, parents=False)
    os.umask(0o077)
    report = {"schema": 1, "mode": args.mode, "status": "incomplete", "containment": "not_established",
              "scope": ("generated HTTPS fixtures through a TLS-decrypting proxy; no public-site acceptance" if tls
                        else "generated HTTP fixtures only; no production acceptance"),
              "processes": {}, "versions": {}}
    if tls:
        report["scenario"] = args.scenario
    cancellation = Cancellation()
    cancellation.install()
    work = None
    workspace_cleanup_verified = False
    long_lived_started = False
    try:
        report.update({
            "binary_sha256": hashlib.sha256(args.pipelock.read_bytes()).hexdigest(),
            "source_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=10).strip(),
            "tracked_diff_sha256": hashlib.sha256(subprocess.check_output(["git", "diff", "--no-ext-diff", "--no-textconv", "--binary", "HEAD", "--"], cwd=ROOT, timeout=10)).hexdigest(),
            "source_status": subprocess.check_output(["git", "-c", "core.fsmonitor=false", "status", "--porcelain", "--untracked-files=normal"], cwd=ROOT, text=True, timeout=10).splitlines(),
            "supervisor_sha256": hashlib.sha256(SUPERVISOR.read_bytes()).hexdigest(),
            "harness_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in HERE.iterdir() if path.suffix in (".py", ".mjs")},
        })
        work = Path(tempfile.mkdtemp(prefix="browser-repro-"))
        upstream = tls_resource.generate_upstream_pki(work / "upstream", openssl=args.openssl) if tls else None
        with (tls_resource.TLSResourceFixture(upstream, args.bundle_bytes if args.tls_large_html else 0) if tls else Fixture(args.bundle_bytes)) as fixture:
            env = isolated_environment(work)
            identity = node_identity(probe([args.node, "-p", NODE_IDENTITY], "identity-node",
                                          args.output, env, work, cancellation, report))
            report["versions"]["node"] = {"exit_code": 0, "version": identity["version"]}
            chromium_version = probe([args.chromium, "--version"], "version-chromium",
                                     args.output, env, work, cancellation, report)
            report["versions"]["chromium"] = {"exit_code": 0, "version": chromium_version[:1024]}
            # The workspace is already the explicit writable/execute grant. Copy
            # this selected executable rather than widening host directory access.
            node_runtime = work / "node-runtime"
            report["node_runtime"] = {**identity, **copy_node_runtime(identity, node_runtime)}
            copied = node_identity(probe([str(node_runtime), "-p", NODE_IDENTITY], "identity-node-copy",
                                        args.output, env, work, cancellation, report))
            if copied != {"exec_path": str(node_runtime.resolve()), "version": identity["version"]}:
                raise RuntimeError("copied Node runtime identity does not match the selected runtime")
            report["node_runtime"]["copied_identity_verified"] = True
            env["PIPELOCK_CONFIG"] = str(work / "pipelock.json")
            if tls:
                material = prepare_tls_scenario(args, work, env, args.output, cancellation, report)
                config = tls_resource.tls_config(fixture.port, material["ca_cert"], material["ca_key"],
                                                 work / "recorder", material["signing_key"])
            else:
                config = config_for()
            write_json(work / "pipelock.json", config)
            write_json(args.output / "config.json", config)
            report["config_sha256"] = hashlib.sha256((work / "pipelock.json").read_bytes()).hexdigest()
            if not tls:
                report["bundle_sha256"] = hashlib.sha256(fixture.bundle).hexdigest()
                report["bundle_bytes"] = len(fixture.bundle)
            report["parent_net_namespace"] = os.readlink("/proc/self/ns/net")
            # Parent witness is independent of the contained client, and the
            # dynamically selected fixture listener is known to be alive.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if tls:
                report["parent_fixture_witness"] = tls_resource.tls_witness(fixture.port, upstream["ca"])
            else:
                with opener.open(f"http://127.0.0.1:{fixture.port}/health", timeout=2) as response:
                    report["parent_fixture_witness"] = response.status
            for name in ("driver.mjs", "contracts.mjs"):
                shutil.copyfile(HERE / name, work / name)
            settings = {"mode": args.mode, "port": fixture.port, "canary": CANARY,
                        "chromium": str(Path(args.chromium).resolve()), "profile": str(work / "profile"),
                        "output": str(work), "parent_net_namespace": report["parent_net_namespace"]}
            if tls:
                settings.update({"scenario": args.scenario, "hosts": {"page": tls_resource.A_HOST, "cdn": tls_resource.B_HOST,
                                                                    "third": tls_resource.C_HOST},
                                 "paths": tls_resource.resource_paths(), "proxy_ca": str(material["ca_cert"]),
                                 "browser_args": list(browser_flags(args.tls_http1)),
                                 "expect_protocol": "http/1.1" if args.tls_http1 else "h2",
                                 "probe_protocols": ["http/1.1"] if args.tls_http1 else ["h2", "http/1.1"], "image_side": tls_resource.IMAGE_SIDE,
                                 "query_token": tls_resource.token("query")})
            proxy_process = None
            driver_process = None
            browser = None
            long_lived_started = True
            try:
                if args.mode == "proxy-only":
                    report["containment"] = "not_tested_proxy_only"
                    command = proxy_command(args.pipelock, env["PIPELOCK_CONFIG"])
                    proxy_process = Process(command, args.output / "proxy",
                                            proxy_environment(env, upstream["ca"]) if tls else env, work, cancellation)
                    settings["proxy"] = wait_owned_proxy(proxy_process, opener, cancellation,
                                                        expected_address="http://" + command[-1])
                    report["proxy_startup_address"] = settings["proxy"]
                write_json(work / "settings.json", settings)
                command = [str(node_runtime), str(work / "driver.mjs"), str(work / "settings.json")]
                if args.mode == "sandbox":
                    preflight = Process([str(args.pipelock), "sandbox", "--strict", "--dry-run", "--json", "--config", env["PIPELOCK_CONFIG"], "--workspace", str(work), "--", "/usr/bin/true"], args.output / "preflight", env, work, cancellation)
                    try:
                        report["preflight_exit"] = preflight.wait(timeout=20)
                    finally:
                        report["processes"]["preflight"] = preflight.stop()
                    command = [str(args.pipelock), "sandbox", "--strict", "--config", env["PIPELOCK_CONFIG"], "--workspace", str(work), "--", *command]
                driver_process = Process(command, args.output / "driver", env, work, cancellation)
                try:
                    code = driver_process.wait(timeout=180)
                except Exception as error:
                    report["driver_wait_error"] = str(error)[:1024]
                    raise
                report["driver_exit"] = code
                browser = preserve_browser_report(work, args.output, args.mode, os.geteuid(), report)
                if code != 0:
                    report["status"] = "fail"
                    report["failure"] = f"browser command failed (exit {code}); inspect driver.stderr"
                    if tls and browser is not None and browser.get("failure"):
                        report["browser_failure"] = str(browser["failure"])[:512]
                elif browser is not None:
                    report["status"] = browser["status"]
                    if args.mode == "sandbox" and report.get("preflight_exit") != 0:
                        report["status"] = "fail"
                        report["failure"] = "strict preflight was not ready; actual launch retained for diagnosis only"
                    if args.mode == "sandbox" and report["status"] == "complete":
                        report["containment"] = "strict_launch_and_own_endpoint_boundary_observed"
                else:
                    report["status"] = "fail"
                    report["failure"] = report["browser_artifact_error"]
                try:
                    copy_browser_screenshots(work, args.output, os.geteuid(), report,
                                             names=("tls-ready.png",) if tls else ("cold.png", "warm.png", "reload.png", "delayed.png"))
                except (OSError, ValueError) as error:
                    report["screenshot_artifact_error"] = str(error)[:1024]
                    if code == 0:
                        raise
            finally:
                cleanup_errors = []
                for name, process in (("driver", driver_process), ("proxy", proxy_process)):
                    if process:
                        try:
                            if name == "proxy" and process.process.poll() is not None:
                                cleanup_errors.append("proxy exited during diagnostics")
                            report["processes"][name] = process.stop()
                            if name == "proxy" and report["processes"][name]["exit_code"] != 128 + signal.SIGTERM:
                                cleanup_errors.append("proxy did not remain live until owned shutdown")
                        except Exception as error:
                            cleanup_errors.append(f"{name}: {error}")
                pending_error = sys.exc_info()[1]
                try:
                    write_json(args.output / "fixture.json", fixture.evidence())
                except Exception as error:
                    report["fixture_artifact_error"] = str(error)[:1024]
                    if not cleanup_errors and pending_error is None:
                        raise
                if cleanup_errors:
                    raise RuntimeError("; ".join(cleanup_errors))
                workspace_cleanup_verified = driver_process is not None and all(
                    result.get("streams_drained") is True
                    and result.get("cleanup", {}).get("cleanup_complete") is True
                    and result.get("cleanup", {}).get("unexpected_live_descendants") is False
                    for result in report["processes"].values())
                if not workspace_cleanup_verified:
                    raise RuntimeError("workspace cleanup lacks complete process witnesses")
                if tls:
                    # A copy failure must retain the original recorder and keys.
                    workspace_cleanup_verified = False
                    preserve_tls_recorder(work, args.output)
                    workspace_cleanup_verified = True
                if args.mode == "sandbox" and driver_process and report.get("browser_artifact_status") == "missing":
                    stderr = (args.output / "driver.stderr").read_text(errors="replace")
                    if "unix proxy listen:" in stderr and "operation not permitted" in stderr:
                        report["status"] = "refused"
                        report["failure"] = "strict sandbox Unix proxy listener refused: operation not permitted"
                    elif "sandbox layer unavailable" in stderr or "FATAL: Landlock" in stderr:
                        report["status"] = "refused"
                        report["failure"] = "required sandbox layer unavailable; see driver.stderr"
            # Two allowed /health arrivals are expected: parent witness and
            # mediated positive control. Every blocked control must stay away.
            if tls:
                if report["status"] == "complete":
                    workspace_cleanup_verified = False
                    problems = collect_tls_evidence(work, args.output, args, env, cancellation, report, fixture, browser)
                    workspace_cleanup_verified = all(
                        result.get("streams_drained") is True
                        and result.get("cleanup", {}).get("cleanup_complete") is True
                        and result.get("cleanup", {}).get("unexpected_live_descendants") is False
                        for result in report["processes"].values())
                    if problems:
                        report["status"] = "fail"
                        report["failure"] = "; ".join(problems)[:1024]
                        report["tls"]["acceptance_failures"] = problems[:16]
            else:
                report["health_arrivals"] = fixture.evidence()["counts"].get("/health", 0)
            if not tls and report["status"] == "complete" and report["health_arrivals"] != 2:
                report["status"] = "fail"
                report["failure"] = "unexpected fixture health arrival; negative-control attribution failed"
            if not tls and report["status"] == "complete":
                evidence = fixture.evidence()
                for scenario in ("error", "incomplete", "pending"):
                    if evidence["scenario_counts"].get(scenario) != 1:
                        report["status"] = "fail"
                        report["failure"] = f"intended {scenario} fixture was not observed exactly once"
                if evidence["counts"].get("/response-marker") != 1:
                    report["status"] = "fail"
                    report["failure"] = "response marker did not reach fixture exactly once before response scanning"
                if evidence["counts"].get("/report.csv") != 1:
                    report["status"] = "fail"
                    report["failure"] = "the downloaded file did not come from the fixture exactly once"
                auth = evidence["auth_counts"]
                report["auth_observations"] = auth
                if (auth.get("session_submissions") != 1 or auth.get("session_acceptances") != 1
                        or auth.get("session_rejections", 0) != 0
                        or auth.get("account_authenticated", 0) < 2
                        or auth.get("account_login_required", 0) < 2):
                    report["status"] = "fail"
                    report["failure"] = "fixture did not corroborate login, restart and cookie-clearing recovery"
        cancellation.check()
    except Exception as error:
        report["status"] = "fail"
        report["failure"] = str(error)
    finally:
        try:
            if cancellation.signum is not None:
                report["status"] = "fail"
                report["interrupted_signal"] = cancellation.signum
                report.setdefault("failure", f"runner interrupted by signal {cancellation.signum}")
            if tls and not long_lived_started and report["processes"] and all(
                    result.get("streams_drained") is True and result.get("cleanup", {}).get("cleanup_complete") is True
                    and result.get("cleanup", {}).get("unexpected_live_descendants") is False
                    for result in report["processes"].values()):
                # TLS setup holds throwaway CA/signing keys. With no proxy or browser ever started
                # and every supervised tool reaped, nothing can still use them: remove them.
                workspace_cleanup_verified = True
                report.setdefault("browser_artifact_status", "missing")
                report.setdefault("browser_artifact_error", "browser never started: TLS setup did not complete")
            if work is not None:
                finalize_workspace(work, args.output / "summary.json", report, workspace_cleanup_verified)
            if cancellation.signum is not None:
                report["status"] = "fail"
                report["interrupted_signal"] = cancellation.signum
                report.setdefault("failure", f"runner interrupted by signal {cancellation.signum}")
            try:
                write_final_report(args.output / "summary.json", report, cancellation)
            except OSError as error:
                report["status"] = "fail"
                if report["containment"] != "not_tested_proxy_only":
                    report["containment"] = "not_established"
                report["summary_write_error"] = str(error)[:1024]
        finally:
            cancellation.restore()
    console = {"status": report["status"], "mode": args.mode, "containment": report["containment"], "output": str(args.output)}
    for name in ("workspace_removed", "retained_synthetic_workspace", "summary_write_error"):
        if name in report:
            console[name] = report[name]
    print(json.dumps(console))
    return 0 if report["status"] == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
