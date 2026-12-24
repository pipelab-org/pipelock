#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Prove a real browser works inside ``pipelock contain`` on a throwaway machine.

It installs containment the documented way, drives an ordinary Chromium through
generated pages, lets the operator view and control that same browser, checks
the evidence, and removes everything. It refuses any machine that already has
Pipelock, so it cannot touch a real installation. Run it as root in a disposable
VM or a hosted CI runner; see docs/browser-reproduction.md.
"""

import argparse
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import time

from fixture import CANARY, FORBIDDEN_HOST, HOST, OPERATOR_RGB, Fixture
from rfb import RFBClient, RFBError
from run import HERE, browser_flags, write_json
import tls_resource

BINARY = Path("/usr/local/bin/pipelock")
CONFIG_DIR = Path("/etc/pipelock")
DATA_DIR = Path("/var/lib/pipelock")
UNIT = Path("/etc/systemd/system/pipelock.service")
DROP_IN = UNIT.with_name(UNIT.name + ".d") / "browser-check.conf"
WORK_ROOT = Path("/srv/pipelock-browser-check")
TOOL = "browser-check-node"
AGENT = "pipelock-agent"
ACCOUNTS = ("pipelock-proxy", AGENT, "pipelock-viewer")
INSTALLED = (BINARY, CONFIG_DIR, DATA_DIR, UNIT, Path("/usr/local/bin/plk-launch"))
PROXY = "http://127.0.0.1:8888"


class CheckFailed(Exception):
    pass


def account_exists(name):
    try:
        pwd.getpwnam(name)
    except KeyError:
        return False
    return True


def existing_installation(paths=INSTALLED, accounts=ACCOUNTS):
    """Anything here means this is somebody's machine, not a throwaway one."""
    return ([str(path) for path in paths if os.path.lexists(path)]
            + [f"user {name}" for name in accounts if account_exists(name)])


def configuration(recorder_key, ca_dir, operator):
    """The strict synthetic policy both browser scenarios need, plus the display."""
    config = tls_resource.tls_config(0, ca_dir / "ca.pem", ca_dir / "ca-key.pem", DATA_DIR / "recorder", recorder_key)
    hosts = [HOST, *tls_resource.HOSTS]
    config["api_allowlist"] = config["trusted_domains"] = hosts
    config["dns"]["host_overrides"] = {host: ["127.0.0.1"] for host in (*hosts, FORBIDDEN_HOST)}
    config["fetch_proxy"] = {"listen": PROXY.removeprefix("http://")}
    config["containment"] = {"display": {"enabled": True, "backend": "xvnc",
                                         "viewer": {"enabled": True, "operator_user": operator}}}
    return config


class Runner:
    def __init__(self, args):
        self.args = args
        self.output = args.output
        self.operator = pwd.getpwnam(args.operator)
        self.checks = []
        self.logs = 0
        self.started = int(time.time())

    def record(self, name, detail=None):
        self.checks.append({"name": name, "status": "pass", **(detail or {})})
        print(f"PASS {name}", flush=True)

    def command(self, name, command, timeout=60, check=True, **options):
        """Run one step, keep its output as evidence, and fail with its last lines."""
        self.logs += 1
        done = subprocess.run([str(item) for item in command], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout, text=True, errors="replace", **options)
        (self.output / f"{self.logs:02d}-{name}.log").write_text(done.stdout)
        if check and done.returncode != 0:
            raise CheckFailed(f"{name} exited {done.returncode}: {done.stdout[-1500:].strip()}")
        return done

    def as_operator(self, *command):
        return ["runuser", "-u", self.operator.pw_name, "--", *command]

    def install(self, upstream_ca):
        """Install, then install again with a new CA, as an operator who changes it would.

        Only a first install checks files the proxy account doesn't own yet, and
        only a later one has an earlier CA and earlier settings to replace.
        """
        (CONFIG_DIR / "contain").mkdir(mode=0o755, parents=True)
        tools = CONFIG_DIR / "contain" / "tools.list"
        tools.write_text(f"{TOOL}\t{self.args.node}\n")
        tools.chmod(0o644)
        # Generate keys the way an operator has them: owned by them, in their home.
        # Install copies them into its own locations.
        pipelock, signer = str(self.args.pipelock), self.keys / "signer"
        self.command("keygen", self.as_operator(pipelock, "keygen", "recorder", "--keystore", str(signer)))
        for name in ("first", "again"):
            authority = self.keys / f"ca-{name}"
            self.command(f"tls-init-{name}", self.as_operator(pipelock, "tls", "init", "--out", str(authority)))
            candidate = self.output / f"pipelock-{name}.json"
            write_json(candidate, configuration(signer / "agents/recorder/id_ed25519", authority, self.operator.pw_name))
            self.command(f"install-{name}", [self.args.pipelock, "contain", "install", "--config", candidate, "--pipelock-binary",
                                             self.args.pipelock, "--operator-user", self.operator.pw_name], timeout=180)
            self.verify(f"installed_{name}")
        # Only the proxy service learns to trust the generated origin's authority.
        bundle = CONFIG_DIR / "browser-check-upstream.pem"
        bundle.write_bytes((CONFIG_DIR / "combined-ca.pem").read_bytes() + upstream_ca.read_bytes())
        bundle.chmod(0o644)
        DROP_IN.parent.mkdir(mode=0o755, exist_ok=True)
        DROP_IN.write_text(f"[Service]\nEnvironment=SSL_CERT_FILE={bundle}\n")
        self.command("reload-units", ["systemctl", "daemon-reload"])
        self.command("restart-proxy", ["systemctl", "restart", "pipelock.service"], timeout=120)

    def verify(self, name):
        done = self.command(name, [BINARY, "contain", "verify"], timeout=120)
        result = re.search(r"(?m)^Result: (\d+) PASS / 0 FAIL / 0 SKIP \S+ exit 0$", done.stdout)
        if not result:
            raise CheckFailed(f"{name}: a containment probe did not pass, or a protection is off: "
                              f"{[line for line in done.stdout.splitlines() if '[PASS]' not in line][-6:]}")
        self.record(name, {"probes": int(result[1])})

    def stage(self, name, settings):
        """One fresh browser profile in the granted workspace per scenario."""
        agent = pwd.getpwnam(AGENT)
        work = WORK_ROOT / name
        work.mkdir(mode=0o750)
        for script in ("driver.mjs", "contracts.mjs"):
            shutil.copyfile(HERE / script, work / script)
        settings = {"mode": "contained", "headed": True, "canary": CANARY, "chromium": str(self.args.chromium),
                    "profile": str(work / "profile"), "output": str(work / "results"),
                    "parent_net_namespace": os.readlink("/proc/self/ns/net"), "expected_uid": agent.pw_uid,
                    "expected_gid": agent.pw_gid, "expected_proxy": PROXY, **settings}
        write_json(work / "settings.json", settings)
        for directory in ("profile", "results"):
            (work / directory).mkdir(mode=0o700)
        for path in (work, *work.iterdir()):
            os.chown(path, agent.pw_uid, agent.pw_gid)
        return work, [BINARY, "contain", "run", "--config", CONFIG_DIR / "pipelock.yaml", "--", TOOL,
                      work / "driver.mjs", work / "settings.json"]

    def collect(self, name, work, code, output):
        """Copy the driver's report and screenshots out, then require its verdict."""
        saved = self.output / name
        saved.mkdir(mode=0o700)
        for path in sorted((work / "results").iterdir()):
            if path.suffix in (".json", ".png") and not path.is_symlink() and path.stat().st_size < 8 << 20:
                shutil.copyfile(path, saved / path.name)
        report = saved / "browser.json"
        if not report.is_file():
            raise CheckFailed(f"{name}: the browser driver left no report (exit {code}): {output[-1500:].strip()}")
        result = json.loads(report.read_text())
        if code != 0 or result.get("status") != "complete":
            failed = [f"{case['name']}: {case.get('failure')}" for case in result["cases"] if case["status"] == "fail"]
            raise CheckFailed(f"{name}: {result.get('failure')} (exit {code}) {'; '.join(failed)}")
        return result

    def browse(self, name, settings):
        work, command = self.stage(name, settings)
        done = self.command(name, command, timeout=240, check=False)
        result = self.collect(name, work, done.returncode, done.stdout)
        self.record(name, {"cases": len(result["cases"]), "ready_ms": {
            case["name"]: round(case["navigation_to_ready_ms"]) for case in result["cases"] if "navigation_to_ready_ms" in case}})
        return result

    def viewer(self, control):
        """Start ``contain view`` as the operator and return it with its socket."""
        path = self.runtime / ("control.sock" if control else "view.sock")
        log = open(self.output / f"view-{'control' if control else 'only'}.log", "ab")
        process = subprocess.Popen(self.as_operator(str(BINARY), "contain", "view", "--socket", str(path),
                                                    *(["--control"] if control else [])),
                                   stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        log.close()
        self.until(lambda: path.is_socket() or process.poll() is not None, "the viewer to open its socket")
        if process.poll() is not None:
            raise CheckFailed(f"contain view exited {process.returncode}; see {log.name}")
        return process, path

    def connect(self, path):
        """Open the viewer socket with the operator's identity, as their VNC client would."""
        os.setegid(self.operator.pw_gid)
        os.seteuid(self.operator.pw_uid)
        try:
            return RFBClient(path)
        finally:
            os.seteuid(0)
            os.setegid(0)

    def refused(self, connect, who):
        try:
            connect().socket.close()
        except (RFBError, OSError):
            return
        raise CheckFailed(f"{who} was admitted to the operator's display")

    @staticmethod
    def until(condition, what, timeout=20):
        deadline = time.monotonic() + timeout
        while not (value := condition()):
            if time.monotonic() > deadline:
                raise CheckFailed(f"timed out waiting for {what}")
            time.sleep(0.2)
        return value

    def operate(self, fixture):
        """View, then control, the contained browser as the operator would."""
        release = WORK_ROOT / "operator" / "results" / "release"
        work, command = self.stage("operator", {"scenario": "operator", "port": fixture.port, "hold_ms": 120000,
                                                "release": str(release)})
        log = self.output / "operator-driver.log"
        with log.open("wb") as stream:
            driver = subprocess.Popen([str(item) for item in command], stdin=subprocess.DEVNULL, stdout=stream, stderr=stream)
        viewers = []
        counts = lambda: fixture.evidence()["operator_counts"]
        try:
            self.until(lambda: counts().get("ready") or driver.poll() is not None, "the contained page to load", 60)
            process, path = self.viewer(control=False)
            viewers.append(process)
            with self.connect(path) as view:
                middle = (view.width // 2, view.height // 2)
                share = self.until(lambda: (seen := view.share(OPERATOR_RGB)) > 0.5 and seen, "the page to be visible")
                view.click(*middle)
                view.key(ord("a"))
                view.frame()
                time.sleep(2)  # The point is that nothing arrives.
            if any(counts().get(kind) for kind in ("click", "key", "other")):
                raise CheckFailed(f"view-only input reached the contained browser: {counts()}")
            self.record("operator_view_only", {"page_share_of_screen": round(share, 2), "size": [view.width, view.height]})

            process, path = self.viewer(control=True)
            viewers.append(process)
            with self.connect(path) as control:
                control.click(*middle)
                self.until(lambda: counts().get("click"), "the operator's click to reach the page")
                control.key(ord("a"))
                self.until(lambda: counts().get("key"), "the operator's key to reach the page")
                self.refused(lambda: self.connect(path), "a second controller")
            self.record("operator_control", {"events": counts()})

            def reconnect():
                try:
                    return self.connect(path)
                except (RFBError, OSError):
                    return None
            with self.until(reconnect, "control to be available again") as control:
                control.click(*middle)
                self.until(lambda: counts().get("click", 0) >= 2, "input after reconnecting")
            self.record("operator_reconnect")
            self.refused(lambda: RFBClient(path), "root")
            for name in ("nobody", AGENT):
                denied = subprocess.run(["runuser", "-u", name, "--", str(BINARY), "contain", "view", "--socket",
                                         f"/tmp/browser-check-{name}.sock"], stdin=subprocess.DEVNULL,
                                        capture_output=True, text=True, timeout=20)
                if denied.returncode == 0 or "permission denied" not in denied.stderr:
                    raise CheckFailed(f"{name} was not refused the operator's viewer: {denied.stderr[-400:]}")
            self.record("viewer_refuses_other_users")
        finally:
            for process in viewers:
                process.terminate()
            release.touch()
            try:
                code = driver.wait(timeout=60)
            except subprocess.TimeoutExpired:
                driver.terminate()
                code = driver.wait(timeout=30)
        self.collect("operator", work, code, log.read_text(errors="replace"))

    def evidence(self, tls_fixture, browser):
        """Stop the proxy, then join its audit log and signed receipts to what happened."""
        self.command("stop-proxy", ["systemctl", "stop", "pipelock.service"], timeout=120)
        receipts = self.output / "receipts"
        shutil.copytree(DATA_DIR / "recorder", receipts)
        audit = self.command("audit-log", ["journalctl", "-u", "pipelock.service", f"--since=@{self.started}",
                                            "--output=cat", "--no-pager"]).stdout
        events = tls_resource.proxy_events(audit)
        blocked = [event for event in events if event.get("event") == "blocked" and tls_resource.event_host(event) == HOST]
        if not any("canary" in str(event.get("reason", "")).lower() for event in blocked):
            raise CheckFailed("the blocked synthetic secret has no audit record")
        lines = [line for path in sorted(receipts.rglob("evidence-*.jsonl")) for line in path.read_text().splitlines()]
        problems = tls_resource.evaluate_acceptance(
            port=tls_fixture.port, fixture=tls_fixture.evidence(), receipts=tls_resource.declared_resource_receipts(lines),
            other_kinds=tls_resource.all_issuer_allow_kinds(lines), events=events, browser=browser)
        if problems:
            raise CheckFailed("; ".join(problems))
        signers = tls_resource.receipt_signers(lines)
        if len(signers) != 1:
            raise CheckFailed(f"expected one receipt signer, found {len(signers)}")
        self.command("verify-receipts", [self.args.pipelock, "verify-receipt", "--chain", receipts, "--whole-recorder",
                                         "--require-seal", "--key", signers[0]])
        self.record("evidence", {"audit_events": len(events), "receipt_lines": len(lines)})

    def remove(self):
        if DROP_IN.exists():
            DROP_IN.unlink()
        self.command("rollback", [self.args.pipelock, "contain", "rollback", "--keep-data=false"], timeout=180)
        shutil.rmtree(WORK_ROOT, ignore_errors=True)
        if DROP_IN.parent.is_dir() and not any(DROP_IN.parent.iterdir()):
            DROP_IN.parent.rmdir()
        if left := existing_installation():
            raise CheckFailed("rollback left: " + ", ".join(left))
        self.record("removed")

    def run(self):
        with tempfile.TemporaryDirectory(prefix="browser-check-") as scratch, \
                tempfile.TemporaryDirectory(prefix="browser-check-view-") as runtime, \
                tempfile.TemporaryDirectory(prefix=".browser-check-", dir=self.operator.pw_dir) as keys:
            self.runtime, self.keys = Path(runtime), Path(keys)
            for path in (runtime, keys):
                os.chown(path, self.operator.pw_uid, self.operator.pw_gid)
            upstream = tls_resource.generate_upstream_pki(Path(scratch) / "upstream")
            with Fixture() as fixture, tls_resource.TLSResourceFixture(upstream) as tls_fixture:
                try:
                    self.install(upstream["ca"])
                    WORK_ROOT.mkdir(mode=0o755)
                    self.command("grant", [BINARY, "contain", "grant-workspace", WORK_ROOT, "--mode", "read-write"])
                    self.browse("browser", {"port": fixture.port})
                    tls = self.browse("browser_https", {
                        "scenario": "tls-resource", "port": tls_fixture.port,
                        "hosts": dict(zip(("page", "cdn", "third"), tls_resource.HOSTS)),
                        "paths": tls_resource.resource_paths(), "proxy_ca": str(CONFIG_DIR / "ca.pem"),
                        "browser_args": list(browser_flags()), "expect_protocol": "h2", "probe_protocols": ["h2", "http/1.1"],
                        "image_side": tls_resource.IMAGE_SIDE, "query_token": tls_resource.token("query")})
                    self.operate(fixture)
                    self.verify("containment_after")
                    self.evidence(tls_fixture, tls)
                finally:
                    write_json(self.output / "fixtures.json", {"http": fixture.evidence(), "https": tls_fixture.evidence()})
                    primary = sys.exc_info()[1]
                    if not self.args.keep:
                        try:
                            self.remove()
                        except (CheckFailed, OSError, subprocess.SubprocessError) as error:
                            if primary is None:
                                raise
                            print(f"FAIL cleanup too: {str(error)[:1000]}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pipelock", type=Path, required=True, help="the build to test, outside /usr/local/bin")
    parser.add_argument("--chromium", type=Path, required=True, help="a Chromium executable every user can run")
    parser.add_argument("--node", type=Path, required=True, help="a Node 22+ executable every user can run")
    parser.add_argument("--output", type=Path, required=True, help="new evidence directory")
    parser.add_argument("--operator", default=os.environ.get("SUDO_USER"), help="ordinary account that views the browser")
    parser.add_argument("--keep", action="store_true", help="leave containment installed for debugging")
    parser.add_argument("--disposable-machine", action="store_true", required=True,
                        help="confirm this machine exists only for this test")
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("run as root on a disposable Linux machine")
    if not args.operator or args.operator == "root" or not account_exists(args.operator):
        parser.error("--operator must name an existing ordinary account")
    if found := existing_installation():
        parser.error("this machine already has Pipelock, so it is not disposable: " + ", ".join(found))
    for name in ("pipelock", "chromium", "node"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.resolve()
    args.output.mkdir(mode=0o700)
    runner = Runner(args)
    failure = None
    try:
        runner.run()
    except (CheckFailed, RFBError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        failure = str(error)[:4000]
        print(f"FAIL {failure}", file=sys.stderr)
    write_json(args.output / "summary.json", {"status": "fail" if failure else "pass", "failure": failure, "checks": runner.checks})
    return 1 if failure else 0


if __name__ == "__main__":
    raise SystemExit(main())
