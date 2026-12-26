#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Prove a real browser works inside ``pipelock contain`` on a throwaway machine.

It installs containment the documented way, drives an ordinary Chromium through
generated pages, lets the operator view and control that same browser, checks
the evidence, and rolls back its installation. It checks for common Pipelock
installation paths and accounts before making changes. Run it as root in a
disposable VM or a hosted CI runner; see docs/browser-reproduction.md.
"""

import argparse
import contextlib
import filecmp
import os
from pathlib import Path
import pwd
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from fixture import CANARY, FORBIDDEN_HOST, HOST, OPERATOR_RGB, Fixture
from rfb import RFBClient, RFBError
from run import (Cancellation, HERE, browser_flags, copy_browser_screenshots, decode_json,
                 preserve_browser_report, read_regular, write_final_report, write_json)
import tls_resource

BINARY = Path("/usr/local/bin/pipelock")
CONFIG_DIR = Path("/etc/pipelock")
DATA_DIR = Path("/var/lib/pipelock")
UNIT = Path("/etc/systemd/system/pipelock.service")
DROP_IN = UNIT.with_name(UNIT.name + ".d") / "browser-check.conf"
UPSTREAM_BUNDLE = DROP_IN.with_name("browser-check-upstream.pem")
WORK_ROOT = Path("/srv/pipelock-browser-check")
TOOL = "browser-check-node"
AGENT = "pipelock-agent"
ACCOUNTS = ("pipelock-proxy", AGENT, "pipelock-viewer")
INSTALLED = (BINARY, Path("/usr/bin/pipelock"), CONFIG_DIR, DATA_DIR, UNIT, DROP_IN.parent, WORK_ROOT,
             Path("/usr/local/bin/plk-launch"), Path("/usr/local/bin/plk-cred-guard"),
             Path("/etc/sudoers.d/50-pipelock-agent"), Path("/etc/nftables.d/50-pipelock-containment.nft"),
             Path("/var/lib/pipelock-agent"), Path("/var/lib/pipelock-viewer"))
PROXY = "http://127.0.0.1:8888"
REQUIRED_PROBES = {"nftables_containment_ruleset", "cc_agent_egress_denied", "binary_integrity_pin",
                   "agent_network_namespace", "agent_browser_ca_trust", "agent_display",
                   "agent_display_rfb", "viewer_service", "viewer_rfb_access", "legacy_viewer_acl",
                   "filesystem_confinement"}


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


def existing_units(patterns=("pipelock*.service", "pipelock*.socket", "pipelock*.timer", "pipelock*.path")):
    """Ask systemd about both loaded units and unit files on its search path."""
    units = []
    for subcommand in ("list-units", "list-unit-files"):
        result = subprocess.run(["systemctl", "--system", "--no-pager", "--no-legend", subcommand,
                                 "--all", *patterns],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
        # list-unit-files exits 1 in silence when nothing matches.
        if result.returncode != 0 and (subcommand, result.returncode, result.stdout, result.stderr) != ("list-unit-files", 1, "", ""):
            raise subprocess.CalledProcessError(result.returncode, result.args, result.stdout, result.stderr)
        units.extend(line.strip() for line in result.stdout.splitlines() if line.strip())
    return units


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
    def __init__(self, args, cancellation):
        self.args = args
        self.cancellation = cancellation
        self.output = args.output
        self.operator = pwd.getpwnam(args.operator)
        self.checks = []
        self.logs = 0
        self.started = int(time.time())
        self.created_drop_in_dir = False
        self.created_config_dir = False
        self.install_started = False

    def record(self, name, detail=None):
        self.cancellation.check()
        self.checks.append({"name": name, "status": "pass", **(detail or {})})
        print(f"PASS {name}", flush=True)

    def command(self, name, command, timeout=60, check=True, **options):
        """Run one step, keep its output as evidence, and fail with its last lines."""
        self.logs += 1
        log = self.output / f"{self.logs:02d}-{name}.log"
        try:
            done = subprocess.run([str(item) for item in command], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=timeout, text=True, errors="replace", **options)
        except subprocess.TimeoutExpired as error:
            log.write_bytes(error.stdout or b"")
            raise
        log.write_text(done.stdout)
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
        # Generate keys the way an operator has them: owned by them, in their home.
        # Install copies them into its own locations.
        pipelock, signer = str(self.args.pipelock), self.keys / "signer"
        self.command("keygen", self.as_operator(pipelock, "keygen", "recorder", "--keystore", str(signer)))
        signing_key = signer / "agents/recorder/id_ed25519"
        self.recorder_public_key = self.output / "recorder.pub"
        self.recorder_public_key.write_bytes(
            read_regular(signing_key.with_suffix(".pub"), owner=self.operator.pw_uid))
        CONFIG_DIR.mkdir(mode=0o755)
        self.created_config_dir = True
        (CONFIG_DIR / "contain").mkdir(mode=0o755)
        tools = CONFIG_DIR / "contain" / "tools.list"
        tools.write_text(f"{TOOL}\t{self.args.node}\n")
        tools.chmod(0o644)
        previous = None
        for name in ("first", "again"):
            authority = self.keys / f"ca-{name}"
            self.command(f"tls-init-{name}", self.as_operator(pipelock, "tls", "init", "--out", str(authority)))
            candidate = self.output / f"pipelock-{name}.json"
            write_json(candidate, configuration(signing_key, authority, self.operator.pw_name))
            self.install_started = True
            self.command(f"install-{name}", [self.args.pipelock, "contain", "install", "--config", candidate, "--pipelock-binary",
                                             self.args.pipelock, "--operator-user", self.operator.pw_name], timeout=180)
            self.verify(f"installed_{name}")
            # The new CA lands on the same paths, so only a restart loads it.
            started = self.proxy_pid()
            if started == previous:
                raise CheckFailed("the proxy kept running with the CA that install had just replaced")
            previous = started
        # Only the proxy service learns to trust the generated origin's authority.
        DROP_IN.parent.mkdir(mode=0o755)
        self.created_drop_in_dir = True
        UPSTREAM_BUNDLE.write_bytes(read_regular(CONFIG_DIR / "combined-ca.pem", 2 * 1024 * 1024)
                                    + upstream_ca.read_bytes())
        UPSTREAM_BUNDLE.chmod(0o644)
        DROP_IN.write_text(f"[Service]\nEnvironment=SSL_CERT_FILE={UPSTREAM_BUNDLE}\n")
        self.command("reload-units", ["systemctl", "daemon-reload"])
        self.command("restart-proxy", ["systemctl", "restart", "pipelock.service"], timeout=120)

    def verify(self, name):
        done = self.command(name, [BINARY, "contain", "verify", "--json"], timeout=120)
        records = [decode_json(line) for line in done.stdout.splitlines()]
        if (not records or not isinstance(records[-1], dict)
                or any(not isinstance(item, dict) or not isinstance(item.get("name"), str) for item in records[:-1])):
            raise CheckFailed(f"{name}: missing or invalid verification records")
        summary = records[-1].get("aggregate")
        probes = {item.get("name"): item.get("status") for item in records[:-1]}
        passed = {probe for probe, status in probes.items() if status == "pass"}
        # Nothing may be off either: install turns filesystem confinement on.
        if (not isinstance(summary, dict) or len(probes) != len(records) - 1
                or summary.get("exit_code") != 0 or summary.get("total") != len(probes)
                or summary.get("pass") != len(passed) or len(passed) != len(probes)
                or not REQUIRED_PROBES <= passed):
            raise CheckFailed(f"{name}: expected every containment probe to pass; got "
                              f"{ {probe: status for probe, status in probes.items() if status != 'pass'} }, "
                              f"missing {sorted(REQUIRED_PROBES - passed)}")
        self.record(name, {"probes": len(passed)})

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
            os.chown(work / directory, agent.pw_uid, agent.pw_gid)
        os.chown(work, -1, agent.pw_gid)
        for name in ("driver.mjs", "contracts.mjs", "settings.json"):
            os.chown(work / name, -1, agent.pw_gid)
            (work / name).chmod(0o640)
        return work, [BINARY, "contain", "run", "--config", CONFIG_DIR / "pipelock.yaml", "--", TOOL,
                      work / "driver.mjs", work / "settings.json"]

    def collect(self, name, work, code, output):
        """Copy the driver's report and screenshots out, then require its verdict."""
        saved = self.output / name
        saved.mkdir(mode=0o700)
        owner = pwd.getpwnam(AGENT).pw_uid
        metadata = {}
        result = preserve_browser_report(work / "results", saved, "contained", owner, metadata)
        copy_browser_screenshots(work / "results", saved, owner,
                                 names=("cold.png", "warm.png", "reload.png", "delayed.png", "tls-ready.png"))
        if result is None:
            raise CheckFailed(f"{name}: {metadata['browser_artifact_error']} (exit {code}): {output[-1500:].strip()}")
        cases = result.get("cases")
        expected = {"error": "expected_error", "incomplete": "expected_error", "pending": "expected_pending"}
        if (code != 0 or result["status"] != "complete" or result.get("assertions") != "pass"
                or not isinstance(cases, list) or not cases
                or any(not isinstance(case, dict) or not isinstance(case.get("name"), str)
                       or case.get("status") != expected.get(case["name"], "pass") for case in cases)):
            raise CheckFailed(f"{name}: browser assertions did not all pass (exit {code}); see {saved / 'browser.json'}")
        return result

    def browse(self, name, settings, http_fixture=None):
        work, command = self.stage(name, settings)
        done = self.command(name, command, timeout=240, check=False)
        result = self.collect(name, work, done.returncode, done.stdout)
        if http_fixture is not None:
            verify_http_arrivals(http_fixture.evidence())
        self.record(name, {"cases": len(result["cases"]), "ready_ms": {
            case["name"]: round(case["navigation_to_ready_ms"]) for case in result["cases"] if "navigation_to_ready_ms" in case}})
        return result

    @contextlib.contextmanager
    def viewer(self, control):
        """Run ``contain view`` as the operator and yield its socket."""
        path = self.runtime / ("control.sock" if control else "view.sock")
        log = self.output / f"view-{'control' if control else 'only'}.log"
        with log.open("ab") as stream:
            process = subprocess.Popen(self.as_operator(str(BINARY), "contain", "view", "--socket", str(path),
                                                        *(["--control"] if control else [])),
                                       stdin=subprocess.DEVNULL, stdout=stream, stderr=stream)
        try:
            self.until(lambda: path.is_socket() or process.poll() is not None, "the viewer to open its socket")
            if process.poll() is not None:
                raise CheckFailed(f"contain view exited {process.returncode}; see {log}")
            yield path
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)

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
        except RFBError as error:
            if str(error) == "the display closed the connection":
                return
            raise
        except (ConnectionResetError, BrokenPipeError):
            return
        raise CheckFailed(f"{who} was admitted to the operator's display")

    def until(self, condition, what, timeout=20):
        deadline = time.monotonic() + timeout
        while not (value := condition()):
            self.cancellation.check()
            if time.monotonic() > deadline:
                raise CheckFailed(f"timed out waiting for {what}")
            time.sleep(0.2)
        return value

    def operate(self, fixture):
        """View, then control, the contained browser as the operator would."""
        release = WORK_ROOT / "operator" / "release"
        # Only the VNC client learns the word, so the agent can report it only by
        # reading what the operator typed. No "v": that key marks view-only input.
        agent_text, word = "agent wrote this, operator wrote ", "".join(secrets.choice("bcdefghjkmnp") for _ in range(10))
        work, command = self.stage("operator", {"scenario": "operator", "port": fixture.port, "hold_ms": 120000, "agent_text": agent_text,
                                                "release": str(release)})
        log = self.output / "operator-driver.log"
        with log.open("wb") as stream:
            driver = subprocess.Popen([str(item) for item in command], stdin=subprocess.DEVNULL, stdout=stream, stderr=stream)
        viewers = contextlib.ExitStack()
        counts = lambda: fixture.evidence()["operator_counts"]
        try:
            self.until(lambda: counts().get("ready") or driver.poll() is not None, "the contained page to load", 60)
            if driver.poll() is not None:
                raise CheckFailed(f"the contained browser exited {driver.returncode} before its page loaded: "
                                  f"{log.read_text(errors='replace')[-1500:].strip()}")
            path = viewers.enter_context(self.viewer(control=False))
            with self.connect(path) as view:
                control_target = (2 * view.width // 3, view.height // 2)
                share = self.until(lambda: (seen := view.share(OPERATOR_RGB)) > 0.5 and seen, "the page to be visible")
                view.click(view.width // 3, view.height // 2)
                view.key(ord("v"))
                view.frame()

            path = viewers.enter_context(self.viewer(control=True))
            with self.connect(path) as control:
                control.click(*control_target)
                self.until(lambda: counts().get("click"), "the operator's click to reach the page")
                control.key(0xFF57)  # End, wherever in the text the click landed.
                for letter in word:
                    control.key(ord(letter))
                self.until(lambda: counts().get("key", 0) > len(word), "the operator's typing to reach the page")
                self.refused(lambda: self.connect(path), "a second controller")
                self.until(lambda: "viewer control: busy" in (self.output / "view-control.log").read_text(errors="replace"),
                           "the viewer to report the occupied control lease")
            self.record("operator_control", {"events": counts()})

            def reconnect():
                try:
                    return self.connect(path)
                except (RFBError, OSError):
                    return None
            with self.until(reconnect, "control to be available again") as control:
                control.click(*control_target)
                self.until(lambda: counts().get("click", 0) >= 2, "input after reconnecting")
            self.record("operator_reconnect")
            self.refused(lambda: RFBClient(path), "root")
            self.until(lambda: "local VNC peer uid does not match operator" in
                       (self.output / "view-control.log").read_text(errors="replace"),
                       "the local viewer bridge to report the root peer refusal")
            for name in ("nobody", AGENT):
                denied = subprocess.run(["runuser", "-u", name, "--", str(BINARY), "contain", "view", "--socket",
                                         f"/tmp/browser-check-{name}.sock"], stdin=subprocess.DEVNULL,
                                        capture_output=True, text=True, timeout=20)
                if denied.returncode != 1 or "permission denied on the viewer control socket:" not in denied.stderr:
                    raise CheckFailed(f"{name} was not refused the operator's viewer: {denied.stderr[-400:]}")
            self.record("viewer_refuses_other_users")
        finally:
            try:
                viewers.close()
            finally:
                release.touch(exist_ok=False)
                try:
                    code = driver.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    driver.terminate()
                    code = driver.wait(timeout=30)
        report = self.collect("operator", work, code, log.read_text(errors="replace"))
        if any(counts().get(kind) for kind in ("view-click", "view-key", "other")):
            raise CheckFailed(f"view-only input reached the contained browser: {counts()}")
        if report.get("operator_field") != agent_text + word:
            raise CheckFailed(f"the agent read {report.get('operator_field')!r}, not its own text and the operator's {word!r}")
        self.record("agent_reads_operator_input", {"field": report["operator_field"]})
        self.record("operator_view_only", {"page_share_of_screen": round(share, 2), "size": [view.width, view.height]})

    def proxy_pid(self):
        pid = self.command("proxy-pid", ["systemctl", "show", "--property=MainPID", "--value", "pipelock.service"]).stdout.strip()
        if not pid.isdigit() or pid == "0":
            raise CheckFailed("the proxy service has no running process")
        return pid

    def require_candidate_proxy(self):
        """The service that did the work must be the binary under test, with no session left behind."""
        pid = self.proxy_pid()
        if not filecmp.cmp(f"/proc/{pid}/exe", self.args.pipelock, shallow=False):
            raise CheckFailed(f"the running proxy (pid {pid}) is not the binary under test")
        # Everything under this name is a session, except the operator's viewer.
        if left := [unit for unit in existing_units(("pipelock-contain-*.service",)) if "pipelock-contain-viewer" not in unit]:
            raise CheckFailed("a finished contained session is still running: " + ", ".join(left))

    def evidence(self, tls_fixture, browser):
        """Stop the proxy, then join its audit log and signed receipts to what happened."""
        self.require_candidate_proxy()
        self.command("stop-proxy", ["systemctl", "stop", "pipelock.service"], timeout=120)
        receipts = self.output / "receipts"
        receipts.mkdir(mode=0o700)
        lines = []
        owner = pwd.getpwnam("pipelock-proxy").pw_uid
        for source in sorted((DATA_DIR / "recorder").glob("evidence-*.jsonl")):
            raw = read_regular(source, 8 * 1024 * 1024, owner=owner)
            (receipts / source.name).write_bytes(raw)
            lines.extend(raw.decode("utf-8").splitlines())
        audit = self.command("audit-log", ["journalctl", "-u", "pipelock.service", f"--since=@{self.started}",
                                            "--output=cat", "--no-pager"]).stdout
        events = tls_resource.proxy_events(audit)
        blocked = [event for event in events if event.get("event") == "blocked" and tls_resource.event_host(event) == HOST]
        if not any("canary" in str(event.get("reason", "")).lower() for event in blocked):
            raise CheckFailed("the blocked synthetic secret has no audit record")
        problems = tls_resource.evaluate_acceptance(
            port=tls_fixture.port, fixture=tls_fixture.evidence(), receipts=tls_resource.declared_resource_receipts(lines),
            other_kinds=tls_resource.all_issuer_allow_kinds(lines), events=events, browser=browser)
        if problems:
            raise CheckFailed("; ".join(problems))
        self.command("verify-receipts", [self.args.pipelock, "verify-receipt", "--chain", receipts, "--whole-recorder",
                                         "--require-seal", "--key", self.recorder_public_key])
        self.record("evidence", {"audit_events": len(events), "receipt_lines": len(lines)})

    def remove(self):
        try:
            if self.created_drop_in_dir:
                # Always attempt rollback. The final installation check reports a leftover directory.
                for path in (DROP_IN, UPSTREAM_BUNDLE):
                    with contextlib.suppress(OSError):
                        path.unlink(missing_ok=True)
                with contextlib.suppress(OSError):
                    DROP_IN.parent.rmdir()
            if self.install_started:
                self.command("rollback", [self.args.pipelock, "contain", "rollback", "--keep-data=false"], timeout=180)
            elif self.created_config_dir:
                # Nothing was installed. Remove only what this script staged.
                (CONFIG_DIR / "contain" / "tools.list").unlink(missing_ok=True)
                for directory in (CONFIG_DIR / "contain", CONFIG_DIR):
                    if directory.is_dir() and not any(directory.iterdir()):
                        directory.rmdir()
        finally:
            shutil.rmtree(WORK_ROOT)
        if left := existing_installation() + existing_units():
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
                # The read-write grant lets the agent write here. Keep runner-owned
                # scenario directories from being replaced while they are in use.
                WORK_ROOT.mkdir(mode=0o1755)
                try:
                    self.install(upstream["ca"])
                    self.command("grant", [BINARY, "contain", "grant-workspace", WORK_ROOT, "--mode", "read-write"])
                    self.browse("browser", {"port": fixture.port}, http_fixture=fixture)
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
                    primary = sys.exc_info()[1]
                    try:
                        write_json(self.output / "fixtures.json", {"http": fixture.evidence(), "https": tls_fixture.evidence()})
                    finally:
                        if not self.args.keep:
                            try:
                                self.remove()
                            except (CheckFailed, OSError, subprocess.SubprocessError) as error:
                                if primary is None:
                                    raise
                                print(f"FAIL cleanup too: {str(error)[:1000]}", file=sys.stderr)


def verify_http_arrivals(evidence):
    # Only the proxied positive control should reach this route.
    if evidence["counts"].get("/health", 0) != 1:
        raise CheckFailed("negative-control fixture arrival attribution failed")
    if any(evidence["scenario_counts"].get(name) != 1 for name in ("error", "incomplete", "pending")):
        raise CheckFailed("expected application scenario did not arrive exactly once")
    if evidence["counts"].get("/response-marker") != 1:
        raise CheckFailed("response marker origin witness is missing")
    if evidence["counts"].get("/report.csv") != 1:
        raise CheckFailed("the download did not come from the fixture exactly once")
    auth = evidence["auth_counts"]
    if (auth.get("session_submissions") != 1 or auth.get("session_acceptances") != 1
            or auth.get("session_rejections", 0) != 0 or auth.get("account_authenticated", 0) < 2
            or auth.get("account_login_required", 0) < 2):
        raise CheckFailed("fixture did not witness authentication, restart and cookie clearing")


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
    try:
        found = existing_installation() or existing_units()
    except (OSError, subprocess.SubprocessError) as error:
        parser.error(f"could not establish an unused systemd installation: {error}")
    if found:
        parser.error("this machine already has Pipelock, so it is not disposable: " + ", ".join(found))
    for name in ("pipelock", "chromium", "node"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.resolve()
    args.output.mkdir(mode=0o700)
    cancellation = Cancellation()
    cancellation.install()
    try:
        runner = Runner(args, cancellation)
        report = {"status": "complete", "checks": runner.checks}
        try:
            runner.run()
        except (CheckFailed, RFBError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            failure = str(error)[:4000] or type(error).__name__
            report.update(status="fail", failure=failure)
            print(f"FAIL {failure}", file=sys.stderr)
        write_final_report(args.output / "summary.json", report, cancellation)
        return 0 if report["status"] == "complete" else 1
    finally:
        cancellation.restore()


if __name__ == "__main__":
    raise SystemExit(main())
