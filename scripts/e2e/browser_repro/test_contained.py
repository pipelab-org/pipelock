# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Unit checks for the contained-browser runner. Nothing is installed here."""

import contextlib
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import contained
import rfb


class GuardTests(unittest.TestCase):
    """The runner removes what it finds under these names, so refusal matters most."""

    def test_any_trace_of_an_installation_is_reported(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            present, dangling, absent = root / "etc", root / "link", root / "none"
            present.mkdir()
            dangling.symlink_to(root / "gone")
            found = contained.existing_installation((present, dangling, absent), ("root", "no-such-account-here"))
        self.assertEqual(found, [str(present), str(dangling), "user root"])

    def test_every_account_and_path_install_creates_is_covered(self):
        self.assertEqual(set(contained.ACCOUNTS), {"pipelock-proxy", "pipelock-agent", "pipelock-viewer"})
        for path in ("/etc/pipelock", "/var/lib/pipelock", "/usr/local/bin/pipelock", "/etc/systemd/system/pipelock.service"):
            self.assertIn(Path(path), contained.INSTALLED)
        self.assertIn(contained.WORK_ROOT, contained.INSTALLED)
        self.assertIn(contained.DROP_IN.parent, contained.INSTALLED)

    def run_main(self, *extra, found=(), units=(), systemd_error=None):
        arguments = ["contained.py", "--pipelock", "/bin/true", "--chromium", "/bin/true", "--node", "/bin/true",
                     "--output", "/nonexistent/evidence", "--operator", "somebody", *extra]
        errors = io.StringIO()
        with patch("sys.argv", arguments), patch("contained.os.geteuid", return_value=0), \
                patch("contained.account_exists", return_value=True), \
                patch("contained.existing_installation", return_value=list(found)), \
                patch("contained.existing_units", return_value=list(units), side_effect=systemd_error), \
                patch("contained.Path.mkdir"), patch("contained.write_final_report"), \
                patch("contained.Runner") as runner, contextlib.redirect_stderr(errors), \
                self.assertRaises(SystemExit) as stop:
            contained.main()
        runner.assert_not_called()
        self.assertEqual(stop.exception.code, 2)
        return errors.getvalue()

    def test_an_existing_installation_stops_before_anything_runs(self):
        message = self.run_main("--disposable-machine", found=["/etc/pipelock"])
        self.assertIn("already has Pipelock", message)

    def test_the_disposable_declaration_is_required(self):
        self.assertIn("--disposable-machine", self.run_main())

    def test_existing_units_and_failed_unit_observation_stop_before_install(self):
        self.assertIn("already has Pipelock", self.run_main("--disposable-machine", units=["pipelock.service"]))
        systemd_error = subprocess.CalledProcessError(1, "systemctl")
        self.assertIn("could not establish", self.run_main("--disposable-machine", systemd_error=systemd_error))

    def test_no_matching_unit_file_is_clean_but_a_failed_query_is_not(self):
        def answer(code, stdout="", stderr=""):
            def run(command, **_):
                files = "list-unit-files" in command
                return subprocess.CompletedProcess(command, code if files else 0, stdout if files else "", stderr if files else "")
            return patch("contained.subprocess.run", side_effect=run)

        with answer(1):
            self.assertEqual(contained.existing_units(), [])
        with answer(0, "pipelock.service disabled enabled\n"):
            self.assertEqual(contained.existing_units(), ["pipelock.service disabled enabled"])
        for failure in ((1, "", "Failed to connect to bus"), (1, "pipelock.service"), (2,)):
            with answer(*failure), self.assertRaises(subprocess.CalledProcessError):
                contained.existing_units()

    def test_a_leftover_session_fails_and_the_viewer_does_not(self):
        runner = object.__new__(contained.Runner)
        runner.args = SimpleNamespace(pipelock="/test/pipelock")
        viewer = "pipelock-contain-viewer.service loaded active running Pipelock contained display viewer"
        for left in ("pipelock-contain-4711-1.service loaded active running tool",
                     "pipelock-contain-K7QXM2AAAABBBBCCCCDDDDEEEE.service loaded active running tool"):
            with patch.object(runner, "command", return_value=SimpleNamespace(stdout="42\n")), \
                    patch("contained.filecmp.cmp", return_value=True), patch("contained.existing_units") as units:
                units.return_value = [viewer]
                runner.require_candidate_proxy()
                self.assertEqual(units.call_args.args, (("pipelock-contain-*.service",),))
                units.return_value = [viewer, left]
                with self.assertRaisesRegex(contained.CheckFailed, "still running: pipelock-contain-[4K]"):
                    runner.require_candidate_proxy()

    def test_workspace_collision_never_starts_install_or_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary) / "workspace"
            workspace.mkdir()
            (workspace / "keep").touch()
            runner = object.__new__(contained.Runner)
            runner.operator = SimpleNamespace(pw_dir=temporary, pw_uid=os.getuid(), pw_gid=os.getgid())
            with patch("contained.WORK_ROOT", workspace), patch("contained.os.chown"), patch("contained.Fixture"), \
                    patch("contained.tls_resource.generate_upstream_pki", return_value={}), \
                    patch("contained.tls_resource.TLSResourceFixture"), patch.object(runner, "install") as install, \
                    patch.object(runner, "remove") as remove, self.assertRaises(FileExistsError):
                runner.run()
            install.assert_not_called()
            remove.assert_not_called()
            self.assertTrue((workspace / "keep").is_file())

    def test_failed_drop_in_cleanup_still_attempts_rollback(self):
        for leftover in ("drop-in", "upstream-bundle"):
            with self.subTest(leftover=leftover), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                workspace = root / "workspace"
                workspace.mkdir()
                drop_in_dir = root / "service.d"
                drop_in_dir.mkdir()
                paths = {name: drop_in_dir / name for name in ("drop-in", "upstream-bundle")}
                for name, path in paths.items():
                    if name == leftover:
                        path.mkdir()  # Unlinking a directory fails even as root.
                    else:
                        path.touch()
                runner = object.__new__(contained.Runner)
                runner.args = SimpleNamespace(pipelock="/test/pipelock")
                runner.created_drop_in_dir = runner.install_started = True
                with patch.multiple(contained, WORK_ROOT=workspace, DROP_IN=paths["drop-in"],
                                    UPSTREAM_BUNDLE=paths["upstream-bundle"]), \
                        patch("contained.existing_installation", return_value=[str(drop_in_dir)]), \
                        patch("contained.existing_units", return_value=[]), \
                        patch.object(runner, "command") as command, patch.object(runner, "record") as record:
                    with self.assertRaisesRegex(contained.CheckFailed, "rollback left:"):
                        runner.remove()
                command.assert_called_once_with(
                    "rollback", [runner.args.pipelock, "contain", "rollback", "--keep-data=false"], timeout=180)
                record.assert_not_called()
                self.assertFalse(workspace.exists())
                self.assertEqual(list(drop_in_dir.iterdir()), [paths[leftover]])

    def test_failed_install_attempt_is_rolled_back(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "workspace").mkdir()
            key = root / "keys/signer/agents/recorder/id_ed25519"
            key.parent.mkdir(parents=True)
            key.with_suffix(".pub").write_text("public")
            runner = object.__new__(contained.Runner)
            runner.args = SimpleNamespace(pipelock="/test/pipelock", node="/test/node")
            runner.operator = SimpleNamespace(pw_name="operator", pw_uid=os.getuid())
            runner.output, runner.keys = root, root / "keys"
            runner.created_drop_in_dir = runner.created_config_dir = runner.install_started = False
            ran = []

            def command(name, *_args, **_options):
                ran.append(name)
                if name == "install-first":
                    raise subprocess.TimeoutExpired("install", 180)

            with patch.multiple(contained, WORK_ROOT=root / "workspace", CONFIG_DIR=root / "config"), \
                    patch("contained.configuration", return_value={}), \
                    patch("contained.existing_installation", return_value=[]), \
                    patch("contained.existing_units", return_value=[]), \
                    patch.object(runner, "command", side_effect=command), patch.object(runner, "record"):
                with self.assertRaises(subprocess.TimeoutExpired):
                    runner.install(root / "upstream")
                runner.remove()
            self.assertEqual(ran[-1], "rollback")

    def test_operator_release_marker_uses_the_runner_owned_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            workspace.mkdir()
            runner = object.__new__(contained.Runner)
            runner.output = root
            runner.args = SimpleNamespace(chromium="/test/chromium")
            agent = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
            with patch("contained.WORK_ROOT", workspace), patch("contained.pwd.getpwnam", return_value=agent), \
                    patch("contained.os.chown"), patch("contained.subprocess.Popen", side_effect=OSError("stop before launch")), \
                    self.assertRaisesRegex(OSError, "stop before launch"):
                runner.operate(SimpleNamespace(port=12345))
            staged = workspace / "operator"
            settings = json.loads((staged / "settings.json").read_text())
            self.assertEqual(Path(settings["release"]).parent, staged)
            self.assertEqual(staged.stat().st_mode & 0o022, 0)

    def test_viewer_startup_timeout_reaps_the_process(self):
        with tempfile.TemporaryDirectory() as temporary:
            runner = object.__new__(contained.Runner)
            runner.output = runner.runtime = Path(temporary)
            runner.operator = SimpleNamespace(pw_name="operator")
            with patch("contained.subprocess.Popen") as popen, \
                    patch.object(runner, "until", side_effect=contained.CheckFailed("socket timeout")):
                popen.return_value.poll.return_value = None
                with self.assertRaisesRegex(contained.CheckFailed, "socket timeout"), runner.viewer(control=False):
                    self.fail("a viewer with no socket was returned")
            popen.return_value.terminate.assert_called_once_with()
            popen.return_value.wait.assert_called_once_with(timeout=10)

    def test_workspace_is_sticky_before_the_agent_gets_access(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary) / "workspace"
            runner = object.__new__(contained.Runner)
            runner.operator = SimpleNamespace(pw_dir=temporary, pw_uid=os.getuid(), pw_gid=os.getgid())
            runner.args = SimpleNamespace(keep=True)
            runner.output = Path(temporary)
            with patch("contained.WORK_ROOT", workspace), patch("contained.os.chown"), patch("contained.Fixture"), \
                    patch("contained.tls_resource.generate_upstream_pki", return_value={"ca": Path("/test/ca")}), \
                    patch("contained.tls_resource.TLSResourceFixture"), patch("contained.write_json"), \
                    patch.object(runner, "install"), \
                    patch.object(runner, "command", side_effect=OSError("stop before grant")), \
                    self.assertRaisesRegex(OSError, "stop before grant"):
                runner.run()
            self.assertTrue(workspace.stat().st_mode & stat.S_ISVTX)

    def test_policy_only_admits_generated_hosts_and_keeps_enforcement(self):
        config = contained.configuration(Path("/k"), Path("/ca"), "somebody")
        self.assertEqual(config["mode"], "strict")
        self.assertTrue(all(host.endswith(".example") for host in config["api_allowlist"]))
        self.assertNotIn(contained.FORBIDDEN_HOST, config["api_allowlist"])
        self.assertEqual(config["response_scanning"]["action"], "block")
        self.assertEqual(config["request_body_scanning"]["action"], "block")
        self.assertTrue(config["tls_interception"]["enabled"])

    def test_collect_accepts_expected_application_errors_and_refuses_unknown_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runner = object.__new__(contained.Runner)
            runner.output = root
            results = root / "results"
            results.mkdir()
            report = {"schema": 1, "mode": "contained", "status": "complete", "assertions": "pass",
                      "cases": [{"name": "error", "status": "expected_error"}]}
            with patch("contained.pwd.getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())):
                contained.write_json(results / "browser.json", report)
                self.assertEqual(runner.collect("expected", root, 0, ""), report)
                report["cases"][0]["status"] = "unknown"
                contained.write_json(results / "browser.json", report)
                with self.assertRaisesRegex(contained.CheckFailed, "assertions did not all pass"):
                    runner.collect("unknown", root, 0, "")

    def test_a_missing_download_or_login_arrival_fails(self):
        good = {"counts": {"/health": 1, "/response-marker": 1, "/report.csv": 1},
                "scenario_counts": {"error": 1, "incomplete": 1, "pending": 1},
                "auth_counts": {"session_submissions": 1, "session_acceptances": 1, "account_authenticated": 2, "account_login_required": 2}}
        contained.verify_http_arrivals(good)
        for section, key in (("counts", "/report.csv"), ("counts", "/health"), ("counts", "/response-marker"),
                             ("scenario_counts", "pending"), ("auth_counts", "session_acceptances")):
            broken = {name: dict(values) for name, values in good.items()}
            del broken[section][key]
            with self.subTest(key=key), self.assertRaises(contained.CheckFailed):
                contained.verify_http_arrivals(broken)

    def test_success_aggregate_cannot_stand_in_for_a_missing_required_probe(self):
        runner = object.__new__(contained.Runner)
        probes = contained.REQUIRED_PROBES - {"viewer_service"}
        records = [{"name": name, "status": "pass"} for name in sorted(probes)]
        records.append({"aggregate": {"exit_code": 0, "total": len(probes), "pass": len(probes), "fail": 0, "skip": 0}})
        stdout = "\n".join(map(json.dumps, records))
        with patch.object(runner, "command", return_value=SimpleNamespace(stdout=stdout)), patch.object(runner, "record"):
            with self.assertRaisesRegex(contained.CheckFailed, "viewer_service"):
                runner.verify("containment_after")


class FakeDisplay:
    """A one-connection RFB server that paints the left half in one colour."""

    def __init__(self, directory, width=28, height=10, security=b"\x01\x01", version=b"RFB 003.008\n"):
        self.path = Path(directory) / "rfb.sock"
        self.width, self.height, self.security, self.version = width, height, security, version
        self.received = bytearray()
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(self.path))
        self.listener.listen(1)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        connection, _ = self.listener.accept()
        with connection, contextlib.suppress(OSError):
            stream = connection.makefile("rb")
            connection.sendall(self.version)
            stream.read(12)
            connection.sendall(self.security)
            if stream.read(1) != b"\x01":
                return
            connection.sendall(struct.pack(">I", 0))
            stream.read(1)
            connection.sendall(struct.pack(">HH16xI4s", self.width, self.height, 4, b"test"))
            stream.read(20 + 8)
            while request := stream.read(1):
                size = {3: 9, 4: 7, 5: 5}[request[0]]
                body = stream.read(size)
                if request[0] != 3:
                    self.received += request + body
                    continue
                half = self.width // 2
                # A bell first, then the frame in two rectangles.
                connection.sendall(b"\x02" + struct.pack(">BxH", 0, 2))
                connection.sendall(struct.pack(">HHHHi", 0, 0, half, self.height, 0) + bytes((3, 2, 1, 0)) * half * self.height)
                rest = self.width - half
                connection.sendall(struct.pack(">HHHHi", half, 0, rest, self.height, 0) + bytes(4) * rest * self.height)

    def close(self):
        self.listener.close()
        self.thread.join(timeout=5)


class RFBClientTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = temporary.name

    def test_frames_colours_and_input_use_the_wire_format(self):
        display = FakeDisplay(self.directory)
        with rfb.RFBClient(display.path) as client:
            self.assertEqual((client.width, client.height), (28, 10))
            self.assertAlmostEqual(client.share((1, 2, 3)), 0.5, delta=0.01)
            self.assertEqual(client.share((3, 2, 1)), 0)
            client.click(4, 5)
            client.key(0x61)
            client.frame()
        display.close()
        pointer = b"".join(struct.pack(">BBHH", 5, buttons, 4, 5) for buttons in (0, 1, 0))
        keys = b"".join(struct.pack(">BBxxI", 4, down, 0x61) for down in (1, 0))
        self.assertEqual(bytes(display.received), pointer + keys)

    def test_a_display_that_is_closed_or_wants_a_password_is_an_error(self):
        for name, options in (("password", {"security": b"\x01\x02"}), ("not vnc", {"version": b"HTTP/1.1 400"})):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                display = FakeDisplay(directory, **options)
                with self.assertRaises(rfb.RFBError):
                    rfb.RFBClient(display.path)
                display.close()


if __name__ == "__main__":
    unittest.main()
