# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Run with python3 -m unittest discover -s examples/first-request."""
import contextlib
import io
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import demo


class FirstRequest(unittest.TestCase):
    def entry(self, *args):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, demo.__file__, *args], cwd=tmp, timeout=240,
                env=dict(os.environ, TMPDIR=tmp, PYTHONIOENCODING="ascii"), capture_output=True, text=True,
            )
            self.assertEqual(list(Path(tmp).iterdir()), [])
            self.assertIn("Other traffic is untested", result.stdout)
            self.assertIn("their requests may be logged", result.stdout)
            self.assertNotIn("PRIVATE KEY", result.stdout + result.stderr)
            return result

    def test_verified(self):
        result = self.entry("--details")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("This request was verified", result.stdout)
        self.assertIn("Building", result.stdout)
        self.assertIn("GET", result.stdout)
        self.assertIn("book number", result.stdout)
        self.assertIn("docs/cli/exec.md", result.stdout)
        self.assertIn("Identity was not verified", result.stdout)

    def test_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lookup.html"
            result = self.entry("--report", str(path))
            self.assertEqual(result.returncode, 0, result.stdout)
            page = path.read_text()
            self.assertIn(str(path), result.stdout)
            self.assertIn("<details>", page)
            self.assertIn("summary", page)
            self.assertIn("book number", page)
            self.assertIn("local test server", page)
            self.assertIn("Action ID", page)
            self.assertNotIn("Action ID", result.stdout)
            self.assertNotIn("X-Pipelock-Receipt", page)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                demo.report(path, demo.Result(1, "other", "other"))
            self.assertEqual(path.read_text(), page)

    def test_report_next_step_only_after_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            for code, shows_next in ((0, True), (1, False), (3, False)):
                with self.subTest(code=code):
                    path = Path(tmp) / f"{code}.html"
                    demo.report(path, demo.Result(code, "<b>title</b>", "<script>x</script> & more"))
                    page = path.read_text()
                    self.assertEqual("Want to try your own client" in page, shows_next)
                    self.assertIn("Other traffic is untested", page)
                    self.assertIn("&lt;b&gt;title&lt;/b&gt;", page)
                    self.assertIn("&lt;script&gt;x&lt;/script&gt; &amp; more", page)
                    self.assertNotIn("<script>", page)

    def test_report_path_prints_on_ascii_terminal(self):
        result = demo.Result(0, "ok", "details")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "caf\u00e9.html"
            out = io.TextIOWrapper(io.BytesIO(), encoding="ascii", errors="strict")
            with patch.object(demo, "run_demo", return_value=result), patch.object(
                sys, "argv", ["demo.py", "--report", str(path)]
            ), contextlib.redirect_stdout(out):
                self.assertEqual(demo.main(), 0)
            out.flush()
            self.assertIn("caf\\xe9.html", out.buffer.getvalue().decode("ascii"))
            self.assertTrue(path.exists())

    def test_unusable_report_path_fails_before_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            existing = Path(tmp) / "kept.html"
            existing.write_text("keep")
            for path in (existing, Path(tmp) / "missing" / "new.html"):
                with self.subTest(path=path):
                    result = subprocess.run([sys.executable, demo.__file__, "--report", str(path)],
                                            cwd=tmp, timeout=10, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 4)
                    self.assertIn("Choose a new writable filename", result.stderr)
                    self.assertNotIn("verified", result.stdout)
            self.assertEqual(existing.read_text(), "keep")

    def test_status_only(self):
        result = self.entry("--status-only")
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn("Partial", result.stdout)
        self.assertIn("HTTP 200", result.stdout)
        self.assertNotIn("Want to try your own client", result.stdout)
        self.assertIn("no receipt reference", result.stdout)
        self.assertIn("python3 examples/first-request/demo.py --details", result.stdout)
        self.assertIn("earlier lookup", result.stdout)
        self.assertNotIn("Action ID", result.stdout)

    def test_missing_key(self):
        verify = demo.verify

        def without_pin(root, *args):
            (root / "pin").unlink()
            return verify(root, *args)

        with patch.object(demo, "verify", without_pin):
            result = demo.run_demo(False)
        self.assertEqual(result.code, 1)
        self.assertIn("signed recording", result.details)
        self.assertIn("Request not verified", result.title)
        self.assertNotIn("Action ID", result.details)

    def test_ambiguous_or_blocked(self):
        common = dict(target="https://catalog.vendor.example:443", request_id="one", decision_phase="intent", verdict="allow")
        connect = dict(common, action_id="c", transport="connect", method="CONNECT")
        get = dict(common, action_id="g", transport="intercept", method="GET", timestamp="now")
        rows = [connect, get, dict(get, decision_phase="outcome")]
        self.assertEqual(demo.match(rows, "c", common["target"]), get)
        later = [dict(r, request_id="two", action_id=r["action_id"] + "2") for r in rows]
        self.assertEqual(demo.match(rows + later, "c2", common["target"])["action_id"], "g2")
        self.assertEqual(demo.match(rows + later, "c", common["target"]), get)
        no_time = {k: v for k, v in get.items() if k != "timestamp"}
        for bad in ([], rows[:1], rows+[get], rows+[connect],
                    rows+[dict(get, verdict="block", decision_phase="outcome")],
                    [connect, dict(get, request_id="other")],
                    [connect, dict(get, target="https://other.example:443")],
                    [dict(connect, target="https://other.example:443"), get],
                    [connect, dict(get, method="POST")], [connect, no_time],
                    [dict(connect, transport="forward"), get],
                    [dict(connect, method="GET"), get]):
            with self.subTest(bad=bad):
                self.assertIsNone(demo.match(bad, "c", common["target"]))
        self.assertIsNone(demo.match(rows, "unknown", common["target"]))

    def test_verify_requires_whole_sealed_recording(self):
        good = dict(valid=True, scope="whole_recorder", end_proof=dict(proven=True))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "records").mkdir()
            (root / "records" / "run.jsonl").write_text("")
            seen = []

            def fake(result):
                return lambda *args: seen.append(args) or json.dumps(result)

            self.assertEqual(demo.verify(root, fake(good)), [])
            self.assertLessEqual({"--whole-recorder", "--require-seal"}, set(map(str, seen[0])))
            for bad in (dict(good, valid=False), dict(good, scope="chain"),
                        dict(good, end_proof=dict(proven=False)), dict(good, end_proof=None)):
                with self.subTest(bad=bad), self.assertRaises((ValueError, TypeError)):
                    demo.verify(root, fake(bad))

    def test_unsealed_recording(self):
        verify = demo.verify

        def unsealed(root, *args):
            recording, = (root / "records").glob("*.jsonl")
            lines = recording.read_text().splitlines(True)
            recording.write_text("".join(lines[:-1]))
            return verify(root, *args)

        with patch.object(demo, "verify", unsealed):
            result = demo.run_demo(False)
        self.assertEqual(result.code, 1)
        self.assertIn("signed recording", result.details)
        self.assertNotIn("Action ID", result.details)

    def test_proxy_must_own_listener(self):
        with socket.socket() as other:
            other.bind((demo.LOOP, 0))
            other.listen()
            port = other.getsockname()[1]
            with subprocess.Popen(["sleep", "30"]) as child, patch.object(demo.time, "sleep"):
                try:
                    with self.assertRaises(RuntimeError):
                        demo.wait_for_proxy(child, port)
                finally:
                    child.kill()

    def test_reply_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = (root, "/book", ["/book"], "[webtool] 200", False)
            (root / "reply").write_text("/book")
            header = "X-Pipelock-Receipt: one\n"
            (root / "headers").write_text(header)
            self.assertEqual(demo.reference_for_reply(*args), "one")
            (root / "headers").write_text(header * 2)
            self.assertIsNone(demo.reference_for_reply(*args))
            for served in ([], ["/other"], ["/book", "/book"]):
                with self.assertRaises(ValueError):
                    demo.reference_for_reply(root, "/book", served, "[webtool] 200", False)
            (root / "reply").write_text("unexpected")
            with self.assertRaises(ValueError):
                demo.reference_for_reply(*args)

    def test_signal_during_command_start(self):
        # Stand in for the build and interrupt before Popen returns to its caller.
        with subprocess.Popen(["sleep", "30"], start_new_session=True) as child:
            def start(*args, **kwargs):
                demo.request_stop(signal.SIGTERM, None)
                return child

            try:
                with patch.object(demo, "_pending", None), patch.object(
                    subprocess, "Popen", start
                ), self.assertRaises(SystemExit) as exit_status:
                    demo.run_demo(False)
                self.assertEqual(exit_status.exception.code, 143)
                self.assertIsNotNone(child.returncode)
            finally:
                child.kill()

    def test_interrupted_command_stops_descendant(self):
        # The background sleep holds stdout open until it exits.
        with contextlib.ExitStack() as cleanup:
            pipes = []

            def interrupt(child, **kwargs):
                self.assertEqual(child.stdout.readline(), b"ready\n")
                pipes.append(cleanup.enter_context(os.fdopen(os.dup(child.stdout.fileno()), "rb")))
                demo.request_stop(signal.SIGTERM, None)

            with patch.object(demo, "_pending", None), patch.object(
                subprocess.Popen, "communicate", interrupt
            ), self.assertRaises(SystemExit):
                demo.command(["sh", "-c", "sleep 3 & echo ready; wait"], timeout=5)
            self.assertTrue(select.select(pipes, [], [], 1)[0])
            self.assertEqual(pipes[0].read(1), b"")

    def test_report_error_exit_status(self):
        result = demo.Result(0, "ok", "details")
        for sig, expected in ((None, 4), (signal.SIGHUP, 129)):
            def fail(*args):
                if sig is not None:
                    demo.request_stop(sig, None)
                raise OSError

            with (
                self.subTest(sig=sig),
                tempfile.TemporaryDirectory() as tmp,
                patch.object(demo, "_pending", None),
                patch.object(demo, "run_demo", return_value=result),
                patch.object(demo, "report", fail),
                patch.object(sys, "argv", ["demo.py", "--report", str(Path(tmp) / "result.html")]),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(demo.main(), expected)

    def test_signal_during_report(self):
        result = demo.Result(0, "ok", "details")
        with tempfile.TemporaryDirectory() as tmp, patch.object(demo, "_pending", None), patch.object(
            demo, "run_demo", return_value=result
        ), patch.object(demo, "report", side_effect=lambda *_: demo.request_stop(signal.SIGHUP, None)), patch.object(
            sys, "argv", ["demo.py", "--report", str(Path(tmp) / "result.html")]
        ), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(demo.main(), 129)

    def test_interrupted_startup(self):
        # Signal only the demo process, just as the proxy is being acquired.
        script = """
import os, runpy, signal, sys
from unittest.mock import MagicMock, Mock, patch
proxy = Mock()
proxy.wait.return_value = 0
def start(args, **kwargs):
    if args[:2] != ["./pipelock", "run"]:
        child = MagicMock(returncode=0)
        child.__enter__.return_value = child
        child.communicate.return_value = ("", "")
        return child
    os.kill(os.getpid(), int(os.environ["DEMO_SIGNAL"]))
    return proxy
with patch("subprocess.Popen", start), patch("ssl.SSLContext.load_cert_chain"):
    try:
        runpy.run_path(sys.argv.pop(1), run_name="__main__")
    finally:
        proxy.terminate.assert_called_once()
        proxy.wait.assert_called_once()
"""
        for sig in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig=sig), tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(
                    [sys.executable, "-c", script, demo.__file__],
                    env=dict(os.environ, TMPDIR=tmp, DEMO_SIGNAL=str(int(sig))),
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 128 + sig, result.stderr)
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_listener_defers_tls_handshake(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            demo.ssl.SSLContext, "load_cert_chain"
        ), patch.object(demo.ssl.SSLContext, "wrap_socket", autospec=True, side_effect=OSError) as wrap:
            with self.assertRaises(OSError):
                demo.lookup(Path(tmp), {}, Mock(), False)
            self.assertIs(wrap.call_args.kwargs.get("do_handshake_on_connect"), False)

    def test_failed_shutdown(self):
        proxy = Mock()
        proxy.wait.return_value = 1
        with self.assertRaises(RuntimeError):
            demo.stop(proxy)

    def test_signal_during_argument_exit(self):
        original = demo.argparse.ArgumentParser.exit

        def stop(parser, *args, **kwargs):
            demo.request_stop(signal.SIGTERM, None)
            original(parser, *args, **kwargs)

        for option in ("--bogus", "--help"):
            with (
                self.subTest(option=option),
                patch.object(demo, "_pending", None),
                patch.object(demo.argparse.ArgumentParser, "exit", stop),
                patch.object(sys, "argv", ["demo.py", option]),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(demo.main(), 143)

    def test_demo_policy(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(demo.ssl.SSLContext, "load_cert_chain"),
            patch.object(subprocess, "Popen", side_effect=OSError),
        ):
            root = Path(tmp)
            with self.assertRaises(OSError):
                demo.lookup(root, {}, Mock(), False)
            config = (root / "config.yaml").read_text()
            self.assertIn("mode: strict\n", config)
            self.assertIn(f"api_allowlist: [{demo.HOST}]\n", config)
            self.assertRegex(config, r"(?s)  connect_ports: \[(\d+)\]\n.*port: \1\}")

    def test_invalid_option(self):
        result = subprocess.run([sys.executable, demo.__file__, "--bogus"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_temp_failure(self):
        with patch.object(demo.tempfile, "TemporaryDirectory", side_effect=OSError):
            result = demo.run_demo(False)
        self.assertEqual(result.code, 1)
        self.assertIn("temporary directory", result.details)

    def test_missing_default_reference(self):
        with patch.object(demo, "command"), patch.object(
            demo, "lookup", return_value=("https://catalog.vendor.example", None)
        ), patch.object(demo, "verify", return_value=[]):
            result = demo.run_demo(False)
        self.assertEqual(result.code, 3)
        self.assertIn("missing or ambiguous", result.details)
        self.assertNotIn("Try a new lookup", result.details)
