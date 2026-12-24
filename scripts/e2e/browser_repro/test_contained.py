# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Unit checks for the contained-browser runner. Nothing is installed here."""

import contextlib
import io
import os
from pathlib import Path
import socket
import struct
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

    def run_main(self, *extra, found=()):
        arguments = ["contained.py", "--pipelock", "/bin/true", "--chromium", "/bin/true", "--node", "/bin/true",
                     "--output", "/nonexistent/evidence", "--operator", "somebody", *extra]
        errors = io.StringIO()
        with patch("sys.argv", arguments), patch("contained.os.geteuid", return_value=0), \
                patch("contained.account_exists", return_value=True), \
                patch("contained.existing_installation", return_value=list(found)), \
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

    def test_policy_only_admits_generated_hosts_and_keeps_enforcement(self):
        config = contained.configuration(Path("/k"), Path("/ca"), "somebody")
        self.assertEqual(config["mode"], "strict")
        self.assertTrue(all(host.endswith(".example") for host in config["api_allowlist"]))
        self.assertNotIn(contained.FORBIDDEN_HOST, config["api_allowlist"])
        self.assertEqual(config["response_scanning"]["action"], "block")
        self.assertEqual(config["request_body_scanning"]["action"], "block")
        self.assertTrue(config["tls_interception"]["enabled"])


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
