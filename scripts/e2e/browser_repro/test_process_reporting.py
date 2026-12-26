# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Fault-injected supervisor reports; these do not establish runtime cleanup."""
import errno
import json
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from run import Process


class BrowserFailureReportingTests(unittest.TestCase):
    def test_shutdown_does_not_erase_requests_pending_at_failure(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required to exercise the browser driver")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            chromium = root / "fake-chromium"
            chromium.write_text("#!/bin/sh\nexec " + shlex.quote(node) + " - <<'JS'\n" + """
const fs = require('node:fs');
const send = message => fs.writeSync(4, JSON.stringify(message) + '\\0');
const event = (method, params) => send({method: 'Network.' + method, params});
const commands = fs.createReadStream(null, {fd: 3, encoding: 'utf8'});
let buffer = '';
commands.on('data', chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf('\\0')) >= 0) {
    const {id, method} = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    if (method === 'Page.navigate') {
      for (const route of ['/bundle.js', '/no-body.js']) {
        event('requestWillBeSent', {requestId: route, timestamp: 1,
          request: {url: 'http://browser.fixture.example' + route}});
      }
      event('dataReceived', {requestId: '/bundle.js', dataLength: 123});
      send({id, error: {message: 'generated navigation failure'}});
    } else if (method === 'Browser.close') {
      for (const route of ['/bundle.js', '/no-body.js']) {
        event('loadingFailed', {requestId: route, timestamp: 2, errorText: 'net::ERR_ABORTED'});
      }
      send({id, result: {}});
      process.exit(0);
    } else {
      send({id, result: {targetId: 'target', sessionId: 'session', result: {}}});
    }
  }
});
JS
""")
            chromium.chmod(0o750)
            settings = root / "settings.json"
            settings.write_text(json.dumps({"mode": "proxy-only", "scenario": "operator",
                                            "port": 0, "proxy": "http://127.0.0.1:1",
                                            "chromium": str(chromium), "profile": str(root / "profile"),
                                            "output": str(root)}))
            driver = Path(__file__).with_name("driver.mjs")
            result = subprocess.run([node, str(driver), str(settings)], capture_output=True,
                                    text=True, timeout=25)
            self.assertEqual(result.returncode, 1, result.stderr)
            record = json.loads((root / "browser.json").read_bytes())
            self.assertEqual(record["failure"], "generated navigation failure")
            self.assertEqual(record["assertions"], "fail")
            browser, = record["processes"]
            self.assertTrue(browser["graceful_shutdown"])
            self.assertEqual(browser["routes"]["/bundle.js"][0]["error"], "net::ERR_ABORTED")
            self.assertEqual(browser["unfinished_requests"], [
                {"route": "/bundle.js", "phase": "/operator", "received_bytes": 123},
                {"route": "/no-body.js", "phase": "/operator", "received_bytes": 0},
            ])


class ProcessTimeoutReportingTests(unittest.TestCase):
    def stalled_process(self, root):
        process = Process.__new__(Process)
        process.output = root / "driver"
        process.signal_grace_seconds = 20
        process.output_lock = threading.Lock()
        process.buffers = {"stdout": bytearray(b"x" * 65536),
                           "stderr": bytearray(b"generated launch failure\n")}
        process.counts = {"stdout": 80000, "stderr": len(process.buffers["stderr"])}
        process.read_errors = {}
        signals, waits = [], []
        timeout = subprocess.TimeoutExpired(["generated-supervisor"], 26)
        def wait(timeout):
            waits.append(timeout)
            raise failure
        failure = timeout
        process.process = SimpleNamespace(poll=lambda: None, send_signal=signals.append,
                                          wait=wait, returncode=None)
        return process, signals, waits, failure

    def test_timeout_preserves_bounded_snapshots_without_claiming_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            process, signals, waits, failure = self.stalled_process(root)
            # A stale positive witness cannot certify a still-running owner.
            process.output.with_suffix(".cleanup.json").write_text('{"cleanup_complete":true}')
            with self.assertRaisesRegex(RuntimeError, "did not complete descendant cleanup") as raised:
                process.stop()
            self.assertIs(raised.exception.__cause__, failure)
            self.assertEqual(signals, [signal.SIGTERM])
            self.assertEqual(waits, [26])
            self.assertEqual(process.output.with_suffix(".stdout").read_bytes(), b"x" * 65536)
            self.assertEqual(process.output.with_suffix(".stderr").read_bytes(), b"generated launch failure\n")
            record = json.loads(process.output.with_suffix(".process.json").read_bytes())
            self.assertTrue(record["supervisor_timeout"])
            self.assertIsNone(record["exit_code"])
            self.assertFalse(record["streams_drained"])
            self.assertEqual(record["cleanup"], {"cleanup_complete": False})
            self.assertEqual(record["streams"]["stdout"],
                             {"total_bytes": 80000, "retained_bytes": 65536, "truncated": True})
            for suffix in (".stdout", ".stderr", ".process.json"):
                self.assertEqual(process.output.with_suffix(suffix).stat().st_mode & 0o777, 0o600)

    def test_timeout_remains_primary_when_one_stream_cannot_be_saved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            process, signals, _, failure = self.stalled_process(root)
            original = Path.write_bytes
            def fail_stdout(path, data):
                if path == process.output.with_suffix(".stdout"):
                    raise OSError(errno.EIO, "generated stream save failure")
                return original(path, data)
            with patch.object(Path, "write_bytes", fail_stdout), self.assertRaises(RuntimeError) as raised:
                process.stop()
            self.assertIs(raised.exception.__cause__, failure)
            self.assertIn("did not complete descendant cleanup", str(raised.exception))
            self.assertIn("generated stream save failure", str(raised.exception))
            self.assertEqual(signals, [signal.SIGTERM])
            self.assertEqual(process.output.with_suffix(".stderr").read_bytes(), b"generated launch failure\n")
            record = json.loads(process.output.with_suffix(".process.json").read_bytes())
            self.assertFalse(record["cleanup"]["cleanup_complete"])
            self.assertIn("stdout", record["evidence_errors"][0])

    def test_timeout_remains_primary_when_failure_record_cannot_be_saved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            process, signals, _, failure = self.stalled_process(root)
            with patch("run.write_json", side_effect=OSError(errno.EIO, "generated record save failure")), \
                    self.assertRaises(RuntimeError) as raised:
                process.stop()
            self.assertIs(raised.exception.__cause__, failure)
            self.assertIn("generated record save failure", str(raised.exception))
            self.assertEqual(signals, [signal.SIGTERM])
            self.assertTrue(process.output.with_suffix(".stdout").is_file())
            self.assertTrue(process.output.with_suffix(".stderr").is_file())


if __name__ == "__main__":
    unittest.main()
