# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Run with python3 -m unittest discover -s examples/first-request."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import demo


class FirstRequest(unittest.TestCase):
    def entry(self, *args):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, demo.__file__, *args], cwd=tmp, timeout=60,
                env=dict(os.environ, TMPDIR=tmp), capture_output=True, text=True,
            )
            self.assertEqual(list(Path(tmp).iterdir()), [])
            self.assertIn("Other traffic is untested", result.stdout)
            self.assertNotIn("PRIVATE KEY", result.stdout + result.stderr)
            return result

    def test_verified(self):
        result = self.entry("--details")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("This request was verified", result.stdout)
        self.assertIn("GET", result.stdout)
        self.assertIn("Identity was not verified", result.stdout)

    def test_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lookup.html"
            result = self.entry("--report", str(path))
            self.assertEqual(result.returncode, 0, result.stdout)
            page = path.read_text()
            self.assertIn("<details>", page)
            self.assertIn("Action ID", page)
            self.assertNotIn("Action ID", result.stdout)
            self.assertNotIn("X-Pipelock-Receipt", page)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                demo.report(path, demo.Result(1, "other", "other"))
            self.assertEqual(path.read_text(), page)

    def test_status_only(self):
        result = self.entry("--status-only")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("Partial", result.stdout)
        self.assertIn("no receipt reference", result.stdout)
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
        for bad in ([], rows[:1], rows+[get], rows+[connect],
                    rows+[dict(get, verdict="block", decision_phase="outcome")],
                    [connect, dict(get, request_id="other")]):
            with self.subTest(bad=bad):
                self.assertIsNone(demo.match(bad, "c", common["target"]))
