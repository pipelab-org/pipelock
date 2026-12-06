# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Behavioral checks for the isolated script test runner."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RUNNER = Path(__file__).with_name('run_script_tests.py')


class RunnerTest(unittest.TestCase):
    def run_runner(self, files, *args):
        with tempfile.TemporaryDirectory() as directory:
            for name, content in files.items():
                (Path(directory) / name).write_text(content, encoding='utf-8')
            return subprocess.run([sys.executable, str(RUNNER), '--dir', directory, *args],
                                  text=True, capture_output=True, timeout=15)

    def test_discovery_and_passing_modules(self):
        case = 'import unittest\nclass T(unittest.TestCase):\n def test_it(self): pass\n'
        result = self.run_runner({'test_first.py': case, 'second_test.py': case,
                                  'weird_test_suite.py': case,
                                  'ci_test_helper.py': 'VALUE = 1\n',
                                  'ignored.py': 'raise Exception()'}, '--jobs', '2')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('test_first', result.stdout)
        self.assertIn('second_test', result.stdout)
        self.assertIn('weird_test_suite', result.stdout)
        self.assertNotIn('ci_test_helper', result.stdout)
        self.assertNotIn('ignored', result.stdout)

    def test_failure_output(self):
        result = self.run_runner({'test_fail.py': 'import unittest\nclass T(unittest.TestCase):\n def test_fail(self): self.fail("distinct failure")\n'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('distinct failure', result.stdout + result.stderr)

    def test_timeout(self):
        result = self.run_runner({'test_slow.py': 'import time\ntime.sleep(5)\n'}, '--timeout', '0.1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('timeout', (result.stdout + result.stderr).lower())

    def test_empty_directory(self):
        result = self.run_runner({})
        self.assertNotEqual(result.returncode, 0)

    def test_zero_tests(self):
        result = self.run_runner({'test_empty.py': 'pass\n'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Ran 0 tests', result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
