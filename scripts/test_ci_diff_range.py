#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Exercise CI range resolution against real Git histories."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name('ci_diff_range.py')


class DiffRangeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        self.git('init', '-q', '-b', 'main')
        self.write('base', 'base')
        self.base = self.commit('base')
        self.git('checkout', '-qb', 'feature')
        self.write('feature', 'feature')
        self.pr = self.commit('feature')
        self.git('checkout', '-q', 'main')
        self.write('unrelated', 'main')
        self.main = self.commit('main')
        self.git('merge', '-q', '--no-ff', 'feature', '-m', 'merge')
        self.head = self.git('rev-parse', 'HEAD')

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', *args], cwd=self.repo, check=True, text=True, capture_output=True).stdout.strip()

    def write(self, name, value):
        (self.repo / name).write_text(value)

    def commit(self, message):
        self.git('add', '.')
        self.git('commit', '-qm', message)
        return self.git('rev-parse', 'HEAD')

    def run_helper(self, event='pull_request', base=None, pr=None, extra=()):
        return subprocess.run(['python3', str(SCRIPT), '--repo', str(self.repo), '--event', event, '--base-sha', base or self.base, '--pr-head-sha', pr or self.pr, '--json', *extra], text=True, capture_output=True)

    def test_synthetic_merge_excludes_main_advance(self):
        result = self.run_helper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {'base': self.main, 'head': self.head})
        self.assertEqual(self.git('diff', '--name-only', self.main, self.head), 'feature')

    def test_unrelated_base_works_for_proven_merge(self):
        other = self.git('commit-tree', self.git('rev-parse', 'HEAD^{tree}'), '-m', 'other')
        result = self.run_helper(base=other)
        self.assertEqual(json.loads(result.stdout), {'base': self.main, 'head': self.head})

    def test_direct_checkout_and_skew(self):
        self.git('checkout', '-q', 'feature')
        result = self.run_helper()
        self.assertEqual(json.loads(result.stdout), {'base': self.base, 'head': self.pr})
        result = self.run_helper(pr=self.main)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('re-run', result.stderr)
        self.git('checkout', '-q', 'main')
        self.assertNotEqual(self.run_helper(pr=self.main).returncode, 0)

    def test_merge_group_and_invalid_inputs(self):
        result = self.run_helper(event='merge_group', base=self.main)
        self.assertEqual(json.loads(result.stdout), {'base': self.main, 'head': self.head})
        for kwargs in ({'event': 'push'}, {'event': 'unknown'}, {'base': 'invalid'}, {'pr': 'invalid'}, {'extra': ('--head-sha', self.pr)}):
            with self.subTest(kwargs=kwargs):
                self.assertNotEqual(self.run_helper(**kwargs).returncode, 0)
        missing = subprocess.run(['python3', str(SCRIPT), '--repo', str(self.repo), '--event', 'pull_request', '--base-sha', self.base], text=True, capture_output=True)
        self.assertNotEqual(missing.returncode, 0)


if __name__ == '__main__':
    unittest.main()
