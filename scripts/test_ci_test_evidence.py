#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Integration tests for the report, using real Git and Go."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

SCRIPT = Path(__file__).with_name('ci_test_evidence.py')
SELECTOR = Path(__file__).with_name('ci_changed_tests.go')


class EvidenceTest(unittest.TestCase):
    def test_comparison(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            def run(*args):
                return subprocess.check_output(args, cwd=root, text=True).strip()
            def write(name, text):
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text)
            run('git', 'init', '-q')
            write('go.mod', 'module example.test/evidence\n\ngo 1.26\n')
            write('p/code.go', 'package p\nfunc Value() int { return 0 }\n')
            write('p/helper_test.go', 'package p\nimport "testing"\nfunc helper(t *testing.T) {}\n')
            write('p/value_test.go', '''package p
import "testing"
func TestEvidence(t *testing.T) { if Value() != 0 { t.Fatal("bad") } }
func TestRemoved(t *testing.T) {}
func TestSub(t *testing.T) { t.Run("case", func(t *testing.T) {}) }
func TestHelper(t *testing.T) { helper(t) }
''')
            write('p/testdata/é.txt', 'base')
            write('p/testdata/other', 'base')
            os.symlink('other', root / 'p/testdata/link')
            run('git', 'add', '.')
            run('git', '-c', 'user.name=Test', '-c', 'user.email=test@example.test', 'commit', '-qm', 'base')
            base = run('git', 'rev-parse', 'HEAD')
            write('p/code.go', 'package p\nfunc Value() int { return 1 }\n')
            write('p/helper_test.go', 'package p\nimport "testing"\nfunc helper(t *testing.T) { t.Skip("later") }\n')
            write('p/value_test.go', '''package p
import ("testing"; "os")
func TestEvidence(t *testing.T) { if Value() != 1 { t.Fatal("bad") }; b, _ := os.ReadFile("testdata/link"); if string(b) != "head" { t.Fatal("fixture") } }
func TestPass(t *testing.T) { b, _ := os.ReadFile("testdata/link"); if string(b) != "head" { t.Fatal("fixture") } }
func TestSub(t *testing.T) { t.Run("case", func(t *testing.T) { t.Skip("later") }) }
func TestHelper(t *testing.T) { helper(t) }
''')
            write('p/testdata/é.txt', 'head')
            write('p/norace_test.go', '//go:build !race\n\npackage p\nimport "testing"\nfunc TestOnlyNoRace(t *testing.T) {}\n')
            (root / 'p/testdata/link').unlink()
            os.symlink('é.txt', root / 'p/testdata/link')
            write('q/code.go', 'package q\nfunc Added() {}\n')
            write('q/code_test.go', 'package q\nimport "testing"\nfunc TestBuild(t *testing.T) { Added() }\n')
            run('git', 'add', '.')
            run('git', '-c', 'user.name=Test', '-c', 'user.email=test@example.test', 'commit', '-qm', 'head')
            head = run('git', 'rev-parse', 'HEAD')
            out = root / 'report.json'
            subprocess.run(['python3', str(SCRIPT), '--base', base, '--head', head, '--out', str(out), '--selector', str(SELECTOR)], cwd=root, check=True)
            data = json.loads(out.read_text())
            rows = {r['name']: r for r in data['tests']}
            self.assertEqual(rows['TestEvidence']['classification'], 'fails_on_base')
            self.assertTrue(rows['TestEvidence']['evidence'])
            self.assertEqual(rows['TestPass']['classification'], 'passes_on_base')
            self.assertEqual(rows['TestOnlyNoRace']['classification'], 'passes_on_base')
            self.assertEqual(rows['TestBuild']['classification'], 'unknown')
            self.assertEqual({r['name'] for r in data['newly_skipped']}, {'TestSub/case', 'TestHelper'})
            self.assertIn('TestRemoved', {r['name'] for r in data['removed']})
            self.assertTrue(data['incomplete'])
            capped = root / 'capped.json'
            subprocess.run(['python3', str(SCRIPT), '--base', base, '--head', head,
                            '--out', str(capped), '--cap-seconds', '0', '--selector', str(SELECTOR)], cwd=root)
            self.assertTrue(json.loads(capped.read_text())['incomplete'])
            self.assertTrue(json.loads(capped.read_text())['capped'])
            # The reverse endpoints are deliberately not ancestor-relative.
            run('git', 'checkout', '--detach', base)
            write('p/other_test.go', 'package p\nimport "testing"\nfunc TestOther(t *testing.T) {}\n')
            run('git', 'add', '.')
            run('git', '-c', 'user.name=Test', '-c', 'user.email=test@example.test', 'commit', '-qm', 'side')
            side = run('git', 'rev-parse', 'HEAD')
            divergent = root / 'divergent.json'
            subprocess.run(['python3', str(SCRIPT), '--base', side, '--head', head,
                            '--out', str(divergent), '--selector', str(SELECTOR)], cwd=root, check=True)
            self.assertIn('TestOther', {r['name'] for r in json.loads(divergent.read_text())['removed']})
            write('p/hang_test.go', 'package p\nimport "testing"\nfunc TestHang(t *testing.T) { select {} }\n')
            run('git', 'add', 'p/hang_test.go')
            run('git', '-c', 'user.name=Test', '-c', 'user.email=test@example.test', 'commit', '-qm', 'hang')
            hung_head = run('git', 'rev-parse', 'HEAD')
            capped = root / 'hang-report.json'
            began = time.monotonic()
            subprocess.run(['python3', str(SCRIPT), '--base', side, '--head', hung_head,
                            '--out', str(capped), '--cap-seconds', '3', '--selector', str(SELECTOR)],
                           cwd=root, timeout=90)
            # The cap holds even when a hung test would run forever: Go's own
            # -timeout and the report's kill both stop it well inside 90s.
            self.assertLess(time.monotonic() - began, 60)
            stopped = json.loads(capped.read_text())
            self.assertTrue(stopped['capped'])
            hang = {r['name']: r for r in stopped['tests']}['TestHang']
            self.assertIn(hang['classification'], ('unknown', 'timed_out'))
            self.assertFalse(hang['evidence'])

    def test_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / 'report.json'
            subprocess.run(['python3', str(SCRIPT), '--out', str(out), '--write-incomplete', '--stage', 'fallback'], check=True)
            data = json.loads(out.read_text())
            self.assertTrue(data['incomplete'])
            self.assertEqual(data['stage'], 'fallback')


if __name__ == '__main__':
    unittest.main()
