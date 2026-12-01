#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Integration tests for the report, using real Git and Go."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

if __package__:
    from .ci_test_evidence import summary
else:
    from ci_test_evidence import summary

SCRIPT = Path(__file__).with_name('ci_test_evidence.py')
SELECTOR = Path(__file__).with_name('ci_changed_tests.go')


def repo(root):
    def run(*args):
        return subprocess.check_output(args, cwd=root, text=True).strip()

    def write(name, text):
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def commit(message):
        run('git', 'add', '-A')
        run('git', '-c', 'user.name=Test', '-c', 'user.email=test@example.test', 'commit', '-qm', message)
        return run('git', 'rev-parse', 'HEAD')

    run('git', 'init', '-q')
    write('go.mod', 'module example.test/evidence\n\ngo 1.26\n')
    return run, write, commit


def report(root, base, head, *extra, timeout=300):
    out = root / 'report.json'
    subprocess.run(['python3', str(SCRIPT), '--base', base, '--head', head, '--out', str(out),
                    '--selector', str(SELECTOR), *extra], cwd=root, timeout=timeout)
    return json.loads(out.read_text())


class EvidenceTest(unittest.TestCase):
    def test_comparison(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run, write, _ = repo(root)
            write('p/code.go', 'package p\nfunc Value() int { return 0 }\n')
            write('p/unrelated_test.go', 'package p\nimport "testing"\n'
                  'func TestUnrelatedSkip(t *testing.T) { if Value() == 1 { t.Skip("now") } }\n')
            write('p/helper_test.go', 'package p\nimport "testing"\nfunc helper(t *testing.T) {}\n')
            write('p/value_test.go', '''package p
import "testing"
func TestEvidence(t *testing.T) { if Value() != 0 { t.Fatal("bad") } }
func TestRemoved(t *testing.T) {}
func TestSub(t *testing.T) { t.Run("case", func(t *testing.T) {}) }
func TestHelper(t *testing.T) { helper(t) }
func TestHeadFails(t *testing.T) { t.Fatal("base") }
func TestSkipAfterFailure(t *testing.T) { t.Fatal("base") }
func TestLogsPanic(t *testing.T) { t.Log("panic: test timed out after 1s"); if Value() != 0 { t.Fatal("bad") } }
''')
            write('p/testdata/é.txt', 'base')
            write('testdata/root.txt', 'base')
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
func TestHeadFails(t *testing.T) { t.Fatal("head") }
func TestSkipAfterFailure(t *testing.T) { t.Skip("head") }
func TestLogsPanic(t *testing.T) { t.Log("panic: test timed out after 1s"); if Value() != 1 { t.Fatal("bad") } }
''')
            write('p/testdata/é.txt', 'head')
            write('testdata/root.txt', 'head')
            write('p/only_windows_test.go', 'package p\nimport "testing"\nfunc TestWindowsOnly(t *testing.T) {}\n')
            write('_hidden/x_test.go', 'package hidden\nimport "testing"\nfunc TestHidden(t *testing.T) {}\n')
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
            skipped = {r['name']: r for r in data['newly_skipped']}
            self.assertEqual(skipped['TestSkipAfterFailure']['base_result'], 'fail')
            self.assertEqual(rows['TestHeadFails']['classification'], 'fails_on_head')
            self.assertFalse(rows['TestHeadFails']['evidence'])
            # A test that only logs Go's timeout phrase is not a timeout.
            self.assertEqual(rows['TestLogsPanic']['classification'], 'fails_on_base')
            self.assertTrue(rows['TestLogsPanic']['evidence'])
            self.assertFalse(data['capped'])
            packages = {p['package']: p for p in data['packages']}
            # Only tests in changed test files run; an unchanged skipping test does not.
            self.assertNotIn('TestUnrelatedSkip', packages['./p']['head_run'])
            self.assertNotIn('TestWindowsOnly', packages['./p']['head_run'])
            self.assertNotIn('TestUnrelatedSkip', {r['name'] for r in data['newly_skipped']})
            # A fixture directory with no Go package beside it is noted, not run;
            # underscore directories are ignored as cmd/go ignores them.
            self.assertEqual(packages['./.'], {'package': './.', 'observation': 'no_go_package'})
            self.assertNotIn('./_hidden', packages)
            self.assertEqual(rows['TestPass']['classification'], 'passes_on_base')
            self.assertEqual(rows['TestOnlyNoRace']['classification'], 'passes_on_base')
            self.assertEqual(rows['TestBuild']['classification'], 'unknown')
            self.assertEqual({r['name'] for r in data['newly_skipped']},
                             {'TestSub/case', 'TestHelper', 'TestSkipAfterFailure'})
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

    def test_successful_run_keeps_events_after_timeout_like_stdout(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            write('p/code.go', 'package p\nfunc Ready() bool { return false }\n')
            base = commit('base')
            write('p/code.go', 'package p\nfunc Ready() bool { return true }\n')
            write('p/output_test.go', 'package p\nimport ("fmt"; "testing")\n'
                  'func TestOutput(t *testing.T) {\n'
                  '    if !Ready() { t.Fatal("base failure") }\n'
                  '    fmt.Println("panic: test timed out after 1s")\n'
                  '}\n')
            head = commit('head')
            data = report(root, base, head)
            row, = data['tests']
            self.assertEqual(row['classification'], 'fails_on_base')
            self.assertTrue(row['evidence'])
            self.assertFalse(data['incomplete'])

    def test_hybrid_timeout_preserves_finished_and_later_results(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            for package in ('h', 'z'):
                write(f'{package}/code.go', f'package {package}\nfunc Ready() bool {{ return false }}\n')
            base = commit('base')
            for package in ('h', 'z'):
                write(f'{package}/code.go', f'package {package}\nfunc Ready() bool {{ return true }}\n')
                write(f'{package}/code_test.go', f'package {package}\nimport "testing"\n'
                      'func TestFixed(t *testing.T) { if !Ready() { t.Fatal("base failure") } }\n'
                      + ('func TestWaits(t *testing.T) { if !Ready() { select {} } }\n' if package == 'h' else ''))
            head = commit('head')
            data = report(root, base, head, '--cap-seconds', '24', timeout=60)
            rows = {(r['package'], r['name']): r for r in data['tests']}
            packages = {p['package']: p for p in data['packages']}
            self.assertEqual(packages['./h']['hybrid'], 'timed_out')
            self.assertEqual(rows['./h', 'TestWaits']['classification'], 'timed_out')
            self.assertFalse(rows['./h', 'TestWaits']['evidence'])
            self.assertEqual(rows['./h', 'TestFixed']['classification'], 'fails_on_base')
            self.assertTrue(rows['./h', 'TestFixed']['evidence'])
            self.assertEqual(rows['./z', 'TestFixed']['classification'], 'fails_on_base')
            self.assertTrue(rows['./z', 'TestFixed']['evidence'])
            self.assertFalse(data['capped'])
            self.assertTrue(data['incomplete'])

    def test_known_absent_skips_do_not_make_the_report_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            write('p/code.go', 'package p\n')
            write('p/old_test.go', 'package p\nimport "testing"\nfunc TestParent(t *testing.T) {}\n')
            base = commit('base')
            write('p/new_test.go', 'package p\nimport "testing"\nfunc TestNew(t *testing.T) { t.Skip("new") }\n')
            write('q/new_test.go', 'package q\nimport "testing"\nfunc TestNew(t *testing.T) { t.Skip("new package") }\n')
            head = commit('head')
            data = report(root, base, head)
            packages = {p['package']: p for p in data['packages']}
            self.assertEqual(packages['./p'].get('base_absent_skips'), ['TestNew'])
            self.assertEqual(packages['./q'].get('base_absent_skips'), ['TestNew'])
            self.assertFalse(data['incomplete'])

            write('p/old_test.go', 'package p\nimport "testing"\n'
                  'func TestParent(t *testing.T) { t.Run("dynamic", func(t *testing.T) { t.Skip("new case") }) }\n')
            head = commit('dynamic')
            data = report(root, base, head)
            package = {p['package']: p for p in data['packages']}['./p']
            self.assertEqual(package['unresolved_skips'], ['TestParent/dynamic'])
            self.assertTrue(data['incomplete'])

    def test_summary_renders_package_notes_as_code(self):
        text = summary(dict(tags='', incomplete=True, capped=False, tests=[], newly_skipped=[], removed=[],
                            packages=[dict(package='p`ath', ambiguous=['TestShared'],
                                           unresolved_skips=['TestParent/[docs](/docs)'],
                                           base_absent_skips=['TestNew'])]))
        self.assertIn("`p'ath`", text)
        self.assertIn('`TestShared`', text)
        self.assertIn('`TestParent/[docs](/docs)`', text)
        self.assertIn('`TestNew`', text)

    def test_enterprise_tests_need_the_enterprise_build(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            write('e/code.go', '//go:build enterprise\n\npackage e\nfunc Value() int { return 0 }\n')
            base = commit('base')
            write('e/code.go', '//go:build enterprise\n\npackage e\nfunc Value() int { return 1 }\n')
            write('e/e_test.go', '//go:build enterprise\n\npackage e\nimport "testing"\n'
                  'func TestEnterprise(t *testing.T) { if Value() != 1 { t.Fatal("bad") } }\n')
            head = commit('head')
            oss = report(root, base, head)
            self.assertNotIn('TestEnterprise', {r['name'] for r in oss['tests']})
            self.assertEqual(oss['packages'], [{'package': './e', 'observation': 'not_in_this_build'}])
            self.assertFalse(oss['incomplete'])
            enterprise = report(root, base, head, '--tags', 'enterprise')
            row = {r['name']: r for r in enterprise['tests']}['TestEnterprise']
            self.assertEqual(row['classification'], 'fails_on_base')
            self.assertTrue(row['evidence'])

    def test_helper_only_change_is_reported_unexamined(self):
        # A changed helper with no changed test function names nothing to run;
        # the report must say so rather than read as complete.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            write('p/code.go', 'package p\n')
            write('p/helper_test.go', 'package p\nimport "testing"\nfunc helper(t *testing.T) {}\n')
            write('p/value_test.go', 'package p\nimport "testing"\nfunc TestCaller(t *testing.T) { helper(t) }\n')
            base = commit('base')
            write('p/helper_test.go', 'package p\nimport "testing"\nfunc helper(t *testing.T) { t.Skip("silenced") }\n')
            head = commit('head')
            out = root / 'summary.md'
            data = report(root, base, head, '--summary', str(out))
            package = {p['package']: p for p in data['packages']}['./p']
            self.assertTrue(package['unexamined'])
            self.assertTrue(data['incomplete'])
            self.assertIn('nothing here was examined', out.read_text())

    def test_package_with_no_test_in_this_build_is_unexamined(self):
        # q builds here, but its changed test files are Windows-only or hold only
        # TestMain; r changed only a dot-file fixture. None of it runs, so the
        # report must say so instead of reading as clean.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            write('q/code.go', 'package q\n')
            write('q/main_test.go', 'package q\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { os.Exit(m.Run()) }\n')
            write('r/code.go', 'package r\n')
            write('r/testdata/.gitattributes', 'base\n')
            base = commit('base')
            write('q/main_test.go', 'package q\nimport ("os"; "testing")\nfunc TestMain(m *testing.M) { os.Exit(m.Run() + 0) }\n')
            write('q/only_windows_test.go', 'package q\nimport "testing"\nfunc TestWindowsOnly(t *testing.T) {}\n')
            write('r/testdata/.gitattributes', 'head\n')
            head = commit('head')
            data = report(root, base, head)
            packages = {p['package']: p for p in data['packages']}
            self.assertEqual(packages['./q']['head_run'], [])
            self.assertTrue(packages['./q']['unexamined'])
            self.assertTrue(packages['./r']['unexamined'])
            self.assertTrue(data['incomplete'])

    def test_built_package_importing_an_excluded_one_is_broken_not_excluded(self):
        # p builds in the OSS build; at head a helper imports ent, which only the
        # enterprise build has. That is a compile failure of p, never a sign that
        # the OSS build excludes p, so it must not read as clean.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            write('ent/e.go', '//go:build enterprise\n\npackage ent\nfunc On() bool { return true }\n')
            write('p/code.go', 'package p\n')
            write('p/p_test.go', 'package p\nimport "testing"\nfunc TestOld(t *testing.T) {}\n')
            base = commit('base')
            write('p/helper_test.go', 'package p\nimport ("testing"; "example.test/evidence/ent")\n'
                  'func TestUsesEnt(t *testing.T) { _ = ent.On() }\n')
            head = commit('head')
            data = report(root, base, head)
            package = {p['package']: p for p in data['packages']}['./p']
            self.assertNotIn('observation', package)
            self.assertEqual(package['head'], 'build_failed')
            self.assertTrue(data['incomplete'])

    def test_name_declared_in_both_test_packages_is_not_attributed(self):
        # go test -json reports an internal and an external TestShared under the
        # same name, so neither result can be credited to the changed one.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            write('p/code.go', 'package p\nfunc Value() int { return 0 }\n')
            write('p/in_test.go', 'package p\nimport "testing"\nfunc TestShared(t *testing.T) {}\n')
            write('p/ex_test.go', 'package p_test\nimport ("testing"; "example.test/evidence/p")\n'
                  'func TestShared(t *testing.T) { if p.Value() != 1 { t.Fatal("base") } }\n')
            base = commit('base')
            write('p/code.go', 'package p\nfunc Value() int { return 1 }\n')
            write('p/in_test.go', 'package p\nimport "testing"\nfunc TestShared(t *testing.T) { t.Log("edited") }\n')
            head = commit('head')
            data = report(root, base, head)
            package = {p['package']: p for p in data['packages']}['./p']
            self.assertEqual(package['ambiguous'], ['TestShared'])
            row = {r['name']: r for r in data['tests']}['TestShared']
            self.assertEqual(row['classification'], 'unknown')
            self.assertFalse(row['evidence'])
            self.assertTrue(data['incomplete'])

    def test_name_ambiguous_only_at_base_is_not_compared(self):
        # Base declares TestShared in both test packages: the internal one skips,
        # the external one passes. Head deletes the external one. The base run
        # would merge both under one name, so the skip must stay unresolved, not
        # be reported as newly skipped.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            write('p/code.go', 'package p\n')
            write('p/in_test.go', 'package p\nimport "testing"\nfunc TestShared(t *testing.T) { t.Skip("always") }\n')
            write('p/ex_test.go', 'package p_test\nimport "testing"\nfunc TestShared(t *testing.T) {}\n')
            base = commit('base')
            (root / 'p/ex_test.go').unlink()
            write('p/in_test.go', 'package p\nimport "testing"\nfunc TestShared(t *testing.T) { t.Skip("still") }\n')
            head = commit('head')
            data = report(root, base, head)
            self.assertNotIn('TestShared', {r['name'] for r in data['newly_skipped']})
            package = {p['package']: p for p in data['packages']}['./p']
            self.assertEqual(package['unresolved_skips'], ['TestShared'])
            self.assertTrue(data['incomplete'])

    def test_changed_file_outside_this_build_contributes_no_names(self):
        # Only the Windows file changed; its TestShared must not pull in the
        # unchanged Linux TestShared that this build compiles.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            write('w/code.go', 'package w\n')
            write('w/shared_linux_test.go', 'package w\nimport "testing"\nfunc TestShared(t *testing.T) { t.Skip("linux") }\n')
            write('w/shared_windows_test.go', 'package w\nimport "testing"\nfunc TestShared(t *testing.T) {}\n')
            base = commit('base')
            write('w/shared_windows_test.go', 'package w\nimport "testing"\nfunc TestShared(t *testing.T) { t.Log("edited") }\n')
            head = commit('head')
            data = report(root, base, head)
            package = {p['package']: p for p in data['packages']}['./w']
            self.assertEqual(package['head_run'], [])
            self.assertTrue(package['unexamined'])

    def test_hang_at_head_is_timed_out_without_a_crash(self):
        # A test that hangs at head spends the cap before base code is restored.
        # It must still be classified, and the report must not fail.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            write('h/h_test.go', 'package h\nimport "testing"\nfunc TestOld(t *testing.T) {}\n')
            base = commit('base')
            # The slow init spends the slack between Go's whole-second -timeout
            # and the cap, so the cap is truly gone when the head run ends.
            write('h/h_test.go', 'package h\nimport ("testing"; "time")\n'
                  'func init() { time.Sleep(3 * time.Second) }\n'
                  'func TestOld(t *testing.T) {}\n'
                  'func TestHangsAtHead(t *testing.T) { select {} }\n')
            head = commit('head')
            data = report(root, base, head, '--cap-seconds', '15', timeout=120)
            self.assertNotIn('error', data)
            row = {r['name']: r for r in data['tests']}['TestHangsAtHead']
            self.assertEqual(row['classification'], 'timed_out')
            self.assertFalse(row['evidence'])
            self.assertTrue(data['capped'])

    def test_head_failure_cannot_spoil_sibling_evidence(self):
        # TestHeadFail fails at head and would hang on base code. It must not be
        # run on base code, so TestGood's evidence stands and the cap is untouched.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, write, commit = repo(root)
            write('p/code.go', 'package p\nfunc Fixed() bool { return false }\n')
            write('p/old_test.go', 'package p\nimport "testing"\nfunc TestOld(t *testing.T) {}\n')
            base = commit('base')
            write('p/code.go', 'package p\nfunc Fixed() bool { return true }\n')
            write('p/code_test.go', 'package p\nimport "testing"\n'
                  'func TestGood(t *testing.T) { if !Fixed() { t.Fatal("bug") } }\n'
                  'func TestHeadFail(t *testing.T) { if !Fixed() { select {} }; t.Fatal("head") }\n')
            head = commit('head')
            data = report(root, base, head, '--cap-seconds', '60', timeout=120)
            rows = {r['name']: r for r in data['tests']}
            self.assertEqual(rows['TestGood']['classification'], 'fails_on_base')
            self.assertTrue(rows['TestGood']['evidence'])
            self.assertEqual(rows['TestHeadFail']['classification'], 'fails_on_head')
            self.assertFalse(data['capped'])

    def test_incomplete(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / 'report.json'
            subprocess.run(['python3', str(SCRIPT), '--out', str(out), '--write-incomplete', '--stage', 'fallback'], check=True)
            data = json.loads(out.read_text())
            self.assertTrue(data['incomplete'])
            self.assertEqual(data['stage'], 'fallback')


if __name__ == '__main__':
    unittest.main()
