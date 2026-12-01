#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Produce bounded, report-only observations about changed Go tests.

Order: run the tests in changed test files at head, restore every non-test
file to base in that head checkout and run the changed tests again (head tests
on base code), then run base only for tests that skipped at head. Every go test
run is filtered with -run; no package is run whole.
"""
import argparse
import json
import os
import re
import signal
import subprocess
import tempfile
import time
from pathlib import Path

SCHEMA = 'test-evidence-report/v1'
BROKEN = 'does-not-build'
TIMEOUT_PANIC = 'panic: test timed out after'
TEST_FUNC = re.compile(r'^func (Test\w*)\(', re.MULTILINE)
RESTORE_EXCLUDES = [':(exclude,glob)**/*_test.go', ':(exclude,glob)**/testdata/**', ':(exclude,glob)**/testdata']


def ignored(parts):
    """Paths cmd/go skips during ./... walks: vendor, dot and underscore dirs."""
    return any(p == 'vendor' or (p.startswith(('.', '_')) and p != '.') for p in parts)


def test_name(name):
    """A Go test function: Test, or Test followed by a non-lowercase rune."""
    return name != 'TestMain' and (name == 'Test' or not name[4].islower())


def main():
    start = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument('--base', default='')
    parser.add_argument('--head', default='')
    parser.add_argument('--out', required=True)
    parser.add_argument('--summary')
    parser.add_argument('--cap-seconds', type=float, default=1200)
    parser.add_argument('--tags', default='')
    parser.add_argument('--write-incomplete', action='store_true')
    parser.add_argument('--stage', default='fallback')
    parser.add_argument('--selector', default=str(Path(__file__).with_name('ci_changed_tests.go')))
    args = parser.parse_args()
    report = dict(schema=SCHEMA, base=args.base, head=args.head, tags=args.tags,
                  capped=False, incomplete=False, tests=[], newly_skipped=[], removed=[], packages=[])
    stage = args.stage if args.write_incomplete else 'selection'
    worktrees = []

    def remaining():
        return max(0, args.cap_seconds - (time.monotonic() - start))

    def bounded(cmd, cwd=None, grace=0.0):
        """Run cmd with output in files, not pipes, so a descendant that
        outlives a kill (a wrapper may start the real tool in another
        process group) cannot hold the report open. Returns (rc or None
        when it was stopped, stdout bytes, stderr bytes)."""
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            process = subprocess.Popen(cmd, cwd=cwd, stdout=out, stderr=err, start_new_session=True)
            try:
                rc = process.wait(timeout=remaining() + grace)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                rc = None
            out.seek(0)
            err.seek(0)
            return rc, out.read(), err.read()

    def command(cmd, cwd=None):
        if remaining() <= 0:
            raise subprocess.TimeoutExpired(cmd, args.cap_seconds)
        rc, out, err = bounded(cmd, cwd)
        if rc is None:
            raise subprocess.TimeoutExpired(cmd, args.cap_seconds)
        if rc != 0:
            raise subprocess.CalledProcessError(rc, cmd, out, err)
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def selection(base, head):
        result = command(['go', 'run', args.selector, '--base', base, '--head', head, '--tags', args.tags, '--no-race'])
        return json.loads(result.stdout)

    def listed(tree, package):
        """What Go builds for this package under these tags: (test names, names
        declared more than once, test file names), or None when the build
        includes no Go files of the package (an enterprise-only package in the
        OSS build), or BROKEN. Go decides; build constraints and file name
        suffixes are its rules, not ours. An internal and an external test
        package may both declare a name, and go test -json reports both under
        it, so such a name cannot be attributed to one declaration."""
        tags = ['-tags', args.tags] if args.tags else []
        files = set()
        for cmd in (['go', 'list', '-e', '-json'] + tags + [package], ['go', 'test', '-list', '.*'] + tags + [package]):
            if remaining() <= 0:
                report['capped'] = True
                return BROKEN  # never examined; the run below records the cap
            rc, out, err = bounded(cmd, cwd=tree)
            if rc is None:
                report['capped'] = True
                return BROKEN
            if cmd[1] == 'list':
                try:
                    info = json.loads(out)
                    error = (info.get('Error') or {}).get('Err', '')
                    files = set(info.get('TestGoFiles') or []) | set(info.get('XTestGoFiles') or [])
                except (ValueError, AttributeError, TypeError):
                    return BROKEN
                if 'build constraints exclude all Go files' in error or 'no Go files' in error:
                    return None
            elif rc != 0:
                return BROKEN  # does not build at head; the run below reports it
        names = [line for line in out.decode('utf-8', 'replace').splitlines() if line.startswith('Test')]
        return set(names), {n for n in names if names.count(n) > 1}, files

    def tests_at(tree, package, names):
        """Run only the named top-level tests (their subtests included).
        Returns per-test outcomes, keyed by full name, and a run status."""
        if not names:
            return {}, 'not_needed'
        if remaining() <= 0:
            report['capped'] = True
            return {}, 'capped'
        # Go's own -timeout stops the test binary wherever it runs; the
        # report's kill after a short grace is the backstop. Both come from
        # the cap, so either one means the cap was reached.
        cmd = ['go', 'test', '-json', '-count=1', '-timeout', f'{max(1, int(remaining()))}s']
        if args.tags:
            cmd += ['-tags', args.tags]
        cmd += ['-run', '^(' + '|'.join(re.escape(n) for n in sorted(names)) + ')$', package]
        returncode, raw, _ = bounded(cmd, cwd=tree, grace=10)
        events, build_failed, go_timeout = {}, False, False
        for line in raw.splitlines():
            try:
                event = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            name, action = event.get('Test'), event.get('Action')
            if action == 'build-fail':
                build_failed = True
            # Go prints its timeout panic unindented; a test's own log line
            # quoting the phrase is indented and does not count.
            if action == 'output' and str(event.get('Output', '')).startswith(TIMEOUT_PANIC):
                go_timeout = True
            if name and action in ('run', 'pass', 'fail', 'skip'):
                events[name] = action
        if returncode is None or (returncode != 0 and go_timeout):
            report['capped'] = True
            return events, 'timed_out'
        if build_failed or (returncode and 'fail' not in events.values()):
            return events, 'build_failed'
        return events, 'completed'

    try:
        if args.write_incomplete:
            report.update(incomplete=True, stage=stage)
        else:
            if not args.base or not args.head:
                raise ValueError('base and head are required')
            selected = selection(args.base, args.head)
            reverse = selection(args.head, args.base)
            report['removed'] = [dict(package=x['package'], name=x['name'], file=x['file']) for x in reverse if x['new']]
            report['tests'] = [dict(package=x['package'], name=x['name'], file=x['file'], classification='unknown', evidence=False) for x in selected]
            diff = command(['git', 'diff', '--name-only', '--no-renames', '-z', args.base, args.head]).stdout
            changed_files, dirs = {}, set()
            for raw_name in diff.split(b'\0'):
                name = os.fsdecode(raw_name)
                parts = name.split('/')
                if not name:
                    continue
                if 'testdata' in parts:
                    if ignored(parts[:parts.index('testdata')]):
                        continue
                    dirs.add('/'.join(parts[:parts.index('testdata')]) or '.')
                elif name.endswith('_test.go') and not ignored(parts[:-1]) and not parts[-1].startswith(('.', '_')):
                    package_dir = str(Path(name).parent)
                    dirs.add(package_dir)
                    changed_files.setdefault(package_dir, []).append(name)
            for row in report['tests']:
                dirs.add(row['package'].removeprefix('./'))
            stage = 'worktrees'
            with tempfile.TemporaryDirectory(prefix='test-evidence-') as temp:
                headtree, basetree = str(Path(temp) / 'head'), str(Path(temp) / 'base')
                try:
                    for tree, ref in ((headtree, args.head), (basetree, args.base)):
                        command(['git', 'worktree', 'add', '--detach', tree, ref])
                        worktrees.append(tree)
                    stage = 'head-tests'
                    state = {}
                    for package_dir in sorted(dirs):
                        package = './' + package_dir  # the selector's form, ./. for the root
                        if not any(p.suffix == '.go' for p in Path(headtree, package_dir).glob('*.go')):
                            # A fixture directory with no Go package beside it (a
                            # repository-level testdata/) has nothing to run.
                            report['packages'].append(dict(package=package, observation='no_go_package'))
                            continue
                        built = listed(headtree, package)
                        if built is None:
                            report['packages'].append(dict(package=package, observation='not_in_this_build'))
                            continue
                        built, ambiguous, files = (None, set(), None) if built is BROKEN else built
                        names = {row['name'] for row in report['tests'] if row['package'] == package}
                        for name in changed_files.get(package_dir, []):
                            source = Path(headtree, name)
                            if not source.is_file():
                                continue  # deleted at head; its tests are in `removed`
                            if files is not None and source.name not in files:
                                continue  # this build does not compile the file
                            text = source.read_text(encoding='utf-8', errors='replace')
                            names.update(n for n in TEST_FUNC.findall(text) if test_name(n))
                        if built is not None:
                            # A file this build excludes contributes nothing, even when
                            # that leaves this build with no test here at all.
                            names &= built
                        unclear = sorted(names & ambiguous)
                        names -= ambiguous
                        head_events, head_status = tests_at(headtree, package, names)
                        entry = dict(package=package, head=head_status, head_run=sorted(names))
                        if unclear:
                            entry['ambiguous'] = unclear
                        if not names and not unclear:
                            # Test inputs changed here (a fixture or a helper) but no
                            # changed test function names a test to run. Running the
                            # whole package is out of bounds, so say nothing was examined.
                            entry['unexamined'] = True
                        state[package] = dict(head=head_events, entry=entry)
                        report['packages'].append(entry)
                    # Only a test that passes at head can show anything by failing
                    # on base code; the rest are classified from head alone.
                    for package, info in state.items():
                        for row in report['tests']:
                            if row['package'] != package:
                                continue
                            at_head = info['head'].get(row['name'])
                            if at_head != 'pass':
                                classification = {'fail': 'fails_on_head', 'skip': 'skipped'}.get(at_head, 'unknown')
                                if at_head in (None, 'run') and info['entry']['head'] == 'timed_out':
                                    classification = 'timed_out'
                                row.update(classification=classification, evidence=False)
                    stage = 'restore-base-code'
                    head_passes = any(info['head'].get(row['name']) == 'pass' for package, info in state.items()
                                      for row in report['tests'] if row['package'] == package)
                    restored = False
                    if head_passes and not report['capped'] and remaining() > 0:
                        command(['git', 'restore', '--source=' + args.base, '--worktree', '--no-overlay', '--', '.'] + RESTORE_EXCLUDES, cwd=headtree)
                        restored = True
                    stage = 'changed-tests'
                    for package, info in state.items():
                        rows = [row for row in report['tests'] if row['package'] == package
                                and info['head'].get(row['name']) == 'pass']
                        # Running the others on base code could only hang or spend the cap.
                        if restored:
                            events, status = tests_at(headtree, package, {row['name'] for row in rows})
                        else:
                            events, status = {}, ('capped' if rows else 'not_needed')
                        info['entry']['hybrid'] = status
                        for row in rows:
                            action = events.get(row['name'])
                            if status == 'timed_out' and action not in ('pass', 'skip'):
                                # A run that timed out ends its tests with a failure
                                # the test did not decide.
                                classification = 'timed_out'
                            else:
                                classification = {'fail': 'fails_on_base', 'pass': 'passes_on_base', 'skip': 'skipped'}.get(action, 'unknown')
                            row.update(classification=classification, evidence=classification == 'fails_on_base')
                    stage = 'base-skips'
                    for package, info in state.items():
                        skips = sorted(n for n, a in info['head'].items() if a == 'skip')
                        tops = {n.split('/')[0] for n in skips}
                        # Base can declare a name in both its test packages even when
                        # head does not; go test -json then merges their results, so
                        # such a name is never compared.
                        listing = listed(basetree, package) if tops else None
                        base_ambiguous = listing[1] if isinstance(listing, tuple) else set()
                        base_events, base_status = tests_at(basetree, package, tops - base_ambiguous)
                        info['entry']['base'] = base_status
                        for name in skips:
                            if name.split('/')[0] in base_ambiguous:
                                continue
                            if base_events.get(name) in ('pass', 'fail'):
                                report['newly_skipped'].append(dict(package=package, name=name, base_result=base_events[name]))
                        info['entry']['unresolved_skips'] = [
                            n for n in skips if n.split('/')[0] in base_ambiguous
                            or base_events.get(n) not in ('pass', 'fail', 'skip')]
                finally:
                    for tree in reversed(worktrees):
                        try:
                            subprocess.run(['git', 'worktree', 'remove', '--force', tree], stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, timeout=60)
                        except Exception:  # cleanup never masks the original outcome
                            pass
            report['capped'] = report['capped'] or remaining() <= 0
            report['incomplete'] = report['capped'] or any(
                r['classification'] in ('unknown', 'timed_out') for r in report['tests']) or any(
                'observation' not in p and (p.get('unexamined') or p.get('ambiguous') or p['head'] not in ('completed', 'not_needed')
                                            or p.get('hybrid') not in ('completed', 'not_needed')
                                            or p.get('base') not in ('completed', 'not_needed')
                                            or p.get('unresolved_skips')) for p in report['packages'])
    except Exception as exc:
        report.update(incomplete=True, stage=stage, error=str(exc))
        if isinstance(exc, subprocess.TimeoutExpired):
            report['capped'] = True
    Path(args.out).write_text(json.dumps(report, indent=2) + '\n')
    if args.summary:
        Path(args.summary).write_text(summary(report))
    return 1 if 'error' in report else 0


def summary(report):
    def label(row):
        return '`' + (row['package'] + ' / ' + row['name']).replace('\n', ' ').replace('`', "'") + '`'
    lines = [f"## Test evidence report ({report['tags'] or 'oss'} build)", '',
             'Only a test that passes at head and fails on base code is evidence. A pass, skip, failure at head, '
             'build failure, timeout, or unknown is not evidence. This report is informational and does not gate merging.', '',
             f"Incomplete: {report['incomplete']}; capped: {report['capped']}."]
    if report.get('stage') and report['incomplete']:
        lines.append(f"Stopped at stage `{report['stage']}`: {report.get('error', 'no detail recorded')}".replace('\n', ' '))
    lines.append('')
    sections = (('Changed tests', 'tests', lambda r: r['classification']),
                ('Skipped at head, ran at base', 'newly_skipped', lambda r: 'base: ' + r['base_result']),
                ('Removed', 'removed', lambda r: ''))
    for title, key, describe in sections:
        lines += ['### ' + title, '']
        lines += [f'- {label(r)} {describe(r)}'.rstrip() for r in report[key]] or ['- None observed.']
        lines.append('')
    notes = []
    for p in report['packages']:
        if 'observation' in p:
            notes.append(f"- `{p['package']}`: {p['observation']}")
            continue
        runs = [f'{k}: {p.get(k)}' for k in ('head', 'hybrid', 'base') if p.get(k) not in ('completed', 'not_needed')]
        if p.get('ambiguous'):
            notes.append(f"- `{p['package']}`: declared in both the package and its external test package, so not attributed: " + ', '.join(p['ambiguous']))
        if p.get('unexamined'):
            notes.append(f"- `{p['package']}`: test inputs changed, but no changed test function was found to run; nothing here was examined")
        if runs:
            notes.append(f"- `{p['package']}`: " + ', '.join(runs))
        if p.get('unresolved_skips'):
            notes.append(f"- `{p['package']}`: skipped at head, not observed at base: " + ', '.join(p['unresolved_skips']))
    if notes:
        lines += ['### Packages', ''] + notes + ['']
    return '\n'.join(lines)


if __name__ == '__main__':
    raise SystemExit(main())
