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

    def remaining(deadline=None):
        if deadline is None:
            deadline = start + args.cap_seconds
        return max(0, deadline - time.monotonic())

    def share_deadline(work_left):
        # While other package visits are queued, give this visit its share
        # of the existing report cap. Fast visits leave more for the rest.
        if work_left > 1:
            return time.monotonic() + remaining() / work_left
        return None

    def bounded(cmd, cwd=None, *, deadline=None, grace=0.0):
        """Run cmd with output in files, not pipes, so a descendant that
        outlives a kill (a wrapper may start the real tool in another
        process group) cannot hold the report open. Returns (rc or None
        when it was stopped, stdout bytes, stderr bytes)."""
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            process = subprocess.Popen(cmd, cwd=cwd, stdout=out, stderr=err, start_new_session=True)
            try:
                rc = process.wait(timeout=remaining(deadline) + grace)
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

    def listed(tree, package, deadline):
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
            if remaining(deadline) <= 0:
                report['capped'] |= remaining() <= 0
                return BROKEN
            rc, out, _ = bounded(cmd, cwd=tree, deadline=deadline)
            if rc is None:
                report['capped'] |= remaining() <= 0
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

    def tests_at(tree, package, names, deadline):
        """Run only the named top-level tests (their subtests included).
        Returns per-test outcomes, keyed by full name, and a run status."""
        if not names:
            return {}, 'not_needed'
        budget = remaining(deadline)
        if budget <= 0:
            if remaining() <= 0:
                report['capped'] = True
                return {}, 'capped'
            return {}, 'timed_out'
        # Go's alarm covers the test binary. The process deadline also covers
        # compilation and startup, including visits with less than a second left.
        cmd = ['go', 'test', '-json', '-count=1', '-timeout', f'{max(1, int(budget))}s']
        if args.tags:
            cmd += ['-tags', args.tags]
        cmd += ['-run', '^(' + '|'.join(re.escape(n) for n in sorted(names)) + ')$', package]
        returncode, raw, _ = bounded(cmd, cwd=tree, deadline=deadline, grace=10 if deadline is None else 0)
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
            if not go_timeout and name and action in ('run', 'pass', 'fail', 'skip'):
                events[name] = action
        if returncode is None or (returncode != 0 and go_timeout):
            report['capped'] |= deadline is None or remaining() <= 0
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
                    for index, package_dir in enumerate(sorted(dirs)):
                        package = './' + package_dir  # the selector's form, ./. for the root
                        if not any(p.suffix == '.go' for p in Path(headtree, package_dir).glob('*.go')):
                            # A fixture directory with no Go package beside it (a
                            # repository-level testdata/) has nothing to run.
                            report['packages'].append(dict(package=package, observation='no_go_package'))
                            continue
                        # Reserve time for the other head packages and their
                        # potential comparisons after the base restore.
                        deadline = share_deadline(2 * len(dirs) - index) if len(dirs) > 1 else None
                        built = listed(headtree, package, deadline)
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
                        head_events, head_status = tests_at(headtree, package, names, deadline)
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
                        info['passing'] = []
                        info['skips'] = sorted(n for n, action in info['head'].items() if action == 'skip')
                        for row in report['tests']:
                            if row['package'] != package:
                                continue
                            at_head = info['head'].get(row['name'])
                            if at_head == 'pass':
                                info['passing'].append(row)
                                continue
                            classification = {'fail': 'fails_on_head', 'skip': 'skipped'}.get(at_head, 'unknown')
                            if at_head in (None, 'run') and info['entry']['head'] == 'timed_out':
                                classification = 'timed_out'
                            row.update(classification=classification, evidence=False)
                    stage = 'restore-base-code'
                    head_passes = any(info['passing'] for info in state.values())
                    work_left = sum(bool(info['passing']) + bool(info['skips']) for info in state.values())
                    restored = False
                    if head_passes and not report['capped'] and remaining() > 0:
                        command(['git', 'restore', '--source=' + args.base, '--worktree', '--no-overlay', '--', '.'] + RESTORE_EXCLUDES, cwd=headtree)
                        restored = True
                    stage = 'changed-tests'
                    for package, info in state.items():
                        rows = info['passing']
                        if rows:
                            deadline = share_deadline(work_left)
                            work_left -= 1
                        # Running the others on base code could only hang or spend the cap.
                        if restored and rows:
                            events, status = tests_at(headtree, package, {row['name'] for row in rows}, deadline)
                        else:
                            events, status = {}, ('capped' if rows else 'not_needed')
                        info['entry']['hybrid'] = status
                        for row in rows:
                            action = events.get(row['name'])
                            if status == 'timed_out' and action in (None, 'run'):
                                classification = 'timed_out'
                            else:
                                classification = {'fail': 'fails_on_base', 'pass': 'passes_on_base', 'skip': 'skipped'}.get(action, 'unknown')
                            row.update(classification=classification, evidence=classification == 'fails_on_base')
                    stage = 'base-skips'
                    for package, info in state.items():
                        skips = info['skips']
                        entry = info['entry']
                        entry.update(base='not_needed', unresolved_skips=[])
                        if not skips:
                            continue
                        deadline = share_deadline(work_left)
                        work_left -= 1
                        listing = listed(basetree, package, deadline) if Path(basetree, package).is_dir() else None
                        if listing == BROKEN:
                            entry.update(base='unavailable', unresolved_skips=skips)
                            continue
                        # Go lists top-level tests only. A missing parent proves
                        # absence in this build. A listed parent does not prove
                        # whether any particular runtime subtest exists.
                        base_names, base_ambiguous, _ = listing if listing is not None else (set(), set(), set())
                        tops = {n.split('/')[0] for n in skips}
                        base_events, entry['base'] = tests_at(basetree, package, tops & (base_names - base_ambiguous), deadline)
                        absent = []
                        for name in skips:
                            if name.split('/')[0] not in base_names:
                                absent.append(name)
                                continue
                            action = base_events.get(name)
                            if action in ('pass', 'fail'):
                                report['newly_skipped'].append(dict(package=package, name=name, base_result=action))
                            elif action != 'skip':
                                entry['unresolved_skips'].append(name)
                        if absent:
                            entry['base_absent_skips'] = absent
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
    def literal(value):
        return '`' + ' '.join(str(value).splitlines()).replace('`', "'") + '`'

    def label(row):
        return literal(row['package'] + ' / ' + row['name'])

    lines = [f"## Test evidence report ({literal(report['tags'] or 'oss')} build)", '',
             'Evidence records one observed pass at head and failure against base code. Flaky tests, '
             'dependencies, or helpers can affect a single comparison. This report is informational '
             'and does not gate merging.', '',
             f"Incomplete: {report['incomplete']}; capped: {report['capped']}."]
    if report.get('stage') and report['incomplete']:
        lines.append(f"Stopped at stage {literal(report['stage'])}: {literal(report.get('error', 'no detail recorded'))}")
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
        package = literal(p['package'])
        if 'observation' in p:
            notes.append(f"- {package}: {literal(p['observation'])}")
            continue
        runs = [f'{k}: {p[k]}' for k in ('head', 'hybrid', 'base') if p.get(k) not in (None, 'completed', 'not_needed')]
        if p.get('ambiguous'):
            notes.append(f"- {package}: declared in both test packages, so not attributed: " + ', '.join(map(literal, p['ambiguous'])))
        if p.get('unexamined'):
            notes.append(f"- {package}: test inputs changed, but no changed test function was found to run; nothing here was examined")
        if runs:
            notes.append(f"- {package}: " + ', '.join(runs))
        if p.get('base_absent_skips'):
            notes.append(f"- {package}: skipped at head, absent from the base build: " + ', '.join(map(literal, p['base_absent_skips'])))
        if p.get('unresolved_skips'):
            notes.append(f"- {package}: skipped at head, not observed at base: " + ', '.join(map(literal, p['unresolved_skips'])))
    if notes:
        lines += ['### Packages', ''] + notes + ['']
    return '\n'.join(lines)


if __name__ == '__main__':
    raise SystemExit(main())
