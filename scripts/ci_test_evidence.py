#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Produce bounded, report-only observations about changed Go tests."""
import argparse
import json
import os
import signal
from pathlib import Path
import re
import subprocess
import tempfile
import time

START = time.monotonic()
SCHEMA = 'test-evidence-report/v1'


def main():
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
        return max(0, args.cap_seconds - (time.monotonic() - START))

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
                os.killpg(process.pid, signal.SIGKILL)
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

    def tests_at(tree, package, pattern=None):
        if remaining() <= 0:
            return {}, 'capped'
        # Go's own -timeout stops the test binary wherever it runs; the
        # report's kill after a short grace is the backstop.
        cmd = ['go', 'test', '-json', '-count=1', '-timeout', f'{max(1, int(remaining()))}s']
        if args.tags:
            cmd += ['-tags', args.tags]
        if pattern:
            cmd += ['-run', pattern]
        cmd.append(package)
        returncode, raw, _ = bounded(cmd, cwd=tree, grace=10)
        status = 'timed_out' if returncode is None or b'panic: test timed out' in raw else 'completed'
        events = {}
        build_failed = False
        for line in raw.splitlines():
            try:
                event = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            name, action = event.get('Test'), event.get('Action')
            if action == 'build-fail':
                build_failed = True
            if name and action in ('run', 'pass', 'fail', 'skip'):
                events[name] = action
        if status == 'completed' and (build_failed or returncode and 'fail' not in events.values()):
            status = 'build_failed'
        return events, status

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
            diff = command(['git', 'diff', '--name-only', '--no-renames', '-z', args.base, args.head]).stdout.decode().split('\0')
            dirs = set()
            for name in diff:
                parts = name.split('/')
                if name.endswith('_test.go') and 'testdata' not in parts:
                    dirs.add(str(Path(name).parent))
                elif 'testdata' in parts:
                    dirs.add('/'.join(parts[:parts.index('testdata')]) or '.')
            packages = sorted('./' + d for d in dirs)
            stage = 'worktrees'
            with tempfile.TemporaryDirectory(prefix='test-evidence-') as temp:
                headtree, basetree = str(Path(temp) / 'head'), str(Path(temp) / 'base')
                try:
                    for tree, ref in ((headtree, args.head), (basetree, args.base)):
                        command(['git', 'worktree', 'add', '--detach', tree, ref])
                        worktrees.append(tree)
                    stage = 'head-and-base-tests'
                    for package in packages:
                        he, hs = tests_at(headtree, package)
                        skips = [name for name, action in he.items() if action == 'skip']
                        be, bs = tests_at(basetree, package) if skips else ({}, 'not_needed')
                        for name in skips:
                            if be.get(name) == 'pass':
                                report['newly_skipped'].append(dict(package=package, name=name))
                        report['packages'].append(dict(package=package, head=hs, base=bs,
                                                       unresolved_skips=[n for n in skips if n not in be]))
                    stage = 'restore-base-code'
                    command(['git', 'restore', '--source=' + args.base, '--worktree', '--no-overlay', '--', '.',
                             ':(exclude,glob)**/*_test.go', ':(exclude,glob)**/testdata/**', ':(exclude,glob)**/testdata'], cwd=headtree)
                    stage = 'changed-tests'
                    for package in packages:
                        rows = [row for row in report['tests'] if row['package'] == package]
                        if not rows:
                            continue
                        pattern = '^(' + '|'.join(re.escape(row['name']) for row in rows) + ')$'
                        events, status = tests_at(headtree, package, pattern)
                        for row in rows:
                            action = events.get(row['name'])
                            classification = {'fail': 'fails_on_base', 'pass': 'passes_on_base', 'skip': 'skipped'}.get(action, 'unknown')
                            # A run that timed out ends its tests with a failure the test
                            # did not decide; only a finished pass or skip still stands.
                            if status == 'timed_out' and action not in ('pass', 'skip'):
                                classification = 'timed_out'
                            row.update(classification=classification, evidence=classification == 'fails_on_base')
                        next(p for p in report['packages'] if p['package'] == package)['hybrid'] = status
                finally:
                    for tree in reversed(worktrees):
                        subprocess.run(['git', 'worktree', 'remove', '--force', tree], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            report['capped'] = remaining() <= 0
            report['incomplete'] = report['capped'] or any(r['classification'] in ('unknown', 'timed_out') for r in report['tests']) or any(p['head'] != 'completed' or p['base'] not in ('completed', 'not_needed') or p.get('hybrid', 'completed') != 'completed' or p['unresolved_skips'] for p in report['packages'])
    except Exception as exc:
        report.update(incomplete=True, stage=stage, error=str(exc))
        if isinstance(exc, subprocess.TimeoutExpired):
            report['capped'] = True
    Path(args.out).write_text(json.dumps(report, indent=2) + '\n')
    if args.summary:
        lines = ['## Test evidence report', '',
                 'Only a test that ran and failed on base code is evidence. A pass, skip, build failure, timeout, or unknown is not evidence. This report is informational.', '',
                 f"Incomplete: {report['incomplete']}; capped: {report['capped']}.", '']
        for title, key in (('Changed tests', 'tests'), ('Newly skipped', 'newly_skipped'), ('Removed', 'removed')):
            lines += ['### ' + title, '']
            for row in report[key]:
                description = row.get('classification', '')
                label = (row['package'] + ' / ' + row['name']).replace('\n', ' ').replace('`', "'")
                lines.append(f'- `{label}` {description}')
            if not report[key]:
                lines.append('- None observed.')
            lines.append('')
        Path(args.summary).write_text('\n'.join(lines))
    return 1 if 'error' in report else 0


if __name__ == '__main__':
    raise SystemExit(main())
