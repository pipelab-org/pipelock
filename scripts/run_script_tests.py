#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Run script test modules concurrently in isolated Python processes."""
import argparse
import ast
import concurrent.futures
import fnmatch
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent


def _has_unittest_definitions(path: Path) -> bool:
    """Return True if a Python file defines a TestCase subclass or load_tests."""
    try:
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
    except (OSError, SyntaxError, UnicodeError):
        # Fail closed: run unparseable files so unittest reports the error.
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == 'load_tests':
            return True
        if isinstance(node, ast.ClassDef):
            for base in node.bases:
                if isinstance(base, ast.Name) and base.id.endswith('TestCase'):
                    return True
                if isinstance(base, ast.Attribute) and base.attr.endswith('TestCase'):
                    return True
    return False


def discover(directory, pattern):
    modules = []
    for root, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if (Path(root) / d / '__init__.py').is_file())
        for name in sorted(files):
            if not (fnmatch.fnmatch(name, pattern) and re.match(r'^[a-zA-Z_]\w*\.py$', name)):
                continue
            path = Path(root) / name
            is_named_test = name.startswith('test_') or name.endswith('_test.py')
            if not is_named_test and not _has_unittest_definitions(path):
                continue
            relative = path.relative_to(directory).with_suffix('')
            modules.append('.'.join(relative.parts))
    return sorted(modules)


def run_module(module, directory, timeout):
    start = time.monotonic()
    env = os.environ.copy()
    env['PYTHONPATH'] = os.pathsep.join(filter(None, [str(directory), env.get('PYTHONPATH', '')]))
    try:
        result = subprocess.run([sys.executable, '-m', 'unittest', module], cwd=ROOT,
                                env=env, capture_output=True, text=True, timeout=timeout)
        output = result.stdout + result.stderr
        ok = result.returncode == 0 and not re.search(r'Ran 0 tests?\b', output)
    except subprocess.TimeoutExpired as exc:
        output = 'timeout after ' + str(timeout) + 's\n'
        for data in (exc.stdout, exc.stderr):
            if data:
                output += data.decode(errors='replace') if isinstance(data, bytes) else data
        ok = False
    return module, time.monotonic() - start, ok, output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--jobs', type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument('--timeout', type=float, default=180)
    parser.add_argument('--pattern', default='*test*.py')
    parser.add_argument('--dir', type=Path, default=ROOT / 'scripts')
    args = parser.parse_args()
    if args.jobs < 1 or args.timeout <= 0:
        parser.error('--jobs and --timeout must be positive')
    directory = args.dir.resolve()
    modules = discover(directory, args.pattern)
    if not modules:
        print('No test modules discovered', file=sys.stderr)
        return 1
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(lambda name: run_module(name, directory, args.timeout), modules))
    for module, elapsed, ok, output in results:
        print(f'{module}: {"PASS" if ok else "FAIL"} ({elapsed:.2f}s)')
        if not ok:
            print(output, end='' if output.endswith('\n') else '\n')
    print(f'{len(results)} modules in {time.monotonic() - start:.2f}s')
    return int(not all(result[2] for result in results))


if __name__ == '__main__':
    raise SystemExit(main())
