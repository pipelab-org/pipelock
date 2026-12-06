#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Resolve the exact commit range represented by the checkout under test."""
import argparse
import json
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--event', required=True)
    parser.add_argument('--base-sha', required=True)
    parser.add_argument('--pr-head-sha')
    parser.add_argument('--head-sha')
    parser.add_argument('--repo', default='.')
    parser.add_argument('--github-output')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()

    def git(*argv: str) -> str:
        return subprocess.run(['git', '-C', args.repo, *argv], check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(rev: str | None) -> str:
        if not rev or rev.startswith('-'):
            raise ValueError('a non-empty commit SHA is required')
        return git('rev-parse', '--verify', f'{rev}^{{commit}}')

    try:
        if args.event not in ('pull_request', 'merge_group'):
            raise ValueError(f'unsupported event {args.event!r}; use pull_request or merge_group')
        head = commit('HEAD')
        if args.head_sha is not None and commit(args.head_sha) != head:
            raise ValueError('head SHA differs from checked-out HEAD; re-run the workflow or rebase the branch')
        base = commit(args.base_sha)
        if args.event == 'pull_request':
            pr_head = commit(args.pr_head_sha)
            parents = git('rev-list', '--parents', '-n', '1', 'HEAD').split()[1:]
            if len(parents) == 2 and parents[1] == pr_head:
                base = parents[0]
            elif head == pr_head:
                base = git('merge-base', base, pr_head)
            else:
                raise ValueError('checkout and PR head are skewed; re-run the workflow or rebase the branch')
        else:
            base = git('merge-base', base, head)
        if not base:
            raise ValueError('no merge base found')
        result = {'base': base, 'head': head}
        lines = f'base={base}\nhead={head}\n'
        if args.github_output:
            with Path(args.github_output).open('a', encoding='utf-8') as output:
                output.write(lines)
        print(json.dumps(result) if args.json else lines, end='\n' if args.json else '')
        return 0
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f'ci_diff_range: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
