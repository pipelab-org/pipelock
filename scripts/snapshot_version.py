#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Print the version for ci.yaml's frozen build of the checked-out commit.

It is the next patch after the highest stable release in the commit's history, then "snapshot", the
number of commits, and the commit: 3.9.1-snapshot.2553.gc3d9b71a6fc9.

scripts/git-version.sh's "3.9.0-185-gc3d9b71a6" is a fine label but can't be ordered: SemVer puts it
below 3.9.0, and compares "185-gc3d9b71a6" as text. Here the commit count grows with every commit on
main and the base never goes down, so a later main build always sorts above an earlier one, below the
release it leads to. git describe would pick the nearest tag instead: after v3.10.0, merging a v3.9.1
hotfix back would send the version from 3.10.1 down to 3.9.2.

To rebuild an accepted commit, take the version from its manifest.json. This script answers
differently once the commit itself has a release tag.

Any doubt is an error with nothing printed: a build whose place in the order is unknown must not look
like an old one or a new one.
"""

import re
import subprocess
import sys

NUMBER = r"(0|[1-9][0-9]*)"
# A release tag as scripts/check-release-ready.sh accepts it, without a prerelease: no Preview,
# release candidate, verifier or floating v3 tag, and no leading zeros.
STABLE = re.compile(rf"v{NUMBER}\.{NUMBER}\.{NUMBER}", re.ASCII)
MAX_TAG = 129  # cliutil.MaxProductReleaseVersionLength and the leading v


def git(*args):
    return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE, text=True).stdout.rstrip("\n")


def one(pattern, *args):
    """git's answer, which must be exactly one line of the expected form."""
    answer = git(*args)
    if not re.fullmatch(pattern, answer, re.ASCII):
        raise ValueError(f"unexpected answer from git {' '.join(args)}: {answer!r}")
    return answer


def snapshot_version():
    if one("true|false", "rev-parse", "--is-shallow-repository") == "true":
        raise ValueError("a shallow clone has no commit count; fetch the full history")
    commit = one("[0-9a-f]{40}|[0-9a-f]{64}", "rev-parse", "--verify", "HEAD")
    count = one("[1-9][0-9]*", "rev-list", "--count", commit)
    tags = git("tag", "--merged", commit, "--list", "v*").splitlines()
    stable = [tuple(map(int, m.groups())) for t in tags if len(t) <= MAX_TAG and (m := STABLE.fullmatch(t))]
    if not stable:
        raise ValueError("no stable release tag in this history")
    major, minor, patch = max(stable)
    return f"{major}.{minor}.{patch + 1}-snapshot.{count}.g{commit[:12]}"


if __name__ == "__main__":
    try:
        print(snapshot_version())
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        sys.exit(f"snapshot_version: {err}")
