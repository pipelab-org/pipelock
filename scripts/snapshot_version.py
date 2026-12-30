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

NUMBER = rb"(0|[1-9][0-9]*)"
# A release tag as scripts/check-release-ready.sh accepts it, without a prerelease: no Preview,
# release candidate, verifier or floating v3 tag, and no leading zeros.
STABLE = re.compile(rb"refs/tags/v%b\.%b\.%b" % (NUMBER, NUMBER, NUMBER))
MAX_REF = len("refs/tags/v") + 128  # cliutil.MaxProductReleaseVersionLength
MAX_NUMBER = 2**63 - 1  # internal/rules reads each version number into a Go int


def lines(*args):
    """git's answer as bytes, split only where git ends a record. A ref name may hold any other byte,
    including ones that Python counts as a line break or can't decode."""
    out = subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE).stdout
    if out and not out.endswith(b"\n"):
        raise ValueError(f"cut-off answer from git {' '.join(args)}")
    return out.split(b"\n")[:-1]


def one(pattern, *args):
    """git's answer, which must be exactly one line of the expected form."""
    answer = lines(*args)
    if len(answer) != 1 or not re.fullmatch(pattern, answer[0]):
        raise ValueError(f"unexpected answer from git {' '.join(args)}: {answer!r}")
    return answer[0].decode("ascii")


def snapshot_version():
    if one(b"true|false", "rev-parse", "--is-shallow-repository") == "true":
        raise ValueError("a shallow clone has no commit count; fetch the full history")
    commit = one(b"[0-9a-f]{40}|[0-9a-f]{64}", "rev-parse", "--verify", "HEAD")
    count = one(b"[1-9][0-9]*", "rev-list", "--count", commit)
    refs = lines("for-each-ref", "--merged", commit, "--format=%(refname)", "refs/tags/")
    stable = [tuple(map(int, m.groups())) for r in refs if len(r) <= MAX_REF and (m := STABLE.fullmatch(r))]
    if not stable:
        raise ValueError("no stable release tag in this history")
    major, minor, patch = max(stable)
    patch += 1
    if max(major, minor, patch) > MAX_NUMBER:
        raise ValueError(f"{major}.{minor}.{patch} is too large for Pipelock to read")
    return f"{major}.{minor}.{patch}-snapshot.{count}.g{commit[:12]}"


if __name__ == "__main__":
    try:
        print(snapshot_version())
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        sys.exit(f"snapshot_version: {err}")
