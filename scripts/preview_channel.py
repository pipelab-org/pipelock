#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Decide and publish public Preview builds (preview.yaml).

A Preview is a prerelease built from a main commit that passed its own CI. It has
its own signing key, so a Stable install refuses it, and it moves nothing Stable
users follow: not GitHub's latest release, Homebrew, container tags or the
floating major tag.

  preview_channel.py plan    --repo OWNER/NAME --sha SHA
  preview_channel.py publish --repo OWNER/NAME --sha SHA --tag TAG --dist DIR --notes FILE

plan prints build=true|false, and with true the version and tag. It says yes only
if every push workflow in REQUIRED_WORKFLOWS passed on exactly this commit on its
first attempt, the commit is on main, and nothing public is newer or equal. A
rerun that turned green may have hidden a failure, so it waits for the next commit.
--min-gap-hours also says no while the newest Preview is younger than that.

publish can be stopped anywhere and run again. Everything happens on a draft, which
nobody else can see, until the last step. The draft's files must equal the local
ones before it goes public. If it became GitHub's latest release anyway, it goes
back to a draft and the run fails. A run after it went public checks that again,
requires identical archives and checksums.txt, and cryptographically verifies any
earlier signature files that differ from this run's before accepting it.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

# Everything main proves about a commit on push. CI covers tests, race tests, lint,
# all platforms and the frozen build; Security covers CodeQL.
REQUIRED_WORKFLOWS = ("ci.yaml", "security.yaml")
STABLE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
PREVIEW = re.compile(r"^v(\d+)\.(\d+)\.(\d+)-preview\.(\d{12})$")
SHA = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
PAGE = 100
# Made fresh by every run, over the same checksums.txt.
SIGNATURE_FILES = ("checksums.txt.sig", "checksums.txt.pem", "release.json", "release.json.sig")
SIDE_FILES = ("checksums.txt", "checksums.txt.sig", "checksums.txt.pem", "release.json", "release.json.sig")


class Refused(Exception):
    """This Preview must not go out. Not a crash: the reason is the answer."""


class GitHub:
    """The few GitHub calls this script makes, through the gh CLI."""

    def __init__(self, repo: str) -> None:
        self.repo = repo

    def _gh(self, *args: str, body: dict[str, Any] | None = None) -> str:
        command = ["gh", *args] + (["--input", "-"] if body is not None else [])
        done = subprocess.run(command, input=json.dumps(body) if body is not None else None,
                              capture_output=True, text=True, check=False, timeout=600)
        if done.returncode != 0:
            raise RuntimeError(f"gh {args[0]} {args[1] if len(args) > 1 else ''}: {done.stderr.strip()[:400]}")
        return done.stdout

    def get(self, path: str) -> Any:
        return json.loads(self._gh("api", f"repos/{self.repo}/{path}"))

    def find(self, path: str) -> Any:
        """get, or None when GitHub says it does not exist."""
        try:
            return self.get(path)
        except RuntimeError as exc:
            if "HTTP 404" in str(exc):
                return None
            raise

    def send(self, method: str, path: str, body: dict[str, Any]) -> Any:
        return json.loads(self._gh("api", "-X", method, f"repos/{self.repo}/{path}", body=body))

    def upload(self, tag: str, files: list[Path]) -> None:
        self._gh("release", "upload", tag, "--repo", self.repo, "--clobber", *map(str, files))

    def download(self, tag: str, names: list[str], dest: Path) -> None:
        args = ["release", "download", tag, "--repo", self.repo, "--dir", str(dest), "--clobber"]
        for name in names:
            args.extend(["--pattern", name])
        self._gh(*args)


def releases(gh: GitHub) -> list[dict[str, Any]]:
    found = gh.get(f"releases?per_page={PAGE}")
    if not isinstance(found, list):
        raise RuntimeError("the release list is not a list")
    return found


def order(tag: str) -> tuple[int, ...] | None:
    """Sort key for Stable and Preview tags: a Preview sorts before its own release."""
    if match := PREVIEW.match(tag):
        return (*map(int, match.groups()[:3]), 0, int(match[4]))
    if match := STABLE.match(tag):
        return (*map(int, match.groups()), 1, 0)
    return None


def passed_first_time(gh: GitHub, sha: str) -> None:
    for workflow in REQUIRED_WORKFLOWS:
        runs = gh.get(f"actions/workflows/{workflow}/runs?head_sha={sha}&branch=main&event=push&per_page=10")["workflow_runs"]
        runs = [run for run in runs if run.get("head_sha") == sha and run.get("event") == "push"]
        if not runs:
            raise Refused(f"{workflow} has no push run on this commit")
        for run in runs:
            if run.get("conclusion") != "success" or run.get("run_attempt") != 1:
                raise Refused(f"{workflow} did not pass on its first attempt: {run.get('status')}/{run.get('conclusion')}, attempt {run.get('run_attempt')}")


def plan(gh: GitHub, sha: str, min_gap_hours: float = 0, now: dt.datetime | None = None) -> tuple[str, str]:
    """(version, tag) of the Preview to build from sha, or Refused."""
    if not SHA.match(sha):
        raise Refused("not a full commit ID")
    if gh.get(f"compare/{sha}...main")["status"] not in ("ahead", "identical"):
        raise Refused("this commit is not on main")
    passed_first_time(gh, sha)
    # Ask for the Stable by name: Previews can push it off the first page of the list.
    stable = latest_tag(gh)
    if not (match := STABLE.match(stable)):
        raise RuntimeError(f"the latest release is not a Stable one: {stable}")
    major, minor, patch = map(int, match.groups())
    previews = [rel for rel in releases(gh) if not rel["draft"] and PREVIEW.match(rel["tag_name"])]
    when = gh.get(f"commits/{sha}")["commit"]["committer"]["date"]
    stamp = dt.datetime.fromisoformat(when.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    version = f"{major}.{minor}.{patch + 1}-preview.{stamp:%Y%m%d%H%M}"
    tag = f"v{version}"
    newest = max((rel["tag_name"] for rel in previews), key=order, default=stable)
    if order(tag) <= max(order(newest), order(stable)):  # type: ignore[operator,type-var]
        raise Refused(f"{newest} is already public and not older than {tag}")
    if previews and min_gap_hours:
        last = max(dt.datetime.fromisoformat(rel["published_at"].replace("Z", "+00:00")) for rel in previews)
        age = (now or dt.datetime.now(dt.timezone.utc)) - last
        if age < dt.timedelta(hours=min_gap_hours):
            raise Refused(f"the last Preview is only {age.total_seconds() / 3600:.1f} hours old")
    return version, tag


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_checksums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2 or not HEX64.match(parts[0].lower()):
            raise Refused(f"malformed line in checksums.txt: {line!r}")
        value, name = parts[0].lower(), parts[1]
        if Path(name).name != name or name.startswith("-"):
            raise Refused(f"unsafe file name in checksums.txt: {name!r}")
        if name in sums:
            raise Refused(f"checksums.txt lists {name} more than once")
        sums[name] = value
    return sums


def check_manifest(manifest_path: Path, checksums_path: Path, tag: str, sha: str, sums: dict[str, str]) -> None:
    try:
        manifest = json.loads(manifest_path.read_text())
        if not isinstance(manifest, dict):
            raise Refused("release.json is not a JSON object")
        assets = manifest["assets"]
        if not isinstance(assets, list):
            raise Refused("release.json assets is not a list")
        listed = {asset["name"]: asset["sha256"] for asset in assets}
    except Refused:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise Refused(f"release.json is malformed: {exc}") from exc
    if manifest.get("tag") != tag or manifest.get("commit") != sha:
        raise Refused(f"release.json is for {manifest.get('tag')} at {manifest.get('commit')}")
    if manifest.get("checksum_file_sha256") != digest(checksums_path):
        raise Refused("release.json checksum_file_sha256 disagrees with checksums.txt")
    if not listed or any(sums.get(name) != value for name, value in listed.items()):
        raise Refused("release.json and checksums.txt disagree")


def local_files(dist: Path, tag: str, sha: str) -> tuple[dict[str, Path], dict[str, str]]:
    """Every file to publish, checked against checksums.txt and the signed manifest's own claims."""
    for name in SIDE_FILES:
        if not (dist / name).is_file() or not (dist / name).stat().st_size:
            raise Refused(f"{name} is missing or empty")
    sums = parse_checksums(dist / "checksums.txt")
    check_manifest(dist / "release.json", dist / "checksums.txt", tag, sha, sums)
    files = {name: dist / name for name in (*sums, *SIDE_FILES)}
    for name, value in sums.items():
        if not files[name].is_file() or digest(files[name]) != value:
            raise Refused(f"{name} does not match checksums.txt")
    return files, sums


def same_files(release: dict[str, Any], files: dict[str, Path], ignore: tuple[str, ...] = ()) -> str:
    """Why the release's files are not exactly these, or nothing. Files in ignore must exist, be non-empty, and carry a sha256 digest."""
    remote = {asset["name"]: asset for asset in release.get("assets", [])}
    if set(remote) != set(files):
        return f"file names differ: {sorted(set(remote) ^ set(files))}"
    for name, path in files.items():
        asset = remote[name]
        remote_digest = asset.get("digest")
        valid_digest = isinstance(remote_digest, str) and remote_digest.startswith("sha256:") and bool(HEX64.match(remote_digest[7:]))
        if asset.get("state") != "uploaded" or asset.get("size") == 0 or not valid_digest or remote_digest == f"sha256:{EMPTY_SHA256}":
            return f"{name} is incomplete or empty"
        if name not in ignore and remote_digest != f"sha256:{digest(path)}":
            return f"{name} differs"
    return ""


def verify_remote_signatures(
    gh: GitHub,
    release: dict[str, Any],
    tag: str,
    sha: str,
    dist: Path,
    sums: dict[str, str],
    verify_signatures: Callable[[Path], None] | None,
) -> None:
    """Download and cryptographically verify differing remote signature files on an already-public release."""
    if verify_signatures is None:
        raise Refused(f"{tag} is already public with different signature files and no signature verifier was configured")
    remote = {asset["name"]: asset for asset in release.get("assets", [])}
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        shutil.copy2(dist / "checksums.txt", tmp / "checksums.txt")
        try:
            gh.download(tag, list(SIGNATURE_FILES), tmp)
        except Exception as exc:
            raise Refused(f"{tag} is already public with different signature files that could not be downloaded: {exc}") from exc
        for name in SIGNATURE_FILES:
            path = tmp / name
            if not path.is_file() or not path.stat().st_size:
                raise Refused(f"{tag} is already public with missing or empty remote {name}")
            if f"sha256:{digest(path)}" != remote[name].get("digest"):
                raise Refused(f"{tag} remote {name} changed during download")
        check_manifest(tmp / "release.json", tmp / "checksums.txt", tag, sha, sums)
        try:
            verify_signatures(tmp)
        except Refused:
            raise
        except Exception as exc:
            raise Refused(f"{tag} is already public with invalid signature files: {exc}") from exc


def latest_tag(gh: GitHub) -> str:
    return gh.get("releases/latest")["tag_name"]


def withdraw(gh: GitHub, path: str, tag: str, reason: str) -> None:
    """Return a bad public release to draft and verify withdrawal succeeded."""
    try:
        withdrawn = gh.send("PATCH", path, {"draft": True, "prerelease": True, "make_latest": "false"})
        after = latest_tag(gh)
    except Exception as exc:
        raise Refused(f"failed to withdraw {tag} ({reason}): {exc}") from exc
    if not withdrawn.get("draft") or after == tag:
        raise Refused(f"failed to withdraw {tag} ({reason}): draft={withdrawn.get('draft')}, latest={after}")
    raise Refused(f"withdrawn: {reason}")


def verify_public(gh: GitHub, path: str, now: dict[str, Any], tag: str, sha: str, before: str) -> str:
    """Confirm a public Preview stayed a prerelease, did not move latest, and tags sha."""
    after = latest_tag(gh)
    if now.get("draft") or not now.get("prerelease") or after == tag:
        withdraw(gh, path, tag, f"latest went from {before} to {after}, prerelease={now.get('prerelease')}")
    tag_ref = gh.find(f"git/ref/tags/{tag}")
    if tag_ref is None or tag_ref["object"]["sha"] != sha:
        withdraw(gh, path, tag, f"tag {tag} does not name {sha}")
    return after


def publish(
    gh: GitHub,
    sha: str,
    tag: str,
    dist: Path,
    notes: str,
    wait: Callable[[float], None] = time.sleep,
    verify_signatures: Callable[[Path], None] | None = None,
) -> str:
    if not PREVIEW.match(tag) or not SHA.match(sha):
        raise Refused("not a Preview tag and full commit ID")
    files, sums = local_files(dist, tag, sha)
    existing_tag = gh.find(f"git/ref/tags/{tag}")
    if existing_tag is not None and existing_tag["object"]["sha"] != sha:
        raise Refused(f"tag {tag} already names another commit")
    mine = [rel for rel in releases(gh) if rel["tag_name"] == tag]
    if len(mine) > 1:
        raise Refused(f"{len(mine)} releases use {tag}; remove the extra drafts")
    if mine and not mine[0]["draft"]:
        after = verify_public(gh, f"releases/{mine[0]['id']}", mine[0], tag, sha, latest_tag(gh))
        if not same_files(mine[0], files):
            return f"{tag} was already public with the same programs and signatures; latest is still {after}"
        if problem := same_files(mine[0], files, SIGNATURE_FILES):
            raise Refused(f"{tag} is already public with other files: {problem}")
        verify_remote_signatures(gh, mine[0], tag, sha, dist, sums, verify_signatures)
        return f"{tag} was already public with the same programs and verified earlier signatures; latest is still {after}"
    before = latest_tag(gh)
    if order(before) is not None and order(before) >= order(tag):  # type: ignore[operator]
        raise Refused(f"{before} came out first; {tag} is not needed any more")
    if mine:
        draft = mine[0]
    else:
        draft = gh.send("POST", "releases", {
            "tag_name": tag, "target_commitish": sha, "name": tag, "body": notes,
            "draft": True, "prerelease": True, "make_latest": "false"})
    if draft.get("target_commitish") != sha:
        raise Refused(f"the draft for {tag} is for {draft.get('target_commitish')}")
    gh.upload(tag, sorted(files.values()))
    path = f"releases/{draft['id']}"
    problem = "not read yet"
    for pause in (0, 2, 5, 10):
        wait(pause)
        if not (problem := same_files(gh.get(path), files)):
            break
    if problem:
        raise Refused(f"the draft does not hold exactly the signed files: {problem}")
    gh.send("PATCH", path, {"draft": False, "prerelease": True, "make_latest": "false"})
    after = verify_public(gh, path, gh.get(path), tag, sha, before)
    return f"{tag} is public; latest is still {after}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("action", choices=("plan", "publish"))
    parser.add_argument("--repo", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--tag", default="")
    parser.add_argument("--min-gap-hours", type=float, default=0)
    parser.add_argument("--dist", type=Path)
    parser.add_argument("--notes", type=Path)
    parser.add_argument("--verify-signatures", type=Path)
    args = parser.parse_args(argv)
    gh = GitHub(args.repo)
    if args.action == "plan":
        try:
            version, tag = plan(gh, args.sha, args.min_gap_hours)
        except Refused as reason:
            print(f"no Preview from {args.sha[:10]}: {reason}", file=sys.stderr)
            print("build=false")
            return 0
        print(f"build=true\nversion={version}\ntag={tag}")
        return 0
    if not args.tag or not args.dist or not args.notes:
        parser.error("publish needs --tag, --dist and --notes")
    verify_cb: Callable[[Path], None] | None = None
    if args.verify_signatures is not None:
        verifier_path = str(args.verify_signatures)

        def verify_cb(remote_dir: Path) -> None:
            done = subprocess.run(
                [verifier_path, "--verify-only", str(remote_dir)],
                capture_output=True, text=True, check=False, timeout=300,
            )
            if done.returncode != 0:
                detail = (done.stderr or done.stdout).strip()[:400]
                raise Refused(f"remote signature verification failed: {detail}")

    try:
        print(publish(gh, args.sha, args.tag, args.dist, args.notes.read_text(), verify_signatures=verify_cb))
    except Refused as reason:
        print(f"::error::{reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
