#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Freeze, check and fetch the one development build CI makes per commit.

ci.yaml's freeze job builds the public release targets once and records each
binary's SHA-256 in manifest.json. artifact-smoke runs exactly those bytes on
every shipped platform. A green main push run's frozen artifact is the opt-in
nightly. These are development builds: no embedded keyrings, a
scripts/git-version.sh version, and never a release candidate.

  write  DIST OUT          check dist/ against the expected inventory, write the manifest
  verify DIR GOOS GOARCH   check one platform's files against the manifest, print their paths
  fetch  DEST              download the newest accepted pipelab-org/pipelock main nightly into a new directory

The expected inventory lives here, not in GoReleaser's output, so a missing
or extra target fails instead of being recorded.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import zipfile

SCHEMA = 1
IDS = ("pipelock", "pipelock-verifier")
TARGETS = (
    ("linux", "amd64"), ("linux", "arm64"),
    ("darwin", "amd64"), ("darwin", "arm64"),
    ("windows", "amd64"), ("windows", "arm64"),
)
EXPECTED = {(i, goos, goarch) for i in IDS for goos, goarch in TARGETS}
WORKFLOW_PATH = ".github/workflows/ci.yaml"
REPOSITORY = "pipelab-org/pipelock"


class FrozenError(Exception):
    pass


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def binary_name(build_id, goos):
    return build_id + (".exe" if goos == "windows" else "")


def check_target_path(key, path):
    """GoReleaser puts each target in its own <id>_<goos>_<goarch>[_variant] directory."""
    build_id, goos, goarch = key
    parts = path.replace("\\", "/").split("/")
    if (len(parts) != 2 or parts[1] != binary_name(build_id, goos)
            or not (parts[0] == f"{build_id}_{goos}_{goarch}" or parts[0].startswith(f"{build_id}_{goos}_{goarch}_"))):
        raise FrozenError(f"{path}: not the {build_id} {goos}/{goarch} binary's own path")


def write(dist, out, version, commit, tree, go, run_id, run_attempt):
    with open(os.path.join(dist, "artifacts.json"), encoding="utf-8") as handle:
        artifacts = json.load(handle)
    files, seen = [], set()
    for artifact in artifacts:
        if artifact.get("type") != "Binary":
            continue
        key = (artifact.get("extra", {}).get("ID"), artifact.get("goos"), artifact.get("goarch"))
        if key not in EXPECTED:
            raise FrozenError(f"unexpected build target {key}")
        if key in seen:
            raise FrozenError(f"duplicate build target {key}")
        seen.add(key)
        path = os.path.relpath(artifact["path"], dist).replace(os.sep, "/")
        check_target_path(key, path)
        files.append({"id": key[0], "goos": key[1], "goarch": key[2], "path": path,
                      "sha256": sha256_file(os.path.join(dist, path))})
    missing = EXPECTED - seen
    if missing:
        raise FrozenError(f"missing build targets {sorted(missing)}")
    manifest = {"schema": SCHEMA, "version": version, "commit": commit, "tree": tree, "go": go,
                "run_id": str(run_id), "run_attempt": str(run_attempt),
                "files": sorted(files, key=lambda f: f["path"])}
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=1, sort_keys=True)
        handle.write("\n")
    return manifest


def load_manifest(directory, commit=None, version=None, run_id=None, run_attempt=None):
    with open(os.path.join(directory, "manifest.json"), encoding="utf-8") as handle:
        manifest = json.load(handle)
    if manifest.get("schema") != SCHEMA:
        raise FrozenError("unsupported manifest schema")
    for field, want in (("commit", commit), ("version", version),
                        ("run_id", run_id), ("run_attempt", run_attempt)):
        if want is not None and manifest.get(field) != str(want):
            raise FrozenError(f"manifest {field} {manifest.get(field)!r} is not {want!r}")
    keys = [(f["id"], f["goos"], f["goarch"]) for f in manifest.get("files", [])]
    if len(keys) != len(set(keys)) or set(keys) != EXPECTED:
        raise FrozenError("manifest does not list exactly the expected targets")
    paths = [f["path"] for f in manifest["files"]]
    if len(paths) != len(set(paths)):
        raise FrozenError("manifest lists one file for two targets")
    for entry in manifest["files"]:
        check_target_path((entry["id"], entry["goos"], entry["goarch"]), entry["path"])
    return manifest


def verify(directory, goos, goarch, **expect):
    manifest = load_manifest(directory, **expect)
    paths = {}
    for entry in manifest["files"]:
        if (entry["goos"], entry["goarch"]) != (goos, goarch):
            continue
        local = os.path.normpath(os.path.join(directory, entry["path"]))
        if not local.startswith(os.path.normpath(directory) + os.sep):
            raise FrozenError(f"{entry['path']}: path leaves the artifact")
        got = sha256_file(local)
        if got != entry["sha256"]:
            raise FrozenError(f"{entry['path']}: sha256 {got} is not the manifest's {entry['sha256']}")
        paths[entry["id"]] = local
    if set(paths) != set(IDS):
        raise FrozenError(f"no complete {goos}/{goarch} build in the manifest")
    return manifest, paths


def gh_json(*args):
    out = subprocess.run(["gh", "api", *args], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def fetch(dest):
    """Newest accepted nightly: a successful push run of ci.yaml on main in pipelab-org/pipelock,
    the run's one frozen artifact (ci.yaml overwrites it on a full rerun and reuses it on a
    rerun of failed jobs, so it is the build that run's smoke jobs checked), GitHub's recorded
    artifact digest, and a manifest bound to the same commit and run and to an attempt of it.
    Everything is checked in a fresh directory; dest must not exist yet."""
    repo = REPOSITORY
    if os.path.lexists(dest):
        raise FrozenError(f"{dest} already exists; fetch into a new directory")
    runs = gh_json(f"repos/{repo}/actions/workflows/ci.yaml/runs?branch=main&event=push&status=success&per_page=10")
    for run in runs.get("workflow_runs", []):
        if (run.get("path") != WORKFLOW_PATH or run.get("head_branch") != "main"
                or run.get("conclusion") != "success" or run["repository"]["full_name"] != repo):
            continue
        name = f"frozen-{run['head_sha']}"
        listed = gh_json(f"repos/{repo}/actions/runs/{run['id']}/artifacts?name={name}&per_page=100")
        artifacts = [a for a in listed.get("artifacts", []) if a.get("name") == name]
        if listed.get("total_count") != len(listed.get("artifacts", [])):
            raise FrozenError(f"run {run['id']}: artifact listing is incomplete")
        if not artifacts:
            continue
        if len(artifacts) != 1 or artifacts[0].get("expired"):
            raise FrozenError(f"run {run['id']} has no single unexpired frozen artifact")
        artifact = artifacts[0]
        if (artifact.get("workflow_run") or {}).get("id") != run["id"] or not str(artifact.get("digest", "")).startswith("sha256:"):
            raise FrozenError(f"artifact {artifact.get('id')} is not bound to run {run['id']}")
        parent = os.path.dirname(os.path.abspath(dest))
        with tempfile.TemporaryDirectory(dir=parent) as tmp:
            archive = os.path.join(tmp, "artifact.zip")
            with open(archive, "wb") as handle:
                subprocess.run(["gh", "api", f"repos/{repo}/actions/artifacts/{artifact['id']}/zip"],
                               check=True, stdout=handle)
            if "sha256:" + sha256_file(archive) != artifact["digest"]:
                raise FrozenError("downloaded artifact does not match GitHub's recorded digest")
            staged = os.path.join(tmp, "nightly")
            os.makedirs(staged)
            with zipfile.ZipFile(archive) as bundle:
                for member in bundle.namelist():
                    target = os.path.normpath(os.path.join(staged, member))
                    if not target.startswith(staged + os.sep):
                        raise FrozenError(f"{member}: path leaves the destination")
                bundle.extractall(staged)
            manifest = load_manifest(staged, commit=run["head_sha"], run_id=run["id"])
            attempt = str(manifest.get("run_attempt", ""))
            if not attempt.isdigit() or not 1 <= int(attempt) <= int(run["run_attempt"]):
                raise FrozenError(f"manifest names attempt {attempt!r}, not an attempt of run {run['id']}")
            for goos, goarch in TARGETS:
                verify(staged, goos, goarch)
            os.rename(staged, dest)
        return run, artifact, manifest
    raise FrozenError("no accepted main run with a frozen artifact among the newest successful runs")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    w = sub.add_parser("write")
    w.add_argument("dist")
    w.add_argument("out")
    for flag in ("--version", "--commit", "--tree", "--go", "--run-id", "--run-attempt"):
        w.add_argument(flag, required=True)
    v = sub.add_parser("verify")
    v.add_argument("directory")
    v.add_argument("goos")
    v.add_argument("goarch")
    for flag in ("--commit", "--version", "--run-id", "--run-attempt"):
        v.add_argument(flag)
    f = sub.add_parser("fetch")
    f.add_argument("dest")
    args = parser.parse_args(argv)
    try:
        if args.command == "write":
            manifest = write(args.dist, args.out, args.version, args.commit, args.tree, args.go,
                             args.run_id, args.run_attempt)
            print(f"{len(manifest['files'])} binaries frozen for {manifest['commit']} as {manifest['version']}")
        elif args.command == "verify":
            _, paths = verify(args.directory, args.goos, args.goarch, commit=args.commit, version=args.version,
                              run_id=args.run_id, run_attempt=args.run_attempt)
            for build_id in IDS:
                print(f"{build_id}={paths[build_id]}")
        else:
            run, artifact, manifest = fetch(args.dest)
            print(f"nightly {manifest['version']} from run {run['id']} attempt {run['run_attempt']} "
                  f"({run['head_sha']}), artifact {artifact['digest']}, all targets verified")
    except (FrozenError, OSError, KeyError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"frozen-artifact: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
