#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Freeze, check, package and fetch the frozen builds of the public release targets.

A freeze builds the public release targets once and records each binary's
SHA-256 in manifest.json; artifact-smoke runs exactly those bytes on every
shipped platform. ci.yaml freezes one development build per commit (a
scripts/snapshot-version.sh version, never a release candidate); a green main
push run's frozen artifact is the opt-in nightly, and the only one that embeds
the public verification keyrings. That run's accepted artifact also carries the
manifest, so a local build of the commit can be checked against it.
frozen-build.yaml freezes a release at its tag's version with the release
keyrings (release.yaml's release-freeze) or a rehearsal version.

  write  DIST OUT          check dist/ against the expected inventory, write the manifest
  verify DIR GOOS GOARCH   check one platform's files against the manifest, print their paths
  adopt  ID GOOS GOARCH DEST  GoReleaser post-build hook: copy the frozen binary over DEST (PIPELOCK_FROZEN_DIR)
  bind   DIST FROZEN       check the archives for the frozen targets in DIST carry the frozen bytes
  bind-image FROZEN GOARCH  require the image filesystem tar on stdin to hold the frozen linux pipelock
  match-assets WORK SNAPSHOT  require downloaded draft assets to hash to a gh release asset snapshot
  fetch  DEST              download the newest accepted pipelab-org/pipelock main nightly into a new directory

The expected inventory lives here, not in GoReleaser's output, so a missing
or extra target fails instead of being recorded.
"""

import argparse
import hashlib
import json
import os
import posixpath
import shutil
import subprocess
import sys
import tarfile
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
# Provenance comes from github.com itself, whatever host the local GitHub CLI defaults to.
HOST = "github.com"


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
    directory = os.path.abspath(directory)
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


def adopt(frozen, build_id, goos, goarch, dest, version):
    """Replace a binary GoReleaser just built with the frozen, smoke-tested one.

    Runs as a GoReleaser post-build hook, before archives and images are made,
    so the release packages the exact bytes the frozen build produced instead
    of depending on a second build reproducing them. The manifest must be for
    this version and the frozen file must match its recorded digest."""
    if not frozen:
        return None
    key = (build_id, goos, goarch)
    if key not in EXPECTED:
        raise FrozenError(f"{key} is not a frozen target")
    manifest, paths = verify(frozen, goos, goarch, version=version)
    source = paths[build_id]
    if os.path.basename(dest) != binary_name(build_id, goos):
        raise FrozenError(f"{dest}: not the {build_id} {goos}/{goarch} binary")
    # Keep the build's timestamps: GoReleaser stamps each binary from
    # mod_timestamp before post-build hooks run, and the archive headers record
    # them, so a fresh mtime would make every packaging run's archives differ.
    stamp = os.stat(dest)
    tmp = dest + ".frozen-tmp"
    shutil.copyfile(source, tmp)
    os.chmod(tmp, 0o755)
    os.utime(tmp, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    os.replace(tmp, dest)
    want = next(f["sha256"] for f in manifest["files"] if (f["id"], f["goos"], f["goarch"]) == key)
    if sha256_file(dest) != want:
        raise FrozenError(f"{dest}: adopted bytes do not match the frozen {want}")
    return want


# The assets release-bind-draft.sh downloads, as gh release download patterns.
DRAFT_PATTERNS = ("release.json", "release.json.sig", "*.tar.gz", "*.tgz", "*.zip", "checksums.txt")


def match_assets(work, snapshot):
    """The files just downloaded are exactly the snapshot's assets that match DRAFT_PATTERNS.

    snapshot is the publish step's asset list for the release (read by ID through the REST API) of
    [name, id, size, digest]. GitHub computes each asset's sha256 digest itself,
    so requiring every downloaded file to hash to its snapshot digest ties the
    checked bytes to the asset identities compared again after publication.
    Asset IDs and names alone cannot do that: an asset can be renamed by ID."""
    import fnmatch
    names = {}
    for entry in snapshot:
        if not isinstance(entry, list) or len(entry) != 4:
            raise FrozenError(f"malformed asset snapshot entry {entry!r}")
        name, _, size, digest = entry
        if name in names:
            raise FrozenError(f"asset {name} listed twice")
        if not isinstance(digest, str) or not digest.startswith("sha256:") or len(digest) != 71:
            raise FrozenError(f"asset {name} has no sha256 digest from GitHub")
        names[name] = (size, digest[len("sha256:"):])
    want = {n for n in names if any(fnmatch.fnmatchcase(n, p) for p in DRAFT_PATTERNS)}
    got = set(os.listdir(work))
    if got != want:
        raise FrozenError(f"downloaded {sorted(got - want)} not in the snapshot, missing {sorted(want - got)}")
    for name in sorted(got):
        path = os.path.join(work, name)
        size, digest = names[name]
        if os.path.getsize(path) != size or sha256_file(path) != digest:
            raise FrozenError(f"{name}: downloaded bytes are not the snapshot's asset {digest}")
    return sorted(got)


ARCHIVE_PROJECT = {"pipelock": "pipelock", "pipelock-verifier": "pipelock-verifier"}


def archive_name(build_id, version, goos, goarch):
    """GoReleaser's archive name_template in .goreleaser.yaml: <project>_<version>_<os>_<arch>."""
    extension = "zip" if goos == "windows" else "tar.gz"
    return f"{ARCHIVE_PROJECT[build_id]}_{version}_{goos}_{goarch}.{extension}"


def updater_base_name(name):
    """The base name pipelock's updater matches an archive entry by
    (internal/cli/selfupdate/verify.go safeEntryName): backslashes become
    slashes and the path is cleaned before taking the last element."""
    return posixpath.basename(posixpath.normpath(name.replace("\\", "/")))


def archive_member(path, member_name):
    """The bytes of the one top-level member with this name; anything else refuses.
    Every entry the updater could select counts, so an alias such as nested\\pipelock
    cannot hide a different executable ahead of the checked one."""
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as bundle:
            names = [n for n in bundle.namelist() if updater_base_name(n) == member_name]
            if names != [member_name]:
                raise FrozenError(f"{os.path.basename(path)}: expected one top-level {member_name}, found {names}")
            return bundle.read(member_name)
    with tarfile.open(path, "r:gz") as bundle:
        members = [m for m in bundle.getmembers() if updater_base_name(m.name) == member_name]
        if len(members) != 1 or members[0].name != member_name or not members[0].isfile():
            raise FrozenError(f"{os.path.basename(path)}: expected one top-level {member_name} file")
        return bundle.extractfile(members[0]).read()


def bind(dist, frozen, checksums_sha256=None, exact_inventory=False):
    """Each pipelock and pipelock-verifier archive for a frozen target carries exactly the frozen,
    smoke-tested executable, and checksums.txt names each archive's real digest. A missing or
    different archive refuses, as does an extra .tar.gz, .tgz or .zip archive of these projects
    at the manifest's version; with exact_inventory, so does any other .tar.gz, .tgz or .zip
    archive, whatever its name or version."""
    manifest = load_manifest(frozen)
    for goos, goarch in TARGETS:
        verify(frozen, goos, goarch)
    if checksums_sha256 is not None and sha256_file(os.path.join(dist, "checksums.txt")) != checksums_sha256:
        raise FrozenError("checksums.txt is not the one the signed release manifest names")
    sums = {}
    with open(os.path.join(dist, "checksums.txt"), encoding="utf-8") as handle:
        for line in handle:
            digest, _, name = line.strip().partition("  ")
            if name in sums:
                raise FrozenError(f"checksums.txt lists {name} twice")
            sums[name] = digest
    expected = set()
    for entry in manifest["files"]:
        name = archive_name(entry["id"], manifest["version"], entry["goos"], entry["goarch"])
        expected.add(name)
        path = os.path.join(dist, name)
        if not os.path.isfile(path):
            raise FrozenError(f"{name}: missing from the release")
        if sums.get(name) != sha256_file(path):
            raise FrozenError(f"{name}: checksums.txt does not name its digest")
        payload = hashlib.sha256(archive_member(path, binary_name(entry["id"], entry["goos"]))).hexdigest()
        if payload != entry["sha256"]:
            raise FrozenError(f"{name}: packaged {entry['id']} is {payload}, not the frozen {entry['sha256']}")
    prefixes = tuple(f"{p}_{manifest['version']}_" for p in ARCHIVE_PROJECT.values())
    # With exact_inventory, any other .tar.gz, .tgz or .zip file is refused too,
    # not only those named for these projects. Other file types are not checked.
    extra = sorted(n for n in os.listdir(dist) if (exact_inventory or n.startswith(prefixes))
                   and n.endswith((".tar.gz", ".zip", ".tgz")) and n not in expected)
    if extra:
        raise FrozenError(f"release archives for no frozen target: {extra}")
    return manifest, sorted(expected)


def bind_image(stream, frozen, goarch):
    """An image filesystem (crane export) carries exactly the frozen linux pipelock at /pipelock.
    Both release images (pipelock and pipelock-init) copy that one binary to /pipelock."""
    manifest = load_manifest(frozen)
    want = [f for f in manifest["files"] if (f["id"], f["goos"], f["goarch"]) == ("pipelock", "linux", goarch)]
    if len(want) != 1:
        raise FrozenError(f"no frozen linux/{goarch} pipelock")
    verify(frozen, "linux", goarch)
    found = []
    with tarfile.open(fileobj=stream, mode="r|*") as image:
        for member in image:
            # Strip only explicit "/" and "./" prefixes: a name such as ".pipelock"
            # is a different file and must not count as /pipelock.
            name = member.name
            while name.startswith(("./", "/")):
                name = name[2:] if name.startswith("./") else name[1:]
            if name == "pipelock":
                if not member.isfile():
                    raise FrozenError("/pipelock in the image is not a regular file")
                found.append(hashlib.sha256(image.extractfile(member).read()).hexdigest())
    if len(found) != 1:
        raise FrozenError(f"expected one /pipelock in the image, found {len(found)}")
    if found[0] != want[0]["sha256"]:
        raise FrozenError(f"image /pipelock is {found[0]}, not the frozen linux/{goarch} {want[0]['sha256']}")
    return found[0]


def gh_json(*args):
    out = subprocess.run(["gh", "api", "--hostname", HOST, *args], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def download(repo, artifact, archive):
    """Download one artifact zip and require GitHub's recorded digest for it."""
    with open(archive, "wb") as handle:
        subprocess.run(["gh", "api", "--hostname", HOST, f"repos/{repo}/actions/artifacts/{artifact['id']}/zip"],
                       check=True, stdout=handle)
    if "sha256:" + sha256_file(archive) != artifact.get("digest"):
        raise FrozenError(f"artifact {artifact['id']} does not match GitHub's recorded digest")


def extract(archive, directory):
    os.makedirs(directory)
    with zipfile.ZipFile(archive) as bundle:
        for member in bundle.namelist():
            target = os.path.normpath(os.path.join(directory, member))
            if not target.startswith(directory + os.sep):
                raise FrozenError(f"{member}: path leaves the destination")
        bundle.extractall(directory)


GATE_JOB = "build"


def job_started(repo, run_id, attempt, name):
    """started_at of the named job as an attempt lists it, reading every page."""
    found, page, seen = [], 1, 0
    while True:
        listed = gh_json(f"repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=50&page={page}")
        jobs = listed.get("jobs", [])
        seen += len(jobs)
        found += [j for j in jobs if j.get("name") == name]
        if not jobs or seen >= listed.get("total_count", 0):
            break
        page += 1
    if seen != listed.get("total_count") or len(found) != 1 or not found[0].get("started_at"):
        raise FrozenError(f"run {run_id} attempt {attempt}: no single {name} job in a complete listing")
    return found[0]["started_at"]


def gate_attempt(repo, run):
    """The attempt in which the build gate actually ran for the run's latest attempt. A rerun of
    failed jobs copies a reused job into the new attempt with its original started_at, so the
    earliest attempt with the same started_at is the one that really ran it."""
    latest = int(run["run_attempt"])
    started = job_started(repo, run["id"], latest, GATE_JOB)
    for attempt in range(1, latest):
        try:
            if job_started(repo, run["id"], attempt, GATE_JOB) == started:
                return str(attempt)
        except FrozenError:
            continue
    return str(latest)


def accepted_record(repo, run, tmp):
    """The run's one accepted record, written by the build gate only after every check passed.
    It names the exact frozen artifact (ID and digest) that run's smoke jobs downloaded."""
    name = f"accepted-{run['head_sha']}"
    listed = gh_json(f"repos/{repo}/actions/runs/{run['id']}/artifacts?name={name}&per_page=100")
    if listed.get("total_count") != len(listed.get("artifacts", [])):
        raise FrozenError(f"run {run['id']}: artifact listing is incomplete")
    records = [a for a in listed.get("artifacts", []) if a.get("name") == name]
    if not records:
        return None
    if len(records) != 1 or records[0].get("expired") or (records[0].get("workflow_run") or {}).get("id") != run["id"]:
        raise FrozenError(f"run {run['id']} has no single unexpired accepted record")
    archive = os.path.join(tmp, "accepted.zip")
    download(repo, records[0], archive)
    extract(archive, os.path.join(tmp, "accepted"))
    with open(os.path.join(tmp, "accepted", "accepted.json"), encoding="utf-8") as handle:
        record = json.load(handle)
    attempt = str(record.get("freeze_attempt", ""))
    if (record.get("schema") != SCHEMA or record.get("commit") != run["head_sha"]
            or record.get("run_id") != str(run["id"]) or type(record.get("artifact_id")) is not int
            or not str(record.get("artifact_digest", "")).startswith("sha256:")
            or not attempt.isdigit() or not 1 <= int(attempt) <= int(run["run_attempt"])):
        raise FrozenError(f"run {run['id']}: accepted record does not describe this run")
    # Review R2-F1: only the record the run's final gate wrote counts, never an earlier attempt's.
    if record.get("run_attempt") != gate_attempt(repo, run):
        raise FrozenError(f"run {run['id']}: accepted record is not from the attempt whose gate accepted the run")
    return record


def fetch(dest):
    """Newest accepted nightly: a successful push run of ci.yaml on main in pipelab-org/pipelock,
    its accepted record (written by the build gate after every check passed), and exactly the
    frozen artifact that record names by ID and digest, bound to the same run. Never selected
    by name: replacing an artifact by name is best effort. Everything is checked in a fresh
    directory; dest must not exist yet."""
    repo = REPOSITORY
    if os.path.lexists(dest):
        raise FrozenError(f"{dest} already exists; fetch into a new directory")
    runs = gh_json(f"repos/{repo}/actions/workflows/ci.yaml/runs?branch=main&event=push&status=success&per_page=10")
    parent = os.path.dirname(os.path.abspath(dest))
    for run in runs.get("workflow_runs", []):
        if (run.get("path") != WORKFLOW_PATH or run.get("head_branch") != "main"
                or run.get("conclusion") != "success" or run["repository"]["full_name"] != repo):
            continue
        with tempfile.TemporaryDirectory(dir=parent) as tmp:
            record = accepted_record(repo, run, tmp)
            if record is None:
                continue
            artifact = gh_json(f"repos/{repo}/actions/artifacts/{record['artifact_id']}")
            if (artifact.get("id") != record["artifact_id"] or artifact.get("name") != f"frozen-{run['head_sha']}"
                    or artifact.get("expired") or (artifact.get("workflow_run") or {}).get("id") != run["id"]
                    or artifact.get("digest") != record["artifact_digest"]):
                raise FrozenError(f"artifact {record['artifact_id']} is not the one run {run['id']} accepted")
            archive = os.path.join(tmp, "artifact.zip")
            download(repo, artifact, archive)
            staged = os.path.join(tmp, "nightly")
            extract(archive, staged)
            manifest = load_manifest(staged, commit=run["head_sha"], run_id=run["id"],
                                     run_attempt=record["freeze_attempt"])
            for goos, goarch in TARGETS:
                _, paths = verify(staged, goos, goarch)
                if goos != "windows":
                    # ZIP extraction drops the execute bit; restore it on the verified files.
                    for path in paths.values():
                        os.chmod(path, 0o755)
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
    b = sub.add_parser("bind")
    b.add_argument("dist")
    b.add_argument("frozen")
    b.add_argument("--checksums-sha256", help="require checksums.txt to have this digest (the signed manifest's)")
    b.add_argument("--exact-inventory", action="store_true", help="also refuse any other .tar.gz, .tgz or .zip file in DIST, whatever its name or version")
    i = sub.add_parser("bind-image")
    i.add_argument("frozen")
    i.add_argument("goarch", choices=("amd64", "arm64"))
    a = sub.add_parser("adopt", help="GoReleaser post-build hook: use the frozen binary (PIPELOCK_FROZEN_DIR)")
    a.add_argument("build_id")
    a.add_argument("goos")
    a.add_argument("goarch")
    a.add_argument("dest")
    a.add_argument("--version", required=True)
    m = sub.add_parser("match-assets", help="downloaded draft assets are exactly a gh release asset snapshot")
    m.add_argument("work")
    m.add_argument("snapshot")
    f = sub.add_parser("fetch")
    f.add_argument("dest")
    args = parser.parse_args(argv)
    try:
        if args.command == "write":
            manifest = write(args.dist, args.out, args.version, args.commit, args.tree, args.go,
                             args.run_id, args.run_attempt)
            print(f"{len(manifest['files'])} binaries frozen for {manifest['commit']} as {manifest['version']}")
        elif args.command == "bind":
            manifest, names = bind(args.dist, args.frozen, args.checksums_sha256, args.exact_inventory)
            print(f"{len(names)} release archives carry the frozen {manifest['version']} bytes")
        elif args.command == "bind-image":
            digest = bind_image(sys.stdin.buffer, args.frozen, args.goarch)
            print(f"image /pipelock is the frozen linux/{args.goarch} build ({digest})")
        elif args.command == "adopt":
            digest = adopt(os.environ.get("PIPELOCK_FROZEN_DIR", ""), args.build_id, args.goos, args.goarch,
                           args.dest, args.version)
            if digest:
                print(f"{args.build_id} {args.goos}/{args.goarch}: packaging the frozen build ({digest})")
        elif args.command == "match-assets":
            with open(args.snapshot, encoding="utf-8") as handle:
                names = match_assets(args.work, json.load(handle))
            print(f"{len(names)} downloaded assets match the release asset snapshot")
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
