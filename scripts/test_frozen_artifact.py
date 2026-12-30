#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Contract for the frozen development build: the manifest, its checks and nightly selection."""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

if __package__:
    from . import frozen_artifact as fa
else:
    import frozen_artifact as fa

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "c" * 40


def make_dist(root: Path, skip=(), extra=(), payload=b"bytes", variants=False):
    """A GoReleaser-shaped dist/ with one binary per expected target."""
    dist = root / "dist"
    dist.mkdir()
    artifacts = []
    for build_id, goos, goarch in sorted(fa.EXPECTED | set(extra)):
        if (build_id, goos, goarch) in skip:
            continue
        variant = ("_v1" if goarch == "amd64" else "_v8.0") if variants else ""
        folder = dist / f"{build_id}_{goos}_{goarch}{variant}"
        folder.mkdir()
        binary = folder / fa.binary_name(build_id, goos)
        binary.write_bytes(payload + f"{build_id}{goos}{goarch}".encode())
        artifacts.append({"type": "Binary", "path": str(binary), "goos": goos, "goarch": goarch,
                          "extra": {"ID": build_id}})
    artifacts.append({"type": "Metadata", "path": str(dist / "metadata.json")})
    (dist / "artifacts.json").write_text(json.dumps(artifacts))
    return dist


def write(dist: Path, **overrides):
    args = dict(version="3.8.0-1-gabc", commit=COMMIT, tree="t" * 40, go="go1.26.12", run_id="7", run_attempt="1")
    args.update(overrides)
    return fa.write(str(dist), str(dist / "manifest.json"), **args)


class Write(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_records_every_expected_target(self):
        manifest = write(make_dist(self.tmp))
        self.assertEqual(len(manifest["files"]), 12)
        self.assertEqual({(f["id"], f["goos"], f["goarch"]) for f in manifest["files"]}, fa.EXPECTED)
        self.assertTrue(all(len(f["sha256"]) == 64 for f in manifest["files"]))

    def test_missing_target_refuses(self):
        with self.assertRaisesRegex(fa.FrozenError, "missing build targets"):
            write(make_dist(self.tmp, skip={("pipelock", "windows", "arm64")}))

    def test_unexpected_target_refuses(self):
        with self.assertRaisesRegex(fa.FrozenError, "unexpected build target"):
            write(make_dist(self.tmp, extra={("license-service", "linux", "amd64")}))

    def test_duplicate_target_refuses(self):
        dist = make_dist(self.tmp)
        artifacts = json.loads((dist / "artifacts.json").read_text())
        artifacts.append(dict(artifacts[0]))
        (dist / "artifacts.json").write_text(json.dumps(artifacts))
        with self.assertRaisesRegex(fa.FrozenError, "duplicate build target"):
            write(dist)

    def test_two_targets_cannot_share_one_file(self):
        # Review R1-F2: twelve labels must be twelve files, each in its own target directory.
        dist = make_dist(self.tmp)
        artifacts = json.loads((dist / "artifacts.json").read_text())
        arm = next(a for a in artifacts if a.get("extra", {}).get("ID") == "pipelock" and a.get("goos") == "darwin" and a["goarch"] == "arm64")
        amd = next(a for a in artifacts if a.get("extra", {}).get("ID") == "pipelock" and a.get("goos") == "darwin" and a["goarch"] == "amd64")
        arm["path"] = amd["path"]
        (dist / "artifacts.json").write_text(json.dumps(artifacts))
        with self.assertRaisesRegex(fa.FrozenError, "own path"):
            write(dist)

    def test_unexpected_binary_name_refuses(self):
        dist = make_dist(self.tmp)
        artifacts = json.loads((dist / "artifacts.json").read_text())
        first = Path(artifacts[0]["path"])
        renamed = first.with_name("other")
        first.rename(renamed)
        artifacts[0]["path"] = str(renamed)
        (dist / "artifacts.json").write_text(json.dumps(artifacts))
        with self.assertRaisesRegex(fa.FrozenError, "own path"):
            write(dist)


class Verify(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.dist = make_dist(self.tmp)
        write(self.dist)

    def verify(self, goos="linux", goarch="amd64", **expect):
        want = dict(commit=COMMIT, version="3.8.0-1-gabc", run_id="7", run_attempt="1")
        want.update(expect)
        return fa.verify(str(self.dist), goos, goarch, **want)

    def test_matching_platform_passes(self):
        _, paths = self.verify("windows", "arm64")
        self.assertEqual(set(paths), set(fa.IDS))
        self.assertTrue(paths["pipelock"].endswith("pipelock.exe"))

    def test_changed_bytes_refuse(self):
        target = self.dist / "pipelock_linux_amd64" / "pipelock"
        target.write_bytes(b"substituted")
        with self.assertRaisesRegex(fa.FrozenError, "is not the manifest's"):
            self.verify()

    def test_other_commit_run_or_attempt_refuses(self):
        for field, value in (("commit", "d" * 40), ("run_id", "8"), ("run_attempt", "2"), ("version", "3.9.0")):
            with self.subTest(field=field):
                with self.assertRaisesRegex(fa.FrozenError, f"manifest {field}"):
                    self.verify(**{field: value})

    def test_manifest_missing_a_target_refuses(self):
        manifest = json.loads((self.dist / "manifest.json").read_text())
        manifest["files"] = [f for f in manifest["files"] if f["goos"] != "darwin"]
        (self.dist / "manifest.json").write_text(json.dumps(manifest))
        with self.assertRaisesRegex(fa.FrozenError, "exactly the expected targets"):
            self.verify()

    def test_manifest_cannot_point_two_targets_at_one_file(self):
        manifest = json.loads((self.dist / "manifest.json").read_text())
        amd = next(f for f in manifest["files"] if (f["id"], f["goos"], f["goarch"]) == ("pipelock", "darwin", "amd64"))
        arm = next(f for f in manifest["files"] if (f["id"], f["goos"], f["goarch"]) == ("pipelock", "darwin", "arm64"))
        arm["path"], arm["sha256"] = amd["path"], amd["sha256"]
        (self.dist / "manifest.json").write_text(json.dumps(manifest))
        with self.assertRaisesRegex(fa.FrozenError, "one file for two targets"):
            self.verify("darwin", "arm64")

    def test_manifest_path_cannot_leave_the_artifact(self):
        manifest = json.loads((self.dist / "manifest.json").read_text())
        for entry in manifest["files"]:
            if (entry["goos"], entry["goarch"], entry["id"]) == ("linux", "amd64", "pipelock"):
                entry["path"] = "../outside"
        (self.dist / "manifest.json").write_text(json.dumps(manifest))
        with self.assertRaisesRegex(fa.FrozenError, "own path|leaves the artifact"):
            self.verify()

    def test_relative_directory_verifies(self):
        # CodeRabbit: a relative directory such as "." must not trip the containment check.
        cwd = os.getcwd()
        os.chdir(self.dist)
        try:
            _, paths = fa.verify(".", "linux", "amd64", commit=COMMIT)
        finally:
            os.chdir(cwd)
        self.assertTrue(paths["pipelock"].endswith("pipelock_linux_amd64/pipelock"))

    def test_cli_prints_paths_and_fails_closed(self):
        ok = fa.main(["verify", str(self.dist), "linux", "arm64", "--commit", COMMIT])
        self.assertEqual(ok, 0)
        (self.dist / "pipelock-verifier_linux_arm64" / "pipelock-verifier").write_bytes(b"x")
        self.assertEqual(fa.main(["verify", str(self.dist), "linux", "arm64"]), 1)


class Bind(unittest.TestCase):
    """Packaged pipelock and pipelock-verifier archives must carry the frozen, smoke-tested executables."""

    def setUp(self):
        import tarfile
        self.tarfile = tarfile
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.frozen = make_dist(self.tmp)
        write(self.frozen)
        self.release = self.tmp / "release"
        self.release.mkdir()
        self.manifest = json.loads((self.frozen / "manifest.json").read_text())
        for entry in self.manifest["files"]:
            self.package(entry, (self.frozen / entry["path"]).read_bytes())
        self.sums()

    def package(self, entry, payload, member=None, extra_member=None):
        name = fa.archive_name(entry["id"], self.manifest["version"], entry["goos"], entry["goarch"])
        member = member or fa.binary_name(entry["id"], entry["goos"])
        path = self.release / name
        if name.endswith(".zip"):
            with zipfile.ZipFile(path, "w") as bundle:
                bundle.writestr(member, payload)
                bundle.writestr("LICENSE", "license")
                if extra_member:
                    bundle.writestr(extra_member, payload)
        else:
            with self.tarfile.open(path, "w:gz") as bundle:
                for arcname, data in ((member, payload), ("LICENSE", b"license")) + (((extra_member, payload),) if extra_member else ()):
                    info = self.tarfile.TarInfo(arcname)
                    info.size = len(data)
                    bundle.addfile(info, io.BytesIO(data))
        return name

    def sums(self, override=None):
        lines = []
        for name in sorted(os.listdir(self.release)):
            if name.endswith((".tar.gz", ".zip")):
                digest = hashlib.sha256((self.release / name).read_bytes()).hexdigest()
                lines.append(f"{(override or {}).get(name, digest)}  {name}")
        (self.release / "checksums.txt").write_text("\n".join(lines) + "\n")

    def entry(self, goos="linux", goarch="amd64", build_id="pipelock"):
        return next(e for e in self.manifest["files"] if (e["id"], e["goos"], e["goarch"]) == (build_id, goos, goarch))

    def test_release_carrying_the_frozen_bytes_binds(self):
        manifest, names = fa.bind(str(self.release), str(self.frozen))
        self.assertEqual(len(names), 12)

    def test_packaged_executable_that_differs_refuses(self):
        # The archive name and checksum are right, but the executable inside is not the tested one.
        self.package(self.entry("windows", "arm64"), b"rebuilt with another input")
        self.sums()
        with self.assertRaisesRegex(fa.FrozenError, "not the frozen"):
            fa.bind(str(self.release), str(self.frozen))

    def test_missing_or_extra_archive_refuses(self):
        name = fa.archive_name("pipelock", self.manifest["version"], "darwin", "arm64")
        os.rename(self.release / name, self.tmp / name)
        self.sums()
        with self.assertRaisesRegex(fa.FrozenError, "missing from the release"):
            fa.bind(str(self.release), str(self.frozen))
        os.rename(self.tmp / name, self.release / name)
        (self.release / f"pipelock_{self.manifest['version']}_freebsd_amd64.tar.gz").write_bytes(b"x")
        self.sums()
        with self.assertRaisesRegex(fa.FrozenError, "no frozen target"):
            fa.bind(str(self.release), str(self.frozen))

    def test_checksums_must_name_the_real_archive_digest(self):
        name = fa.archive_name("pipelock-verifier", self.manifest["version"], "linux", "arm64")
        self.sums({name: "0" * 64})
        with self.assertRaisesRegex(fa.FrozenError, "checksums.txt does not name its digest"):
            fa.bind(str(self.release), str(self.frozen))

    def test_duplicate_or_nested_executable_refuses(self):
        entry = self.entry("linux", "arm64")
        payload = (self.frozen / entry["path"]).read_bytes()
        self.package(entry, payload, extra_member="bin/pipelock")
        self.sums()
        with self.assertRaisesRegex(fa.FrozenError, "expected one top-level pipelock"):
            fa.bind(str(self.release), str(self.frozen))
        self.package(entry, payload, member="nested/pipelock")
        self.sums()
        with self.assertRaisesRegex(fa.FrozenError, "expected one top-level pipelock"):
            fa.bind(str(self.release), str(self.frozen))

    def test_backslash_alias_ahead_of_the_executable_refuses(self):
        # CodeRabbit on #2478: the updater turns backslashes into slashes and takes the
        # first entry whose base name matches, so nested\\pipelock with other bytes ahead
        # of the frozen pipelock would be the binary it installs.
        for goos, goarch in (("linux", "arm64"), ("windows", "amd64")):
            entry = self.entry(goos, goarch)
            payload = (self.frozen / entry["path"]).read_bytes()
            member = fa.binary_name(entry["id"], goos)
            name = fa.archive_name(entry["id"], self.manifest["version"], goos, goarch)
            path = self.release / name
            members = (("nested\\" + member, b"different bytes"), (member, payload))
            if name.endswith(".zip"):
                with zipfile.ZipFile(path, "w") as bundle:
                    for arcname, data in members:
                        bundle.writestr(arcname, data)
            else:
                with self.tarfile.open(path, "w:gz") as bundle:
                    for arcname, data in members:
                        info = self.tarfile.TarInfo(arcname)
                        info.size = len(data)
                        bundle.addfile(info, io.BytesIO(data))
            self.sums()
            with self.assertRaisesRegex(fa.FrozenError, "expected one top-level"):
                fa.bind(str(self.release), str(self.frozen))
            self.package(entry, payload)
            self.sums()
        fa.bind(str(self.release), str(self.frozen))

    def test_checksums_must_be_the_signed_file(self):
        # Review R2-F1: a reordered checksums.txt still names every archive's digest, but it is not
        # the file the signed release manifest names, so self-update would refuse it.
        signed = hashlib.sha256((self.release / "checksums.txt").read_bytes()).hexdigest()
        fa.bind(str(self.release), str(self.frozen), checksums_sha256=signed)
        lines = (self.release / "checksums.txt").read_text().splitlines()
        (self.release / "checksums.txt").write_text("\n".join(reversed(lines)) + "\n")
        fa.bind(str(self.release), str(self.frozen))  # every per-archive check still passes
        with self.assertRaisesRegex(fa.FrozenError, "not the one the signed release manifest names"):
            fa.bind(str(self.release), str(self.frozen), checksums_sha256=signed)

    def test_release_bind_draft_script_requires_the_exact_inventory(self):
        self.assertIn("--exact-inventory", (ROOT / "scripts" / "release-bind-draft.sh").read_text())

    def test_release_bind_draft_script(self):
        # The script the release runs: signed manifest, tag, signed checksums digest, then bind.
        stub = self.tmp / "bin"
        stub.mkdir()
        assets = self.tmp / "draft-assets"
        shutil.copytree(self.release, assets)
        signed = hashlib.sha256((assets / "checksums.txt").read_bytes()).hexdigest()
        def manifest(tag, digest, commit=COMMIT):
            (assets / "release.json").write_text(json.dumps({"tag": tag, "commit": commit, "checksum_file_sha256": digest}))
            (assets / "release.json.sig").write_text("sig")
        (stub / "gh").write_text('#!/bin/bash\nwhile [ $# -gt 0 ]; do [ "$1" = --dir ] && dir="$2"; shift; done\ncp "$ASSETS"/* "$dir"/\n')
        (stub / "go").write_text('#!/bin/bash\necho "$@" >> "$ASSETS/../go-calls"\n')
        # The tag points at COMMIT.
        (stub / "git").write_text('#!/bin/bash\n[ "$*" = "rev-parse --verify v9.9.9^{commit}" ] && echo "$TAG_COMMIT" && exit 0\nexit 1\n')
        for f in ("gh", "go", "git"):
            (stub / f).chmod(0o755)
        env = dict(os.environ, PATH=f"{stub}:{os.environ['PATH']}", ASSETS=str(assets), RUNNER_TEMP=str(self.tmp),
                   TAG_COMMIT=COMMIT)
        checked = hashlib.sha256(next(assets.glob("pipelock_*_linux_amd64.tar.gz")).read_bytes()).hexdigest()
        env["RECEIPT_ARCHIVE_SHA256"] = checked
        def run():
            return subprocess.run(["bash", str(ROOT / "scripts" / "release-bind-draft.sh"), "v9.9.9", str(self.frozen)],
                                  cwd=ROOT, env=env, capture_output=True, text=True)
        manifest("v9.9.9", signed)
        ok = run()
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("--verify --manifest", (self.tmp / "go-calls").read_text())
        # Same frozen executable, but not the archive file that passed the receipt check.
        for digest, reason in (("a" * 64, f"is {checked}, not the archive the receipt check passed"),
                               ("", "no digest of a receipt-checked archive"),
                               ("A" * 64, "no digest of a receipt-checked archive"),
                               (checked + "\n", "no digest of a receipt-checked archive"),
                               (checked + "\n" + checked, "no digest of a receipt-checked archive")):
            env["RECEIPT_ARCHIVE_SHA256"] = digest
            refused = run()
            self.assertNotEqual(refused.returncode, 0, digest)
            self.assertIn(reason, refused.stderr)
        env["RECEIPT_ARCHIVE_SHA256"] = "a" * 64
        self.assertIn("withdraw it with: gh release edit v9.9.9 --draft", run().stderr)
        del env["RECEIPT_ARCHIVE_SHA256"]
        self.assertNotEqual(run().returncode, 0)
        env["RECEIPT_ARCHIVE_SHA256"] = checked
        manifest("v9.9.8", signed)
        self.assertIn("is for v9.9.8, not v9.9.9", run().stderr)
        manifest("v9.9.9", "0" * 64)
        self.assertIn("not the one the signed release manifest names", run().stderr)
        # Review R5-F1: a validly signed manifest for this tag that names another commit.
        manifest("v9.9.9", signed, commit="d" * 40)
        refused = run()
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(f"names commit {'d' * 40}, not v9.9.9's {COMMIT}", refused.stderr)

        # Review R4-F1: with the publish step's asset snapshot, the downloaded
        # bytes must be exactly the snapshot's GitHub-digested assets.
        manifest("v9.9.9", signed)
        def snapshot(mutate=None):
            entries = [[f.name, i, f.stat().st_size, "sha256:" + hashlib.sha256(f.read_bytes()).hexdigest()]
                       for i, f in enumerate(sorted(assets.iterdir()))]
            entries.append(["pipelock_9.9.9.sbom.json", 999, 3, "sha256:" + "a" * 64])  # not downloaded
            if mutate:
                mutate(entries)
            path = self.tmp / "assets.json"
            path.write_text(json.dumps(entries))
            return path
        def run_with(path):
            return subprocess.run(["bash", str(ROOT / "scripts" / "release-bind-draft.sh"), "v9.9.9", str(self.frozen),
                                   str(path)], cwd=ROOT, env=env, capture_output=True, text=True)
        ok = run_with(snapshot())
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("downloaded assets match the release asset snapshot", ok.stdout)
        def swapped(entries):
            entries[0][3] = "sha256:" + "b" * 64
        self.assertIn("downloaded bytes are not the snapshot's asset", run_with(snapshot(swapped)).stderr)
        self.assertIn("not in the snapshot", run_with(snapshot(lambda e: e.pop(0))).stderr)

    def test_exact_inventory_refuses_any_other_archive(self):
        # CodeRabbit on #2478: exact_inventory refuses any other .tar.gz, .tgz or .zip archive.
        (self.release / "unrelated-tool_1.0_linux_amd64.tar.gz").write_bytes(b"x")
        fa.bind(str(self.release), str(self.frozen))  # the packaging check only owns its projects
        with self.assertRaisesRegex(fa.FrozenError, "no frozen target"):
            fa.bind(str(self.release), str(self.frozen), exact_inventory=True)

    def test_duplicate_checksum_line_refuses(self):
        text = (self.release / "checksums.txt").read_text()
        (self.release / "checksums.txt").write_text(text + text.splitlines()[0] + "\n")
        with self.assertRaisesRegex(fa.FrozenError, "twice"):
            fa.bind(str(self.release), str(self.frozen))


class MatchAssets(unittest.TestCase):
    """The downloaded draft assets are exactly a GitHub asset snapshot's bytes."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.files = {"pipelock_1.0.0_linux_amd64.tar.gz": b"archive", "checksums.txt": b"sums",
                      "release.json": b"{}", "release.json.sig": b"sig"}
        for name, data in self.files.items():
            (self.tmp / name).write_bytes(data)

    def snapshot(self):
        entries = [[n, i, len(d), "sha256:" + hashlib.sha256(d).hexdigest()] for i, (n, d) in enumerate(self.files.items())]
        entries.append(["pipelock_1.0.0.sbom.json", 9, 1, "sha256:" + "c" * 64])
        return entries

    def test_matching_download_passes(self):
        self.assertEqual(len(fa.match_assets(str(self.tmp), self.snapshot())), 4)

    def test_swapped_bytes_extra_or_missing_files_refuse(self):
        snap = self.snapshot()
        (self.tmp / "checksums.txt").write_bytes(b"other")
        with self.assertRaisesRegex(fa.FrozenError, "checksums.txt: downloaded bytes are not"):
            fa.match_assets(str(self.tmp), snap)
        (self.tmp / "checksums.txt").write_bytes(b"sums")
        (self.tmp / "extra.zip").write_bytes(b"x")
        with self.assertRaisesRegex(fa.FrozenError, "not in the snapshot"):
            fa.match_assets(str(self.tmp), snap)
        (self.tmp / "extra.zip").unlink()
        (self.tmp / "release.json.sig").unlink()
        with self.assertRaisesRegex(fa.FrozenError, "missing"):
            fa.match_assets(str(self.tmp), snap)

    def test_missing_digest_duplicate_or_malformed_snapshot_refuses(self):
        for bad in (None, "", "md5:abc", "sha256:" + "a" * 10):
            snap = self.snapshot()
            snap[0][3] = bad
            with self.assertRaisesRegex(fa.FrozenError, "no sha256 digest"):
                fa.match_assets(str(self.tmp), snap)
        snap = self.snapshot()
        snap.append(list(snap[0]))
        with self.assertRaisesRegex(fa.FrozenError, "listed twice"):
            fa.match_assets(str(self.tmp), snap)
        with self.assertRaisesRegex(fa.FrozenError, "malformed"):
            fa.match_assets(str(self.tmp), [["name", 1, 2]])


class Adopt(unittest.TestCase):
    """Release packaging copies the frozen binary over GoReleaser's own build."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.frozen = make_dist(self.tmp)
        write(self.frozen)
        rebuilt = self.tmp / "rebuilt" / "pipelock_darwin_arm64_v8.0"
        rebuilt.mkdir(parents=True)
        self.dest = rebuilt / "pipelock"
        self.dest.write_bytes(b"a rebuild that differs")
        self.want = (self.frozen / "pipelock_darwin_arm64" / "pipelock").read_bytes()

    def adopt(self, frozen=None, build_id="pipelock", goos="darwin", goarch="arm64", dest=None, version="3.8.0-1-gabc"):
        return fa.adopt(str(self.frozen) if frozen is None else frozen, build_id, goos, goarch,
                        str(dest or self.dest), version)

    def test_frozen_bytes_replace_the_rebuild(self):
        digest = self.adopt()
        self.assertEqual(self.dest.read_bytes(), self.want)
        self.assertEqual(digest, hashlib.sha256(self.want).hexdigest())
        self.assertTrue(os.access(self.dest, os.X_OK))

    def test_adoption_keeps_the_build_timestamp(self):
        # Hosted review on #2478: archive headers record the binary's mtime, which
        # GoReleaser sets from mod_timestamp; adopting must not reset it.
        stamp = 1_700_000_000
        os.utime(self.dest, (stamp, stamp))
        self.adopt()
        self.assertEqual(int(os.stat(self.dest).st_mtime), stamp)
        self.assertEqual(self.dest.read_bytes(), self.want)

    def test_no_frozen_directory_keeps_the_build(self):
        self.assertIsNone(self.adopt(frozen=""))
        self.assertEqual(self.dest.read_bytes(), b"a rebuild that differs")

    def test_wrong_version_tampered_bytes_or_target_refuse(self):
        with self.assertRaisesRegex(fa.FrozenError, "version"):
            self.adopt(version="3.9.0")
        with self.assertRaisesRegex(fa.FrozenError, "not a frozen target"):
            self.adopt(build_id="license-service", goos="linux", goarch="amd64")
        with self.assertRaisesRegex(fa.FrozenError, "not the pipelock-verifier"):
            self.adopt(build_id="pipelock-verifier")
        (self.frozen / "pipelock_darwin_arm64" / "pipelock").write_bytes(b"tampered")
        with self.assertRaisesRegex(fa.FrozenError, "not the manifest"):
            self.adopt()
        self.assertEqual(self.dest.read_bytes(), b"a rebuild that differs")

    def test_goreleaser_runs_adopt_after_both_public_builds(self):
        import yaml
        config = yaml.safe_load((ROOT / ".goreleaser.yaml").read_text())
        hooks = {b["id"]: b.get("hooks", {}).get("post") for b in config["builds"]}
        for build_id in fa.IDS:
            self.assertEqual(hooks[build_id], [{"cmd": f'python3 scripts/frozen_artifact.py adopt {build_id} '
                                                       '{{ .Os }} {{ .Arch }} "{{ .Path }}" --version {{ .Version }}'}])
        self.assertIsNone(hooks["license-service"])


class BindImage(unittest.TestCase):
    """A release image's /pipelock must be the frozen linux binary for its architecture."""

    def setUp(self):
        import tarfile
        self.tarfile = tarfile
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.frozen = make_dist(self.tmp)
        write(self.frozen)
        manifest = json.loads((self.frozen / "manifest.json").read_text())
        entry = next(f for f in manifest["files"] if (f["id"], f["goos"], f["goarch"]) == ("pipelock", "linux", "arm64"))
        self.good = (self.frozen / entry["path"]).read_bytes()

    def image(self, members):
        buffer = io.BytesIO()
        with self.tarfile.open(fileobj=buffer, mode="w") as tar:
            for name, data, kind in members:
                info = self.tarfile.TarInfo(name)
                if kind == "file":
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
                else:
                    info.type = self.tarfile.SYMTYPE
                    info.linkname = "other"
                    tar.addfile(info)
        buffer.seek(0)
        return buffer

    def test_frozen_binary_in_the_image_binds(self):
        stream = self.image([("etc/ssl/certs/ca-certificates.crt", b"certs", "file"), ("pipelock", self.good, "file")])
        self.assertEqual(fa.bind_image(stream, str(self.frozen), "arm64"), hashlib.sha256(self.good).hexdigest())

    def test_other_bytes_or_architecture_refuse(self):
        with self.assertRaisesRegex(fa.FrozenError, "not the frozen linux/arm64"):
            fa.bind_image(self.image([("pipelock", b"rebuilt", "file")]), str(self.frozen), "arm64")
        with self.assertRaisesRegex(fa.FrozenError, "not the frozen linux/amd64"):
            fa.bind_image(self.image([("pipelock", self.good, "file")]), str(self.frozen), "amd64")

    def test_missing_duplicate_or_non_file_refuses(self):
        with self.assertRaisesRegex(fa.FrozenError, "found 0"):
            fa.bind_image(self.image([("bin/other", self.good, "file")]), str(self.frozen), "arm64")
        with self.assertRaisesRegex(fa.FrozenError, "found 2"):
            fa.bind_image(self.image([("pipelock", self.good, "file"), ("./pipelock", self.good, "file")]), str(self.frozen), "arm64")
        with self.assertRaisesRegex(fa.FrozenError, "not a regular file"):
            fa.bind_image(self.image([("pipelock", b"", "link")]), str(self.frozen), "arm64")

    def test_dot_prefixed_names_are_other_files(self):
        for name in (".pipelock", "..pipelock", "./.pipelock"):
            with self.assertRaisesRegex(fa.FrozenError, "found 0"):
                fa.bind_image(self.image([(name, self.good, "file")]), str(self.frozen), "arm64")
        for name in ("/pipelock", "./pipelock", ".//pipelock"):
            self.assertEqual(fa.bind_image(self.image([(name, self.good, "file")]), str(self.frozen), "arm64"),
                             hashlib.sha256(self.good).hexdigest())

    def test_release_binds_both_images_on_both_architectures(self):
        import yaml
        steps = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yaml").read_text())["jobs"]["release-build"]["steps"]
        names = [st.get("name") for st in steps]
        at = names.index("Bind the release images to the frozen bytes")
        self.assertEqual(names[at - 1], "Resolve release image platform digests")
        self.assertLess(at, names.index("Generate and publish platform image SBOMs"))
        run = steps[at]["run"]
        for line in ('bind pipelock amd64 "$PIPELOCK_AMD64"', 'bind pipelock arm64 "$PIPELOCK_ARM64"',
                     'bind pipelock-init amd64 "$PIPELOCK_INIT_AMD64"', 'bind pipelock-init arm64 "$PIPELOCK_INIT_ARM64"'):
            self.assertIn(line, run)
        self.assertIn("set -euo pipefail", run)
        self.assertIn("frozen_artifact.py bind-image", run)


class Fetch(unittest.TestCase):
    """Nightly selection with a scripted GitHub API: only the artifact the run's accepted record
    names, by ID and digest, counts."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.dist = make_dist(self.tmp)
        write(self.dist, run_id="100", run_attempt="2")
        self.run = {"id": 100, "run_attempt": 2, "head_sha": COMMIT, "head_branch": "main", "conclusion": "success",
                    "path": fa.WORKFLOW_PATH, "repository": {"full_name": fa.REPOSITORY}}
        self.zips = {5: self.bundle()}
        self.artifacts = {5: {"id": 5, "name": f"frozen-{COMMIT}", "expired": False, "workflow_run": {"id": 100}}}
        self.record = {"schema": 1, "commit": COMMIT, "run_id": "100", "run_attempt": "2", "freeze_attempt": "2",
                       "artifact_id": 5}
        self.total_count = None
        self.records = None
        self.gate_started = {1: "2026-12-20T01:00:00Z", 2: "2026-12-20T02:00:00Z"}
        self.seal()

    def bundle(self, binaries=True):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as bundle:
            bundle.write(self.dist / "manifest.json", "manifest.json")
            if binaries:
                for entry in json.loads((self.dist / "manifest.json").read_text())["files"]:
                    bundle.write(self.dist / entry["path"], entry["path"])
        return buffer.getvalue()

    def seal(self):
        for artifact_id, data in self.zips.items():
            self.artifacts[artifact_id]["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()
        self.record.setdefault("artifact_digest", self.artifacts[5]["digest"])
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as bundle:
            bundle.writestr("accepted.json", json.dumps(self.record))
        self.zips[9] = buffer.getvalue()
        self.artifacts[9] = {"id": 9, "name": f"accepted-{COMMIT}", "expired": False, "workflow_run": {"id": 100},
                             "digest": "sha256:" + hashlib.sha256(self.zips[9]).hexdigest()}

    def fetch(self):
        def fake_run(cmd, check, stdout=None, **kwargs):
            # CodeRabbit: every download names github.com, never the CLI's default host.
            self.assertEqual(cmd[:4], ["gh", "api", "--hostname", "github.com"])
            artifact_id = int(cmd[-1].split("/")[-2])
            stdout.write(self.zips[artifact_id])
            return subprocess.CompletedProcess(cmd, 0)

        def api(path):
            if "/runs?" in path:
                return {"workflow_runs": [self.run]}
            if "/jobs?" in path:
                attempt = int(path.split("/attempts/")[1].split("/")[0])
                jobs = [{"name": "build-binaries", "started_at": "x"}]
                if attempt in self.gate_started:
                    jobs.append({"name": "build", "started_at": self.gate_started[attempt]})
                total = len(jobs) + getattr(self, "jobs_missing", 0)
                return {"total_count": total, "jobs": jobs if path.endswith("page=1") else []}
            if "/artifacts?" in path:
                self.assertIn(f"artifacts?name=accepted-{COMMIT}&", path)
                records = self.records if self.records is not None else [self.artifacts[9]]
                total = self.total_count if self.total_count is not None else len(records)
                return {"total_count": total, "artifacts": records}
            return dict(self.artifacts[int(path.rsplit("/", 1)[1])])

        with mock.patch.object(fa, "gh_json", side_effect=api), mock.patch.object(fa.subprocess, "run", fake_run):
            return fa.fetch(str(self.tmp / "nightly"))

    def test_accepted_artifact_is_fetched_and_verified(self):
        run, artifact, manifest = self.fetch()
        self.assertEqual((run["id"], artifact["id"], manifest["commit"]), (100, 5, COMMIT))
        self.assertTrue((self.tmp / "nightly" / "manifest.json").exists())
        # CodeRabbit: the fetched unix binaries are runnable, not stripped of their execute bit.
        linux = self.tmp / "nightly" / "pipelock_linux_amd64" / "pipelock"
        self.assertTrue(os.access(linux, os.X_OK))

    def test_the_manifest_beside_the_record_leaves_the_fetch_unchanged(self):
        self.record["manifest_sha256"] = hashlib.sha256((self.dist / "manifest.json").read_bytes()).hexdigest()
        self.seal()
        buffer = io.BytesIO(self.zips[9])
        with zipfile.ZipFile(buffer, "a") as bundle:
            bundle.write(self.dist / "manifest.json", "manifest.json")
        self.zips[9] = buffer.getvalue()
        self.artifacts[9]["digest"] = "sha256:" + hashlib.sha256(self.zips[9]).hexdigest()
        _, artifact, manifest = self.fetch()
        self.assertEqual((artifact["id"], manifest["commit"]), (5, COMMIT))

    def test_older_artifact_with_the_same_name_is_never_used(self):
        # Review R2-F1: a failed best-effort replacement leaves an older frozen-<sha>; the record
        # names the artifact smoke actually checked, so the older one is never selected.
        self.zips[4] = self.bundle()
        self.artifacts[4] = {"id": 4, "name": f"frozen-{COMMIT}", "expired": False, "workflow_run": {"id": 100}}
        self.seal()
        run, artifact, manifest = self.fetch()
        self.assertEqual(artifact["id"], 5)

    def test_accepted_artifact_gone_refuses_instead_of_falling_back(self):
        self.artifacts[5]["expired"] = True
        with self.assertRaisesRegex(fa.FrozenError, "not the one run 100 accepted"):
            self.fetch()
        self.assertFalse((self.tmp / "nightly").exists())

    def test_record_digest_or_run_mismatch_refuses(self):
        for field, value, message in (("artifact_digest", "sha256:" + "0" * 64, "not the one run 100 accepted"),
                                      ("run_id", "99", "does not describe this run"),
                                      ("commit", "d" * 40, "does not describe this run"),
                                      ("freeze_attempt", "3", "does not describe this run"),
                                      ("artifact_id", "5", "does not describe this run")):
            with self.subTest(field=field):
                original = self.record[field]
                self.record[field] = value
                self.seal()
                with self.assertRaisesRegex(fa.FrozenError, message):
                    self.fetch()
                self.record[field] = original
                self.seal()

    def test_artifact_bound_to_another_run_refuses(self):
        self.artifacts[5]["workflow_run"] = {"id": 99}
        with self.assertRaisesRegex(fa.FrozenError, "not the one run 100 accepted"):
            self.fetch()

    def test_downloaded_bytes_must_match_githubs_digest(self):
        self.zips[5] = self.bundle(binaries=False)
        with self.assertRaisesRegex(fa.FrozenError, "recorded digest"):
            self.fetch()
        self.assertFalse((self.tmp / "nightly").exists())

    def test_run_without_an_accepted_record_is_skipped(self):
        self.records = []
        with self.assertRaisesRegex(fa.FrozenError, "no accepted main run"):
            self.fetch()

    def test_truncated_or_duplicate_record_listing_refuses(self):
        # Review R2-F2.
        self.total_count = 2
        with self.assertRaisesRegex(fa.FrozenError, "listing is incomplete"):
            self.fetch()
        self.total_count = None
        self.records = [self.artifacts[9], dict(self.artifacts[9], id=10)]
        with self.assertRaisesRegex(fa.FrozenError, "no single unexpired accepted record"):
            self.fetch()

    def test_rerun_of_failed_jobs_keeps_the_freezing_attempt(self):
        # Review R1-F3: attempt 3 reran only failed jobs, including the gate; the freeze is attempt 2's.
        self.run["run_attempt"] = 3
        self.record["run_attempt"] = "3"
        self.gate_started[3] = "2026-12-20T03:00:00Z"
        self.seal()
        run, artifact, manifest = self.fetch()
        self.assertEqual(manifest["run_attempt"], "2")

    def test_rerun_that_reused_the_gate_keeps_its_record(self):
        # Attempt 3 reran a job the gate does not need; GitHub copies the gate with attempt 2's start.
        self.run["run_attempt"] = 3
        self.gate_started[3] = self.gate_started[2]
        run, artifact, manifest = self.fetch()
        self.assertEqual(artifact["id"], 5)

    def test_older_record_after_a_newer_gate_ran_refuses(self):
        # Review round 4: full retry 3 ran the gate again, but only attempt 2's record survived.
        self.run["run_attempt"] = 3
        self.gate_started[3] = "2026-12-20T03:00:00Z"
        with self.assertRaisesRegex(fa.FrozenError, "not from the attempt whose gate accepted"):
            self.fetch()

    def test_truncated_job_listing_refuses(self):
        # The gate is listed, but GitHub reports more jobs than it returned.
        self.jobs_missing = 1
        with self.assertRaisesRegex(fa.FrozenError, "no single build job in a complete listing"):
            self.fetch()

    def test_incomplete_job_listing_refuses(self):
        self.gate_started = {1: "a"}
        with self.assertRaisesRegex(fa.FrozenError, "no single build job"):
            self.fetch()

    def test_manifest_from_another_attempt_refuses(self):
        self.run["run_attempt"] = 3
        self.gate_started[3] = self.gate_started[2]
        self.record["freeze_attempt"] = "3"
        self.seal()
        with self.assertRaisesRegex(fa.FrozenError, "manifest run_attempt"):
            self.fetch()

    def test_existing_destination_is_never_reused(self):
        # Review R1-F1.
        (self.tmp / "nightly").mkdir()
        with self.assertRaisesRegex(fa.FrozenError, "already exists"):
            self.fetch()

    def test_other_workflow_branch_or_repository_is_never_selected(self):
        for field, value in (("path", ".github/workflows/other.yaml"), ("head_branch", "feature"),
                             ("repository", {"full_name": "someone/fork"}), ("conclusion", "failure")):
            with self.subTest(field=field):
                original = self.run[field]
                self.run[field] = value
                with self.assertRaisesRegex(fa.FrozenError, "no accepted main run"):
                    self.fetch()
                self.run[field] = original

    def test_metadata_requests_name_github_com(self):
        calls = []
        def fake_run(cmd, check, capture_output=True, text=True):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="{}")
        with mock.patch.object(fa.subprocess, "run", fake_run):
            fa.gh_json("repos/x")
        self.assertEqual(calls[0][:4], ["gh", "api", "--hostname", "github.com"])

    def test_trusted_repository_cannot_be_overridden(self):
        # Review R1-F5.
        import inspect
        self.assertEqual(list(inspect.signature(fa.fetch).parameters), ["dest"])
        with self.assertRaises(SystemExit):
            fa.main(["fetch", str(self.tmp / "x"), "--repo", "someone/fork"])


class Workflow(unittest.TestCase):
    """ci.yaml wires the freeze into required build evidence without signing keys or write access."""

    def setUp(self):
        import yaml
        self.jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yaml").read_text())["jobs"]

    def test_freeze_is_unprivileged_and_required(self):
        freeze, smoke, build = self.jobs["freeze"], self.jobs["artifact-smoke"], self.jobs["build"]
        self.assertEqual(freeze["permissions"], {"contents": "read"})
        self.assertEqual(self.other_secret_uses(freeze), [])
        for job in (smoke, build):
            self.assertNotRegex(json.dumps(job), re.compile("secrets", re.I))
        self.assertIn("freeze", build["needs"])
        self.assertIn("artifact-smoke", build["needs"])
        script = build["steps"][0]["run"]
        self.assertIn('"$FREEZE_RESULT"', script)
        self.assertIn('"$ARTIFACT_SMOKE_RESULT"', script)

    def test_smoke_binds_the_freezing_attempt_and_strips_carriage_returns(self):
        # Review R1-F3 and R1-F4.
        smoke = self.jobs["artifact-smoke"]
        steps = smoke["steps"]
        download = next(s for s in steps if "download-artifact" in s.get("uses", ""))
        # Review R2-F1: by the exact uploaded ID, never by name.
        self.assertNotIn("name", download["with"])
        self.assertEqual(download["with"]["artifact-ids"], "${{ steps.frozen.outputs.id }}")
        self.assertEqual(download["with"]["digest-mismatch"], "error")
        self.assertEqual(self.jobs["freeze"]["outputs"]["artifact_id"], "${{ steps.upload.outputs.artifact-id }}")
        gate = self.jobs["build"]["steps"]
        record = next(s for s in gate if s.get("name") == "Record the accepted frozen artifact")
        self.assertEqual(record["env"]["FROZEN_ID"], "${{ needs.freeze.outputs.artifact_id }}")
        # CodeRabbit: only a main push writes the record a nightly fetch reads.
        main_push = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
        self.assertIn(main_push, record["if"])
        self.assertGreater(gate.index(record), 0)  # after the gate step
        upload = gate[gate.index(record) + 1]
        self.assertEqual(upload["with"]["name"], "accepted-${{ github.sha }}")
        self.assertIn(main_push, upload["if"])
        run = next(s for s in steps if s.get("name") == "Check and run the frozen bytes")
        self.assertEqual(run["env"]["ATTEMPT_WANT"], "${{ needs.freeze.outputs.attempt }}")
        self.assertIn('--run-attempt "$ATTEMPT_WANT" | tr -d \'\\r\'', run["run"])

    def test_smoke_covers_every_shipped_platform(self):
        matrix = self.jobs["artifact-smoke"]["strategy"]["matrix"]["include"]
        self.assertEqual({(m["goos"], m["goarch"]) for m in matrix}, set(fa.TARGETS))

    def test_each_smoke_upload_carries_its_pair_and_the_full_manifest(self):
        freeze = self.jobs["freeze"]
        uploads = {s["id"]: s for s in freeze["steps"] if "upload-artifact@" in s.get("uses", "")}
        nightly = uploads.pop("upload")
        self.assertEqual(nightly["if"], "${{ github.event_name == 'push' }}")
        self.assertEqual(nightly["with"]["name"], "frozen-${{ github.sha }}")
        self.assertEqual(set(uploads), {f"{os_}_{arch}" for os_, arch in fa.TARGETS})
        self.assertEqual(len({s["with"]["name"] for s in uploads.values()}), len(fa.TARGETS))
        for variants in (False, True):
            with self.subTest(variants=variants), tempfile.TemporaryDirectory() as tmp:
                self.check_uploads(Path(tmp), freeze, uploads, variants)

    def check_uploads(self, root, freeze, uploads, variants):
        dist = make_dist(root, variants=variants)
        manifest = write(dist)
        for goos, arch in fa.TARGETS:
            target = f"{goos}_{arch}"
            with self.subTest(target=target):
                step = uploads[target]
                self.assertEqual(step["if"], "${{ github.event_name == 'pull_request' || github.event_name == 'merge_group' }}")
                self.assertEqual(freeze["outputs"][target], "${{ steps." + target + ".outputs.artifact-id }}")
                self.assertIs(step["with"]["overwrite"], True)
                paths = {p.relative_to(dist).as_posix() for pattern in step["with"]["path"].splitlines()
                         for p in root.glob(pattern)}
                pair = {f["path"] for f in manifest["files"] if (f["goos"], f["goarch"]) == (goos, arch)}
                self.assertEqual(paths, pair | {"manifest.json"})
                staged = root / target
                for name in paths:
                    (staged / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(dist / name, staged / name)
                verified, _ = fa.verify(staged, goos, arch, commit=COMMIT, run_id=7, run_attempt=1)
                self.assertEqual(verified, manifest)

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_smoke_requires_one_positive_artifact_id_before_download(self):
        steps = self.jobs["artifact-smoke"]["steps"]
        download = next(s for s in steps if "download-artifact@" in s.get("uses", ""))
        guard = next(s for s in steps if s.get("id") == "frozen")
        self.assertLess(steps.index(guard), steps.index(download))
        self.assertEqual(guard["env"]["NIGHTLY_ID"], "${{ needs.freeze.outputs.artifact_id }}")
        self.assertEqual(guard["env"]["TARGET_ID"],
                         "${{ needs.freeze.outputs[format('{0}_{1}', matrix.goos, matrix.goarch)] }}")
        for event, expected in (("push", "42"), ("pull_request", "123"), ("merge_group", "123"), ("other", "")):
            for value in ("", "0", "12,34", "old", expected or "123"):
                with self.subTest(event=event, value=value), tempfile.TemporaryDirectory() as tmp:
                    output = Path(tmp) / "output"
                    env = dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_OUTPUT=str(output),
                               NIGHTLY_ID="42", TARGET_ID="123")
                    env["NIGHTLY_ID" if event == "push" else "TARGET_ID"] = value
                    check = subprocess.run(["bash", "-e", "-c", guard["run"]], capture_output=True, env=env)
                    if expected and value == expected:
                        self.assertEqual(check.returncode, 0, check.stderr)
                        self.assertEqual(output.read_text().strip(), f"id={expected}")
                    else:
                        self.assertNotEqual(check.returncode, 0)
                        self.assertFalse(output.exists())

    @unittest.skipUnless(shutil.which("bash") and shutil.which("sha256sum"), "requires the Linux freeze tools")
    def test_freeze_exports_the_digest_of_the_manifest_it_wrote(self):
        writer = next(s for s in self.jobs["freeze"]["steps"] if s.get("id") == "manifest")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = make_dist(root, variants=True)
            scripts = root / "scripts"
            scripts.mkdir()
            shutil.copy2(ROOT / "scripts" / "frozen_artifact.py", scripts)
            # Supply build metadata without requiring a Git checkout or a Go installation.
            inputs = f"git() {{ echo {COMMIT}; }}\ngo() {{ echo go1.26.12; }}\n"
            env = dict(os.environ, GITHUB_SHA=COMMIT, GITHUB_RUN_ID="7", GITHUB_RUN_ATTEMPT="2",
                       GITHUB_OUTPUT="outputs", GITHUB_STEP_SUMMARY="summary", VERSION="3.9.1-snapshot.7.gabc")
            result = subprocess.run(["bash", "-c", inputs + writer["run"]], cwd=root, env=env, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            outputs = dict(line.split("=", 1) for line in (root / "outputs").read_text().splitlines())
            self.assertEqual(outputs["attempt"], "2")
            self.assertEqual(outputs["version"], "3.9.1-snapshot.7.gabc")
            self.assertEqual(base64.b64decode(outputs["manifest_base64"], validate=True), (dist / "manifest.json").read_bytes())
            self.assertEqual(outputs["manifest_sha256"], hashlib.sha256((dist / "manifest.json").read_bytes()).hexdigest())

    @unittest.skipUnless(shutil.which("bash") and shutil.which("sha256sum"), "requires the Linux freeze tools")
    def test_freeze_stops_when_a_manifest_input_fails(self):
        # A failure inside another command's arguments doesn't stop a script, even with pipefail.
        writer = next(s for s in self.jobs["freeze"]["steps"] if s.get("id") == "manifest")
        for failing in ("git", "go", "base64"):
            with self.subTest(failing=failing), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                make_dist(root)
                (root / "scripts").mkdir()
                shutil.copy2(ROOT / "scripts" / "frozen_artifact.py", root / "scripts")
                inputs = f"git() {{ echo {COMMIT}; }}\ngo() {{ echo go1.26.12; }}\n{failing}() {{ return 1; }}\n"
                env = dict(os.environ, GITHUB_SHA=COMMIT, GITHUB_RUN_ID="7", GITHUB_RUN_ATTEMPT="2",
                           VERSION="3.9.1-snapshot.7.gabc", GITHUB_OUTPUT="outputs", GITHUB_STEP_SUMMARY="summary")
                (root / "outputs").touch()
                result = subprocess.run(["bash", "-c", inputs + writer["run"]], cwd=root, env=env, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("manifest_base64", (root / "outputs").read_text())

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_smoke_checks_the_original_manifest_before_running_binaries(self):
        freeze, smoke = self.jobs["freeze"], self.jobs["artifact-smoke"]
        self.assertEqual(freeze["outputs"]["manifest_sha256"], "${{ steps.manifest.outputs.manifest_sha256 }}")
        run = next(s for s in smoke["steps"] if s.get("name") == "Check and run the frozen bytes")
        self.assertEqual(run["env"]["MANIFEST_SHA256"], "${{ needs.freeze.outputs.manifest_sha256 }}")
        prefix, sep, _ = run["run"].partition('paths="$(')
        self.assertTrue(sep)
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_bytes(b"original")
            digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
            for want in (digest, "", "0" * 64):
                with self.subTest(digest=want):
                    result = subprocess.run(["bash", "-e", "-c", prefix], capture_output=True,
                                            env=dict(os.environ, FROZEN=tmp, MANIFEST_SHA256=want))
                    self.assertEqual(result.returncode == 0, want == digest, result.stderr)
                    if not want:
                        self.assertIn(b"missing manifest digest", result.stdout)

    def test_both_smokes_run_the_first_run_wrappers_after_the_digest_check(self):
        import yaml
        frozen = yaml.safe_load((ROOT / ".github" / "workflows" / "frozen-build.yaml").read_text())["jobs"]
        for jobs in (self.jobs, frozen):
            run = next(s for s in jobs["artifact-smoke"]["steps"] if s.get("name") == "Check and run the frozen bytes")["run"]
            lines = [line.strip() for line in run.splitlines()]
            smoke = lines.index('"$py" scripts/first_run_smoke.py "$pipelock"')
            self.assertLess(next(i for i, line in enumerate(lines) if "frozen_artifact.py verify" in line), smoke)

    @unittest.skipIf(os.name == "nt", "the stand-in is a shell script")
    def test_first_run_smoke_rejects_a_cli_that_only_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "pipelock"
            fake.write_text("#!/bin/sh\nexit 0\n")
            fake.chmod(0o700)
            result = subprocess.run([sys.executable, str(ROOT / "scripts" / "first_run_smoke.py"), str(fake)],
                                    capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 1)
        self.assertIn("first-run smoke failed: init saved no config", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_snapshot_version_comes_from_snapshot_version(self):
        import yaml
        config = yaml.safe_load((ROOT / ".goreleaser.yaml").read_text())
        self.assertEqual(config["snapshot"]["version_template"], "{{ .Env.PIPELOCK_SNAPSHOT_VERSION }}")
        build_step = next(s for s in self.jobs["freeze"]["steps"] if s.get("name") == "Build the public targets once")
        # One step names the build; the binaries and the manifest both take that name.
        steps = self.jobs["freeze"]["steps"]
        name = next(s for s in steps if s.get("id") == "version")
        self.assertIn('version="$(python3 scripts/snapshot_version.py)"', name["run"])
        self.assertEqual(build_step["env"]["PIPELOCK_SNAPSHOT_VERSION"], "${{ steps.version.outputs.version }}")
        writer = next(s for s in steps if s.get("id") == "manifest")
        self.assertEqual(writer["env"]["VERSION"], "${{ steps.version.outputs.version }}")

    KEYS = ("LICENSE_PUBLIC_KEY", "RULES_KEYRING_HEX", "RELEASE_KEYRING_HEX")

    def test_only_a_main_push_embeds_the_public_keys(self):
        steps = self.jobs["freeze"]["steps"]
        build = next(s for s in steps if s.get("name") == "Build the public targets once")
        guard = next(s for s in steps if s.get("name") == "Verify the embedded public keys")
        self.assertLess(steps.index(guard), steps.index(build))
        main_push = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
        self.assertEqual(guard["if"], "${{ " + main_push + " }}")
        for key in self.KEYS:
            self.assertEqual(guard["env"][key], "${{ secrets." + key + " }}")
            self.assertEqual(build["env"][key], "${{ " + main_push + " && secrets." + key + " || '' }}")
        self.assertEqual(self.other_secret_uses(self.jobs["freeze"]), [])

    def other_secret_uses(self, freeze):
        """Every mention of secrets in the job except the three public keys, in the two steps and the exact
        main-push expressions they are allowed in. Any other spelling, place or name is left over."""
        rest = copy.deepcopy(freeze)
        main_push = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
        for name, value in (("Verify the embedded public keys", "${{ secrets.%s }}"),
                            ("Build the public targets once", "${{ " + main_push + " && secrets.%s || '' }}")):
            step = next(s for s in rest["steps"] if s.get("name") == name)
            for key in self.KEYS:
                if step["env"].get(key) == value % key:
                    del step["env"][key]
        return re.findall(r"secrets.{0,40}", json.dumps(rest), re.I)

    def test_any_other_use_of_a_secret_in_the_freeze_is_noticed(self):
        # naming the allowed keys is not enough; where and how they are read matters too.
        def step(job, name):
            return next(s for s in job["steps"] if s.get("name") == name)
        build, guard = "Build the public targets once", "Verify the embedded public keys"
        leaks = {
            "job env": lambda j: j.update(env={"X": "${{ secrets.LICENSE_PUBLIC_KEY }}"}),
            "extra build env": lambda j: step(j, build)["env"].update(X="${{ secrets.RELEASE_KEYRING_HEX }}"),
            "ungated build key": lambda j: step(j, build)["env"].update(RULES_KEYRING_HEX="${{ secrets.RULES_KEYRING_HEX }}"),
            "in a script": lambda j: step(j, guard).update(run="echo ${{ secrets.LICENSE_PUBLIC_KEY }}"),
            "bracket": lambda j: step(j, build)["env"].update(X="${{ secrets['SIGNING_KEY'] }}"),
            "upper case": lambda j: step(j, guard)["env"].update(X="${{ SECRETS.SIGNING_KEY }}"),
            "all of them": lambda j: j["steps"].append({"run": "echo '${{ toJSON(secrets) }}'"}),
        }
        for name, leak in leaks.items():
            with self.subTest(leak=name):
                job = copy.deepcopy(self.jobs["freeze"])
                leak(job)
                self.assertNotEqual(self.other_secret_uses(job), [])

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_a_main_build_refuses_a_missing_or_malformed_key(self):
        guard = next(s for s in self.jobs["freeze"]["steps"] if s.get("name") == "Verify the embedded public keys")
        key, rules, release = "ab" * 32, "cd" * 32, "ef" * 32
        good = {"LICENSE_PUBLIC_KEY": key, "RULES_KEYRING_HEX": f"{rules},{'01' * 32}", "RELEASE_KEYRING_HEX": f"{release},{'23' * 32}"}

        def check(cwd=ROOT, **change):
            return subprocess.run(["bash", "-c", guard["run"]], env={**os.environ, **good, **change},
                                  cwd=cwd, capture_output=True).returncode
        self.assertEqual(check(), 0)
        for name in self.KEYS:
            new = "45" * 32
            for bad in ("", new[:-1], new + "0", "zz" * 32, new + ",", "," + new, new + "\n" + new):
                with self.subTest(name=name, bad=bad):
                    self.assertNotEqual(check(**{name: bad}), 0)
        self.assertEqual(check(**{name: "45" * 32 for name in self.KEYS[:1]}), 0)
        self.assertNotEqual(check(LICENSE_PUBLIC_KEY=f"{key},{key}"), 0)
        # no key may serve two purposes, in any position or letter case.
        for change in ({"RULES_KEYRING_HEX": f"{rules},{key.upper()}"}, {"RELEASE_KEYRING_HEX": f"{release},{key}"},
                       {"RELEASE_KEYRING_HEX": rules}, {"RELEASE_KEYRING_HEX": f"{release},{('01' * 32)}"},
                       {"RELEASE_KEYRING_HEX": rules.upper()}):
            with self.subTest(shared=change):
                self.assertNotEqual(check(**change), 0)
        # The rules key every binary compiles in counts as a rules key too.
        keyring = (ROOT / "internal" / "rules" / "keyring.go").read_text()
        builtin = re.search(r'^var DefaultKeyringHex = "([0-9a-f]{64})"$', keyring, re.M).group(1)
        self.assertEqual(check(RULES_KEYRING_HEX=builtin), 0)
        for name in ("LICENSE_PUBLIC_KEY", "RELEASE_KEYRING_HEX"):
            with self.subTest(builtin_used_as=name):
                self.assertNotEqual(check(**{name: builtin}), 0)
                self.assertNotEqual(check(**{name: builtin.upper()}), 0)
        for source in (None, "", keyring.replace(builtin, ""), keyring.replace("DefaultKeyringHex", "Renamed")):
            with self.subTest(source=source and len(source)), tempfile.TemporaryDirectory() as tmp:
                if source is not None:
                    path = Path(tmp) / "internal" / "rules" / "keyring.go"
                    path.parent.mkdir(parents=True)
                    path.write_text(source)
                self.assertNotEqual(check(cwd=tmp), 0)

    @unittest.skipUnless(shutil.which("bash") and shutil.which("sha256sum"), "requires the Linux gate tools")
    def test_the_gate_keeps_the_accepted_manifest_beside_the_record(self):
        gate = self.jobs["build"]["steps"]
        record = next(s for s in gate if s.get("name") == "Record the accepted frozen artifact")
        for name, output in (("MANIFEST_SHA256", "manifest_sha256"), ("MANIFEST_BASE64", "manifest_base64")):
            self.assertEqual(record["env"][name], "${{ needs.freeze.outputs." + output + " }}")
            self.assertEqual(self.jobs["freeze"]["outputs"][output], "${{ steps.manifest.outputs." + output + " }}")
        upload = gate[gate.index(record) + 1]
        self.assertEqual(upload["with"]["path"].split(), [
            "${{", "runner.temp", "}}/accepted/accepted.json", "${{", "runner.temp", "}}/accepted/manifest.json"])
        manifest, digest = b'{"schema": 1}\n', "a" * 64
        good = {"FROZEN_ID": "5", "FROZEN_DIGEST": digest, "FROZEN_ATTEMPT": "1",
                "MANIFEST_SHA256": hashlib.sha256(manifest).hexdigest(),
                "MANIFEST_BASE64": base64.b64encode(manifest).decode(),
                "GITHUB_SHA": COMMIT, "GITHUB_RUN_ID": "100", "GITHUB_RUN_ATTEMPT": "2"}

        def run(**change):
            with tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(["bash", "-c", record["run"]], capture_output=True,
                                        env={**os.environ, **good, "RUNNER_TEMP": tmp, **change})
                out = Path(tmp) / "accepted"
                accepted = out / "accepted.json"
                return (result.returncode, json.loads(accepted.read_text()) if accepted.exists() else None,
                        (out / "manifest.json").read_bytes() if accepted.exists() else None)
        self.assertEqual(run(), (0, {
            "schema": 1, "commit": COMMIT, "run_id": "100", "run_attempt": "2", "freeze_attempt": "1",
            "artifact_id": 5, "artifact_digest": "sha256:" + digest, "manifest_sha256": good["MANIFEST_SHA256"]}, manifest))
        changed = base64.b64encode(manifest + b" ").decode()
        for change in ({"FROZEN_ID": ""}, {"FROZEN_ID": "x"}, {"FROZEN_ID": "0"}, {"FROZEN_ID": "05"}, {"FROZEN_ATTEMPT": "01"}, {"FROZEN_DIGEST": ""}, {"FROZEN_DIGEST": "x"},
                       {"FROZEN_ATTEMPT": ""}, {"MANIFEST_SHA256": ""}, {"MANIFEST_SHA256": "0" * 64},
                       {"MANIFEST_BASE64": ""}, {"MANIFEST_BASE64": changed}, {"MANIFEST_BASE64": "%%%"}):
            with self.subTest(change=change):
                code, written, _ = run(**change)
                self.assertNotEqual(code, 0)
                self.assertIsNone(written)


class ReleaseBinding(unittest.TestCase):
    """release.yaml checks its packaged public executables against the shared frozen build; the rehearsal never publishes."""

    def setUp(self):
        import yaml
        wf = ROOT / ".github" / "workflows"
        self.release = yaml.safe_load((wf / "release.yaml").read_text())["jobs"]
        self.frozen = yaml.safe_load((wf / "frozen-build.yaml").read_text())
        self.rehearsal = yaml.safe_load((wf / "release-rehearsal.yaml").read_text())

    def test_release_freeze_uses_the_shared_build_at_the_tag_version(self):
        freeze = self.release["release-freeze"]
        self.assertEqual(freeze["uses"], "./.github/workflows/frozen-build.yaml")
        self.assertEqual(freeze["needs"], ["release-preflight"])
        self.assertEqual(freeze["with"]["version"], "${{ needs.release-preflight.outputs.version }}")
        self.assertEqual(set(freeze["secrets"]), {"LICENSE_PUBLIC_KEY", "RULES_KEYRING_HEX", "RELEASE_KEYRING_HEX"})
        version_line = "echo \"version=${GITHUB_REF_NAME#v}\" >> \"$GITHUB_OUTPUT\""
        identity = next(st for st in self.release["release-preflight"]["steps"] if st.get("id") == "release-identity")
        self.assertIn(version_line, identity["run"])

    def test_release_build_binds_before_anything_leaves_the_draft(self):
        build = self.release["release-build"]
        self.assertIn("release-freeze", build["needs"])
        names = [st.get("name") or st.get("uses", "") for st in build["steps"]]
        goreleaser = names.index("Run GoReleaser")
        # The frozen binaries arrive first, and GoReleaser's adopt hook packages them.
        self.assertIn("download-artifact", names[goreleaser - 1])
        self.assertEqual(names[goreleaser + 1], "Bind the packaged archives to the frozen bytes")
        self.assertEqual(names[goreleaser + 2], "Generate and upload self-update release manifest")
        download = build["steps"][goreleaser - 1]
        self.assertEqual(download["with"]["artifact-ids"], "${{ needs.release-freeze.outputs.artifact_id }}")
        self.assertEqual(download["with"]["digest-mismatch"], "error")
        self.assertEqual(build["steps"][goreleaser]["env"]["PIPELOCK_FROZEN_DIR"], download["with"]["path"])
        self.assertIn("frozen_artifact.py bind dist", build["steps"][goreleaser + 1]["run"])

    def test_rehearsal_clock_ignores_jobs_reused_from_an_earlier_attempt(self):
        # Review R13-F1: a rerun lists reused jobs that finished before this
        # attempt started; they must never produce an accepted clock.
        steps = self.rehearsal["jobs"]["timing"]["steps"]
        run = next(st["run"] for st in steps if st.get("name", "").startswith("Report the rehearsal clock"))
        script = run.split("<<'PY'", 1)[1].split("\n", 1)[1].split("\nPY\n", 1)[0]

        def clock(started, receipts="success", refusals="success", checked="a" * 64):
            work = Path(tempfile.mkdtemp())
            self.addCleanup(shutil.rmtree, work)
            names = ["frozen / freeze", "package", "receipts / check"] + [f"frozen / artifact-smoke ({p})" for p in range(6)]
            jobs = [{"name": n, "conclusion": "success", "started_at": started,
                     "completed_at": started.replace(":00Z", ":30Z")} for n in names]
            (work / "jobs.json").write_text(json.dumps({"jobs": jobs}))
            (work / "run.json").write_text(json.dumps({"run_started_at": "2026-12-20T12:00:00Z"}))
            env = dict(os.environ, FROZEN_RESULT="success", PACKAGE_RESULT="success",
                       RECEIPTS_RESULT=receipts, REFUSALS_RESULT=refusals,
                       RECEIPT_ARCHIVE_SHA256=checked, PACKAGED_ARCHIVE_SHA256="a" * 64)
            return subprocess.run([sys.executable, "-c", script], cwd=work, env=env,
                                  capture_output=True, text=True, check=True).stdout

        self.assertIn("No complete clock", clock("2026-12-20T11:55:00Z"))
        fresh = clock("2026-12-20T12:05:00Z")
        self.assertNotIn("No complete clock", fresh)
        self.assertIn("| frozen artifact ready | 330 |", fresh)
        self.assertIn("| receipts checked from the packaged archive | 330 |", fresh)
        self.assertIn("No complete clock", clock("2026-12-20T12:05:00Z", receipts="failure"))
        self.assertIn("No complete clock", clock("2026-12-20T12:05:00Z", refusals="failure"))
        for other in ("b" * 64, ""):
            self.assertIn("checked archive is not the packaged one", clock("2026-12-20T12:05:00Z", checked=other))

    def test_rehearsal_packages_through_the_same_adoption(self):
        steps = self.rehearsal["jobs"]["package"]["steps"]
        names = [st.get("name") or st.get("uses", "") for st in steps]
        package = names.index("Package the release without publishing")
        self.assertIn("download-artifact", names[package - 1])
        self.assertEqual(steps[package]["env"]["PIPELOCK_FROZEN_DIR"], steps[package - 1]["with"]["path"])
        # The freeze itself must never adopt: it is what produces the frozen bytes.
        freeze = next(st for st in self.frozen["jobs"]["freeze"]["steps"] if st.get("name") == "Build the public targets once")
        self.assertNotIn("PIPELOCK_FROZEN_DIR", json.dumps(freeze))

    def test_shared_build_holds_no_write_access_and_takes_its_version_from_the_caller(self):
        self.assertEqual(self.frozen["permissions"], {"contents": "read"})
        for job in self.frozen["jobs"].values():
            self.assertEqual(job["permissions"], {"contents": "read"})
        build = next(st for st in self.frozen["jobs"]["freeze"]["steps"] if st.get("name") == "Build the public targets once")
        self.assertEqual(build["env"]["PIPELOCK_SNAPSHOT_VERSION"], "${{ inputs.version }}")
        self.assertNotIn("git-version", json.dumps(self.frozen))

    def test_release_freeze_can_read_the_tagged_tree(self):
        # Review R1-F1: release.yaml defaults to no permissions, and a called workflow cannot raise them.
        self.assertEqual(self.release["release-freeze"]["permissions"], {"contents": "read"})

    def test_publication_rebinds_the_draft_assets_in_the_publishing_step(self):
        # Review R1-F2: draft assets stay mutable, so the step that leaves draft re-reads and binds them.
        publish = self.release["release-publish"]
        self.assertIn("release-freeze", publish["needs"])
        step = next(st for st in publish["steps"] if st.get("name") == "Reverify the release manifest signature and publish")
        run = step["run"]
        bind_at = run.index('scripts/release-bind-draft.sh "$GITHUB_REF_NAME" "$FROZEN"')
        self.assertLess(bind_at, run.index('gh api -X PATCH "$release_api" -F draft=false'))
        self.assertEqual(step["env"]["FROZEN"], "${{ runner.temp }}/frozen")
        # Review R2-F2: Homebrew moves only after that step bound and published the draft.
        names = [st.get("name") or st.get("uses", "") for st in publish["steps"]]
        at = publish["steps"].index(step)
        self.assertTrue(any("download-artifact" in n for n in names[:at]))
        self.assertLess(at, names.index("Publish Homebrew formula"))

    def test_promotion_binds_the_live_draft_before_its_first_external_write(self):
        # CodeRabbit on #2478: release-promote writes images and the chart before release-publish.
        promote = self.release["release-promote"]
        self.assertIn("release-freeze", promote["needs"])
        names = [st.get("name") or st.get("uses", "") for st in promote["steps"]]
        bind = names.index("Bind the draft release to the frozen bytes before promotion")
        self.assertIn("download-artifact", names[bind - 1])
        self.assertLess(bind, names.index("Promote verified image manifests"))
        self.assertLess(bind, names.index("Stage Helm chart locally"))
        self.assertEqual(promote["steps"][bind]["run"], 'scripts/release-bind-draft.sh "$GITHUB_REF_NAME" "$FROZEN"')

    def test_shared_build_accepts_every_preflight_version(self):
        # Review R1-F3: hyphenated prereleases such as 1.2.3-rc-hotfix.1 are valid release versions.
        import re
        build = next(st for st in self.frozen["jobs"]["freeze"]["steps"] if st.get("name") == "Build the public targets once")
        pattern = re.search(r'=~ (\^\S+\$) \]\]', build["run"]).group(1)
        for good in ("3.9.1", "1.2.3-rc-hotfix.1", "0.0.0-rehearsal.12"):
            self.assertRegex(good, pattern)
        for bad in ("v3.9.1", "3.9", "3.9.1;rm", "3.9.1-"):
            if bad != "3.9.1-":
                self.assertNotRegex(bad, pattern)

    def test_rehearsal_runs_the_negative_control(self):
        # Review R1-F5: a repackaged executable that differs must be refused for that reason.
        steps = self.rehearsal["jobs"]["package"]["steps"]
        names = [st.get("name") for st in steps]
        control = steps[names.index("Refuse a repackaged executable that differs")]
        self.assertGreater(names.index("Refuse a repackaged executable that differs"),
                           names.index("Bind the packaged archives to the frozen bytes"))
        self.assertIn('cp -r dist "$tampered"', control["run"])
        self.assertIn("binding accepted a repackaged executable that differs", control["run"])
        self.assertIn("packaged pipelock is .*, not the frozen", control["run"])

    def test_rehearsal_clock_never_reports_a_failed_or_partial_run(self):
        # Review R1-F4.
        report = next(st for st in self.rehearsal["jobs"]["timing"]["steps"] if st.get("name", "").startswith("Report"))["run"]
        self.assertIn("No complete clock", report)
        self.assertIn('t(j["started_at"]) >= start for j in freeze + smoke + package + receipts', report)
        self.assertIn("len(smoke) == 6", report)

    def test_rehearsal_never_publishes_or_holds_secrets(self):
        text = (ROOT / ".github" / "workflows" / "release-rehearsal.yaml").read_text()
        self.assertNotIn("secrets.", text)
        self.assertEqual(self.rehearsal["permissions"], {"contents": "read"})
        package = self.rehearsal["jobs"]["package"]
        run = next(st for st in package["steps"] if st.get("name") == "Package the release without publishing")["run"]
        self.assertIn("--snapshot", run)
        self.assertIn("--skip=publish,sign,sbom,announce,validate", run)
        names = [st.get("name") for st in package["steps"]]
        images = package["steps"][names.index("Bind the rehearsal images to the frozen bytes")]["run"]
        self.assertIn("docker export", images)
        self.assertIn("frozen_artifact.py bind-image", images)
        self.assertNotIn("docker push", text)
        self.assertNotIn("--draft", text)
        bind = next(st for st in package["steps"] if st.get("name") == "Bind the packaged archives to the frozen bytes")
        self.assertIn("frozen_artifact.py bind dist", bind["run"])


if __name__ == "__main__":
    unittest.main()
