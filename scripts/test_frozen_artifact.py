#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Contract for the frozen development build: the manifest, its checks and nightly selection."""

from __future__ import annotations

import hashlib
import io
import json
import os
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


def make_dist(root: Path, skip=(), extra=(), payload=b"bytes"):
    """A GoReleaser-shaped dist/ with one binary per expected target."""
    dist = root / "dist"
    dist.mkdir()
    artifacts = []
    for build_id, goos, goarch in sorted(fa.EXPECTED | set(extra)):
        if (build_id, goos, goarch) in skip:
            continue
        folder = dist / f"{build_id}_{goos}_{goarch}"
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

    def test_cli_prints_paths_and_fails_closed(self):
        ok = fa.main(["verify", str(self.dist), "linux", "arm64", "--commit", COMMIT])
        self.assertEqual(ok, 0)
        (self.dist / "pipelock-verifier_linux_arm64" / "pipelock-verifier").write_bytes(b"x")
        self.assertEqual(fa.main(["verify", str(self.dist), "linux", "arm64"]), 1)


class Fetch(unittest.TestCase):
    """Nightly selection with a scripted GitHub API: only an exact, digest-bound artifact counts."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.dist = make_dist(self.tmp)
        write(self.dist, run_id="100", run_attempt="2")
        self.zip = self.bundle()
        self.run = {"id": 100, "run_attempt": 2, "head_sha": COMMIT, "head_branch": "main", "conclusion": "success",
                    "path": fa.WORKFLOW_PATH, "repository": {"full_name": fa.REPOSITORY}}
        self.artifact = {"id": 5, "name": f"frozen-{COMMIT}", "expired": False, "workflow_run": {"id": 100}}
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
        self.artifact["digest"] = "sha256:" + hashlib.sha256(self.zip).hexdigest()

    def fetch(self):
        def fake_run(cmd, check, stdout=None, **kwargs):
            stdout.write(self.zip)
            return subprocess.CompletedProcess(cmd, 0)

        self.artifacts = getattr(self, "artifacts", None)

        def listing(path):
            if "/runs?" in path:
                return {"workflow_runs": [self.run]}
            self.assertIn(f"artifacts?name=frozen-{COMMIT}&", path)
            artifacts = self.artifacts if self.artifacts is not None else [self.artifact]
            return {"total_count": getattr(self, "total_count", len(artifacts)), "artifacts": artifacts}

        with mock.patch.object(fa, "gh_json", side_effect=listing), mock.patch.object(fa.subprocess, "run", fake_run):
            return fa.fetch(str(self.tmp / "nightly"))

    def test_accepted_run_is_fetched_and_verified(self):
        run, artifact, manifest = self.fetch()
        self.assertEqual((run["id"], artifact["id"], manifest["commit"]), (100, 5, COMMIT))

    def test_recorded_digest_mismatch_refuses(self):
        self.artifact["digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(fa.FrozenError, "recorded digest"):
            self.fetch()

    def test_artifact_from_another_run_refuses(self):
        self.artifact["workflow_run"] = {"id": 99}
        with self.assertRaisesRegex(fa.FrozenError, "not bound to run"):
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

    def test_existing_destination_is_never_reused(self):
        # Review R1-F1: an old nightly on disk must not supply files missing from the download.
        self.fetch()
        self.zip = self.bundle(binaries=False)
        self.seal()
        with self.assertRaisesRegex(fa.FrozenError, "already exists"):
            self.fetch()

    def test_download_missing_binaries_leaves_nothing(self):
        self.zip = self.bundle(binaries=False)
        self.seal()
        with self.assertRaises((fa.FrozenError, OSError)):
            self.fetch()
        self.assertFalse((self.tmp / "nightly").exists())

    def test_rerun_of_failed_jobs_keeps_the_freezing_attempt(self):
        # Review R1-F3: attempt 3 reran only smoke; the freeze and its artifact are attempt 2's.
        self.run["run_attempt"] = 3
        run, artifact, manifest = self.fetch()
        self.assertEqual((artifact["name"], manifest["run_attempt"]), (f"frozen-{COMMIT}", "2"))

    def test_attempt_outside_the_run_or_two_artifacts_refuse(self):
        # Review R2-F1: only the run's single (overwritten or reused) artifact counts.
        self.run["run_attempt"] = 1
        with self.assertRaisesRegex(fa.FrozenError, "not an attempt of run"):
            self.fetch()
        self.run["run_attempt"] = 2
        self.artifacts = [self.artifact, dict(self.artifact, id=6)]
        with self.assertRaisesRegex(fa.FrozenError, "no single unexpired"):
            self.fetch()

    def test_truncated_listing_refuses(self):
        # Review R2-F2: a listing that does not show every matching artifact proves nothing.
        self.total_count = 2
        with self.assertRaisesRegex(fa.FrozenError, "listing is incomplete"):
            self.fetch()

    def test_trusted_repository_cannot_be_overridden(self):
        # Review R1-F5.
        import inspect
        self.assertEqual(list(inspect.signature(fa.fetch).parameters), ["dest"])
        with self.assertRaises(SystemExit):
            fa.main(["fetch", str(self.tmp / "x"), "--repo", "someone/fork"])

    def test_manifest_from_another_run_refuses(self):
        manifest = json.loads((self.dist / "manifest.json").read_text())
        manifest["run_id"] = "99"
        (self.dist / "manifest.json").write_text(json.dumps(manifest))
        self.zip = self.bundle()
        self.seal()
        with self.assertRaisesRegex(fa.FrozenError, "manifest run_id"):
            self.fetch()
        self.assertFalse((self.tmp / "nightly").exists())


class Workflow(unittest.TestCase):
    """ci.yaml wires the freeze into required build evidence without secrets."""

    def setUp(self):
        import yaml
        self.jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yaml").read_text())["jobs"]

    def test_freeze_is_unprivileged_and_required(self):
        freeze, smoke, build = self.jobs["freeze"], self.jobs["artifact-smoke"], self.jobs["build"]
        self.assertEqual(freeze["permissions"], {"contents": "read"})
        self.assertNotIn("secrets.", json.dumps(freeze))
        self.assertNotIn("secrets.", json.dumps(smoke))
        self.assertIn("freeze", build["needs"])
        self.assertIn("artifact-smoke", build["needs"])
        script = build["steps"][0]["run"]
        self.assertIn('"$FREEZE_RESULT"', script)
        self.assertIn('"$ARTIFACT_SMOKE_RESULT"', script)

    def test_smoke_binds_the_freezing_attempt_and_strips_carriage_returns(self):
        # Review R1-F3 and R1-F4.
        steps = self.jobs["artifact-smoke"]["steps"]
        download = next(s for s in steps if "download-artifact" in s.get("uses", ""))
        self.assertEqual(download["with"]["name"], "frozen-${{ github.sha }}")
        upload = next(s for s in self.jobs["freeze"]["steps"] if "upload-artifact" in s.get("uses", ""))
        self.assertEqual((upload["with"]["name"], upload["with"]["overwrite"]), ("frozen-${{ github.sha }}", True))
        run = next(s for s in steps if s.get("name") == "Check and run the frozen bytes")
        self.assertEqual(run["env"]["ATTEMPT_WANT"], "${{ needs.freeze.outputs.attempt }}")
        self.assertIn('--run-attempt "$ATTEMPT_WANT" | tr -d \'\\r\'', run["run"])

    def test_smoke_covers_every_shipped_platform(self):
        matrix = self.jobs["artifact-smoke"]["strategy"]["matrix"]["include"]
        self.assertEqual({(m["goos"], m["goarch"]) for m in matrix}, set(fa.TARGETS))

    def test_snapshot_version_comes_from_git_version(self):
        import yaml
        config = yaml.safe_load((ROOT / ".goreleaser.yaml").read_text())
        self.assertEqual(config["snapshot"]["version_template"], "{{ .Env.PIPELOCK_SNAPSHOT_VERSION }}")
        build_step = next(s for s in self.jobs["freeze"]["steps"] if s.get("name") == "Build the public targets once")
        self.assertIn('PIPELOCK_SNAPSHOT_VERSION="$(./scripts/git-version.sh)"', build_step["run"])


if __name__ == "__main__":
    unittest.main()
