# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests for preview_channel.py against a GitHub that behaves like the real one, faults included."""

from __future__ import annotations

import datetime as dt
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import preview_channel as pc  # noqa: E402

SHA, OLD = "a" * 40, "b" * 40
TAG = "v3.9.1-preview.202612222112"
ROOT = Path(__file__).resolve().parent.parent


class Stop(Exception):
    """The job dies here."""


class FakeGitHub:
    def __init__(self, tags=("v3.9.0",)):
        self.rels = [{"id": i, "tag_name": t, "draft": False, "prerelease": "-" in t, "assets": [], "target_commitish": OLD, "published_at": "2026-12-22T06:00:00Z"} for i, t in enumerate(tags)]
        self.tags = {t: OLD for t in tags}
        self.latest = max((t for t in tags if pc.STABLE.match(t)), key=pc.order)
        self.runs = {w: [{"head_sha": SHA, "event": "push", "status": "completed", "conclusion": "success", "run_attempt": 1}] for w in pc.REQUIRED_WORKFLOWS}
        self.compare, self.calls, self.die_at, self.corrupt, self.steals_latest, self.wrong_tag, self.withdraw_fails, self.withdraw_stuck = "ahead", [], None, None, False, False, False, False
        self.blobs = {}

    def _step(self, name):
        self.calls.append(name)
        if self.die_at == name:
            self.die_at = None
            raise Stop(name)

    def get(self, path):
        if path.startswith("compare/"):
            return {"status": self.compare}
        if m := re.match(r"actions/workflows/([^/]+)/runs", path):
            return {"workflow_runs": self.runs[m[1]]}
        if path.startswith("commits/"):
            return {"commit": {"committer": {"date": "2026-12-22T21:12:20Z"}}}
        if path.startswith("releases?"):
            return json.loads(json.dumps(self.rels))
        if path == "releases/latest":
            return {"tag_name": self.latest}
        if m := re.match(r"releases/(\d+)$", path):
            return json.loads(json.dumps(next(r for r in self.rels if r["id"] == int(m[1]))))
        if m := re.match(r"git/ref/tags/(.+)$", path):
            return {"object": {"sha": self.tags[m[1]]}}
        raise AssertionError(path)

    def find(self, path):
        try:
            return self.get(path)
        except KeyError:
            return None

    def send(self, method, path, body):
        if method == "POST":
            self._step("create")
            rel = dict(body, id=len(self.rels) + 50, assets=[])
            self.rels.insert(0, rel)
            return dict(rel)
        self._step("withdraw" if body["draft"] else "go-public")
        rel = next(r for r in self.rels if path == f"releases/{r['id']}")
        if body["draft"]:
            if self.withdraw_fails:
                raise RuntimeError("gh api PATCH: HTTP 500 withdrawal failed")
            if not self.withdraw_stuck:
                rel.update(draft=True, prerelease=body["prerelease"])
                if self.latest == rel["tag_name"]:
                    self.latest = max((r["tag_name"] for r in self.rels if not r["draft"] and pc.STABLE.match(r["tag_name"])), key=pc.order)
            return dict(rel)
        rel.update(draft=body["draft"], prerelease=body["prerelease"])
        if not body["draft"]:
            self.tags.setdefault(rel["tag_name"], OLD if self.wrong_tag else rel["target_commitish"])
            if self.steals_latest:
                self.latest = rel["tag_name"]
        return dict(rel)

    def upload(self, tag, files):
        rel = next(r for r in self.rels if r["tag_name"] == tag)
        for n, path in enumerate(files):
            if n == 3:
                self._step("upload")
            rel["assets"] = [a for a in rel["assets"] if a["name"] != path.name]
            raw = path.read_bytes()
            value = "0" * 64 if path.name == self.corrupt else pc.digest(path)
            self.blobs[(tag, path.name)] = raw
            rel["assets"].append({"name": path.name, "state": "uploaded", "size": len(raw), "digest": f"sha256:{value}"})

    def download(self, tag, names, dest):
        self._step("download")
        for name in names:
            (dest / name).write_bytes(self.blobs[(tag, name)])

    def public(self):
        return [r["tag_name"] for r in self.rels if not r["draft"]]


class Plan(unittest.TestCase):
    def refused(self, gh, words, sha=SHA):
        with self.assertRaisesRegex(pc.Refused, words):
            pc.plan(gh, sha)

    def test_a_green_main_commit_gets_the_next_patch_preview(self):
        gh = FakeGitHub(("v3.9.0", "v3.8.0", "v3.9.1-preview.202612210000", "verifier-v1.0.0"))
        self.assertEqual(pc.plan(gh, SHA), (TAG[1:], TAG))

    def test_not_green_on_the_first_attempt_waits(self):
        for workflow in pc.REQUIRED_WORKFLOWS:
            for change in ({"conclusion": "failure"}, {"conclusion": None, "status": "in_progress"}, {"conclusion": "cancelled"}, {"run_attempt": 2}):
                gh = FakeGitHub()
                gh.runs[workflow][0].update(change)
                self.refused(gh, workflow)
            gh = FakeGitHub()
            gh.runs[workflow] = []
            self.refused(gh, "no push run")
            gh = FakeGitHub()
            gh.runs[workflow][0]["head_sha"] = OLD
            self.refused(gh, "no push run")
            gh = FakeGitHub()
            gh.runs[workflow].append(dict(gh.runs[workflow][0], conclusion="failure"))
            self.refused(gh, workflow)

    def test_off_main_or_malformed_commit(self):
        for status in ("diverged", "behind"):
            gh = FakeGitHub()
            gh.compare = status
            self.refused(gh, "not on main")
        self.refused(FakeGitHub(), "full commit", sha="abc")

    def test_never_older_or_equal(self):
        for newer in (TAG, "v3.9.1-preview.202612230000", "v3.9.1", "v4.0.0"):
            gh = FakeGitHub(("v3.9.0", newer))
            if pc.STABLE.match(newer):
                self.assertTrue(pc.plan(gh, SHA)[1].startswith("v3.9.2-" if newer == "v3.9.1" else "v4.0.1-"))
            else:
                self.refused(gh, "already public")

    def test_a_stable_far_down_the_list_is_still_found(self):
        gh = FakeGitHub()
        gh.rels = [dict(gh.rels[0], tag_name=f"v3.9.1-preview.2026010100{n:02d}", prerelease=True) for n in range(100)]
        self.assertEqual(pc.plan(gh, SHA)[1], TAG)

    def test_latest_that_is_not_a_stable_release_stops_the_run(self):
        for latest in ("verifier-v1.0.0", TAG, "v3"):
            gh = FakeGitHub()
            gh.latest = latest
            with self.assertRaisesRegex(RuntimeError, "not a Stable"):
                pc.plan(gh, SHA)

    def test_scheduled_previews_keep_their_distance(self):
        gh = FakeGitHub(("v3.9.0", "v3.9.1-preview.202612210000"))
        at = lambda hour: dt.datetime(2026, 12, 23, hour, tzinfo=dt.timezone.utc)
        with self.assertRaisesRegex(pc.Refused, "only 19.0 hours old"):
            pc.plan(gh, SHA, 20, at(1))
        self.assertEqual(pc.plan(gh, SHA, 20, at(2))[1], TAG)
        self.assertEqual(pc.plan(gh, SHA, 0, at(0))[1], TAG)
        self.assertEqual(pc.plan(FakeGitHub(), SHA, 20, at(0))[1], TAG, "a recent Stable does not hold a Preview back")

    def test_a_draft_does_not_count_as_public(self):
        gh = FakeGitHub(("v3.9.0", TAG))
        gh.rels[1]["draft"] = True
        self.assertEqual(pc.plan(gh, SHA)[1], TAG)


class Publish(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dist = Path(tmp.name)
        for os_name in ("linux_amd64.tar.gz", "darwin_arm64.tar.gz", "windows_amd64.zip"):
            (self.dist / f"pipelock_{TAG[1:]}_{os_name}").write_bytes(os_name.encode())
        archives = sorted(self.dist.iterdir())
        (self.dist / "checksums.txt").write_text("".join(f"{pc.digest(p)}  {p.name}\n" for p in archives))
        self.write_manifest()
        for name in ("checksums.txt.sig", "checksums.txt.pem", "release.json.sig"):
            (self.dist / name).write_text(name)

    def write_manifest(self, **change):
        assets = [{"name": p.name, "sha256": pc.digest(p)} for p in sorted(self.dist.glob("pipelock_*"))]
        sums_sha = pc.digest(self.dist / "checksums.txt")
        (self.dist / "release.json").write_text(
            json.dumps({"tag": TAG, "commit": SHA, "checksum_file_sha256": sums_sha, "assets": assets, **change})
        )

    def go(self, gh, verify_signatures=None):
        return pc.publish(gh, SHA, TAG, self.dist, "notes", wait=lambda _: None, verify_signatures=verify_signatures)

    def test_publishes_a_prerelease_and_leaves_latest_alone(self):
        gh = FakeGitHub()
        self.assertIn("latest is still v3.9.0", self.go(gh))
        rel = gh.rels[0]
        self.assertEqual((rel["draft"], rel["prerelease"], gh.tags[TAG], gh.latest), (False, True, SHA, "v3.9.0"))
        self.assertEqual(len(rel["assets"]), 8)

    def test_stopped_anywhere_nothing_is_public_and_a_rerun_finishes(self):
        for step in ("create", "upload", "go-public"):
            gh = FakeGitHub()
            gh.die_at = step
            with self.assertRaises(Stop):
                self.go(gh)
            self.assertEqual(gh.public(), ["v3.9.0"], step)
            self.go(gh)
            self.assertEqual((gh.public(), gh.latest), ([TAG, "v3.9.0"], "v3.9.0"), step)
            self.assertEqual(sum(r["tag_name"] == TAG for r in gh.rels), 1, step)

    def test_running_again_after_success_changes_nothing(self):
        gh = FakeGitHub()
        self.go(gh)
        gh.calls.clear()
        self.assertIn("already public", self.go(gh))
        self.assertEqual(gh.calls, [])

    def test_a_rerun_that_signed_again_verifies_the_earlier_signatures(self):
        gh = FakeGitHub()
        self.go(gh)
        for name in pc.SIGNATURE_FILES:
            raw = (self.dist / name).read_bytes()
            if name == "release.json":
                doc = json.loads(raw)
                doc["created_utc"] = "2026-12-22T21:13:00Z"
                raw = json.dumps(doc).encode()
            else:
                raw = raw + b"-earlier"
            gh.blobs[(TAG, name)] = raw
            asset = next(a for a in gh.rels[0]["assets"] if a["name"] == name)
            asset["size"] = len(raw)
            asset["digest"] = "sha256:" + pc.hashlib.sha256(raw).hexdigest()
        gh.calls.clear()
        with self.assertRaisesRegex(pc.Refused, "no signature verifier"):
            self.go(gh)
        verified_dirs = []
        out = self.go(gh, verify_signatures=lambda d: verified_dirs.append(sorted(p.name for p in d.iterdir())))
        self.assertIn("verified earlier signatures", out)
        self.assertEqual(verified_dirs, [sorted((*pc.SIGNATURE_FILES, "checksums.txt"))])
        self.assertEqual(gh.calls, ["download"])
        gh.latest = TAG
        with self.assertRaisesRegex(pc.Refused, "withdraw"):
            self.go(gh, verify_signatures=lambda _: None)
        self.assertEqual(gh.public(), ["v3.9.0"])

    def test_a_rerun_refuses_empty_tampered_or_unverified_remote_signatures(self):
        def replace_remote(gh, name, data, digest_override=None, size_override=None):
            gh.blobs[(TAG, name)] = data
            asset = next(a for a in gh.rels[0]["assets"] if a["name"] == name)
            asset["size"] = len(data) if size_override is None else size_override
            asset["digest"] = ("sha256:" + pc.hashlib.sha256(data).hexdigest()) if digest_override is None else digest_override

        cases = (
            ("empty signature file", lambda gh: replace_remote(gh, "release.json.sig", b""), lambda _: None, "other files"),
            ("missing digest", lambda gh: next(a for a in gh.rels[0]["assets"] if a["name"] == "release.json.sig").pop("digest"), lambda _: None, "other files"),
            ("bad remote manifest tag", lambda gh: replace_remote(gh, "release.json", json.dumps({"tag": "v9.9.9", "commit": SHA, "checksum_file_sha256": pc.digest(self.dist / "checksums.txt"), "assets": []}).encode()), lambda _: None, "release.json is for"),
            ("bad remote manifest checksum", lambda gh: replace_remote(gh, "release.json", json.dumps({"tag": TAG, "commit": SHA, "checksum_file_sha256": "0" * 64, "assets": []}).encode()), lambda _: None, "checksum_file_sha256"),
            ("malformed remote manifest", lambda gh: replace_remote(gh, "release.json", b"{not-json"), lambda _: None, "malformed"),
            ("tampered download mismatch", lambda gh: replace_remote(gh, "release.json.sig", b"swapped", digest_override="sha256:" + "1" * 64), lambda _: None, "changed during download"),
            ("verifier rejects signature", lambda gh: replace_remote(gh, "release.json.sig", b"forged-sig"), lambda _: (_ for _ in ()).throw(pc.Refused("signature invalid")), "signature invalid"),
        )
        for label, mutate, verifier, pattern in cases:
            with self.subTest(label):
                gh = FakeGitHub()
                self.go(gh)
                mutate(gh)
                with self.assertRaisesRegex(pc.Refused, pattern):
                    self.go(gh, verify_signatures=verifier)

    def test_a_public_tag_with_other_files_is_refused(self):
        gh = FakeGitHub()
        self.go(gh)
        gh.rels[0]["assets"][0]["digest"] = "sha256:" + "1" * 64
        with self.assertRaisesRegex(pc.Refused, "other files"):
            self.go(gh)

    def test_a_damaged_upload_never_goes_public(self):
        for name in ("checksums.txt", f"pipelock_{TAG[1:]}_linux_amd64.tar.gz"):
            gh = FakeGitHub()
            gh.corrupt = name
            with self.assertRaisesRegex(pc.Refused, "exactly the signed files"):
                self.go(gh)
            self.assertNotIn("go-public", gh.calls)

    def test_an_extra_file_in_an_old_draft_never_goes_public(self):
        gh = FakeGitHub()
        gh.die_at = "upload"
        with self.assertRaises(Stop):
            self.go(gh)
        gh.rels[0]["assets"].append({"name": "extra", "state": "uploaded", "digest": "sha256:" + "2" * 64})
        with self.assertRaisesRegex(pc.Refused, "file names differ"):
            self.go(gh)
        self.assertEqual(gh.public(), ["v3.9.0"])

    def test_if_latest_moves_or_the_tag_is_wrong_it_is_withdrawn(self):
        for fault in ("steals_latest", "wrong_tag"):
            gh = FakeGitHub()
            setattr(gh, fault, True)
            with self.assertRaisesRegex(pc.Refused, "withdrawn"):
                self.go(gh)
            self.assertEqual(gh.public(), ["v3.9.0"], fault)

    def test_already_public_rerun_withdraws_if_latest_or_prerelease_or_tag_is_wrong(self):
        for label, mutate in (
            ("stole latest", lambda gh: setattr(gh, "latest", TAG)),
            ("not prerelease", lambda gh: gh.rels[0].update(prerelease=False)),
            ("missing tag", lambda gh: gh.tags.pop(TAG)),
        ):
            with self.subTest(label):
                gh = FakeGitHub()
                self.go(gh)
                mutate(gh)
                with self.assertRaisesRegex(pc.Refused, "withdrawn"):
                    self.go(gh)
                self.assertEqual(gh.public(), ["v3.9.0"])

    def test_failure_to_withdraw_reports_failure_honestly(self):
        for fault in ("withdraw_fails", "withdraw_stuck"):
            with self.subTest(fault):
                gh = FakeGitHub()
                gh.steals_latest = True
                setattr(gh, fault, True)
                with self.assertRaisesRegex(pc.Refused, "failed to withdraw"):
                    self.go(gh)
                self.assertNotIn("withdrawn:", str(gh.calls))

    def test_a_stable_released_first_makes_the_preview_unneeded(self):
        gh = FakeGitHub(("v3.9.0", "v3.9.1"))
        with self.assertRaisesRegex(pc.Refused, "came out first"):
            self.go(gh)
        self.assertEqual(gh.calls, [])

    def test_a_stable_released_meanwhile_does_not_withdraw_the_preview(self):
        gh = FakeGitHub()
        seen = []
        real = gh.get
        gh.get = lambda path: {"tag_name": "v3.8.1" if seen else (seen.append(1) or "v3.9.0")} if path == "releases/latest" else real(path)
        self.assertIn("is public", self.go(gh))
        self.assertEqual(gh.public()[0], TAG)

    def test_local_files_must_agree(self):
        for label, damage in {
            "changed archive": lambda a: a.write_bytes(b"other"),
            "missing archive": lambda a: a.unlink(),
            "unsigned": lambda _: (self.dist / "release.json.sig").unlink(),
            "empty signature": lambda _: (self.dist / "release.json.sig").write_text(""),
            "other tag": lambda _: self.write_manifest(tag="v3.9.1"),
            "other commit": lambda _: self.write_manifest(commit=OLD),
            "checksum file digest mismatch": lambda _: self.write_manifest(checksum_file_sha256="4" * 64),
            "duplicate checksum line": lambda _: (self.dist / "checksums.txt").write_text((self.dist / "checksums.txt").read_text() * 2),
            "malformed checksum line": lambda _: (self.dist / "checksums.txt").write_text("not-a-valid-line\n"),
            "no assets": lambda _: self.write_manifest(assets=[]),
            "other digest": lambda a: self.write_manifest(assets=[{"name": a.name, "sha256": "3" * 64}]),
        }.items():
            with self.subTest(label):
                self.setUp()
                damage(next(self.dist.glob("pipelock_*linux*")))
                gh = FakeGitHub()
                with self.assertRaises(pc.Refused):
                    self.go(gh)
                self.assertEqual(gh.calls, [])

    def test_only_preview_tags(self):
        for tag in ("v3.9.1", "v3.9.1-rc1", "v3.9.1-preview.1", "preview"):
            with self.assertRaisesRegex(pc.Refused, "not a Preview tag"):
                pc.publish(FakeGitHub(), SHA, tag, self.dist, "", wait=lambda _: None)

    def test_a_tag_or_draft_for_another_commit_is_refused(self):
        gh = FakeGitHub()
        gh.tags[TAG] = OLD
        with self.assertRaisesRegex(pc.Refused, "another commit"):
            self.go(gh)
        gh = FakeGitHub()
        gh.rels.insert(0, {"id": 77, "tag_name": TAG, "draft": True, "prerelease": True, "assets": [], "target_commitish": OLD})
        with self.assertRaisesRegex(pc.Refused, "draft for"):
            self.go(gh)
        self.assertEqual(gh.public(), ["v3.9.0"])


class Workflow(unittest.TestCase):
    """What must stay true of preview.yaml and release.yaml however they are edited."""

    def setUp(self):
        self.text = (ROOT / ".github/workflows/preview.yaml").read_text()
        self.doc = yaml.safe_load(self.text)
        self.jobs = self.doc["jobs"]

    def test_only_the_publish_job_can_write_or_sees_the_signing_key(self):
        self.assertEqual(self.doc["permissions"], {"contents": "read"})
        self.assertNotIn("pull_request", self.doc[True])
        for name, job in self.jobs.items():
            body = yaml.safe_dump(job)
            can_write = any(value == "write" for value in (job.get("permissions") or {}).values())
            self.assertEqual(can_write, name == "publish", name)
            self.assertEqual("PREVIEW_SIGNING_KEY_HEX" in body, name == "publish", name)
            self.assertNotIn("secrets: inherit", body)
        self.assertEqual(self.jobs["publish"]["environment"], "preview-release")

    def test_pr_rehearsal_workflow_is_secretless_and_read_only(self):
        rehearsal_text = (ROOT / ".github/workflows/preview-rehearsal.yaml").read_text()
        rehearsal = yaml.safe_load(rehearsal_text)
        self.assertIn("pull_request", rehearsal[True])
        self.assertEqual(rehearsal["permissions"], {"contents": "read"})
        self.assertNotRegex(rehearsal_text, r"secrets\.(?!GITHUB_TOKEN\b)[A-Za-z0-9_]+")
        for name, job in rehearsal["jobs"].items():
            can_write = any(value == "write" for value in (job.get("permissions") or {}).values())
            self.assertFalse(can_write, name)

    def test_publishing_needs_the_switch_main_and_every_check(self):
        publish = self.jobs["publish"]
        self.assertEqual(
            publish["if"],
            "${{ needs.plan.outputs.publish == 'true' && vars.PREVIEW_CHANNEL == 'on' && github.ref == 'refs/heads/main' && github.event_name != 'pull_request' }}",
        )
        self.assertEqual(set(publish["needs"]), {"plan", "frozen", "package", "receipts"})
        decide = next(step for step in self.jobs["plan"]["steps"] if step.get("id") == "plan")
        self.assertEqual(decide["env"]["CHANNEL"], "${{ vars.PREVIEW_CHANNEL }}")
        self.assertIn('if [ "$CHANNEL" = on ] && [ "$GITHUB_REF" = refs/heads/main ] && [ "$GITHUB_EVENT_NAME" != pull_request ]; then\n  publish=true', decide["run"])
        self.assertEqual(decide["run"].count("publish=true"), 1)
        for job_name in ("package", "rehearse", "publish"):
            steps = self.jobs[job_name]["steps"]
            dl_idx = next(i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/download-artifact@"))
            self.assertRegex(steps[dl_idx - 1].get("run", ""), r"\[\[\s*\"\$ARTIFACT_ID\"\s*=~\s*\^\[0-9\]\+\$\s*\]\]", job_name)
        pub_step = next(step for step in publish["steps"] if step.get("name") == "Publish the Preview")
        self.assertIn("--verify-signatures scripts/preview-sign.sh", pub_step["run"])
        self.assertIn("COSIGN_IDENTITY=", pub_step["run"])
        self.assertIn("COSIGN_ISSUER=", pub_step["run"])
        self.assertNotIn("PREVIEW_SIGNING_KEY_HEX", yaml.safe_dump(pub_step))

    def test_a_preview_moves_nothing_stable(self):
        package = next(step["run"] for step in self.jobs["package"]["steps"] if "goreleaser release" in step.get("run", ""))
        for part in ("publish", "docker", "homebrew"):
            self.assertRegex(package, rf"--skip=\S*\b{part}\b")
        for word in ("HOMEBREW", "docker/", "crane", "helm", "git tag", "git push"):
            self.assertNotIn(word, self.text)

    def test_stable_never_sees_a_preview(self):
        release = (ROOT / ".github/workflows/release.yaml").read_text()
        self.assertNotIn("PREVIEW_", release)
        self.assertIn("!v*-preview.*", yaml.safe_load(release)[True]["push"]["tags"])
        self.assertIn("v*-preview.*", yaml.safe_load((ROOT / ".goreleaser.yaml").read_text())["git"]["ignore_tags"])


if __name__ == "__main__":
    unittest.main()
