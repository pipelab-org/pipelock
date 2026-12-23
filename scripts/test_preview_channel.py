# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests for preview_channel.py against a GitHub that behaves like the real one, faults included."""

from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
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


class Stop(BaseException):
    """The job dies here."""


class FakeGitHub:
    def __init__(self, tags=("v3.9.0",)):
        self.rels = [{"id": i, "tag_name": t, "draft": False, "prerelease": "-" in t, "assets": [], "target_commitish": OLD, "published_at": "2026-12-22T06:00:00Z"} for i, t in enumerate(tags)]
        self.tags = {t: OLD for t in tags}
        self.latest = max((t for t in tags if pc.STABLE.match(t)), key=pc.order)
        self.runs = {w: [{"head_sha": SHA, "event": "push", "status": "completed", "conclusion": "success", "run_attempt": 1}] for w in pc.REQUIRED_WORKFLOWS}
        self.compare, self.calls, self.die_at, self.corrupt, self.steals_latest, self.wrong_tag, self.withdraw_fails, self.withdraw_stuck = "ahead", [], None, None, False, False, False, False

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
        rel.update(body)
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
            value = "0" * 64 if path.name == self.corrupt else pc.digest(path)
            rel["assets"].append({"name": path.name, "state": "uploaded", "digest": f"sha256:{value}"})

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

    def go(self, gh):
        return pc.publish(gh, SHA, TAG, self.dist, "notes", wait=lambda _: None)

    def test_publishes_a_prerelease_and_leaves_latest_alone(self):
        gh = FakeGitHub()
        self.assertIn("latest is still v3.9.0", self.go(gh))
        rel = gh.rels[0]
        self.assertEqual((rel["draft"], rel["prerelease"], gh.tags[TAG], gh.latest), (False, True, SHA, "v3.9.0"))
        self.assertEqual(len(rel["assets"]), 8)
        self.assertIn(f"Preview {TAG[1:]} (test build, not a Stable release)", [r.get("name") for r in gh.rels])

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

    def test_resumed_draft_gets_current_preview_title_and_notes(self):
        gh = FakeGitHub()
        gh.die_at = "upload"
        with self.assertRaises(Stop):
            self.go(gh)
        gh.rels[0].update(name=TAG, body="old notes")
        self.go(gh)
        self.assertEqual(gh.rels[0]["name"], f"Preview {TAG[1:]} (test build, not a Stable release)")
        self.assertEqual(gh.rels[0]["body"], "notes")

    def test_running_again_after_success_changes_nothing(self):
        gh = FakeGitHub()
        self.go(gh)
        gh.calls.clear()
        self.assertIn("already public", self.go(gh))
        self.assertEqual(gh.calls, [])

    def test_a_public_tag_with_other_files_is_refused(self):
        gh = FakeGitHub()
        self.go(gh)
        gh.rels[0]["assets"][0]["digest"] = "sha256:" + "1" * 64
        with self.assertRaisesRegex(pc.Refused, "already public and latest is still v3.9.0, but not with this run's files"):
            self.go(gh)
        self.assertEqual(gh.public(), [TAG, "v3.9.0"])
        gh.latest = TAG
        with self.assertRaisesRegex(pc.Refused, "withdraw"):
            self.go(gh)
        self.assertEqual(gh.public(), ["v3.9.0"])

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

    def test_ci_that_was_rerun_since_plan_stops_a_new_or_started_release(self):
        for started in (False, True):
            gh = FakeGitHub()
            if started:
                gh.die_at = "upload"
                with self.assertRaises(Stop):
                    self.go(gh)
            gh.runs["ci.yaml"][0]["run_attempt"] = 2
            gh.calls.clear()
            with self.assertRaisesRegex(pc.Refused, "first attempt"):
                self.go(gh)
            self.assertEqual((gh.calls, gh.public()), ([], ["v3.9.0"]))

    def test_a_started_preview_does_not_follow_a_newer_one(self):
        gh = FakeGitHub()
        gh.die_at = "upload"
        with self.assertRaises(Stop):
            self.go(gh)
        newer = "v3.9.1-preview.202612230100"
        gh.rels.append(dict(gh.rels[-1], id=99, tag_name=newer, draft=False, prerelease=True))
        with self.assertRaisesRegex(pc.Refused, f"{newer} came out first"):
            self.go(gh)
        self.assertNotIn(TAG, gh.public())

    def test_files_that_change_as_it_goes_public_withdraw_it(self):
        gh = FakeGitHub()
        real = gh.send

        def send(method, path, body):
            out = real(method, path, body)
            if method == "PATCH" and not body["draft"]:
                gh.rels[0]["assets"][0]["digest"] = "sha256:" + "4" * 64
            return out
        gh.send = send
        with self.assertRaisesRegex(pc.Refused, "withdrawn: its files changed"):
            self.go(gh)
        self.assertEqual(gh.public(), ["v3.9.0"])

    def test_a_release_that_was_retagged_is_withdrawn(self):
        gh = FakeGitHub()
        real = gh.send

        def send(method, path, body):
            out = real(method, path, body)
            if method == "PATCH" and not body["draft"]:
                gh.rels[0]["tag_name"] = "v3.9.1-preview.202612222359"
            return out
        gh.send = send
        with self.assertRaisesRegex(pc.Refused, "now tagged"):
            self.go(gh)
        self.assertEqual(gh.public(), ["v3.9.0"])

    def test_no_answer_after_going_public_takes_it_back_and_a_rerun_finishes(self):
        for lost in ("patch", "read"):
            with self.subTest(lost):
                gh = FakeGitHub()
                send, get, state = gh.send, gh.get, {"public": False}

                def lossy_send(method, path, body):
                    out = send(method, path, body)
                    if method == "PATCH" and not body["draft"]:
                        state["public"] = True
                        if lost == "patch":
                            raise RuntimeError("connection lost")
                    return out

                def lossy_get(path):
                    if lost == "read" and state["public"] and path.startswith("releases/5"):
                        raise RuntimeError("connection lost")
                    return get(path)
                gh.send, gh.get = lossy_send, lossy_get
                with self.assertRaisesRegex(pc.Refused, "withdrawn: could not confirm"):
                    self.go(gh)
                self.assertEqual(gh.public(), ["v3.9.0"])
                gh.send, gh.get = send, get
                self.assertIn("is public", self.go(gh))

    def test_a_newer_preview_with_the_same_name_is_left_alone(self):
        gh = FakeGitHub()
        self.go(gh)
        gh.rels[0]["target_commitish"] = gh.tags[TAG] = OLD
        gh.calls.clear()
        with self.assertRaisesRegex(pc.Refused, "another commit; left alone"):
            self.go(gh)
        self.assertEqual((gh.calls, gh.public()), ([], [TAG, "v3.9.0"]))
        gh.latest = TAG   # unless it took over from Stable
        with self.assertRaisesRegex(pc.Refused, "withdraw"):
            self.go(gh)
        self.assertEqual(gh.public(), ["v3.9.0"])

    def test_a_moved_tag_withdraws_a_public_preview(self):
        gh = FakeGitHub()
        self.go(gh)
        gh.tags[TAG] = OLD
        with self.assertRaisesRegex(pc.Refused, "withdrawn"):
            self.go(gh)
        self.assertEqual(gh.public(), ["v3.9.0"])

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
        steps = [step for job in yaml.safe_load(release)["jobs"].values() for step in job.get("steps", []) if "goreleaser release" in step.get("run", "")]
        self.assertEqual([step["env"]["GORELEASER_CURRENT_TAG"] for step in steps], ["${{ github.ref_name }}"])

    def test_plan_keyring_check_requires_preview_key_then_only_stable_keys(self):
        verify = next(s["run"] for s in self.jobs["plan"]["steps"] if s.get("name") == "Verify embedded public keys for publish")
        p1, p2, s1, s2, lic, rules = ("1" * 64, "2" * 64, "3" * 64, "4" * 64, "5" * 64, "6" * 64)
        for label, preview_ring, stable_ring, ok in (
            ("preview then one stable", f"{p1},{s1}", s1, True),
            ("preview then two stables", f"{p1},{s1},{s2}", f"{s1},{s2}", True),
            ("extra non-stable before stable", f"{p2},{p1},{s1}", s1, False),
            ("extra non-stable after stable", f"{p1},{s1},{p2}", s1, False),
            ("preview key repeated after stable", f"{p1},{s1},{p1}", s1, False),
        ):
            with self.subTest(label):
                done = subprocess.run(
                    ["bash", "-c", verify],
                    env={
                        "PATH": "/usr/bin:/bin",
                        "LICENSE_PUBLIC_KEY": lic,
                        "RULES_KEYRING_HEX": rules,
                        "PREVIEW_KEYRING_HEX": preview_ring,
                        "RELEASE_KEYRING_HEX": stable_ring,
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(done.returncode == 0, ok, done.stderr)

    def test_preview_sign_embedded_keyring_check_rejects_superset_rings(self):
        sign_script = (ROOT / "scripts/preview-sign.sh").read_text()
        match = re.search(r"^(.*PREVIEW_KEYRING.*pipelock.*)\|\|\s*fail", sign_script, re.MULTILINE)
        self.assertIsNotNone(match, "embedded keyring grep line not found in preview-sign.sh")
        check_cmd = match[1].strip()
        p0, p1, s1 = "0" * 64, "1" * 64, "2" * 64
        expected = f"{p1},{s1}"
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp)
            for label, embedded, ok in (
                ("exact embedded keyring", f"{p1},{s1}", True),
                ("extra leading key (P0,P1,S)", f"{p0},{p1},{s1}", False),
                ("extra trailing key (P1,S,P0)", f"{p1},{s1},{p0}", False),
            ):
                with self.subTest(label):
                    (tool / "pipelock").write_bytes(b"\x00" + embedded.encode() + b"\x00")
                    done = subprocess.run(
                        ["bash", "-c", check_cmd],
                        env={"PATH": "/usr/bin:/bin", "PREVIEW_KEYRING": expected, "tool": str(tool)},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(done.returncode == 0, ok, f"{label}: {check_cmd}")


if __name__ == "__main__":
    unittest.main()
